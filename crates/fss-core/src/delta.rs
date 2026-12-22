//! Decision-impact deltas, non-coalescible transitions, and silence certificates.

mod codec;

use std::collections::{BTreeMap, BTreeSet};

pub use codec::{
    MAX_DELTA_ID_BYTES, MAX_DELTA_ITEM_BYTES, MAX_DELTA_LIST_ITEMS,
    MAX_MEANINGFUL_DELTA_WIRE_BYTES, MEANINGFUL_DELTA_FORMAT_VERSION, MEANINGFUL_DELTA_WIRE_MAGIC,
    MeaningfulDeltaCodecError,
};

use crate::{
    CanonicalEncode, CanonicalEncoder, ContentDigest, ContractBasis, ContractError, KnowledgeCell,
    LedgerAnchor, SessionId,
};

/// Semantic class of a mission-relative situation change.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum MeaningfulDeltaClass {
    /// Material world or mission state changed.
    MaterialState,
    /// A hypothesis or its disposition changed.
    Hypothesis,
    /// Material admissible evidence became contradictory or a contradiction was resolved.
    Contradiction,
    /// Observability or certified coverage was lost.
    CoverageLoss,
    /// Observability or certified coverage recovered.
    CoverageRecovery,
    /// Sensor health changed without yet proving coverage loss.
    SensorHealth,
    /// A plan or one of its assumptions became invalid.
    PlanInvalidation,
    /// An active terminal-proof obligation changed.
    Obligation,
    /// New or changed external-effect uncertainty appeared.
    EffectUncertainty,
    /// Policy, privacy, schema, registry, or authority generation changed.
    PolicyOrAuthority,
    /// Resource pressure or an explicit degraded dimension changed.
    BudgetPressure,
    /// A terminal mission, event, plan, or effect transition occurred.
    TerminalTransition,
    /// The comparison proved there was no decision-relevant change.
    NoMeaningfulChange,
}

impl MeaningfulDeltaClass {
    /// Returns the stable schema spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MaterialState => "material_state",
            Self::Hypothesis => "hypothesis",
            Self::Contradiction => "contradiction",
            Self::CoverageLoss => "coverage_loss",
            Self::CoverageRecovery => "coverage_recovery",
            Self::SensorHealth => "sensor_health",
            Self::PlanInvalidation => "plan_invalidation",
            Self::Obligation => "obligation",
            Self::EffectUncertainty => "effect_uncertainty",
            Self::PolicyOrAuthority => "policy_or_authority",
            Self::BudgetPressure => "budget_pressure",
            Self::TerminalTransition => "terminal_transition",
            Self::NoMeaningfulChange => "no_meaningful_change",
        }
    }

    /// Parses a delta class from its stable schema spelling.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "material_state" => Some(Self::MaterialState),
            "hypothesis" => Some(Self::Hypothesis),
            "contradiction" => Some(Self::Contradiction),
            "coverage_loss" => Some(Self::CoverageLoss),
            "coverage_recovery" => Some(Self::CoverageRecovery),
            "sensor_health" => Some(Self::SensorHealth),
            "plan_invalidation" => Some(Self::PlanInvalidation),
            "obligation" => Some(Self::Obligation),
            "effect_uncertainty" => Some(Self::EffectUncertainty),
            "policy_or_authority" => Some(Self::PolicyOrAuthority),
            "budget_pressure" => Some(Self::BudgetPressure),
            "terminal_transition" => Some(Self::TerminalTransition),
            "no_meaningful_change" => Some(Self::NoMeaningfulChange),
            _ => None,
        }
    }

    /// Returns true when this class must be delivered without omission or coalescing.
    #[must_use]
    pub const fn is_non_coalescible(self) -> bool {
        matches!(self, Self::CoverageRecovery) || self.requires_urgent_delivery()
    }

    /// Recovery must survive backpressure (§9.1) but keeps its high delivery priority.
    /// A concurrent loss or other urgent class still takes precedence.
    #[must_use]
    pub const fn requires_urgent_delivery(self) -> bool {
        matches!(
            self,
            Self::Contradiction
                | Self::CoverageLoss
                | Self::PlanInvalidation
                | Self::Obligation
                | Self::EffectUncertainty
                | Self::PolicyOrAuthority
                | Self::TerminalTransition
        )
    }
}

impl CanonicalEncode for MeaningfulDeltaClass {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        encoder.text(self.as_str());
    }
}

/// Delivery priority after constitutional non-coalescing clamps.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum DeltaPriority {
    /// Authority, policy, privacy, or other constitutional state changed.
    Constitutional,
    /// Immediate decision-changing or retry-hazard transition.
    Critical,
    /// Material but not immediately hazardous change.
    High,
    /// Ordinary mission-relevant change.
    Normal,
    /// Certified silence or low-impact informational change.
    Low,
}

impl DeltaPriority {
    /// Returns the stable schema spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Constitutional => "constitutional",
            Self::Critical => "critical",
            Self::High => "high",
            Self::Normal => "normal",
            Self::Low => "low",
        }
    }

    /// Parses a delivery priority from its stable schema spelling.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "constitutional" => Some(Self::Constitutional),
            "critical" => Some(Self::Critical),
            "high" => Some(Self::High),
            "normal" => Some(Self::Normal),
            "low" => Some(Self::Low),
            _ => None,
        }
    }

    /// Returns true when the delta must interrupt ordinary coalescing.
    #[must_use]
    pub const fn is_urgent(self) -> bool {
        matches!(self, Self::Constitutional | Self::Critical)
    }
}

impl CanonicalEncode for DeltaPriority {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        encoder.text(self.as_str());
    }
}

/// Proof that a frame comparison found no decision-relevant change.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SilenceCertificate {
    /// Canonical basis-frame digest.
    pub basis_frame_digest: ContentDigest,
    /// Canonical result-frame digest.
    pub result_frame_digest: ContentDigest,
    /// Exact comparison/selection witness.
    pub selection_witness: ContentDigest,
    /// Authorized domain over which absence of change is certified.
    pub authorized_domain: BTreeSet<String>,
    /// Authorized generation over which absence of change is certified.
    pub authorized_generation: String,
    /// Bounded explanation of the silence claim.
    pub reason: String,
}

impl SilenceCertificate {
    /// Validates that the certificate contains an explicit comparison basis and authorized scope.
    pub fn validate(&self) -> Result<(), ContractError> {
        if self.reason.is_empty()
            || self.authorized_domain.is_empty()
            || self.authorized_generation.is_empty()
        {
            return Err(ContractError::EvidenceRequired);
        }
        Ok(())
    }

    /// Returns the canonical certificate digest.
    #[must_use]
    pub fn certificate_digest(&self) -> ContentDigest {
        self.canonical_digest("fss.agent_silence_certificate.v1")
    }
}

impl CanonicalEncode for SilenceCertificate {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        encoder.digest(self.basis_frame_digest);
        encoder.digest(self.result_frame_digest);
        encoder.digest(self.selection_witness);
        encoder.u64(self.authorized_domain.len() as u64);
        for domain in &self.authorized_domain {
            encoder.text(domain);
        }
        encoder.text(&self.authorized_generation);
        encoder.text(&self.reason);
    }
}

/// Mission-relative, decision-impact change between two exact situation frames.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MeaningfulDelta {
    /// Stable content-derived delta identity.
    pub delta_id: String,
    /// Exact semantic contract basis.
    pub contract_basis: ContractBasis,
    /// Session receiving the delta.
    pub session_id: SessionId,
    /// Basis frame identity.
    pub basis_frame_id: String,
    /// Result frame identity.
    pub result_frame_id: String,
    /// Exact basis authority anchor.
    pub basis_anchor: LedgerAnchor,
    /// Exact result authority anchor.
    pub result_anchor: LedgerAnchor,
    /// One or more semantic change classes.
    pub classes: BTreeSet<MeaningfulDeltaClass>,
    /// Result knowledge cells whose decision semantics changed.
    pub changed_cells: Vec<KnowledgeCell>,
    /// Basis claims whose knowledge cell is absent from the result, strictly sorted.
    ///
    /// A typed removal: a vanished cell is reported here and never as a changed cell carrying its
    /// basis value, and no claim is both changed and removed.
    pub removed_claim_ids: Vec<String>,
    /// Assumptions or plans invalidated by the change.
    pub invalidated_assumptions: Vec<String>,
    /// Explicit coverage loss/recovery statements.
    pub coverage_changes: Vec<String>,
    /// Explicit obligation transition statements.
    pub obligation_changes: Vec<String>,
    /// Explicit external-effect uncertainty statements.
    pub effect_uncertainty_changes: Vec<String>,
    /// Number of lower-priority deltas combined into this one.
    pub coalesced_count: u64,
    /// Number of optional details omitted behind the continuation.
    pub omitted_count: u64,
    /// Reasons for every class of optional omission.
    pub omission_reasons: Vec<String>,
    /// Delivery priority after hard clamps.
    pub priority: DeltaPriority,
    /// Deterministic continuation or acknowledgement identity.
    pub continuation: String,
    /// Selection and comparison witness digest.
    pub selection_witness: ContentDigest,
    /// Present only for a certified no-change delta.
    pub silence_certificate: Option<SilenceCertificate>,
}

impl MeaningfulDelta {
    /// Registered v1 schema identity (`registries/SCHEMAS.md`, `SCHEMA-AGENT-DELTA-001`).
    pub const SCHEMA: &'static str = "fss.agent_meaningful_delta.v1";
    /// Registered superseding v2 schema identity (`registries/SCHEMAS.md`, `SCHEMA-AGENT-DELTA-002`).
    pub const SCHEMA_V2: &'static str = "fss.agent_meaningful_delta.v2";
    /// Registered canonical silence-certificate digest domain.
    pub const SILENCE_CERTIFICATE_DIGEST_DOMAIN: &'static str = "fss.agent_silence_certificate.v1";

    /// A meaningful delta is follow/continuity state and never grants effect authority.
    #[must_use]
    pub const fn grants_effect_authority(&self) -> bool {
        false
    }

    /// Validates non-coalescing clamps, evidence obligations, and anchor continuity.
    pub fn validate(&self) -> Result<(), ContractError> {
        if self.delta_id.is_empty()
            || self.basis_frame_id.is_empty()
            || self.result_frame_id.is_empty()
            || self.continuation.is_empty()
            || self.contract_basis.semantic_protocol != "fss/1"
            || self.classes.is_empty()
            || self.basis_anchor.site_lineage != self.result_anchor.site_lineage
            || self.basis_anchor.ledger_epoch != self.result_anchor.ledger_epoch
            || self.result_anchor.commit_sequence < self.basis_anchor.commit_sequence
            || (self.result_anchor.commit_sequence == self.basis_anchor.commit_sequence
                && self.result_anchor != self.basis_anchor)
            || self.result_anchor.adapter_registry_epoch < self.basis_anchor.adapter_registry_epoch
            || self.result_anchor.schema_epoch < self.basis_anchor.schema_epoch
            || self.result_anchor.policy_epoch < self.basis_anchor.policy_epoch
            || self.result_anchor.privacy_epoch < self.basis_anchor.privacy_epoch
        {
            return Err(ContractError::InvalidAnchorSuccessor);
        }
        validate_changed_cells(&self.changed_cells)?;
        validate_removed_claims(&self.removed_claim_ids, &self.changed_cells)?;
        validate_text_vector(&self.invalidated_assumptions)?;
        validate_text_vector(&self.coverage_changes)?;
        validate_text_vector(&self.obligation_changes)?;
        validate_text_vector(&self.effect_uncertainty_changes)?;
        validate_text_vector(&self.omission_reasons)?;

        let no_change = self
            .classes
            .contains(&MeaningfulDeltaClass::NoMeaningfulChange);
        if no_change {
            if self.classes.len() != 1
                || !self.changed_cells.is_empty()
                || !self.removed_claim_ids.is_empty()
                || !self.invalidated_assumptions.is_empty()
                || !self.coverage_changes.is_empty()
                || !self.obligation_changes.is_empty()
                || !self.effect_uncertainty_changes.is_empty()
                || self.coalesced_count != 0
                || self.omitted_count != 0
                || !self.omission_reasons.is_empty()
                || self.priority != DeltaPriority::Low
            {
                return Err(ContractError::EvidenceRequired);
            }
            let certificate = self
                .silence_certificate
                .as_ref()
                .ok_or(ContractError::EvidenceRequired)?;
            certificate.validate()?;
            if certificate.selection_witness != self.selection_witness {
                return Err(ContractError::DigestMismatch);
            }
            if certificate.authorized_generation != self.contract_basis.ontology_generation_id {
                return Err(ContractError::GenerationConflict);
            }
            if certificate.authorized_domain.is_empty() {
                return Err(ContractError::CoverageUncertified);
            }
        } else if self.silence_certificate.is_some() {
            return Err(ContractError::EvidenceRequired);
        }

        self.validate_transition_classes()?;

        if self.is_non_coalescible()
            && (self.coalesced_count != 0
                || self.omitted_count != 0
                || !self.omission_reasons.is_empty())
        {
            return Err(ContractError::EvidenceRequired);
        }
        if self.omitted_count > 0 && self.omission_reasons.is_empty() {
            return Err(ContractError::EvidenceRequired);
        }
        if self.omitted_count == 0 && !self.omission_reasons.is_empty() {
            return Err(ContractError::EvidenceRequired);
        }
        Ok(())
    }

    fn validate_transition_classes(&self) -> Result<(), ContractError> {
        use MeaningfulDeltaClass as Class;

        // Class and statement presence imply each other. Dropping a label must not
        // turn a typed transition into an ordinary update. Never parse free text.
        let has = |class| self.classes.contains(&class);
        for (classified, statements) in [
            (
                has(Class::CoverageLoss) || has(Class::CoverageRecovery),
                &self.coverage_changes,
            ),
            (has(Class::PlanInvalidation), &self.invalidated_assumptions),
            (has(Class::Obligation), &self.obligation_changes),
            (
                has(Class::EffectUncertainty),
                &self.effect_uncertainty_changes,
            ),
        ] {
            if classified == statements.is_empty() {
                return Err(ContractError::EvidenceRequired);
            }
        }

        // A resolution can have a clean result cell or just a removal. A current
        // contradiction, however, is independently visible in the result.
        if has(Class::Contradiction) {
            if self.changed_cells.is_empty() && self.removed_claim_ids.is_empty() {
                return Err(ContractError::EvidenceRequired);
            }
        } else if self.changed_cells.iter().any(|cell| {
            cell.knowledge_state() == crate::KnowledgeState::Conflicted
                || !cell.contradictions().is_empty()
        }) {
            return Err(ContractError::EvidenceRequired);
        }
        let from = &self.basis_anchor;
        let to = &self.result_anchor;
        if !has(Class::PolicyOrAuthority)
            && (from.adapter_registry_epoch != to.adapter_registry_epoch
                || from.schema_epoch != to.schema_epoch
                || from.policy_epoch != to.policy_epoch
                || from.privacy_epoch != to.privacy_epoch)
        {
            return Err(ContractError::EvidenceRequired);
        }
        if (!self.priority.is_urgent()
            && self
                .classes
                .iter()
                .any(|class| class.requires_urgent_delivery()))
            || (has(Class::CoverageRecovery) && self.priority > DeltaPriority::High)
        {
            return Err(ContractError::EvidenceRequired);
        }
        Ok(())
    }

    /// Returns true when the priority or a represented class forbids omission and coalescing.
    #[must_use]
    pub fn is_non_coalescible(&self) -> bool {
        self.priority.is_urgent() || self.classes.iter().any(|class| class.is_non_coalescible())
    }

    /// Returns whether two validated deltas may be combined without violating a hard clamp.
    pub fn can_coalesce_with(&self, next: &Self) -> Result<bool, ContractError> {
        self.validate()?;
        next.validate()?;
        Ok(!self.is_non_coalescible()
            && !next.is_non_coalescible()
            && !self
                .classes
                .contains(&MeaningfulDeltaClass::NoMeaningfulChange)
            && !next
                .classes
                .contains(&MeaningfulDeltaClass::NoMeaningfulChange)
            && self.contract_basis == next.contract_basis
            && self.session_id == next.session_id
            && self.result_frame_id == next.basis_frame_id
            && self.result_anchor == next.basis_anchor)
    }

    /// Coalesces two eligible low-risk deltas while retaining the final cell state and counts.
    ///
    /// Refuses with [`ContractError::EvidenceLaunderingDetected`] a changed cell of `next` that
    /// launders the evidence of the changed cell of the same claim in `self` it supersedes
    /// ([`KnowledgeCell::verify_no_evidence_laundering`]).
    pub fn coalesce(
        &self,
        next: &Self,
        delta_id: impl Into<String>,
        continuation: impl Into<String>,
        selection_witness: ContentDigest,
    ) -> Result<Self, ContractError> {
        if !self.can_coalesce_with(next)? {
            return Err(ContractError::EvidenceRequired);
        }
        // A later changed cell of a claim supersedes the earlier changed cell of that claim, so
        // the earlier cell is the claim's previous version: coalescing never folds a relabel that
        // launders its evidence into the final cell state (PROV-001, PROV-002; fss-2nwxm).
        for current in &next.changed_cells {
            for prior in self
                .changed_cells
                .iter()
                .filter(|prior| prior.claim_id() == current.claim_id())
            {
                current.verify_no_evidence_laundering(prior)?;
            }
        }
        let mut classes = self.classes.clone();
        classes.extend(next.classes.iter().copied());
        let mut cells: BTreeMap<String, KnowledgeCell> = self
            .changed_cells
            .iter()
            .cloned()
            .map(|cell| (cell.claim_id().to_owned(), cell))
            .collect();
        for claim in &next.removed_claim_ids {
            cells.remove(claim);
        }
        for cell in &next.changed_cells {
            cells.insert(cell.claim_id().to_owned(), cell.clone());
        }
        let mut removed: BTreeSet<String> = self.removed_claim_ids.iter().cloned().collect();
        removed.extend(next.removed_claim_ids.iter().cloned());
        for cell in &next.changed_cells {
            removed.remove(cell.claim_id());
        }
        let coalesced_count = self
            .coalesced_count
            .checked_add(next.coalesced_count)
            .and_then(|value| value.checked_add(1))
            .ok_or(ContractError::BudgetExhausted)?;
        let omitted_count = self
            .omitted_count
            .checked_add(next.omitted_count)
            .ok_or(ContractError::BudgetExhausted)?;
        let delta = Self {
            delta_id: delta_id.into(),
            contract_basis: self.contract_basis.clone(),
            session_id: self.session_id.clone(),
            basis_frame_id: self.basis_frame_id.clone(),
            result_frame_id: next.result_frame_id.clone(),
            basis_anchor: self.basis_anchor.clone(),
            result_anchor: next.result_anchor.clone(),
            classes,
            changed_cells: cells.into_values().collect(),
            removed_claim_ids: removed.into_iter().collect(),
            invalidated_assumptions: merge_text(
                &self.invalidated_assumptions,
                &next.invalidated_assumptions,
            ),
            coverage_changes: merge_text(&self.coverage_changes, &next.coverage_changes),
            obligation_changes: merge_text(&self.obligation_changes, &next.obligation_changes),
            effect_uncertainty_changes: merge_text(
                &self.effect_uncertainty_changes,
                &next.effect_uncertainty_changes,
            ),
            coalesced_count,
            omitted_count,
            omission_reasons: merge_text(&self.omission_reasons, &next.omission_reasons),
            priority: self.priority.min(next.priority),
            continuation: continuation.into(),
            selection_witness,
            silence_certificate: None,
        };
        delta.validate()?;
        Ok(delta)
    }

    /// Validates the typed removals against the frames they were computed from.
    ///
    /// Every removed claim must name a knowledge cell of the basis ([`ContractError::NotFound`]
    /// otherwise) that is absent from the result ([`ContractError::EvidenceRelationMismatch`]
    /// otherwise). [`Self::validate`] cannot check this: a delta carries neither frame.
    pub fn validate_removals_against(
        &self,
        basis: &[KnowledgeCell],
        result: &[KnowledgeCell],
    ) -> Result<(), ContractError> {
        for claim in &self.removed_claim_ids {
            if !basis.iter().any(|cell| cell.claim_id() == claim.as_str()) {
                return Err(ContractError::NotFound);
            }
            if result.iter().any(|cell| cell.claim_id() == claim.as_str()) {
                return Err(ContractError::EvidenceRelationMismatch);
            }
        }
        Ok(())
    }

    /// Returns the canonical decision-impact delta digest.
    #[must_use]
    pub fn delta_digest(&self) -> ContentDigest {
        self.canonical_digest("fss.agent_meaningful_delta.v2")
    }
}

impl CanonicalEncode for MeaningfulDelta {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        encoder.text(&self.delta_id);
        self.contract_basis.encode_canonical(encoder);
        self.session_id.encode_canonical(encoder);
        encoder.text(&self.basis_frame_id);
        encoder.text(&self.result_frame_id);
        self.basis_anchor.encode_canonical(encoder);
        self.result_anchor.encode_canonical(encoder);
        encoder.u64(self.classes.len() as u64);
        for class in &self.classes {
            class.encode_canonical(encoder);
        }
        let mut cells = self.changed_cells.clone();
        cells.sort_by(|left, right| left.claim_id().cmp(right.claim_id()));
        encoder.u64(cells.len() as u64);
        for cell in &cells {
            cell.encode_canonical(encoder);
        }
        encode_text_vector(&self.removed_claim_ids, encoder);
        encode_text_vector(&self.invalidated_assumptions, encoder);
        encode_text_vector(&self.coverage_changes, encoder);
        encode_text_vector(&self.obligation_changes, encoder);
        encode_text_vector(&self.effect_uncertainty_changes, encoder);
        encoder.u64(self.coalesced_count);
        encoder.u64(self.omitted_count);
        encode_text_vector(&self.omission_reasons, encoder);
        self.priority.encode_canonical(encoder);
        encoder.text(&self.continuation);
        encoder.digest(self.selection_witness);
        match &self.silence_certificate {
            Some(value) => {
                encoder.bool(true);
                value.encode_canonical(encoder);
            }
            None => encoder.bool(false),
        }
    }
}

fn validate_removed_claims(
    removed: &[String],
    changed: &[KnowledgeCell],
) -> Result<(), ContractError> {
    validate_text_vector(removed)?;
    let strictly_sorted = removed.windows(2).all(|pair| pair[0] < pair[1]);
    if !strictly_sorted
        || removed.iter().any(|claim| {
            claim.is_empty() || changed.iter().any(|cell| cell.claim_id() == claim.as_str())
        })
    {
        return Err(ContractError::NonCanonicalOrdering);
    }
    Ok(())
}

fn validate_changed_cells(cells: &[KnowledgeCell]) -> Result<(), ContractError> {
    let mut claims = BTreeSet::new();
    for cell in cells {
        if cell.claim_id().is_empty()
            || cell.statement().is_empty()
            || !claims.insert(cell.claim_id())
        {
            return Err(ContractError::NonCanonicalOrdering);
        }
        cell.validate()?;
    }
    Ok(())
}

fn validate_text_vector(values: &[String]) -> Result<(), ContractError> {
    if values.iter().any(String::is_empty) {
        return Err(ContractError::EvidenceRequired);
    }
    Ok(())
}

fn encode_text_vector(values: &[String], encoder: &mut CanonicalEncoder) {
    let mut values = values.to_vec();
    values.sort();
    values.dedup();
    encoder.u64(values.len() as u64);
    for value in &values {
        encoder.text(value);
    }
}

fn merge_text(left: &[String], right: &[String]) -> Vec<String> {
    let mut values = left.to_vec();
    values.extend_from_slice(right);
    values.sort();
    values.dedup();
    values
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent::ContractBasisRegistryBytes;
    use crate::{KnowledgeCellParams, KnowledgeState, ProvenanceClass, TimestampNs};

    fn basis() -> ContractBasis {
        ContractBasis::from_registry_bytes(ContractBasisRegistryBytes::new(
            b"schemas",
            b"operations",
            b"views",
            b"capabilities",
            b"errors",
            b"costs",
            "fss:test",
        ))
    }

    fn anchor(sequence: u64) -> LedgerAnchor {
        let mut anchor = LedgerAnchor::genesis("site:delta");
        anchor.commit_sequence = sequence;
        anchor
    }

    fn cell(state: KnowledgeState) -> KnowledgeCell {
        KnowledgeCell::new_unvalidated(KnowledgeCellParams {
            claim_id: "claim:test".to_owned(),
            statement: "test claim".to_owned(),
            knowledge_state: state,
            provenance: ProvenanceClass::Derived,
            hypothesis: None,
            evidence: vec![ContentDigest::sha256(b"evidence")],
            contradictions: if state == KnowledgeState::Conflicted {
                vec![ContentDigest::sha256(b"contradiction")]
            } else {
                Vec::new()
            },
            valid_until: Some(TimestampNs(10)),
            state_basis: None,
        })
    }

    fn delta(class: MeaningfulDeltaClass, sequence: u64) -> Result<MeaningfulDelta, ContractError> {
        let mut classes = BTreeSet::from([class]);
        let mut changed_cells = vec![cell(KnowledgeState::Known)];
        let mut coverage_changes = Vec::new();
        let mut invalidated_assumptions = Vec::new();
        let mut obligation_changes = Vec::new();
        let mut effect_uncertainty_changes = Vec::new();
        let priority = if class.is_non_coalescible() {
            DeltaPriority::Critical
        } else {
            DeltaPriority::Normal
        };
        match class {
            MeaningfulDeltaClass::Contradiction => {
                changed_cells = vec![cell(KnowledgeState::Conflicted)];
            }
            MeaningfulDeltaClass::CoverageLoss | MeaningfulDeltaClass::CoverageRecovery => {
                coverage_changes.push("coverage changed".to_owned());
            }
            MeaningfulDeltaClass::PlanInvalidation => {
                invalidated_assumptions.push("plan premise invalid".to_owned());
            }
            MeaningfulDeltaClass::Obligation => {
                obligation_changes.push("obligation changed".to_owned());
            }
            MeaningfulDeltaClass::EffectUncertainty => {
                effect_uncertainty_changes.push("effect became indeterminate".to_owned());
            }
            MeaningfulDeltaClass::NoMeaningfulChange => {
                classes = BTreeSet::from([MeaningfulDeltaClass::NoMeaningfulChange]);
                changed_cells.clear();
            }
            _ => {}
        }
        let selection_witness = ContentDigest::sha256(b"selection");
        Ok(MeaningfulDelta {
            delta_id: format!("delta:{sequence}"),
            contract_basis: basis(),
            session_id: SessionId::parse("session:test")?,
            basis_frame_id: format!("frame:{sequence}"),
            result_frame_id: format!("frame:{}", sequence + 1),
            basis_anchor: anchor(sequence),
            result_anchor: anchor(sequence + 1),
            classes,
            changed_cells,
            removed_claim_ids: Vec::new(),
            invalidated_assumptions,
            coverage_changes,
            obligation_changes,
            effect_uncertainty_changes,
            coalesced_count: 0,
            omitted_count: 0,
            omission_reasons: Vec::new(),
            priority: if class == MeaningfulDeltaClass::NoMeaningfulChange {
                DeltaPriority::Low
            } else {
                priority
            },
            continuation: format!("continuation:{sequence}"),
            selection_witness,
            silence_certificate: if class == MeaningfulDeltaClass::NoMeaningfulChange {
                Some(SilenceCertificate {
                    basis_frame_digest: ContentDigest::sha256(b"frame"),
                    result_frame_digest: ContentDigest::sha256(b"frame"),
                    selection_witness,
                    authorized_domain: BTreeSet::from(["claim:premise".to_owned()]),
                    authorized_generation: "ontology:reference:v1".to_owned(),
                    reason: "no decision-relevant change".to_owned(),
                })
            } else {
                None
            },
        })
    }

    /// A MaterialState delta whose only change is the typed removal of `removed`.
    fn removal_delta(sequence: u64, removed: &[&str]) -> Result<MeaningfulDelta, ContractError> {
        Ok(MeaningfulDelta {
            changed_cells: Vec::new(),
            removed_claim_ids: removed.iter().map(|claim| (*claim).to_owned()).collect(),
            ..delta(MeaningfulDeltaClass::MaterialState, sequence)?
        })
    }

    #[test]
    fn removed_claims_must_be_strictly_sorted_unique_and_never_also_changed()
    -> Result<(), ContractError> {
        removal_delta(1, &["claim:a", "claim:b"])?.validate()?;
        assert!(matches!(
            removal_delta(1, &["claim:a", "claim:a"])?.validate(),
            Err(ContractError::NonCanonicalOrdering)
        ));
        assert!(matches!(
            removal_delta(1, &["claim:b", "claim:a"])?.validate(),
            Err(ContractError::NonCanonicalOrdering)
        ));
        let changed_and_removed = MeaningfulDelta {
            changed_cells: vec![cell(KnowledgeState::Known)],
            ..removal_delta(1, &["claim:test"])?
        };
        assert!(matches!(
            changed_and_removed.validate(),
            Err(ContractError::NonCanonicalOrdering)
        ));
        Ok(())
    }

    #[test]
    fn removed_claims_must_name_basis_cells_absent_from_the_result() -> Result<(), ContractError> {
        let basis = [cell(KnowledgeState::Known)];
        let removal = removal_delta(1, &["claim:test"])?;
        removal.validate_removals_against(&basis, &[])?;
        assert!(matches!(
            removal.validate_removals_against(&[], &[]),
            Err(ContractError::NotFound)
        ));
        assert!(matches!(
            removal.validate_removals_against(&basis, &basis),
            Err(ContractError::EvidenceRelationMismatch)
        ));
        Ok(())
    }

    #[test]
    fn coalescing_merges_repeated_removals_of_one_claim() -> Result<(), ContractError> {
        let first = removal_delta(1, &["claim:gone"])?;
        let second = removal_delta(2, &["claim:gone"])?;
        let merged = first.coalesce(
            &second,
            "delta:merged",
            "continuation:merged",
            ContentDigest::sha256(b"merged"),
        )?;
        assert_eq!(merged.removed_claim_ids, vec!["claim:gone".to_owned()]);
        assert!(merged.changed_cells.is_empty());
        merged.validate()
    }

    #[test]
    fn coalescing_a_later_removal_drops_the_earlier_change() -> Result<(), ContractError> {
        let first = delta(MeaningfulDeltaClass::MaterialState, 1)?;
        let second = removal_delta(2, &["claim:test"])?;
        let merged = first.coalesce(
            &second,
            "delta:merged",
            "continuation:merged",
            ContentDigest::sha256(b"merged"),
        )?;
        assert!(
            !merged
                .changed_cells
                .iter()
                .any(|cell| cell.claim_id() == "claim:test")
        );
        assert_eq!(merged.removed_claim_ids, vec!["claim:test".to_owned()]);
        merged.validate()?;

        // A later change of a removed claim reinstates it.
        let reinstated = removal_delta(1, &["claim:test"])?.coalesce(
            &delta(MeaningfulDeltaClass::MaterialState, 2)?,
            "delta:reinstated",
            "continuation:reinstated",
            ContentDigest::sha256(b"reinstated"),
        )?;
        assert!(reinstated.removed_claim_ids.is_empty());
        assert!(
            reinstated
                .changed_cells
                .iter()
                .any(|cell| cell.claim_id() == "claim:test")
        );
        reinstated.validate()
    }

    #[test]
    fn removal_of_a_contradicted_cell_is_critical_and_non_coalescible() -> Result<(), ContractError>
    {
        let removal = MeaningfulDelta {
            changed_cells: Vec::new(),
            removed_claim_ids: vec!["claim:sensor-integrity".to_owned()],
            ..delta(MeaningfulDeltaClass::Contradiction, 1)?
        };
        removal.validate()?;
        assert_eq!(removal.priority, DeltaPriority::Critical);
        assert!(removal.is_non_coalescible());
        assert!(!removal.can_coalesce_with(&delta(MeaningfulDeltaClass::MaterialState, 2)?)?);
        Ok(())
    }

    #[test]
    fn removed_claims_change_the_canonical_digest() -> Result<(), ContractError> {
        let a = removal_delta(1, &["claim:a"])?;
        assert_ne!(
            a.delta_digest(),
            removal_delta(1, &["claim:b"])?.delta_digest()
        );
        assert_ne!(a.delta_digest(), removal_delta(1, &[])?.delta_digest());
        Ok(())
    }

    /// The delta digest is the SHA-256 of the canonical encoding framed under the v2 domain; the
    /// golden prefix pins the framing and the delta identity that follows it.
    #[test]
    fn delta_digest_is_framed_under_the_v2_domain() -> Result<(), ContractError> {
        const GOLDEN_PREFIX: &[u8] = b"\0\0\0\0\0\0\0\x10fss.canonical.v1\0\0\0\0\0\0\0\x1dfss.agent_meaningful_delta.v2\0\0\0\0\0\0\0\x07delta:1";
        let delta = removal_delta(1, &["claim:gone"])?;
        let mut encoder = CanonicalEncoder::new();
        encoder.text("fss.canonical.v1");
        encoder.text("fss.agent_meaningful_delta.v2");
        delta.encode_canonical(&mut encoder);
        let bytes = encoder.finish();
        assert!(bytes.starts_with(GOLDEN_PREFIX));
        assert_eq!(ContentDigest::sha256(&bytes), delta.delta_digest());
        Ok(())
    }

    /// Decodes the canonical encoding field by field through the typed removals: every field before
    /// them round-trips, and so do the removed claims.
    #[test]
    fn canonical_encoding_round_trips_through_the_removed_claims() -> Result<(), ContractError> {
        use crate::canonical::{CanonicalDecode as _, CanonicalDecoder};
        let delta = removal_delta(1, &["claim:a", "claim:b"])?;
        let mut encoder = CanonicalEncoder::new();
        delta.encode_canonical(&mut encoder);
        let bytes = encoder.finish();
        let mut decoder = CanonicalDecoder::new(&bytes);
        assert_eq!(decoder.text()?, delta.delta_id);
        assert_eq!(
            ContractBasis::decode_canonical(&mut decoder)?,
            delta.contract_basis
        );
        assert_eq!(SessionId::decode_canonical(&mut decoder)?, delta.session_id);
        assert_eq!(decoder.text()?, delta.basis_frame_id);
        assert_eq!(decoder.text()?, delta.result_frame_id);
        assert_eq!(
            LedgerAnchor::decode_canonical(&mut decoder)?,
            delta.basis_anchor
        );
        assert_eq!(
            LedgerAnchor::decode_canonical(&mut decoder)?,
            delta.result_anchor
        );
        let mut classes = Vec::new();
        for _ in 0..decoder.u64()? {
            classes.push(decoder.text()?.to_owned());
        }
        let expected: Vec<String> = delta
            .classes
            .iter()
            .map(|class| class.as_str().to_owned())
            .collect();
        assert_eq!(classes, expected);
        assert_eq!(decoder.u64()?, 0, "no changed cells");
        let mut removed = Vec::new();
        for _ in 0..decoder.u64()? {
            removed.push(decoder.text()?.to_owned());
        }
        assert_eq!(removed, delta.removed_claim_ids);
        Ok(())
    }

    #[test]
    fn contradiction_is_non_coalescible() -> Result<(), ContractError> {
        let delta = delta(MeaningfulDeltaClass::Contradiction, 1)?;
        delta.validate()?;
        assert!(delta.is_non_coalescible());
        Ok(())
    }

    #[test]
    fn contradiction_resolution_is_non_coalescible() -> Result<(), ContractError> {
        let delta = MeaningfulDelta {
            changed_cells: vec![cell(KnowledgeState::Known)],
            ..delta(MeaningfulDeltaClass::Contradiction, 1)?
        };
        delta.validate()?;
        assert!(delta.is_non_coalescible());
        Ok(())
    }

    #[test]
    fn noncritical_material_deltas_can_coalesce() -> Result<(), ContractError> {
        let first = delta(MeaningfulDeltaClass::MaterialState, 1)?;
        let second = delta(MeaningfulDeltaClass::Hypothesis, 2)?;
        let merged = first.coalesce(
            &second,
            "delta:merged",
            "continuation:merged",
            ContentDigest::sha256(b"merged"),
        )?;
        assert_eq!(merged.coalesced_count, 1);
        assert_eq!(merged.basis_anchor.commit_sequence, 1);
        assert_eq!(merged.result_anchor.commit_sequence, 3);
        merged.validate()
    }

    #[test]
    fn terminal_transition_is_non_coalescible_and_cannot_coalesce() -> Result<(), ContractError> {
        let first = delta(MeaningfulDeltaClass::TerminalTransition, 1)?;
        let second = delta(MeaningfulDeltaClass::MaterialState, 2)?;
        assert!(first.is_non_coalescible());
        assert!(!first.can_coalesce_with(&second)?);
        assert!(!second.can_coalesce_with(&first)?);
        let err = first.coalesce(
            &second,
            "delta:coalesced",
            "continuation:coalesced",
            ContentDigest::sha256(b"coalesced"),
        );
        assert!(matches!(err, Err(ContractError::EvidenceRequired)));
        Ok(())
    }

    #[test]
    fn silence_is_a_proved_distinct_state() -> Result<(), ContractError> {
        let delta = delta(MeaningfulDeltaClass::NoMeaningfulChange, 1)?;
        delta.validate()?;
        assert!(delta.silence_certificate.is_some());
        Ok(())
    }

    #[test]
    fn silence_witness_must_match_delta_witness() -> Result<(), ContractError> {
        let mut delta = delta(MeaningfulDeltaClass::NoMeaningfulChange, 1)?;
        delta
            .silence_certificate
            .as_mut()
            .ok_or(ContractError::EvidenceRequired)?
            .selection_witness = ContentDigest::sha256(b"different");
        assert_eq!(delta.validate(), Err(ContractError::DigestMismatch));
        Ok(())
    }

    #[test]
    fn silence_generation_must_match_contract_basis() -> Result<(), ContractError> {
        let mut delta = delta(MeaningfulDeltaClass::NoMeaningfulChange, 1)?;
        delta
            .silence_certificate
            .as_mut()
            .ok_or(ContractError::EvidenceRequired)?
            .authorized_generation = "ontology:wrong:v2".to_owned();
        assert_eq!(delta.validate(), Err(ContractError::GenerationConflict));
        Ok(())
    }

    #[test]
    fn silence_certificate_must_not_have_empty_domain_or_generation() {
        let cert = SilenceCertificate {
            basis_frame_digest: ContentDigest::sha256(b"basis"),
            result_frame_digest: ContentDigest::sha256(b"result"),
            selection_witness: ContentDigest::sha256(b"witness"),
            authorized_domain: BTreeSet::new(),
            authorized_generation: "ontology:reference:v1".to_owned(),
            reason: "no change".to_owned(),
        };
        assert_eq!(cert.validate(), Err(ContractError::EvidenceRequired));

        let cert2 = SilenceCertificate {
            authorized_domain: BTreeSet::from(["zone:yard".to_owned()]),
            authorized_generation: String::new(),
            ..cert
        };
        assert_eq!(cert2.validate(), Err(ContractError::EvidenceRequired));
    }

    #[test]
    fn changed_cells_refuse_redacted_cell_without_marker() {
        let cells = [cell(KnowledgeState::Redacted)];
        assert_eq!(
            validate_changed_cells(&cells),
            Err(ContractError::RedactionMarkerRequired)
        );
    }

    #[test]
    fn changed_cells_refuse_stale_cell_without_stale_basis() {
        let cells = [cell(KnowledgeState::Stale)];
        assert_eq!(
            validate_changed_cells(&cells),
            Err(ContractError::StaleBasisRequired)
        );
    }

    #[test]
    fn changed_cells_refuse_indeterminate_cell_without_reconciliation_basis() {
        let cells = [cell(KnowledgeState::Indeterminate)];
        assert_eq!(
            validate_changed_cells(&cells),
            Err(ContractError::ReconciliationBasisRequired)
        );
    }

    #[test]
    fn changed_cells_order_independent_predicted_and_observed_both_validate()
    -> Result<(), ContractError> {
        let evidence_digest = ContentDigest::sha256(b"delta_shared_evidence_001");
        let pred_cell = KnowledgeCell::new(KnowledgeCellParams {
            claim_id: "claim:future:growth".to_string(),
            statement: "Predicted fire growth".to_string(),
            knowledge_state: KnowledgeState::Estimated,
            provenance: ProvenanceClass::Predicted,
            hypothesis: None,
            evidence: vec![evidence_digest],
            contradictions: Vec::new(),
            valid_until: None,
            state_basis: None,
        })?;
        let obs_cell = KnowledgeCell::new(KnowledgeCellParams {
            claim_id: "claim:live:growth".to_string(),
            statement: "Observed fire growth".to_string(),
            knowledge_state: KnowledgeState::Known,
            provenance: ProvenanceClass::Observed,
            hypothesis: None,
            evidence: vec![evidence_digest],
            contradictions: Vec::new(),
            valid_until: None,
            state_basis: None,
        })?;

        // Order 1: [pred, obs]
        let delta1 = MeaningfulDelta {
            changed_cells: vec![pred_cell.clone(), obs_cell.clone()],
            ..delta(MeaningfulDeltaClass::MaterialState, 1)?
        };
        assert!(delta1.validate().is_ok());

        // Order 2: [obs, pred]
        let delta2 = MeaningfulDelta {
            changed_cells: vec![obs_cell.clone(), pred_cell.clone()],
            ..delta(MeaningfulDeltaClass::MaterialState, 2)?
        };
        assert!(delta2.validate().is_ok());

        // Directional check: laundering predicted into observed is refused when checked directly
        assert_eq!(
            obs_cell.verify_no_evidence_laundering(&pred_cell),
            Err(ContractError::EvidenceLaunderingDetected)
        );
        Ok(())
    }

    #[test]
    fn changed_cells_allow_normal_derivation_observed_into_derived_and_predicted()
    -> Result<(), ContractError> {
        let evidence_digest = ContentDigest::sha256(b"delta_shared_evidence_002");
        let obs_cell = KnowledgeCell::new(KnowledgeCellParams {
            claim_id: "claim:live:growth".to_string(),
            statement: "Observed fire growth".to_string(),
            knowledge_state: KnowledgeState::Known,
            provenance: ProvenanceClass::Observed,
            hypothesis: None,
            evidence: vec![evidence_digest],
            contradictions: Vec::new(),
            valid_until: None,
            state_basis: None,
        })?;
        let derived_cell = KnowledgeCell::new(KnowledgeCellParams {
            claim_id: "claim:derived:rate".to_string(),
            statement: "Derived fire spread rate".to_string(),
            knowledge_state: KnowledgeState::Known,
            provenance: ProvenanceClass::Derived,
            hypothesis: None,
            evidence: vec![evidence_digest],
            contradictions: Vec::new(),
            valid_until: None,
            state_basis: None,
        })?;
        let pred_cell = KnowledgeCell::new(KnowledgeCellParams {
            claim_id: "claim:future:growth".to_string(),
            statement: "Predicted fire growth".to_string(),
            knowledge_state: KnowledgeState::Estimated,
            provenance: ProvenanceClass::Predicted,
            hypothesis: None,
            evidence: vec![evidence_digest],
            contradictions: Vec::new(),
            valid_until: None,
            state_basis: None,
        })?;
        let delta_derived = MeaningfulDelta {
            changed_cells: vec![obs_cell.clone(), derived_cell],
            ..delta(MeaningfulDeltaClass::MaterialState, 1)?
        };
        assert!(delta_derived.validate().is_ok());

        let delta_predicted = MeaningfulDelta {
            changed_cells: vec![obs_cell, pred_cell],
            ..delta(MeaningfulDeltaClass::MaterialState, 2)?
        };
        assert!(delta_predicted.validate().is_ok());
        Ok(())
    }

    #[test]
    fn changed_cells_order_independent_derived_and_observed_both_validate()
    -> Result<(), ContractError> {
        let evidence_digest = ContentDigest::sha256(b"delta_shared_evidence_003");
        let derived_cell = KnowledgeCell::new(KnowledgeCellParams {
            claim_id: "claim:derived:rate".to_string(),
            statement: "Derived fire spread rate".to_string(),
            knowledge_state: KnowledgeState::Known,
            provenance: ProvenanceClass::Derived,
            hypothesis: None,
            evidence: vec![evidence_digest],
            contradictions: Vec::new(),
            valid_until: None,
            state_basis: None,
        })?;
        let obs_cell = KnowledgeCell::new(KnowledgeCellParams {
            claim_id: "claim:live:growth".to_string(),
            statement: "Observed fire growth".to_string(),
            knowledge_state: KnowledgeState::Known,
            provenance: ProvenanceClass::Observed,
            hypothesis: None,
            evidence: vec![evidence_digest],
            contradictions: Vec::new(),
            valid_until: None,
            state_basis: None,
        })?;

        // Order 1: [derived, obs]
        let delta1 = MeaningfulDelta {
            changed_cells: vec![derived_cell.clone(), obs_cell.clone()],
            ..delta(MeaningfulDeltaClass::MaterialState, 1)?
        };
        assert!(delta1.validate().is_ok());

        // Order 2: [obs, derived]
        let delta2 = MeaningfulDelta {
            changed_cells: vec![obs_cell.clone(), derived_cell.clone()],
            ..delta(MeaningfulDeltaClass::MaterialState, 2)?
        };
        assert!(delta2.validate().is_ok());

        // Directional check: laundering derived into observed is refused when checked directly
        assert_eq!(
            obs_cell.verify_no_evidence_laundering(&derived_cell),
            Err(ContractError::EvidenceLaunderingDetected)
        );
        Ok(())
    }
}
