//! Deterministic decision-impact comparison for complete reference situation publications.

use std::collections::{BTreeMap, BTreeSet};

use fss_core::{
    ActionAffordance, CanonicalEncode, CanonicalEncoder, Completeness, ContentDigest,
    ContractError, DeltaPriority, HypothesisDisposition, KnowledgeCell, KnowledgeState,
    MeaningfulDelta, MeaningfulDeltaClass, ResourcePressure, SilenceCertificate, TimestampNs,
    WorldEnvelope,
};

use fss_core::ObligationId;

use crate::situation::{
    EFFECT_CLAIM_PREFIX, EffectOutcome, MISSION_CLAIM_PREFIX, OBLIGATION_CLAIM_PREFIX,
};
use fss_ledger::{DurableLedgerError, DurableReferenceLedger};

use crate::situation_sections::{
    LineageStep, PinCheck, authority_pin_check, first_lineage_proof, lineage_step,
};
use crate::{DurableEffectJournal, ReferenceError, ReferenceSituationPublication};

/// Returns whether a premise that a plan relied on at `prior` is invalidated by its `current`
/// knowledge state (registries/AGENT_CONTRACTS.md, "Knowledge states").
///
/// Only `KSTATE-001` `known` may authorize an irreversible effect, so every transition from `Known`
/// to any other state leaves the premise unable to carry the decision it supported. The match is
/// exhaustive so a new state must be classified here rather than silently passing.
const fn premise_state_invalidated(prior: KnowledgeState, current: KnowledgeState) -> bool {
    match current {
        // KSTATE-001: still established for the anchor; only new contradictions (checked by the
        // caller) can invalidate it.
        KnowledgeState::Known => false,
        // KSTATE-002: may plan but may not authorize an irreversible effect and needs explicit
        // assumptions, so Known->Estimated is a downgrade; Estimated->Estimated is unchanged.
        KnowledgeState::Estimated => matches!(prior, KnowledgeState::Known),
        // KSTATE-003: the evidence no longer establishes the proposition; open branch only.
        KnowledgeState::Unknown
        // KSTATE-004: incompatible admissible evidence; competing branches only.
        | KnowledgeState::Conflicted
        // KSTATE-005: valid only at an older anchor; revalidation candidate only.
        | KnowledgeState::Stale
        // KSTATE-006: the domain could not have established it; protected residual only.
        | KnowledgeState::NotObservable
        // KSTATE-008: a consequential outcome is unproved; reconciliation branches only.
        | KnowledgeState::Indeterminate
        // KSTATE-007: withheld by the current privacy/capability projection; the plan may use it
        // only through non-leaking abstract constraints and it can never authorize an
        // irreversible effect, so a premise that became redacted is invalidated (fss-2kntt).
        | KnowledgeState::Redacted
        // KSTATE-009: the proposition has no meaning for the object, scope, or lifecycle state;
        // it may not even support planning, so the premise is invalidated a fortiori. It is not
        // a coverage gap, which is why the degraded-cell list below excludes it.
        | KnowledgeState::NotApplicable => true,
    }
}

/// What the result frame says about an effect cell that the basis carried as `KSTATE-008`
/// `indeterminate` (registries/AGENT_CONTRACTS.md, "Knowledge states").
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum IndeterminateEffectSuccessor {
    /// A retained terminal outcome resolved the effect uncertainty.
    Resolved,
    /// The consequential outcome is still unproved, so the cell is also lost coverage: no successor
    /// short of a proved outcome establishes it, including an estimate or a not-applicable claim
    /// that would otherwise park the effect out of every later delta (fss-hmfs5).
    Unresolved,
}

/// The bar a proved effect outcome clears in one publication: the full irreversible-effect premise
/// at the capsule's `created_at`.
///
/// The rest of the proof is enforced before any bar is applied, because both publications pass
/// `verify` first: `ReferenceSituation::verify` refuses a `known` effect cell that no compile path
/// bound to a verified outcome or receipt, a bound cell whose evidence roots left the proof roots
/// (fss-deir9), and bindings sealed to another capsule. So a `known` effect cell reaching this bar
/// is bound, sealed, and retains its evidence (fss-6sph6).
#[derive(Clone, Copy)]
pub(crate) struct ProofBar {
    pub(crate) now: TimestampNs,
}

impl ProofBar {
    pub(crate) fn of(publication: &ReferenceSituationPublication) -> Self {
        Self {
            now: publication.situation.capsule.created_at,
        }
    }

    /// Returns whether `cell` carries a proved outcome under this bar.
    pub(crate) fn proves(self, cell: &KnowledgeCell) -> bool {
        cell.is_irreversible_effect_premise(self.now)
    }
}

/// Classifies the result cell of an effect that was `Indeterminate` in the basis, at the result
/// capsule's time `now`.
///
/// Only a cell that clears the full irreversible-effect premise bar resolves the uncertainty:
/// `KnowledgeCell::is_irreversible_effect_premise` requires `KSTATE-001` `known`, a valid state
/// basis, retained evidence roots, no contradicting roots, and a validity window still open at
/// `now`, with every evidence root retained by the result publication (see [`ProofBar`]). Every
/// other state leaves the outcome unproved, so it is never flattened into a resolution
/// or a terminal transition. The match is exhaustive so a new state must be classified here rather
/// than silently resolving.
pub(crate) fn indeterminate_effect_successor(
    current: &KnowledgeCell,
    bar: ProofBar,
) -> IndeterminateEffectSuccessor {
    let unresolved = IndeterminateEffectSuccessor::Unresolved;
    match current.knowledge_state() {
        // KSTATE-001: resolved only by a proved terminal outcome; a `known` claim without evidence
        // roots, with contradicting roots, with an invalid state basis, or whose validity window has
        // already closed does not establish what happened.
        KnowledgeState::Known => {
            if bar.proves(current) {
                IndeterminateEffectSuccessor::Resolved
            } else {
                unresolved
            }
        }
        // KSTATE-002: an estimate of the outcome is not proof, and an effect parked as an estimate
        // would otherwise drop out of every later delta; unresolved and a gap.
        KnowledgeState::Estimated => unresolved,
        // KSTATE-003: the evidence does not establish the outcome; unresolved and a gap.
        KnowledgeState::Unknown => unresolved,
        // KSTATE-004: incompatible evidence about the outcome; unresolved and a gap.
        KnowledgeState::Conflicted => unresolved,
        // KSTATE-005: only an older anchor spoke to the outcome; unresolved and a gap.
        KnowledgeState::Stale => unresolved,
        // KSTATE-006: the domain could not have established the outcome; unresolved and a gap.
        KnowledgeState::NotObservable => unresolved,
        // KSTATE-007: the outcome is withheld by the projection, not proved; unresolved and a gap.
        KnowledgeState::Redacted => unresolved,
        // KSTATE-008: still indeterminate (not reached from the set difference, kept exhaustive).
        KnowledgeState::Indeterminate => unresolved,
        // KSTATE-009: says the proposition has no meaning in scope, which neither proves nor
        // negates an outcome that may already have happened, and an effect parked as not
        // applicable would otherwise drop out of every later delta; unresolved and a gap.
        KnowledgeState::NotApplicable => unresolved,
    }
}

/// Classifies every decision-relevant change between two exact reference publications.
///
/// Terminal transitions, coverage loss, contradictions, plan invalidation, obligation changes,
/// new effect uncertainty, and authority changes are emitted as non-coalescible critical deltas.
/// Optional presentation detail and harmless anchor advancement are never substituted for typed
/// mission-state change.
///
/// This entry point sees neither the durable publication lineage nor the durable effect journal, so
/// it cannot rule out a second successor of the basis or a substitute journal: it reports every
/// change, but never as a terminal transition (fss-mnlz1). Use
/// [`classify_reference_meaningful_delta_in_lineage`] for terminal classification.
pub fn classify_reference_meaningful_delta(
    basis: &ReferenceSituationPublication,
    result: &ReferenceSituationPublication,
) -> Result<MeaningfulDelta, ReferenceError> {
    classify(basis, result, None)
}

/// Classifies `basis` to `result` like [`classify_reference_meaningful_delta`], and may also
/// report a terminal transition, checked against the durable `authority` ledger whose publication
/// lineage both compiles read and, for an obligation discharge, the durable effect `journal`.
///
/// A terminal transition needs both publications sealed for the same subject, compiled against
/// this authority (it committed the authority anchor each sealed, so a second store that does not
/// carry the authority's history cannot vouch for them), the result's sealed predecessor to be the
/// basis, and the authority's lineage to record the result as the basis's one successor. A
/// discharge also needs both sealed journal roots in `journal`'s committed history (the result's
/// no earlier than the basis's) and every dropped obligation terminal (`verified`, `failed` or
/// `cancelled`) there as of the result's root; an obligation the journal never recorded, or one
/// still open, is refused. Otherwise every change is reported, but not as terminal. The authority
/// and journal commitments enter the delta's selection witness (fss-mnlz1).
///
/// fss-1s6ac: the stores are also checked to BE the stores the publications were compiled
/// against, not byte copies of them. The authority must be pinned and still name the file it
/// opened (`meaningful_delta_authority_unpinned`); a sealed publication whose recorded authority pin
/// is not this store's, while this store holds the history it was compiled against, is evidence of
/// a fork and is refused (`meaningful_delta_authority_fork`), in both directions: a rival recorded
/// in a copy is refused against the original, and the original's publications against the copy.
/// The same holds for the effect journal of a discharge (`meaningful_delta_journal_unpinned`,
/// `meaningful_delta_journal_fork`). A lineage holding a write outside its one writer is refused
/// (`lineage_unsealed_write`).
pub fn classify_reference_meaningful_delta_in_lineage(
    basis: &ReferenceSituationPublication,
    result: &ReferenceSituationPublication,
    authority: &DurableReferenceLedger,
    journal: Option<&DurableEffectJournal>,
) -> Result<MeaningfulDelta, ReferenceError> {
    classify(basis, result, Some(LineageBinding { authority, journal }))
}

/// The durable stores a lineage-bound classification is checked against.
#[derive(Clone, Copy)]
struct LineageBinding<'a> {
    authority: &'a DurableReferenceLedger,
    journal: Option<&'a DurableEffectJournal>,
}

fn classify(
    basis: &ReferenceSituationPublication,
    result: &ReferenceSituationPublication,
    binding: Option<LineageBinding<'_>>,
) -> Result<MeaningfulDelta, ReferenceError> {
    basis.verify()?;
    result.verify()?;
    validate_comparison_basis(basis, result)?;
    // A terminal transition says an obligation was discharged, an effect reached a proved outcome,
    // or an event was settled. Only a compile path's seal vouches for the state on both sides of
    // that claim, so a delta with either side unsealed reports every change, an obligation leaving
    // the set included, but never as a terminal transition (fss-6sph6). The seal covers every cell
    // of a sealed capsule; an effect must also be proved through its typed binding.
    // fss-mnlz1: a terminal transition also needs the result to continue the basis, as the
    // authority's lineage records it: both carry the same sealed subject (event and objective),
    // both were compiled against the given authority (it committed their sealed authority
    // anchors), the result's sealed predecessor is the basis publication, and the authority's
    // lineage records the result as the basis's one successor. Without the authority (the plain
    // classifier), with another store, a stale basis, another event of the mission, or a second
    // child every change is reported but none is terminal.
    // fss-1s6ac: both publications must also have been compiled against this very store, not a
    // byte copy of it (or the store a copy was taken from); a fork is refused, never reported.
    let step = match binding {
        Some(binding) => {
            if !binding.authority.store_pin_is_current() {
                return Err(ReferenceError::InvalidSpec(
                    "meaningful_delta_authority_unpinned",
                ));
            }
            let checks = [
                authority_pin_check(binding.authority, &basis.situation),
                authority_pin_check(binding.authority, &result.situation),
            ];
            if checks.contains(&PinCheck::Forked) {
                return Err(ReferenceError::InvalidSpec(
                    "meaningful_delta_authority_fork",
                ));
            }
            if checks == [PinCheck::Pinned, PinCheck::Pinned] {
                lineage_step(binding.authority, basis, result)?
            } else {
                LineageStep::NotAStep
            }
        }
        None => LineageStep::NotAStep,
    };
    let sealed_continuation = basis.situation.is_sealed()
        && result.situation.is_sealed()
        && basis.situation.same_subject(&result.situation)
        && result.situation.predecessor_publication() == Some(basis.publication_digest);
    // fss-mnlz1 R5-B: a sealed step the lineage records from a displaced basis is refused, never
    // silently reported as a plain delta: that would drop the terminal transition of an operation
    // the lineage has yet to announce, or re-announce one it already announced.
    if sealed_continuation && step == LineageStep::Displaced {
        return Err(ReferenceError::InvalidSpec(
            "meaningful_delta_lineage_basis_displaced",
        ));
    }
    let terminal_allowed = sealed_continuation && step == LineageStep::Vouched;

    let basis_capsule = &basis.situation.capsule;
    let result_capsule = &result.situation.capsule;
    let basis_frame = &basis_capsule.frame;
    let result_frame = &result_capsule.frame;
    let basis_bar = ProofBar::of(basis);
    let result_bar = ProofBar::of(result);
    let basis_proved = proved_operations(basis, basis_bar);
    let result_proved = proved_operations(result, result_bar);
    // Evidence laundering is judged only where it can be attributed. An evidence reference is an
    // untyped digest that names no producing cell, so a digest shared by a basis cell and a
    // result cell cannot say which cell produced it across DIFFERENT claims: an unchanged honest
    // carry-over (the same Observed and Derived cells in both frames) looks exactly like a
    // relabel. No cross-claim laundering verdict is drawn here; the limitation is recorded under
    // fss-gefi6 (typed evidence references) in architecture/agent_contracts.json. When the result
    // carries a claim's previous version (same claim id in the basis frame), the producing cell
    // IS known, and the registered pairs are refused below (fss-2nwxm).
    let mut classes = BTreeSet::new();
    let changed_cells = changed_cells(&basis_frame.knowledge_cells, &result_frame.knowledge_cells);
    let removed_claim_ids =
        removed_claim_ids(&basis_frame.knowledge_cells, &result_frame.knowledge_cells);
    let mut invalidated_assumptions = Vec::new();
    let mut coverage_changes = Vec::new();
    let mut obligation_changes = Vec::new();
    let mut effect_uncertainty_changes = Vec::new();

    if basis_capsule.mission_state != result_capsule.mission_state
        || basis_frame.now != result_frame.now
        || basis_frame.at_risk != result_frame.at_risk
        || basis_frame.unknown != result_frame.unknown
        || basis_frame.next != result_frame.next
        || world_semantic_digest(&basis_frame.world_envelope)
            != world_semantic_digest(&result_frame.world_envelope)
        || affordance_frontier_digest(&basis_capsule.affordances)
            != affordance_frontier_digest(&result_capsule.affordances)
    {
        classes.insert(MeaningfulDeltaClass::MaterialState);
    }

    if changed_cells.iter().any(|cell| {
        let prior = basis_frame
            .knowledge_cells
            .iter()
            .find(|candidate| candidate.claim_id() == cell.claim_id());
        prior.is_none_or(|prior| {
            prior.hypothesis() != cell.hypothesis()
                || prior.knowledge_state() != cell.knowledge_state()
        })
    }) {
        classes.insert(MeaningfulDeltaClass::Hypothesis);
    }
    if !changed_cells.is_empty() || !removed_claim_ids.is_empty() {
        classes.insert(MeaningfulDeltaClass::MaterialState);
    }
    // These claims report immutable historical heuristic outputs or their explicit custody
    // boundary. Matching adverse findings can withhold historical absence witnesses, but do
    // not assert present health or recovery: a later no-findings receipt is a separate
    // diagnostic, never a replacement for earlier findings.
    if changed_cells.iter().any(|cell| {
        crate::agent_orient::historical_health::is_historical_health_claim(cell.claim_id())
    }) || removed_claim_ids
        .iter()
        .any(|claim| crate::agent_orient::historical_health::is_historical_health_claim(claim))
    {
        classes.insert(MeaningfulDeltaClass::SensorHealth);
    }
    // Network observations retain their sweep window and never mint coverage recovery.
    if changed_cells
        .iter()
        .any(|cell| crate::agent_orient::liveness::is_sensor_liveness_claim(cell.claim_id()))
        || removed_claim_ids
            .iter()
            .any(|claim| crate::agent_orient::liveness::is_sensor_liveness_claim(claim))
    {
        classes.insert(MeaningfulDeltaClass::SensorHealth);
    }
    if contradiction_changed(
        &basis_frame.knowledge_cells,
        &result_frame.knowledge_cells,
        &changed_cells,
    ) {
        classes.insert(MeaningfulDeltaClass::Contradiction);
    }

    let basis_coverage = &basis_frame.world_envelope.coverage_boundary_handles;
    let result_coverage = &result_frame.world_envelope.coverage_boundary_handles;
    for lost in basis_coverage.difference(result_coverage) {
        coverage_changes.push(format!("coverage handle lost: {lost}"));
    }
    for recovered in result_coverage.difference(basis_coverage) {
        coverage_changes.push(format!("coverage handle recovered: {recovered}"));
    }
    let basis_completeness = completeness_rank(basis_capsule.completeness);
    let result_completeness = completeness_rank(result_capsule.completeness);
    if !basis_coverage.is_subset(result_coverage) || result_completeness > basis_completeness {
        classes.insert(MeaningfulDeltaClass::CoverageLoss);
        if result_completeness > basis_completeness {
            coverage_changes.push(format!(
                "situation completeness degraded from {:?} to {:?}",
                basis_capsule.completeness, result_capsule.completeness
            ));
        }
    } else if result_completeness == basis_completeness
        && result_capsule.completeness != Completeness::Complete
    {
        classes.insert(MeaningfulDeltaClass::CoverageLoss);
        coverage_changes.push(format!(
            "situation completeness remains degraded at {:?}",
            result_capsule.completeness
        ));
    }
    if !result_coverage.is_subset(basis_coverage) || result_completeness < basis_completeness {
        classes.insert(MeaningfulDeltaClass::CoverageRecovery);
        if result_completeness < basis_completeness {
            coverage_changes.push(format!(
                "situation completeness improved from {:?} to {:?}",
                basis_capsule.completeness, result_capsule.completeness
            ));
        }
    }
    if result_coverage.is_empty() {
        classes.insert(MeaningfulDeltaClass::CoverageLoss);
        coverage_changes
            .push("result situation has no active coverage boundary handles".to_owned());
    }

    let current_next = recommended_actions(result_capsule);
    for (id, previous) in recommended_actions(basis_capsule) {
        let Some(current) = current_next.get(id) else {
            invalidated_assumptions.push(format!(
                "previous next affordance {id} is no longer actionable"
            ));
            continue;
        };
        let changed = changed_action_fields(previous, current);
        if !changed.is_empty() {
            invalidated_assumptions.push(format!(
                "previous next affordance {id} requires revalidation after changes to {}",
                changed.join(", ")
            ));
        }
    }
    for prior in &basis_frame.knowledge_cells {
        let current = result_frame
            .knowledge_cells
            .iter()
            .find(|candidate| candidate.claim_id() == prior.claim_id());
        // fss-2nwxm: when the result carries the claim's previous version, the producing cell is
        // known, so the registered mayLaunderEvidenceInto pairs are enforced on this production
        // classification path through the public KnowledgeCell::verify_no_evidence_laundering
        // entry point. A same-claim relabel across publications (for example Derived(D) in the
        // basis, Observed(D) in the result) is refused; the honest path is fresh evidence, so a
        // successor citing only new digests classifies. Shared digests between different claims
        // stay unattributable here (fss-gefi6), so no cross-claim verdict is drawn.
        if let Some(current) = current {
            current.verify_no_evidence_laundering(prior)?;
        }
        if !matches!(
            prior.knowledge_state(),
            KnowledgeState::Known | KnowledgeState::Estimated
        ) {
            continue;
        }
        let state_label = prior.knowledge_state().as_str();
        match current {
            Some(current)
                if premise_state_invalidated(
                    prior.knowledge_state(),
                    current.knowledge_state(),
                ) || (prior.contradictions() != current.contradictions()
                    && !current.contradictions().is_empty()) =>
            {
                if prior.knowledge_state() != current.knowledge_state() {
                    invalidated_assumptions.push(format!(
                        "{state_label} premise {} became {}",
                        prior.claim_id(),
                        current.knowledge_state().as_str()
                    ));
                } else {
                    invalidated_assumptions.push(format!(
                        "{state_label} premise {} gained contradictory evidence",
                        prior.claim_id()
                    ));
                }
            }
            // Another retained cell still proves the same operation with the same outcome, so the
            // premise's content is unchanged even though this cell left the frame (fss-6sph6).
            None if is_effect_claim(prior)
                && operation_proof_retained(
                    basis,
                    prior.claim_id(),
                    &basis_proved,
                    &result_proved,
                ) => {}
            None => invalidated_assumptions.push(format!(
                "{state_label} premise {} disappeared from the result frame",
                prior.claim_id()
            )),
            Some(_) => {}
        }
    }
    if !invalidated_assumptions.is_empty() {
        classes.insert(MeaningfulDeltaClass::PlanInvalidation);
    }

    let basis_obligations: BTreeSet<_> = basis_capsule.obligations.iter().collect();
    let result_obligations: BTreeSet<_> = result_capsule.obligations.iter().collect();
    for added in result_obligations.difference(&basis_obligations) {
        obligation_changes.push(format!("obligation added: {added}"));
    }
    for removed in basis_obligations.difference(&result_obligations) {
        obligation_changes.push(format!("obligation removed: {removed}"));
    }
    if !obligation_changes.is_empty() {
        classes.insert(MeaningfulDeltaClass::Obligation);
    }

    let basis_indeterminate = indeterminate_effect_claims(&basis_frame.knowledge_cells);
    let result_indeterminate = indeterminate_effect_claims(&result_frame.knowledge_cells);
    for added in result_indeterminate.difference(&basis_indeterminate) {
        effect_uncertainty_changes.push(format!("effect uncertainty added: {added}"));
    }
    for claim_id in basis_indeterminate.difference(&result_indeterminate) {
        match result_frame
            .knowledge_cells
            .iter()
            .find(|candidate| candidate.claim_id() == *claim_id)
        {
            Some(current) => match indeterminate_effect_successor(current, result_bar) {
                IndeterminateEffectSuccessor::Resolved => {
                    let outcome = result
                        .situation
                        .effect_operation(claim_id)
                        .and_then(|(_, outcome)| outcome)
                        .map_or("unbound", EffectOutcome::as_str);
                    effect_uncertainty_changes.push(format!(
                        "effect uncertainty resolved: {claim_id} became known with retained {outcome} outcome evidence"
                    ));
                }
                IndeterminateEffectSuccessor::Unresolved => {
                    let state = current.knowledge_state().as_str();
                    effect_uncertainty_changes.push(format!(
                        "effect uncertainty remains: indeterminate effect {claim_id} became {state} without a proved outcome"
                    ));
                    classes.insert(MeaningfulDeltaClass::CoverageLoss);
                    coverage_changes.push(format!(
                        "unproved effect {claim_id} degraded from indeterminate to {state}"
                    ));
                }
            },
            // Effects are proved per operation: another retained cell proves this cell's operation,
            // so the cell was superseded by a proved outcome rather than dropped (fss-6sph6).
            None if operation_proved(basis, claim_id, &result_proved) => {
                effect_uncertainty_changes.push(format!(
                    "effect uncertainty resolved: indeterminate effect {claim_id} left the result frame and another retained cell proves its operation"
                ));
            }
            None => {
                effect_uncertainty_changes.push(format!(
                    "effect uncertainty remains: indeterminate effect {claim_id} disappeared from the result frame without a proved outcome"
                ));
                classes.insert(MeaningfulDeltaClass::CoverageLoss);
                coverage_changes.push(format!(
                    "unproved effect {claim_id} disappeared from the result frame while indeterminate"
                ));
            }
        }
    }
    // Effect claims whose transition into or out of `indeterminate` was reported above.
    let mut reported_effects: BTreeSet<&str> = basis_indeterminate
        .symmetric_difference(&result_indeterminate)
        .copied()
        .collect();
    // A changed effect cell that claims `known` without clearing the premise bar asserts an outcome
    // it has not proved, whatever the basis carried, so it stays effect uncertainty and lost
    // coverage rather than a quiet terminal state (fss-deir9). A basis-indeterminate cell was
    // classified above.
    for cell in &changed_cells {
        if unproved_known_effect(cell, result_bar) && !basis_indeterminate.contains(cell.claim_id())
        {
            reported_effects.insert(cell.claim_id());
            let claim_id = cell.claim_id();
            effect_uncertainty_changes.push(format!(
                "effect uncertainty remains: effect {claim_id} is known without a proved terminal outcome"
            ));
            classes.insert(MeaningfulDeltaClass::CoverageLoss);
            coverage_changes.push(format!(
                "unproved effect {claim_id} is known without admissible terminal outcome evidence"
            ));
        }
    }
    // An effect cell that disappears from the result without a proved outcome in the basis leaves
    // its outcome unproved, whatever state it was in, so it is reported as effect uncertainty and
    // lost coverage, never silence (fss-deir9). A basis-indeterminate cell was classified above.
    // A proved effect that disappears takes its retained proof out of the frame, so it is typed as
    // an effect change and lost coverage, not only as an invalidated premise (fss-deir9).
    for prior in &basis_frame.knowledge_cells {
        if !is_effect_claim(prior)
            || basis_indeterminate.contains(prior.claim_id())
            || result_frame
                .knowledge_cells
                .iter()
                .any(|cell| cell.claim_id() == prior.claim_id())
        {
            continue;
        }
        // Effects are proved per operation (fss-6sph6). A dropped proved cell whose operation
        // another retained cell still proves with the same outcome takes no proof out of the frame,
        // and a dropped unproved cell whose operation the result proves was superseded by that
        // proof, which the terminal-transition rule reports.
        let superseded = if basis_bar.proves(prior) {
            operation_proof_retained(basis, prior.claim_id(), &basis_proved, &result_proved)
        } else {
            operation_proved(basis, prior.claim_id(), &result_proved)
        };
        if superseded {
            continue;
        }
        let claim_id = prior.claim_id();
        if basis_bar.proves(prior) {
            effect_uncertainty_changes.push(format!(
                "effect uncertainty added: proved effect {claim_id} disappeared from the result frame"
            ));
            classes.insert(MeaningfulDeltaClass::CoverageLoss);
            coverage_changes.push(format!(
                "proved effect {claim_id} disappeared from the result frame"
            ));
        } else {
            let state = prior.knowledge_state().as_str();
            effect_uncertainty_changes.push(format!(
                "effect uncertainty remains: effect {claim_id} disappeared from the result frame without a proved outcome"
            ));
            classes.insert(MeaningfulDeltaClass::CoverageLoss);
            coverage_changes.push(format!(
                "unproved effect {claim_id} disappeared from the result frame while {state}"
            ));
        }
    }
    // An effect whose outcome is still unproved stays reported as uncertain in every delta until a
    // proved outcome terminalizes it, so parking it in any unproved state (not_applicable,
    // estimated, unknown, ...) never lets a later delta certify silence (fss-hmfs5).
    for cell in &result_frame.knowledge_cells {
        if unproved_effect(cell, result_bar) && !reported_effects.contains(cell.claim_id()) {
            let claim_id = cell.claim_id();
            let state = cell.knowledge_state().as_str();
            effect_uncertainty_changes.push(format!(
                "effect uncertainty remains: effect {claim_id} is {state} without a proved outcome"
            ));
        }
    }
    // An operation proved in both publications with different typed outcomes (for example
    // succeeded, then failed) contradicts its own terminal proof, which is never silent
    // (fss-6sph6).
    for (operation, basis_outcomes) in &basis_proved {
        if let Some(result_outcomes) = result_proved.get(operation)
            && result_outcomes != basis_outcomes
        {
            classes.insert(MeaningfulDeltaClass::Contradiction);
            effect_uncertainty_changes.push(format!(
                "effect outcome contradicted: operation {operation} was proved {} and is now proved {}",
                outcome_labels(basis_outcomes),
                outcome_labels(result_outcomes)
            ));
        }
    }
    if !effect_uncertainty_changes.is_empty() {
        classes.insert(MeaningfulDeltaClass::EffectUncertainty);
    }

    // An obligation terminalizes only through the capsule's typed obligation set. No compile path
    // binds a `claim:obligation:` cell, so such a cell's state or hypothesis is unproved and never
    // terminalizes one by its name (fss-6sph6).
    let obligation_terminalized = terminal_allowed
        && basis_obligations
            .difference(&result_obligations)
            .next()
            .is_some();
    // fss-mnlz1: a terminal discharge must agree with the durable effect journal both sides sealed
    // their roots from; without that journal the discharge is reported but not terminal.
    let obligation_terminalized = obligation_terminalized
        && verify_discharge(
            basis,
            result,
            &basis_obligations,
            &result_obligations,
            binding.and_then(|binding| binding.journal),
        )?;
    // KSTATE-001: an effect is terminal only when an operation newly has a proved outcome: a
    // bound, sealed cell (see `proved_operations`) that clears the full irreversible-effect premise
    // bar at the result anchor, for an operation the basis did not prove. That covers a resolved
    // basis-indeterminate effect and a proof that supersedes another cell of the operation, and it
    // never follows from a bare `known` state, a hypothesis disposition, or a claim name; a cell
    // added to an operation the basis already proved is not a second transition (fss-6sph6).
    // fss-mnlz1 R5-A/R6-A: "newly proved" is judged along the lineage too. The authority's lineage
    // marks the first recorded publication that proved each operation. An operation first proved
    // by an earlier entry than the result was already announced along the lineage, so a basis that
    // merely omits it (a planless step) never lets it terminalize a second time; it is reported as
    // already proved instead. The first lineage step that proves it stays terminal, whenever its
    // outcome was published.
    let mut already_proved = BTreeSet::new();
    if let Some(binding) = binding.filter(|_| terminal_allowed)
        && let Some((event_id, objective_id)) = result.situation.subject()
    {
        for operation in result_proved.keys() {
            if basis_proved.contains_key(operation) {
                continue;
            }
            let first = first_lineage_proof(binding.authority, event_id, objective_id, operation)?;
            if let Some(first) = first.filter(|first| *first != result.publication_digest) {
                already_proved.insert(*operation);
                effect_uncertainty_changes.push(format!(
                    "effect already proved on the lineage: operation {operation} was first proved by publication {first}"
                ));
                classes.insert(MeaningfulDeltaClass::EffectUncertainty);
            }
        }
    }
    let effect_terminalized = terminal_allowed
        && result_proved.keys().any(|operation| {
            !basis_proved.contains_key(operation) && !already_proved.contains(operation)
        });
    // An effect cell is terminal only through the premise bar applied above, so a terminal
    // hypothesis disposition on an effect cell never terminalizes it here. `verify` refuses every
    // obligation-namespace cell (none is ever bound) and every look-alike spelling of either
    // namespace, so none reaches this rule (fss-6sph6).
    let event_terminalized = terminal_allowed
        && result_frame.knowledge_cells.iter().any(|cell| {
            if !event_rule_applies(cell) {
                return false;
            }
            let is_terminal_hypothesis = matches!(
                cell.hypothesis(),
                Some(
                    HypothesisDisposition::Refuted
                        | HypothesisDisposition::Resolved
                        | HypothesisDisposition::Superseded
                )
            );
            is_terminal_hypothesis
                && basis_frame
                    .knowledge_cells
                    .iter()
                    .find(|b| b.claim_id() == cell.claim_id())
                    .is_none_or(|b| {
                        !matches!(
                            b.hypothesis(),
                            Some(
                                HypothesisDisposition::Refuted
                                    | HypothesisDisposition::Resolved
                                    | HypothesisDisposition::Superseded
                            )
                        )
                    })
        });
    // A mission terminal transition, like every other, needs both publications sealed, and it
    // comes ONLY from the typed `mission_state` and its registry semantics: neither a hand-built
    // `mission_state` nor a name-prefixed cell settles a mission (fss-6sph6, fss-ib9iy). A
    // `claim:mission:` cell with a terminal hypothesis or `known` state is reported like any
    // other cell change, never as a terminal transition.
    let mission_terminalized = terminal_allowed
        && match (basis_capsule.mission_state, result_capsule.mission_state) {
            (Some(basis_state), Some(result_state)) => {
                !basis_state.is_terminal() && result_state.is_terminal()
            }
            (None, Some(result_state)) => result_state.is_terminal(),
            _ => false,
        };

    if obligation_terminalized || effect_terminalized || event_terminalized || mission_terminalized
    {
        classes.insert(MeaningfulDeltaClass::TerminalTransition);
    }

    if basis_capsule.contract_basis != result_capsule.contract_basis
        || authority_generation_changed(&basis_capsule.anchor, &result_capsule.anchor)
    {
        classes.insert(MeaningfulDeltaClass::PolicyOrAuthority);
    }
    if basis.resource_state != result.resource_state
        || result.resource_state.pressure != ResourcePressure::Nominal
        || !result.resource_state.degraded_dimensions.is_empty()
    {
        classes.insert(MeaningfulDeltaClass::BudgetPressure);
    }

    sort_dedup(&mut invalidated_assumptions);
    sort_dedup(&mut coverage_changes);
    sort_dedup(&mut obligation_changes);
    sort_dedup(&mut effect_uncertainty_changes);

    let missing_coverage: Vec<String> = basis_coverage
        .difference(result_coverage)
        .cloned()
        .collect();
    let degraded_epistemic_cells: Vec<String> = result_frame
        .knowledge_cells
        .iter()
        .filter(|cell| {
            // Every state that leaves the proposition unestablished or withheld for this decision
            // is degraded. `Known` is established, `Estimated` carries explicit uncertainty and
            // its Known->Estimated drop is reported as an invalidated premise above, and
            // `NotApplicable` asserts the proposition has no meaning in scope rather than a gap. An
            // effect cell that does not clear the irreversible-effect premise bar has not
            // established its outcome in any state, `known`, `estimated` and `not_applicable`
            // included, so it is degraded too (fss-hmfs5, fss-deir9).
            unproved_effect(cell, result_bar)
                || matches!(
                    cell.knowledge_state(),
                    KnowledgeState::NotObservable
                        | KnowledgeState::Conflicted
                        | KnowledgeState::Stale
                        | KnowledgeState::Indeterminate
                        | KnowledgeState::Unknown
                        | KnowledgeState::Redacted
                )
        })
        .map(|cell| cell.claim_id().to_string())
        .collect();
    let generation_mismatch = basis_capsule.contract_basis.ontology_generation_id
        != result_capsule.contract_basis.ontology_generation_id;
    let stale_revision = result_capsule.revision < basis_capsule.revision;
    let has_active_coverage_gap = result_capsule.completeness != Completeness::Complete
        || result_coverage.is_empty()
        || !missing_coverage.is_empty()
        || !degraded_epistemic_cells.is_empty()
        || generation_mismatch
        || stale_revision;
    if has_active_coverage_gap {
        classes.insert(MeaningfulDeltaClass::CoverageLoss);
        if result_capsule.completeness != Completeness::Complete {
            coverage_changes.push(format!(
                "situation coverage is incomplete: completeness={:?}",
                result_capsule.completeness
            ));
        }
        if result_coverage.is_empty() {
            coverage_changes.push("situation coverage domain is empty".to_owned());
        }
        if !missing_coverage.is_empty() {
            coverage_changes.push(format!(
                "missing coverage for authorized domain identities: {:?}",
                missing_coverage
            ));
        }
        if !degraded_epistemic_cells.is_empty() {
            coverage_changes.push(format!(
                "epistemic cell degraded for claim identities: {:?}",
                degraded_epistemic_cells
            ));
        }
        if generation_mismatch {
            coverage_changes.push(format!(
                "generation mismatch: basis ontology generation '{}' != result ontology generation '{}'",
                basis_capsule.contract_basis.ontology_generation_id,
                result_capsule.contract_basis.ontology_generation_id
            ));
        }
        if stale_revision {
            coverage_changes.push(format!(
                "stale capsule revision: result revision {} < basis revision {}",
                result_capsule.revision, basis_capsule.revision
            ));
        }
        sort_dedup(&mut coverage_changes);
    }
    let is_silence = classes.is_empty()
        && !has_active_coverage_gap
        && result.resource_state.pressure == ResourcePressure::Nominal
        && result.resource_state.degraded_dimensions.is_empty();
    if is_silence {
        classes.insert(MeaningfulDeltaClass::NoMeaningfulChange);
    }
    let selection_witness = comparison_witness(ComparisonWitnessInputs {
        basis,
        result,
        classes: &classes,
        changed_cells: &changed_cells,
        removed_claim_ids: &removed_claim_ids,
        invalidated_assumptions: &invalidated_assumptions,
        coverage_changes: &coverage_changes,
        obligation_changes: &obligation_changes,
        effect_uncertainty_changes: &effect_uncertainty_changes,
        lineage_commitment: binding.map(|binding| binding.authority.journal_root()),
        journal_commitment: binding
            .and_then(|binding| binding.journal)
            .map(DurableEffectJournal::last_root),
    });
    let identity = delta_identity(basis, result, selection_witness);
    let silence_certificate = if is_silence {
        Some(SilenceCertificate {
            basis_frame_digest: basis_frame.frame_digest()?,
            result_frame_digest: result_frame.frame_digest()?,
            selection_witness,
            authorized_domain: result_coverage.clone(),
            authorized_generation: result_capsule.contract_basis.ontology_generation_id.clone(),
            reason: "the complete typed comparison found no decision-relevant change".to_owned(),
        })
    } else {
        None
    };
    let priority = delta_priority(&classes);
    let delta = MeaningfulDelta {
        delta_id: format!("meaningful-delta:{identity}"),
        contract_basis: result_capsule.contract_basis.clone(),
        session_id: result_capsule.session_id.clone(),
        basis_frame_id: basis_frame.frame_id.clone(),
        result_frame_id: result_frame.frame_id.clone(),
        basis_anchor: basis_capsule.anchor.clone(),
        result_anchor: result_capsule.anchor.clone(),
        classes,
        changed_cells,
        removed_claim_ids,
        invalidated_assumptions,
        coverage_changes,
        obligation_changes,
        effect_uncertainty_changes,
        coalesced_count: 0,
        omitted_count: 0,
        omission_reasons: Vec::new(),
        priority,
        continuation: format!("continuation:meaningful-delta:{identity}"),
        selection_witness,
        silence_certificate,
    };
    delta.validate_removals_against(&basis_frame.knowledge_cells, &result_frame.knowledge_cells)?;
    delta.validate()?;
    Ok(delta)
}

fn validate_comparison_basis(
    basis: &ReferenceSituationPublication,
    result: &ReferenceSituationPublication,
) -> Result<(), ReferenceError> {
    let basis_capsule = &basis.situation.capsule;
    let result_capsule = &result.situation.capsule;
    if basis_capsule.mission_id != result_capsule.mission_id
        || basis_capsule.session_id != result_capsule.session_id
        || basis_capsule.principal_id != result_capsule.principal_id
        || basis_capsule.anchor.site_lineage != result_capsule.anchor.site_lineage
        || basis_capsule.anchor.ledger_epoch != result_capsule.anchor.ledger_epoch
        || result_capsule.anchor.commit_sequence < basis_capsule.anchor.commit_sequence
        || (result_capsule.anchor.commit_sequence == basis_capsule.anchor.commit_sequence
            && result_capsule.anchor != basis_capsule.anchor)
    {
        return Err(ContractError::InvalidAnchorSuccessor.into());
    }
    // The premise bar reads validity windows at each capsule's `created_at`, so a result clock
    // earlier than the basis clock would re-open a window the basis already saw closed
    // (fss-deir9).
    if result_capsule.created_at < basis_capsule.created_at {
        return Err(ContractError::InvalidAnchorSuccessor.into());
    }
    Ok(())
}

/// Registered anchor-position claims (`anchor_position_restatement` of `meaningfulDeltaComparison` in
/// architecture/agent_contracts.json): cells whose proposition is the committed ledger position
/// itself (the commit sequence, batch count, and committed families the anchor names, cited by
/// the ledger record root at that position).
///
/// Their statement and evidence restate the anchor, which every delta already carries typed as
/// its validated `basisAnchor`/`resultAnchor` successor pair (epoch changes are
/// `policy_or_authority`), so a change confined to that restatement is not a decision-semantic
/// change of the cell. Everything else about such a cell (knowledge state, provenance,
/// hypothesis, contradictions, validity, state basis, presence) is compared as for any other
/// cell, so the rule never hides an epistemic change, a contradiction, or a removal.
pub const ANCHOR_POSITION_CLAIMS: &[&str] = &[crate::agent_orient::CLAIM_LEDGER_HEAD];

/// The decision semantics of `cell` for the comparison: its full canonical cell digest, except
/// that a registered anchor-position cell (`anchor_position_restatement`) is compared without the statement and
/// evidence that restate the anchor.
fn cell_decision_digest(cell: &KnowledgeCell) -> ContentDigest {
    if !ANCHOR_POSITION_CLAIMS.contains(&cell.claim_id()) {
        return cell.cell_digest();
    }
    let mut encoder = CanonicalEncoder::new();
    encoder.text("fss.reference_anchor_position_cell_semantics.v1");
    encoder.text(cell.claim_id());
    encoder.text(cell.knowledge_state().as_str());
    encoder.text(cell.provenance().as_str());
    match cell.hypothesis() {
        Some(disposition) => {
            encoder.bool(true);
            encoder.text(disposition.as_str());
        }
        None => encoder.bool(false),
    }
    encoder.u64(cell.contradictions().len() as u64);
    for contradiction in cell.contradictions() {
        encoder.digest(*contradiction);
    }
    match cell.valid_until() {
        Some(until) => {
            encoder.bool(true);
            encoder.i128(until.0);
        }
        None => encoder.bool(false),
    }
    match cell.state_basis() {
        Some(basis) => {
            encoder.bool(true);
            basis.encode_canonical(&mut encoder);
        }
        None => encoder.bool(false),
    }
    ContentDigest::sha256(&encoder.finish())
}

fn changed_cells(basis: &[KnowledgeCell], result: &[KnowledgeCell]) -> Vec<KnowledgeCell> {
    let prior: BTreeMap<_, _> = basis
        .iter()
        .map(|cell| (cell.claim_id(), cell_decision_digest(cell)))
        .collect();
    let mut changed: Vec<_> = result
        .iter()
        .filter(|cell| prior.get(cell.claim_id()) != Some(&cell_decision_digest(cell)))
        .cloned()
        .collect();
    changed.sort_by(|left, right| left.claim_id().cmp(right.claim_id()));
    changed
}

/// Basis claims whose knowledge cell is absent from the result, strictly sorted.
///
/// A vanished cell is a typed removal. It is never reported as a changed cell carrying its basis
/// value, and a vanished contradicted cell is still a contradiction change (see
/// [`contradiction_changed`]), so it can never be coalesced away (fss-2uftm).
fn removed_claim_ids(basis: &[KnowledgeCell], result: &[KnowledgeCell]) -> Vec<String> {
    let current: BTreeSet<&str> = result.iter().map(|cell| cell.claim_id()).collect();
    let removed: BTreeSet<String> = basis
        .iter()
        .filter(|cell| !current.contains(cell.claim_id()))
        .map(|cell| cell.claim_id().to_owned())
        .collect();
    removed.into_iter().collect()
}

fn contradiction_changed(
    basis: &[KnowledgeCell],
    result: &[KnowledgeCell],
    changed: &[KnowledgeCell],
) -> bool {
    if changed.iter().any(|cell| {
        cell.knowledge_state() == KnowledgeState::Conflicted || !cell.contradictions().is_empty()
    }) {
        return true;
    }
    basis.iter().any(|prior| {
        let had_contradiction = prior.knowledge_state() == KnowledgeState::Conflicted
            || !prior.contradictions().is_empty();
        match result
            .iter()
            .find(|current| current.claim_id() == prior.claim_id())
        {
            Some(current) => prior.contradictions() != current.contradictions(),
            None => had_contradiction,
        }
    })
}

/// Returns whether a continuing sealed discharge of `basis_obligations` minus
/// `result_obligations` is terminal, checked against the durable effect `journal` (fss-mnlz1).
///
/// Both publications must have sealed a root of `journal`'s committed history, the result's no
/// earlier than the basis's; the journal may have advanced since (a prefix is accepted). Otherwise,
/// or without a journal, the discharge is reported but not terminal. As the history stood at the
/// result's root, every dropped obligation must exist and be terminal (`verified`, `failed` or
/// `cancelled`): an obligation the journal never recorded is refused, and so is one still open.
/// The history is the one `journal`'s handle verified: bytes swapped under it are refused.
///
/// fss-1s6ac: `journal` must be pinned and still name the file it opened, and both publications
/// must have recorded its store pin. A publication that recorded another journal's pin while this
/// journal's history holds the root it sealed was compiled against a byte copy of this journal (or
/// this journal is the copy): refused (`meaningful_delta_journal_fork`). One whose root this
/// history does not hold was compiled against another journal: reported, never terminal.
fn verify_discharge(
    basis: &ReferenceSituationPublication,
    result: &ReferenceSituationPublication,
    basis_obligations: &BTreeSet<&ObligationId>,
    result_obligations: &BTreeSet<&ObligationId>,
    journal: Option<&DurableEffectJournal>,
) -> Result<bool, ReferenceError> {
    let Some(journal) = journal else {
        return Ok(false);
    };
    let (Some(basis_root), Some(result_root)) = (
        basis.situation.journal_root(),
        result.situation.journal_root(),
    ) else {
        return Ok(false);
    };
    // A journal whose bytes no longer match the handle is refused with the journal's own typed
    // error; any other failure to read its history back is refused as unreadable (fss-mnlz1).
    let refusal = |error: crate::DurableEffectError| match error {
        crate::DurableEffectError::Journal(error) => {
            ReferenceError::Publication(DurableLedgerError::Journal(error).into())
        }
        crate::DurableEffectError::Contract(_)
        | crate::DurableEffectError::Reference(_)
        | crate::DurableEffectError::UnexpectedRecordKind { .. }
        | crate::DurableEffectError::Decode { .. }
        | crate::DurableEffectError::TransientObligation { .. }
        | crate::DurableEffectError::LedgerReconciliationRequired { .. }
        | crate::DurableEffectError::Io(_)
        | crate::DurableEffectError::InvalidLayout { .. }
        | crate::DurableEffectError::OverBudget { .. }
        | crate::DurableEffectError::Repair(_) => {
            ReferenceError::InvalidSpec("meaningful_delta_journal_unreadable")
        }
    };
    if !journal.store_pin_is_current() {
        return Err(ReferenceError::InvalidSpec(
            "meaningful_delta_journal_unpinned",
        ));
    }
    let history = journal.committed_roots().map_err(refusal)?;
    let position = |root: ContentDigest| history.iter().position(|committed| *committed == root);
    let mut foreign = false;
    for (publication, root) in [(basis, basis_root), (result, result_root)] {
        if publication.situation.journal_pin() == journal.store_pin() {
            continue;
        }
        if position(root).is_some() {
            return Err(ReferenceError::InvalidSpec("meaningful_delta_journal_fork"));
        }
        foreign = true;
    }
    if foreign {
        return Ok(false);
    }
    let (Some(basis_at), Some(result_at)) = (position(basis_root), position(result_root)) else {
        return Ok(false);
    };
    if result_at < basis_at {
        return Ok(false);
    }
    let Some(at_result) = journal.replay_through(result_root).map_err(refusal)? else {
        return Ok(false);
    };
    for dropped in basis_obligations.difference(result_obligations) {
        let state = at_result
            .obligations()
            .find(|obligation| &&obligation.obligation_id == dropped)
            .map(|obligation| obligation.state);
        match state {
            Some(
                fss_core::ObligationState::Verified
                | fss_core::ObligationState::Failed
                | fss_core::ObligationState::Cancelled,
            ) => {}
            Some(fss_core::ObligationState::Pending | fss_core::ObligationState::Indeterminate) => {
                return Err(ReferenceError::InvalidSpec(
                    "meaningful_delta_obligation_still_open",
                ));
            }
            None => {
                return Err(ReferenceError::InvalidSpec(
                    "meaningful_delta_obligation_unknown_to_journal",
                ));
            }
        }
    }
    Ok(true)
}

/// Returns whether `cell` states an effect proposition.
///
/// Compiled effect cells are also typed by their binding (`ReferenceSituation::effect_cell_kind`),
/// but an unbound cell in the namespace is still an effect claim whose outcome is unproved, so the
/// namespace test stays the conservative classifier here rather than dropping such a cell out of
/// every effect rule (fss-6sph6).
fn is_effect_claim(cell: &KnowledgeCell) -> bool {
    cell.claim_id().starts_with(EFFECT_CLAIM_PREFIX)
}

/// Returns whether a terminal hypothesis on `cell` may terminalize an event.
///
/// An effect cell terminalizes only through its proved outcome and an obligation only through the
/// typed obligation set, so neither ever reaches the event rule. `verify` already refuses every
/// obligation-namespace cell; excluding it here too is a second guard, so an obligation cell drives
/// no terminal transition even if that refusal were bypassed (fss-6sph6).
pub(crate) fn event_rule_applies(cell: &KnowledgeCell) -> bool {
    !is_effect_claim(cell)
        && !cell.claim_id().starts_with(OBLIGATION_CLAIM_PREFIX)
        // fss-ib9iy: a mission cell never settles a mission through the event rule; only the
        // typed `mission_state` does. A name-prefixed cell carrying a terminal hypothesis is a
        // name-based mission settlement smuggled through event semantics.
        && !cell.claim_id().starts_with(MISSION_CLAIM_PREFIX)
}

/// Every operation an effect cell proves in `publication` at its own anchor: the operations
/// recording it marks as proved on its lineage (fss-mnlz1).
pub(crate) fn proved_operation_ids(
    publication: &ReferenceSituationPublication,
) -> BTreeSet<String> {
    proved_operations(publication, ProofBar::of(publication))
        .into_keys()
        .map(str::to_owned)
        .collect()
}

/// Typed terminal outcomes of every operation an effect cell proves in `publication` under `bar`,
/// keyed by the operation its compile path bound (fss-6sph6).
///
/// `verify` refuses an unbound `known` effect cell, so only a bound cell clears the bar and every
/// proved cell has a typed operation; effects group by that operation, never by claim identity.
fn proved_operations(
    publication: &ReferenceSituationPublication,
    bar: ProofBar,
) -> BTreeMap<&str, BTreeSet<EffectOutcome>> {
    let situation = &publication.situation;
    let mut proved: BTreeMap<&str, BTreeSet<EffectOutcome>> = BTreeMap::new();
    for cell in &situation.capsule.frame.knowledge_cells {
        if !is_effect_claim(cell) || !bar.proves(cell) {
            continue;
        }
        if let Some((operation_id, Some(outcome))) = situation.effect_operation(cell.claim_id()) {
            proved
                .entry(operation_id.as_str())
                .or_default()
                .insert(outcome);
        }
    }
    proved
}

/// Returns whether the operation bound to `claim_id` in `publication` is one of `proved`.
fn operation_proved(
    publication: &ReferenceSituationPublication,
    claim_id: &str,
    proved: &BTreeMap<&str, BTreeSet<EffectOutcome>>,
) -> bool {
    publication
        .situation
        .effect_operation(claim_id)
        .is_some_and(|(operation_id, _)| proved.contains_key(operation_id.as_str()))
}

/// Returns whether the operation bound to the basis cell `claim_id` is proved in both publications
/// with the same typed outcomes, so dropping or adding one of its cells is neither a transition
/// nor an alarm (fss-6sph6).
fn operation_proof_retained(
    basis: &ReferenceSituationPublication,
    claim_id: &str,
    basis_proved: &BTreeMap<&str, BTreeSet<EffectOutcome>>,
    result_proved: &BTreeMap<&str, BTreeSet<EffectOutcome>>,
) -> bool {
    basis
        .situation
        .effect_operation(claim_id)
        .is_some_and(|(operation_id, _)| {
            let operation = operation_id.as_str();
            basis_proved
                .get(operation)
                .is_some_and(|outcomes| result_proved.get(operation) == Some(outcomes))
        })
}

fn outcome_labels(outcomes: &BTreeSet<EffectOutcome>) -> String {
    outcomes
        .iter()
        .map(|outcome| outcome.as_str())
        .collect::<Vec<_>>()
        .join("+")
}

/// Returns whether `cell` is an effect claim in `KSTATE-001` `known` that does not clear the full
/// irreversible-effect premise bar under `bar` (valid state basis, retained evidence roots, no
/// contradictions, open validity window): it asserts an outcome it has not proved.
fn unproved_known_effect(cell: &KnowledgeCell, bar: ProofBar) -> bool {
    cell.knowledge_state() == KnowledgeState::Known && unproved_effect(cell, bar)
}

/// Returns whether `cell` is an effect claim that does not clear `bar`: whatever its state, its
/// outcome is not proved.
fn unproved_effect(cell: &KnowledgeCell, bar: ProofBar) -> bool {
    is_effect_claim(cell) && !bar.proves(cell)
}

fn indeterminate_effect_claims(cells: &[KnowledgeCell]) -> BTreeSet<&str> {
    cells
        .iter()
        .filter(|cell| {
            is_effect_claim(cell) && cell.knowledge_state() == KnowledgeState::Indeterminate
        })
        .map(|cell| cell.claim_id())
        .collect()
}

fn authority_generation_changed(
    basis: &fss_core::LedgerAnchor,
    result: &fss_core::LedgerAnchor,
) -> bool {
    basis.ledger_epoch != result.ledger_epoch
        || basis.adapter_registry_epoch != result.adapter_registry_epoch
        || basis.schema_epoch != result.schema_epoch
        || basis.policy_epoch != result.policy_epoch
        || basis.privacy_epoch != result.privacy_epoch
}

fn completeness_rank(value: Completeness) -> u8 {
    match value {
        Completeness::Complete => 0,
        Completeness::Bounded => 1,
        Completeness::Partial => 2,
        Completeness::Unknown => 3,
        Completeness::Stale => 4,
        Completeness::NotObservable => 5,
        Completeness::Unauthorized => 6,
    }
}

/// Canonical content digest for world semantics comparison.
///
/// # Precondition
/// `envelope` must already be validated (via [`WorldEnvelope::validate`]).
/// This is a private helper only invoked by [`classify_reference_meaningful_delta`]
/// after both `basis` and `result` publications pass [`ReferenceSituationPublication::verify`],
/// which structurally guarantees that both envelopes passed [`WorldEnvelope::validate`].
/// Pinned by `classification_refuses_invalid_world_envelope_precondition`, which fails when the
/// verification calls are bypassed (fss-ko55q).
fn world_semantic_digest(envelope: &WorldEnvelope) -> ContentDigest {
    let mut encoder = CanonicalEncoder::new();
    encoder.text("fss.reference_world_semantics.v1");
    encoder.text(&envelope.objective_id);
    encode_text_set(&envelope.nominal_claim_ids, &mut encoder);
    encode_text_set(&envelope.certified_core_claim_ids, &mut encoder);
    let mut alternatives = envelope.alternatives.clone();
    alternatives.sort_by(|left, right| left.world_id.cmp(&right.world_id));
    encoder.u64(alternatives.len() as u64);
    for world in &alternatives {
        world.encode_canonical(&mut encoder);
    }
    let mut residuals = envelope.adversarial_residuals.clone();
    residuals.sort_by(|left, right| left.world_id.cmp(&right.world_id));
    encoder.u64(residuals.len() as u64);
    for world in &residuals {
        world.encode_canonical(&mut encoder);
    }
    encode_text_set(&envelope.common_invariants, &mut encoder);
    encode_text_set(&envelope.coverage_boundary_handles, &mut encoder);
    ContentDigest::sha256(&encoder.finish())
}

/// Decision semantics of the affordance frontier (`affordance_cost_repricing` of `meaningfulDeltaComparison` in
/// architecture/agent_contracts.json): every affordance's identity, operation, target, rationale,
/// class, supported and unsafe worlds, required capabilities, reversibility, and branch predicate.
///
/// The estimated `cost` is excluded: a listed affordance is re-priced from the measured read at
/// every anchor (a longer committed ledger costs more bytes to re-read), and resource consequences
/// are typed separately by the publication's resource state (`budget_pressure`). Re-pricing alone
/// therefore never changes what an agent may do next; adding, removing, re-classifying,
/// re-targeting, or re-scoping an affordance still does.
fn affordance_frontier_digest(affordances: &[ActionAffordance]) -> ContentDigest {
    let mut encoder = CanonicalEncoder::new();
    encoder.text("fss.reference_affordance_frontier.v2");
    let mut affordances = affordances.to_vec();
    affordances.sort_by(|left, right| left.affordance_id.cmp(&right.affordance_id));
    encoder.u64(affordances.len() as u64);
    for affordance in &affordances {
        encoder.text(&affordance.affordance_id);
        encoder.text(&affordance.operation);
        encoder.text(&affordance.target);
        encoder.text(&affordance.rationale);
        encoder.text(affordance.class.as_str());
        encode_text_set(&affordance.supported_worlds, &mut encoder);
        encode_text_set(&affordance.unsafe_worlds, &mut encoder);
        encode_text_set(&affordance.required_capabilities, &mut encoder);
        encoder.bool(affordance.reversible);
        match &affordance.branch_predicate {
            Some(predicate) => {
                encoder.bool(true);
                encoder.text(predicate);
            }
            None => encoder.bool(false),
        }
    }
    ContentDigest::sha256(&encoder.finish())
}

/// Both publications have been verified. Each next ID resolves to exactly one
/// actionable row. A listed alternative is not necessarily a recommendation.
fn recommended_actions(capsule: &fss_core::SituationCapsule) -> BTreeMap<&str, &ActionAffordance> {
    let next: BTreeSet<_> = capsule.frame.next.iter().map(String::as_str).collect();
    capsule
        .affordances
        .iter()
        .filter(|row| next.contains(row.affordance_id.as_str()))
        .map(|row| (row.affordance_id.as_str(), row))
        .collect()
}

/// A stable ID does not preserve an earlier recommendation's execution
/// assumptions. Report only field names in follow output. Rationale edits
/// change the frontier digest, and repricing is handled by resource state.
fn changed_action_fields(
    prior: &ActionAffordance,
    current: &ActionAffordance,
) -> Vec<&'static str> {
    [
        ("operation", prior.operation != current.operation),
        ("target", prior.target != current.target),
        ("class", prior.class != current.class),
        (
            "supportedWorlds",
            prior.supported_worlds != current.supported_worlds,
        ),
        ("unsafeWorlds", prior.unsafe_worlds != current.unsafe_worlds),
        (
            "requiredCapabilities",
            prior.required_capabilities != current.required_capabilities,
        ),
        ("reversible", prior.reversible != current.reversible),
        (
            "branchPredicate",
            prior.branch_predicate != current.branch_predicate,
        ),
    ]
    .into_iter()
    .filter_map(|(field, changed)| changed.then_some(field))
    .collect()
}

fn delta_priority(classes: &BTreeSet<MeaningfulDeltaClass>) -> DeltaPriority {
    if classes.contains(&MeaningfulDeltaClass::PolicyOrAuthority) {
        DeltaPriority::Constitutional
    } else if classes.iter().any(|class| class.requires_urgent_delivery()) {
        DeltaPriority::Critical
    } else if classes.iter().any(|class| {
        matches!(
            class,
            MeaningfulDeltaClass::MaterialState
                | MeaningfulDeltaClass::Hypothesis
                | MeaningfulDeltaClass::CoverageRecovery
                | MeaningfulDeltaClass::SensorHealth
        )
    }) {
        DeltaPriority::High
    } else if classes.contains(&MeaningfulDeltaClass::NoMeaningfulChange) {
        DeltaPriority::Low
    } else {
        DeltaPriority::Normal
    }
}

pub(crate) struct ComparisonWitnessInputs<'a> {
    pub(crate) basis: &'a ReferenceSituationPublication,
    pub(crate) result: &'a ReferenceSituationPublication,
    pub(crate) classes: &'a BTreeSet<MeaningfulDeltaClass>,
    pub(crate) changed_cells: &'a [KnowledgeCell],
    pub(crate) removed_claim_ids: &'a [String],
    pub(crate) invalidated_assumptions: &'a [String],
    pub(crate) coverage_changes: &'a [String],
    pub(crate) obligation_changes: &'a [String],
    pub(crate) effect_uncertainty_changes: &'a [String],
    pub(crate) lineage_commitment: Option<ContentDigest>,
    pub(crate) journal_commitment: Option<ContentDigest>,
}

pub(crate) fn comparison_witness(inputs: ComparisonWitnessInputs<'_>) -> ContentDigest {
    let mut encoder = CanonicalEncoder::new();
    encoder.text("fss.reference_meaningful_delta_selection.v2");
    encoder.digest(inputs.basis.publication_digest);
    encoder.digest(inputs.result.publication_digest);
    encoder.u64(inputs.classes.len() as u64);
    for class in inputs.classes {
        class.encode_canonical(&mut encoder);
    }
    encoder.u64(inputs.changed_cells.len() as u64);
    for cell in inputs.changed_cells {
        encoder.digest(cell.cell_digest());
    }
    encode_text(inputs.removed_claim_ids, &mut encoder);
    encode_text(inputs.invalidated_assumptions, &mut encoder);
    encode_text(inputs.coverage_changes, &mut encoder);
    encode_text(inputs.obligation_changes, &mut encoder);
    encode_text(inputs.effect_uncertainty_changes, &mut encoder);
    // The durable stores a bound classification was checked against are part of its witness.
    for commitment in [inputs.lineage_commitment, inputs.journal_commitment] {
        match commitment {
            Some(commitment) => {
                encoder.bool(true);
                encoder.digest(commitment);
            }
            None => encoder.bool(false),
        }
    }
    ContentDigest::sha256(&encoder.finish())
}

fn delta_identity(
    basis: &ReferenceSituationPublication,
    result: &ReferenceSituationPublication,
    selection_witness: ContentDigest,
) -> ContentDigest {
    let mut encoder = CanonicalEncoder::new();
    encoder.text("fss.reference_meaningful_delta_identity.v1");
    encoder.digest(basis.publication_digest);
    encoder.digest(result.publication_digest);
    encoder.digest(selection_witness);
    ContentDigest::sha256(&encoder.finish())
}

fn encode_text_set(values: &BTreeSet<String>, encoder: &mut CanonicalEncoder) {
    encoder.u64(values.len() as u64);
    for value in values {
        encoder.text(value);
    }
}

fn encode_text(values: &[String], encoder: &mut CanonicalEncoder) {
    encoder.u64(values.len() as u64);
    for value in values {
        encoder.text(value);
    }
}

fn sort_dedup(values: &mut Vec<String>) {
    values.sort();
    values.dedup();
}

#[cfg(test)]
mod comparison_rule_tests {
    //! The registered `meaningfulDeltaComparison` rules hide only what they register.

    use std::error::Error;

    use fss_core::{AffordanceClass, BudgetVector, KnowledgeCellParams, ProvenanceClass};

    use super::*;

    type TestResult = Result<(), Box<dyn Error>>;

    fn cell(
        claim: &str,
        statement: &str,
        state: KnowledgeState,
        evidence: &[u8],
    ) -> Result<KnowledgeCell, ContractError> {
        KnowledgeCell::new(KnowledgeCellParams {
            claim_id: claim.to_owned(),
            statement: statement.to_owned(),
            knowledge_state: state,
            provenance: ProvenanceClass::Derived,
            hypothesis: None,
            evidence: vec![ContentDigest::sha256(evidence)],
            contradictions: Vec::new(),
            valid_until: None,
            state_basis: None,
        })
    }

    #[test]
    fn anchor_position_restatement_hides_only_the_restated_anchor() -> TestResult {
        let head = crate::agent_orient::CLAIM_LEDGER_HEAD;
        let at_one = cell(
            head,
            "2 batches at commit 1.",
            KnowledgeState::Known,
            b"root-1",
        )?;
        let at_two = cell(
            head,
            "3 batches at commit 2.",
            KnowledgeState::Known,
            b"root-2",
        )?;
        // Only the statement and evidence differ: not a decision-semantic change.
        assert_eq!(cell_decision_digest(&at_one), cell_decision_digest(&at_two));
        assert_ne!(at_one.cell_digest(), at_two.cell_digest());
        assert!(
            changed_cells(std::slice::from_ref(&at_one), std::slice::from_ref(&at_two)).is_empty()
        );
        // A knowledge-state change of the same cell is still reported.
        let unknown = cell(
            head,
            "3 batches at commit 2.",
            KnowledgeState::Unknown,
            b"root-2",
        )?;
        assert_eq!(
            changed_cells(
                std::slice::from_ref(&at_one),
                std::slice::from_ref(&unknown)
            )
            .len(),
            1
        );
        // So are its removal and its addition.
        assert_eq!(
            removed_claim_ids(std::slice::from_ref(&at_one), &[]),
            vec![head.to_owned()]
        );
        assert_eq!(changed_cells(&[], std::slice::from_ref(&at_two)).len(), 1);
        // Every unregistered claim compares its full canonical digest.
        let before = cell(
            "claim:deployment:imports",
            "1 import.",
            KnowledgeState::Known,
            b"a",
        )?;
        let after = cell(
            "claim:deployment:imports",
            "1 import.",
            KnowledgeState::Known,
            b"b",
        )?;
        assert_eq!(changed_cells(&[before], &[after]).len(), 1);
        Ok(())
    }

    #[test]
    fn affordance_cost_repricing_hides_only_the_cost() -> TestResult {
        let priced = |bytes: u64| -> Result<ActionAffordance, Box<dyn Error>> {
            Ok(ActionAffordance {
                affordance_id: "affordance:orient:reorient".to_owned(),
                operation: "session.orient".to_owned(),
                target: "fss://deployment/x".to_owned(),
                rationale: "Re-orient.".to_owned(),
                class: AffordanceClass::Wait,
                supported_worlds: BTreeSet::from(["world:a".to_owned()]),
                unsafe_worlds: BTreeSet::new(),
                required_capabilities: BTreeSet::from(["CAP-AGENT-SITUATION-READ-001".to_owned()]),
                cost: BudgetVector::builder().bytes(bytes).build()?,
                reversible: true,
                branch_predicate: None,
            })
        };
        let cheap = priced(100)?;
        let dear = priced(200)?;
        assert_eq!(
            affordance_frontier_digest(std::slice::from_ref(&cheap)),
            affordance_frontier_digest(std::slice::from_ref(&dear))
        );
        // Re-targeting, re-classifying, or dropping the affordance is still a frontier change.
        let mut retargeted = cheap.clone();
        retargeted.target = "fss://deployment/y".to_owned();
        let mut blocked = cheap.clone();
        blocked.class = AffordanceClass::Blocked;
        for changed in [vec![retargeted], vec![blocked], Vec::new()] {
            assert_ne!(
                affordance_frontier_digest(std::slice::from_ref(&cheap)),
                affordance_frontier_digest(&changed)
            );
        }
        Ok(())
    }
}
