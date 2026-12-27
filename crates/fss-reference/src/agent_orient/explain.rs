#![forbid(unsafe_code)]
//! Event explanation (AOP-011) and committed-deletion warning formatting for [`super`].

use std::collections::{BTreeMap, BTreeSet};

use fss_core::{
    ContentDigest, ContractError, EventId, EventState, EvidenceEdgeRelation, ExplainQuestion,
    ExplainReceipt, PossibleWorld, reference_contract_basis,
};

use super::capsule::event_detail_restricted;
use super::events::{PlannedEvent, event_section, synopsis_cost};
use super::frontier::explain_affordance;
use super::types::{
    AFFORDANCE_REORIENT, DeploymentOrientation, DeploymentSnapshot, EventExplanation, OrientError,
    RetainedEvent, plural, read_cost,
};
use crate::agent_follow::snapshot_anchor_token;

/// Explains one published event against a compiled orientation of the same snapshot.
///
/// The event's cells and worlds are compiled from its committed revision directly, so every
/// disclosed event is explainable whether or not the orientation carried it inline. Returns
/// `Ok(None)` only for an unknown event at a matching anchor. A stale, ambiguous or missing
/// expansion, or one requiring withheld detail, fails before any event is returned.
pub fn explain_event(
    snapshot: &DeploymentSnapshot,
    orientation: &DeploymentOrientation,
    event_id: &EventId,
) -> Result<Option<EventExplanation>, OrientError> {
    explain_event_with_question(snapshot, orientation, event_id, ExplainQuestion::Why)
}

/// Explains one published event for an explicit registered [`ExplainQuestion`] (`Why` or `WhyNot`).
///
/// For [`ExplainQuestion::WhyNot`], the explanation binds an `ExplainQuestion::WhyNot` receipt and
/// enumerates every exact evidence/policy/coverage/tamper blocker explaining why the event was not
/// corroborated, alerted, rejected, or certified absent.
pub fn explain_event_with_question(
    snapshot: &DeploymentSnapshot,
    orientation: &DeploymentOrientation,
    event_id: &EventId,
    question: ExplainQuestion,
) -> Result<Option<EventExplanation>, OrientError> {
    let capsule = orientation.capsule();
    if capsule.anchor != snapshot.anchor
        || capsule.contract_basis != reference_contract_basis()
        || orientation.anchor_token != snapshot_anchor_token(snapshot)
    {
        return Err(ContractError::StaleAnchor.into());
    }
    // The publication guards the principal, inline claims and control envelope. The
    // expansion catalogue is separate, so replay the selected row before trusting it.
    orientation.publication.verify()?;
    let mut rows = snapshot
        .events
        .iter()
        .filter(|row| &row.event.event_id == event_id);
    let mut slots = orientation
        .hydration
        .iter()
        .filter(|slot| &slot.event_id == event_id);
    let (retained, slot) = match (rows.next(), slots.next()) {
        (None, None) => return Ok(None),
        (Some(row), Some(slot)) => (row, slot),
        _ => return Err(ContractError::EvidenceRequired.into()),
    };
    if rows.next().is_some() || slots.next().is_some() {
        return Err(ContractError::GenerationConflict.into());
    }
    if event_detail_restricted(snapshot, capsule.principal_id.as_str(), event_id) {
        // EventExplanation includes the complete lineage. It cannot safely project
        // just the public portion of an observer outcome.
        return Err(OrientError::EventDetailRestricted);
    }
    retained
        .event
        .verify()
        .map_err(|_| ContractError::EventRevisionMalformed)?;
    if retained.event.revision_digest() != retained.revision_digest
        || retained.revisions.last() != Some(&retained.event)
    {
        return Err(ContractError::DigestMismatch.into());
    }
    let section = event_section(retained, snapshot.retained_absences.get(event_id.as_str()))?;
    let inline = capsule
        .frame
        .knowledge_cells
        .iter()
        .any(|cell| cell.claim_id() == section.lifecycle_claim);
    let planned = PlannedEvent {
        retained,
        section,
        inline,
    };
    let hydration = planned.hydration(synopsis_cost(snapshot)?)?;
    if &hydration != slot {
        return Err(ContractError::DigestMismatch.into());
    }
    let section = planned.section;
    let worlds: Vec<PossibleWorld> = section.worlds().cloned().collect();
    let residual_ids = section
        .residuals
        .iter()
        .map(|world| world.world_id.clone())
        .collect();
    let explain_cost = read_cost(snapshot.bytes_read, snapshot.files_read)?;
    let mut affordances = vec![explain_affordance(
        retained,
        worlds.iter().map(|world| world.world_id.clone()).collect(),
        explain_cost,
    )];
    affordances.extend(
        capsule
            .affordances
            .iter()
            .filter(|candidate| candidate.affordance_id == AFFORDANCE_REORIENT)
            .cloned(),
    );
    affordances.sort_by(|left, right| left.affordance_id.cmp(&right.affordance_id));
    let next_actions: Vec<String> = affordances
        .iter()
        .map(|candidate| candidate.affordance_id.clone())
        .collect();

    let event = &retained.event;
    let domains = retained.failure_domains();
    let mut would_change = Vec::new();
    if !retained.corroborated() {
        would_change.push(format!(
            "Supporting evidence from a failure domain other than [{}] could help establish corroboration after resolving contradictions and open tamper.",
            domains.iter().cloned().collect::<Vec<_>>().join(",")
        ));
    }
    if !section.contradicted {
        would_change.push(
            "A contradicting evidence edge in a new revision would make the presence claim conflicted."
                .to_owned(),
        );
    }
    let certified = snapshot.retained_absences.contains_key(event_id.as_str());
    if certified {
        would_change.push(
            "Invalidation of the retained coverage record or a frame analysis would reopen the uncertified absence alternative.".to_owned(),
        );
    } else {
        would_change.push(
            "A complete continuous CoverageWitness over the zone would be required before absence \
             could be certified."
                .to_owned(),
        );
    }
    if event.state == EventState::Indeterminate {
        would_change.push(
            "A policy revision adjudicating the candidate would replace the indeterminate state."
                .to_owned(),
        );
    }
    if retained.tamper.has_open_tamper() {
        would_change.push(
            "Evidenced integrity restoration would retire the open sensor-tamper report."
                .to_owned(),
        );
    }
    let mut assumptions = vec![
        format!(
            "Revision {} is the latest committed revision at commit {}.",
            event.revision, capsule.anchor.commit_sequence
        ),
        "Failure domains are independent only when their names differ.".to_owned(),
    ];
    let mut warnings = section.warnings;
    warnings.extend(deleted_evidence_warnings(snapshot, retained));

    if question == ExplainQuestion::WhyNot {
        let supporting_domains: BTreeSet<&str> = event
            .evidence
            .iter()
            .filter(|edge| edge.counts_as_support() && !edge.failure_domain.is_empty())
            .map(|edge| edge.failure_domain.as_str())
            .collect();
        let contradiction_count = event
            .evidence
            .iter()
            .filter(|edge| edge.relation == EvidenceEdgeRelation::Contradicts)
            .count();
        if !retained.corroborated() {
            would_change.insert(
                0,
                format!(
                    "Why not corroborated: event {} has {} distinct supporting failure domain(s) ([{}]), state is '{}'; independent corroboration requires >= 2 distinct supporting sensors, capture roots, and failure domains without contradictions or open tamper.",
                    event_id.as_str(),
                    supporting_domains.len(),
                    supporting_domains
                        .iter()
                        .copied()
                        .collect::<Vec<_>>()
                        .join(","),
                    event.state.as_str(),
                ),
            );
        }
        if retained.tamper.has_open_tamper() {
            would_change.insert(
                0,
                format!(
                    "Why not alert-eligible: {} open sensor-tamper record(s) veto corroboration and alert dispatch until evidenced integrity restoration is committed.",
                    retained.tamper.open_tamper_records.len(),
                ),
            );
        }
        if contradiction_count > 0 {
            would_change.insert(
                0,
                format!(
                    "Why not escalated: {} contradicting evidence edge(s) keep the presence hypothesis conflicted.",
                    contradiction_count,
                ),
            );
        }
        if !certified {
            would_change.push(
                "Why not certified absent: no complete continuous certifying CoverageWitness backs an absence ruling for this event revision."
                    .to_owned(),
            );
        }
        if event.probability.lower == 0.0 && event.probability.upper == 1.0 {
            would_change.push(
                "Why not narrowed to a calibrated probability: the committed revision carries the maximally conservative [0, 1] unit interval with no bound score calibration."
                    .to_owned(),
            );
        }
        assumptions.push(
            "Non-occurrence diagnostics (`why_not`) reflect only committed metadata at this anchor; unretained observations or external actions outside the ledger are not asserted absent."
                .to_owned(),
        );
    }

    // Select direct dependencies of this event only. The section roots include
    // non-supporting edges, model receipts and open tamper. A certification cell
    // additionally cites each frame's analysis, which the summary need not carry.
    let mut subgraph = section.proof_roots;
    for cell in &section.cells {
        subgraph.extend(cell.evidence().iter().map(|reference| reference.digest));
        subgraph.extend_from_slice(cell.contradictions());
    }
    for world in &worlds {
        subgraph.extend_from_slice(&world.evidence);
    }
    let handles = vec![
        hydration.handle.clone(),
        format!("fss://event/{}/coverage", event_id.as_str()),
    ];
    let receipt =
        ExplainReceipt::compile(question, retained.revision_digest, subgraph, handles, 16)?;
    Ok(Some(EventExplanation {
        event: retained.clone(),
        receipt,
        cells: section.cells,
        worlds,
        residual_ids,
        affordances,
        next_actions,
        would_change,
        assumptions,
        warnings,
        hydration,
    }))
}

/// Deletions listed in an orientation before a summary line takes over.
const MAX_LISTED_DELETIONS: usize = 3;

/// Orientation warnings naming every committed deletion: deleted evidence is `deleted`, never
/// silently missing.
pub(super) fn deletion_warnings(snapshot: &DeploymentSnapshot) -> Vec<String> {
    let entries = snapshot.deletions.entries();
    let mut warnings: Vec<String> = entries
        .iter()
        .take(MAX_LISTED_DELETIONS)
        .map(|entry| {
            if !entry.is_complete() {
                return format!(
                    "{} is withdrawn under deletion plan {}. Its evidence handles resolve to \
                     `deleted`, not missing. Local cleanup pending for a plan covering {} object(s) \
                     and {} byte(s). Resume the same approved commit to verify removal.",
                    deleted_subject(&entry.plan, "Import"),
                    entry.plan_digest,
                    entry.plan.deletable.len(),
                    entry.plan.deletable_bytes(),
                );
            }
            format!(
                "{} was deleted under deletion plan {} ({} object(s), {} byte(s) unlinked \
                 from local custody, not cryptographically erased; completion durable): its evidence \
                 handles resolve to `deleted`, not missing; {} event(s) keep their revision \
                 history over deleted evidence.",
                deleted_subject(&entry.plan, "Import"),
                entry.plan_digest,
                entry.plan.deletable.len(),
                entry.plan.deletable_bytes(),
                entry.plan.events.len()
            )
        })
        .collect();
    if entries.len() > MAX_LISTED_DELETIONS {
        let pending = entries[MAX_LISTED_DELETIONS..]
            .iter()
            .filter(|entry| !entry.is_complete())
            .count();
        warnings.push(format!(
            "{} further committed deletion(s) are not listed; their evidence handles also \
             resolve to `deleted`.",
            entries.len() - MAX_LISTED_DELETIONS
        ));
        if pending > 0 {
            warnings.push(format!(
                "Local cleanup pending for {pending} unlisted deletion plan(s). Resume the same approved commits."
            ));
        }
    }
    let retained = snapshot.deletions.observer_residuals().count();
    if retained > 0 {
        warnings.push(format!(
            "Deletion plans cite {}. Journal metadata may remain. Off-host copies and erasure are unverified.",
            plural(retained, "retained observer outcome", "retained observer outcomes")
        ));
    }
    let off_host = entries
        .iter()
        .flat_map(|entry| &entry.plan.unknown_copies)
        .filter(|finding| {
            matches!(
                finding.kind.as_str(),
                "external_observer_egress" | "owner_lan_observer"
            )
        })
        .count();
    if off_host > 0 {
        warnings.push(format!(
            "Deletion plans cite {}. Remote erasure remains unverified.",
            plural(
                off_host,
                "off-host observer receipt",
                "off-host observer receipts"
            )
        ));
    }
    warnings
}

/// What a committed deletion removed: `<Import> sha256:...` for an import scope, or the sensor
/// or event scope with its member imports.
fn deleted_subject(plan: &crate::deletion::DeletionPlan, import_word: &str) -> String {
    match &plan.scope {
        crate::deletion::DeletionScope::Import(import) => format!("{import_word} {import}"),
        crate::deletion::DeletionScope::ReviewExpiry(selection) => {
            let roots: Vec<String> = selection
                .roots()
                .iter()
                .map(|root| root.to_text())
                .collect();
            format!(
                "{} scope {} (review root(s) {}; source imports retained)",
                if import_word == "Import" {
                    "The"
                } else {
                    "the"
                },
                plan.scope.text(),
                roots.join(", ")
            )
        }
        scope => {
            let members: Vec<String> = plan.imports.iter().map(|d| d.to_text()).collect();
            format!(
                "{} scope {} (import(s) {})",
                if import_word == "Import" {
                    "The"
                } else {
                    "the"
                },
                scope.text(),
                members.join(", ")
            )
        }
    }
}

/// Explanation warnings for an event whose cited evidence a committed deletion removed.
fn deleted_evidence_warnings(
    snapshot: &DeploymentSnapshot,
    retained: &RetainedEvent,
) -> Vec<String> {
    let event = &retained.event;
    let object = format!("object:event:{}", event.event_id.as_str());
    let mut cited: BTreeMap<ContentDigest, ContentDigest> = BTreeMap::new();
    for digest in event
        .evidence
        .iter()
        .flat_map(|edge| [Some(edge.digest), edge.capsule_digest])
        .flatten()
        .chain(event.model_receipts.iter().copied())
    {
        if let Some(entry) = snapshot.deletions.object(digest) {
            cited.insert(digest, entry.plan_digest);
        }
    }
    let mut warnings: Vec<String> = cited
        .iter()
        .map(|(digest, plan)| {
            format!(
                "Evidence {digest} of {} is deleted (deletion plan {plan}); its availability is \
                 `deleted`, not missing, and the revision history is retained unchanged.",
                event.event_id.as_str()
            )
        })
        .collect();
    for entry in snapshot.deletions.entries() {
        if entry
            .plan
            .events
            .iter()
            .any(|reference| reference.object_id == object)
        {
            warnings.push(format!(
                "{} cites evidence of {}, which deletion plan {} withdrew; the event keeps \
                 every committed revision and no new revision was minted.",
                event.event_id.as_str(),
                deleted_subject(&entry.plan, "import"),
                entry.plan_digest
            ));
        }
    }
    warnings
}
