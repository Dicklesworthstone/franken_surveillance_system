#![forbid(unsafe_code)]
//! Anchor-pinned [`SituationCapsule`] compilation for [`super`].

use std::collections::{BTreeMap, BTreeSet};

use fss_core::semantic_observer::{
    ObserverOutcomeInvalidator, ObserverOutcomeKind, ObserverOutcomeRecord,
};
use fss_core::{
    AgentView, BudgetVector, CanonicalEncode, Completeness, CompressionLossClass,
    CompressionTransform, CompressionTransformKind, ContentDigest, ContractError, EffectState,
    EventId, EventState, ExpansionHandle, IndeterminateEffectReason, KnowledgeCell,
    KnowledgeCellParams, KnowledgeState, KnowledgeStateBasis, MissionId, ObligationId, OperationId,
    PossibleWorld, PrivacyGeneration, ProvenanceClass, REDACTED_STATEMENT_MARKER, RedactionMarker,
    RedactionReason, SessionId, SituationCapsule, SituationFrame, UnknownReason, WorldEnvelope,
};

use super::cognitive_facet::{
    CognitiveFacet, CognitiveFacetComposer, FacetCoverageHealth, FacetSemanticOwner,
};
use super::coverage::{CoverageAssessment, ZoneCoverageState};
use super::coverage_cells::{assess_coverage, site_coverage_cell};
use super::events::{
    aggregate_worlds, event_hydration, planned_events, source_omissions, state_counts,
};
use super::explain::deletion_warnings;
use super::frontier::{
    AffordanceAssembly, append_terminal_obligations, attention_frontier, build_capsule_affordances,
    epistemic_debt,
};
use super::pulse_rollup::{
    PulseRollupContext, PulseRollupSink, append_coverage_zones, append_historical_health,
    append_sensor_liveness,
};
use super::types::{
    AttentionItem, CAPABILITY_SITUATION_READ, CLAIM_COVERAGE, CLAIM_EFFECT_JOURNAL, CLAIM_EVENTS,
    CLAIM_IMPORTS, CLAIM_LEDGER_HEAD, DIRECT_EVENT_EXPANSION_LIMIT, DeploymentSnapshot,
    EpistemicDebtItem, EventHydration, OrientError, OrientRequest, OrientSessionBinding,
    ProjectionPurpose, UNBOUND_SESSION_DEGRADATION, WORLD_PROTECTED_SUMMARY,
    WORLD_UNOBSERVED_ACTIVITY, cell, digest_of, obligation_state_str, plural, read_cost,
    severity_rank, short_identity,
};
use super::{
    dro_guard, historical_health, learning, liveness, mission, supervision, trauma_guard, voi_plan,
    world_absence,
};
use crate::deployment_session::trauma_guard::AntiPatternWarning;
use crate::doctor::DoctorVerdict;
use crate::situation_guard::{
    INDETERMINATE_REASON_UNRECORDED_CLAIM_PREFIX, local_state_effect_cell,
};
use crate::situation_sections::{SourceOmission, SourceOmissions};

/// The capsule, its proof roots, and the answer metadata compiled before projection.
pub(super) struct CompiledSituation {
    pub(super) capsule: SituationCapsule,
    pub(super) proof_roots: BTreeSet<ContentDigest>,
    pub(super) degradation: Vec<String>,
    pub(super) warnings: Vec<String>,
    pub(super) source: SourceOmissions,
    pub(super) hydration: Vec<EventHydration>,
    pub(super) headline_event: Option<EventId>,
    pub(super) candidate_world_count: usize,
    pub(super) aggregated_world_count: usize,
    pub(super) epistemic_state: KnowledgeState,
    pub(super) contradictions: Vec<String>,
    pub(super) attention: Vec<AttentionItem>,
    pub(super) epistemic_debt: Vec<EpistemicDebtItem>,
    /// Local-state effect cells of every durable operation, bound before projection.
    pub(super) effect_cells: Vec<(OperationId, EffectState, KnowledgeCell)>,
    /// Reusable anchor token of the snapshot's committed position.
    pub(super) anchor_token: String,
    /// Per-zone coverage.
    pub(super) coverage: Option<CoverageAssessment>,
    /// Canonical `FSS-244` certified-absence objects derived from `coverage`.
    pub(super) certified_absences: Vec<crate::certified_absence::CertifiedAbsenceObject>,
    /// Canonical `FSS-243` `WorldEnvelopeBuilder` selection witness digest.
    pub(super) world_selection_witness_digest: Option<ContentDigest>,
    /// Number of compatible [`CognitiveFacet`] projections composed into this capsule.
    pub(super) composed_facet_count: usize,
    /// Order-invariant canonical digest of the composed [`CognitiveFacet`] narrow waist.
    pub(super) facet_manifest_digest: ContentDigest,
    /// Certified `RC-101` submodular VOI + Lagrangian primal-dual probe plan for this anchor.
    pub(super) voi_plan: voi_plan::OrientationVoiPlan,
    /// Certified `RC-102` Wasserstein-$W_1$ DRO + $\text{CVaR}_\alpha$ `WorldEnvelope` guard.
    pub(super) dro_guard: dro_guard::OrientationDroGuard,
}

pub(super) fn compile_capsule(
    snapshot: &DeploymentSnapshot,
    request: &OrientRequest,
    session: Option<&OrientSessionBinding>,
    advisory_warnings: Option<&[AntiPatternWarning]>,
    workspace_invalidations: &[String],
    purpose: ProjectionPurpose,
    voi_mode: voi_plan::VoiPlannerMode,
) -> Result<CompiledSituation, OrientError> {
    let cases = session.map_or(&[][..], |binding| binding.cases.as_slice());
    let plans = session.map_or(&[][..], |binding| binding.plans.as_slice());
    let claims = session.map_or(&[][..], |binding| binding.claims.as_slice());
    let findings = session.map_or(&[][..], |binding| binding.findings.as_slice());
    let heartbeat = request.view == AgentView::Pulse;
    let anchor = snapshot.anchor.clone();
    let site = snapshot.site_lineage.as_str();
    let site_digest = ContentDigest::sha256(site.as_bytes());
    let mission_context = mission::project(snapshot, request, session)?;
    let objective_id = mission_context
        .objective_id
        .clone()
        .unwrap_or_else(|| format!("objective:orient:{site_digest}"));
    let (mission_id, session_id) = match session {
        Some(binding) => (binding.mission_id.clone(), binding.session_id.clone()),
        None => (
            MissionId::parse(format!("mission:orient:{site_digest}"))?,
            SessionId::parse(format!(
                "session:orient:{}",
                digest_of("fss.reference_orient_session.v1", |encoder| {
                    encoder.text(site);
                    request.principal.encode_canonical(encoder);
                })
            ))?,
        ),
    };
    let basis = match purpose {
        ProjectionPurpose::AdmittedProbe => fss_core::contract_basis::probe_contract_basis(),
        ProjectionPurpose::Orientation
        | ProjectionPurpose::AdmittedSession { .. }
        | ProjectionPurpose::AdmittedWorkspace { .. } => fss_core::reference_contract_basis(),
    };
    let basis_digest = basis.basis_digest();
    let deployment_handle = format!("fss://deployment/{}", short_identity(site_digest));

    let make_facet = |identity: &str,
                      owner: FacetSemanticOwner,
                      facet_cells: Vec<KnowledgeCell>,
                      coverage_and_health: FacetCoverageHealth,
                      facet_unknowns: Vec<String>,
                      facet_at_risk: Vec<String>,
                      facet_warnings: Vec<String>,
                      facet_degradation: Vec<String>,
                      facet_proof_roots: BTreeSet<ContentDigest>,
                      facet_obligations: Vec<ObligationId>,
                      facet_indeterminate: Vec<OperationId>,
                      facet_affordances: Vec<fss_core::ActionAffordance>|
     -> CognitiveFacet {
        CognitiveFacet {
            facet_identity: identity.to_owned(),
            semantic_owner: owner,
            basis_anchor: anchor.clone(),
            derived_high_water: anchor.commit_sequence,
            contract_basis_digest: basis_digest,
            principal_id: request.principal.clone(),
            site_lineage: snapshot.site_lineage.clone(),
            capability_projection: BTreeSet::from([CAPABILITY_SITUATION_READ.to_owned()]),
            privacy_epoch: anchor.privacy_epoch,
            valid_until: snapshot.latest_evidence_time,
            grants_effect_authority: false,
            knowledge_cells: facet_cells,
            coverage_and_health,
            contradictions: Vec::new(),
            unknowns: facet_unknowns,
            at_risk: facet_at_risk,
            evidence_handles: BTreeSet::new(),
            expansion_handles: Vec::new(),
            open_obligations: facet_obligations,
            indeterminate_effects: facet_indeterminate,
            resource_cost: BudgetVector::ZERO,
            affordance_seeds: facet_affordances,
            invalidators: vec![
                "ledger_head_advance".to_owned(),
                "effect_journal_change".to_owned(),
                "epoch_change".to_owned(),
            ],
            degradation: facet_degradation,
            warnings: facet_warnings,
            source_omissions: Vec::new(),
            proof_roots: facet_proof_roots,
            continuation: None,
        }
    };
    let mut facets: Vec<CognitiveFacet> = Vec::with_capacity(8);

    let mut degradation = vec![UNBOUND_SESSION_DEGRADATION.to_owned()];
    let mut warnings = Vec::new();
    let mut unknown = Vec::new();
    let mut at_risk = Vec::new();
    let mut why = Vec::new();
    let mut proof_roots = BTreeSet::from([anchor.state_root, snapshot.effect_journal_digest]);
    proof_roots.extend(mission_context.proof_roots.iter().copied());
    unknown.extend(mission_context.unknown.iter().cloned());
    // Workspace drift is protected uncertainty, not an optional presentation warning.
    unknown.extend(workspace_invalidations.iter().cloned());
    let ledger_evidence = if snapshot.batch_count == 0 {
        anchor.state_root
    } else {
        proof_roots.insert(snapshot.ledger_root);
        snapshot.ledger_root
    };
    let has_canonical_obligations = snapshot
        .family_counts
        .contains_key(fss_projection_store::FAMILY_OBLIGATION);
    // Facts derived from published events cite the record root of the last event-bearing batch,
    // and the unobserved-activity residual cites the last batch that retained source evidence or
    // coverage: each root chains every earlier record it rests on and stays put when an unrelated
    // batch commits, so a harmless successor commit re-derives identical facts (only the
    // registered anchor-position cell restates the head; `anchor_position_restatement`).
    let event_evidence = snapshot.event_ledger_root.unwrap_or(ledger_evidence);
    proof_roots.insert(event_evidence);
    let residual_evidence = snapshot.evidence_ledger_root.unwrap_or(anchor.state_root);
    proof_roots.insert(residual_evidence);

    let planned = planned_events(snapshot, request.view)?;
    let headline = planned.first();
    let coverage = assess_coverage(snapshot)?;
    let standing_missing = snapshot.standing_coverage == super::StandingCoverage::Unavailable;
    let complete_effects = snapshot.effect_journal_present && !standing_missing;

    // Deployment-state cells: exactly what the committed bytes establish.
    let families = if snapshot.family_counts.is_empty() {
        "none".to_owned()
    } else {
        snapshot
            .family_counts
            .iter()
            .map(|(family, count)| format!("{family}={count}"))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let known_cell = |claim: &str, statement: String, evidence: Vec<ContentDigest>| {
        cell(KnowledgeCellParams {
            claim_id: claim.to_owned(),
            statement,
            knowledge_state: KnowledgeState::Known,
            provenance: ProvenanceClass::Derived,
            hypothesis: None,
            evidence,
            contradictions: Vec::new(),
            valid_until: None,
            state_basis: None,
        })
    };
    let mut cells = vec![
        known_cell(
            CLAIM_LEDGER_HEAD,
            format!(
                "The authority ledger holds {} at commit {} (ledger epoch {}); committed deltas: {families}.",
                plural(snapshot.batch_count, "committed batch", "committed batches"),
                anchor.commit_sequence,
                anchor.ledger_epoch
            ),
            vec![ledger_evidence],
        )?,
        known_cell(
            CLAIM_IMPORTS,
            format!(
                "{} retained at this anchor.{}",
                plural(
                    snapshot.completed_imports.len(),
                    "completed file import is",
                    "completed file imports are"
                ),
                if snapshot.deletions_committed == 0 {
                    String::new()
                } else {
                    format!(
                        " {} committed; deleted imports and their evidence resolve to `deleted`.",
                        plural(snapshot.deletions_committed, "deletion is", "deletions are")
                    )
                }
            ),
            if snapshot.completed_imports.is_empty()
                || heartbeat
                || snapshot.completed_imports.len() > 8
                || planned.len() > DIRECT_EVENT_EXPANSION_LIMIT
            {
                // The retained-import count is replay-derived metadata. The complete ledger
                // prefix binds all imports and later deletions; listing every import payload
                // would exceed bounded pulse/brief context budgets on real multi-window sites.
                // This does not advertise import identity or source-byte hydration.
                vec![ledger_evidence]
            } else {
                snapshot.completed_imports.clone()
            },
        )?,
        cell(KnowledgeCellParams {
            claim_id: CLAIM_EFFECT_JOURNAL.to_owned(),
            statement: if standing_missing && snapshot.effect_journal_present {
                if heartbeat {
                    format!(
                        "{} known open, standing alerts unknown. Reconcile before resend.",
                        snapshot.open_obligations().len()
                    )
                } else {
                    format!(
                        "Known open obligations {}. Standing alert history unavailable. Reconcile before any resend.",
                        snapshot.open_obligations().len()
                    )
                }
            } else if matches!(
                snapshot.standing_coverage,
                super::StandingCoverage::Verified(_)
            ) {
                format!(
                    "Primary and standing effects with authority obligations. {} operations, {} obligations, {} open.",
                    snapshot.operations.len(),
                    snapshot.obligations.len(),
                    snapshot.open_obligations().len()
                )
            } else if has_canonical_obligations && snapshot.effect_journal_present {
                format!(
                    "Committed authority and effect history record {} and {} ({} open).",
                    plural(snapshot.operations.len(), "operation", "operations"),
                    plural(snapshot.obligations.len(), "obligation", "obligations"),
                    snapshot.open_obligations().len()
                )
            } else if has_canonical_obligations {
                format!(
                    "Authority history retains {} ({} open). Effect journal unavailable; additional effects and obligations remain unknown.",
                    plural(snapshot.obligations.len(), "obligation", "obligations"),
                    snapshot.open_obligations().len()
                )
            } else if snapshot.effect_journal_present {
                format!(
                    "The durable effect journal holds {} and {} ({} open).",
                    plural(snapshot.operations.len(), "operation", "operations"),
                    plural(snapshot.obligations.len(), "obligation", "obligations"),
                    snapshot.open_obligations().len()
                )
            } else if heartbeat {
                if standing_missing {
                    "Effect journal & standing alerts unavailable; prior effects unknown."
                        .to_owned()
                } else {
                    "Effect journal unavailable; prior effects/obligations unknown.".to_owned()
                }
            } else {
                "Durable effect history is unavailable at this anchor; a missing journal does not establish that no effects or obligations existed."
                    .to_owned()
            },
            knowledge_state: if complete_effects {
                KnowledgeState::Known
            } else {
                KnowledgeState::Unknown
            },
            provenance: ProvenanceClass::Derived,
            hypothesis: None,
            evidence: if has_canonical_obligations && snapshot.effect_journal_present {
                vec![ledger_evidence, snapshot.effect_journal_digest]
            } else if has_canonical_obligations {
                vec![ledger_evidence]
            } else if snapshot.effect_journal_present {
                vec![snapshot.effect_journal_digest]
            } else {
                Vec::new()
            },
            contradictions: Vec::new(),
            valid_until: None,
            state_basis: None,
        })?,
        site_coverage_cell(coverage.as_ref(), ledger_evidence, heartbeat)?,
    ];
    let authority_facet_cells = cells[..3].to_vec();
    let coverage_facet_cell = cells[3].clone();
    let coverage_facet_health = match &coverage {
        None => FacetCoverageHealth {
            status: "uncertified".to_owned(),
            declared_domains: BTreeSet::from([snapshot.site_lineage.clone()]),
            witness_digests: BTreeSet::new(),
            degraded_or_unverified: true,
        },
        Some(assessment) => {
            let complete = assessment.complete();
            let any_covered = assessment
                .zones
                .iter()
                .any(|z| z.state == ZoneCoverageState::Covered);
            FacetCoverageHealth {
                status: if complete {
                    "complete_for_declared_domain"
                } else if any_covered {
                    "bounded_partial"
                } else {
                    "not_observable"
                }
                .to_owned(),
                declared_domains: assessment.declared_domains().into_iter().collect(),
                witness_digests: assessment.witness_digests().into_iter().collect(),
                degraded_or_unverified: !complete,
            }
        }
    };
    facets.push(make_facet(
        "facet:authority-ledger",
        FacetSemanticOwner::AuthorityLedger,
        authority_facet_cells,
        FacetCoverageHealth::not_applicable(!complete_effects),
        Vec::new(),
        Vec::new(),
        Vec::new(),
        Vec::new(),
        BTreeSet::from([
            anchor.state_root,
            ledger_evidence,
            snapshot.effect_journal_digest,
        ]),
        snapshot
            .open_obligations()
            .iter()
            .map(|o| o.obligation_id.clone())
            .collect(),
        snapshot
            .indeterminate_operations()
            .iter()
            .map(|op| op.intent.operation_id.clone())
            .collect(),
        Vec::new(),
    ));
    facets.push(make_facet(
        "facet:coverage",
        FacetSemanticOwner::Coverage,
        vec![coverage_facet_cell],
        coverage_facet_health,
        Vec::new(),
        Vec::new(),
        Vec::new(),
        Vec::new(),
        BTreeSet::from([ledger_evidence]),
        Vec::new(),
        Vec::new(),
        Vec::new(),
    ));
    facets.push(make_facet(
        "facet:mission",
        FacetSemanticOwner::MissionContract,
        mission_context.cells.clone(),
        FacetCoverageHealth::not_applicable(mission_context.state.is_none()),
        mission_context.unknown.clone(),
        Vec::new(),
        Vec::new(),
        Vec::new(),
        mission_context.proof_roots.clone(),
        Vec::new(),
        Vec::new(),
        Vec::new(),
    ));
    cells.extend(mission_context.cells);
    let mut pulse_source_omissions: Vec<SourceOmission> = Vec::new();
    let mut pulse_source_handles: Vec<ExpansionHandle> = Vec::new();
    let brief_expansion_cost = BudgetVector::builder()
        .tokens(u64::from(AgentView::Brief.maximum_tokens()))
        .bytes(snapshot.bytes_read)
        .storage_operations(snapshot.files_read)
        .build()
        .map_err(|_| ContractError::BudgetExhausted)?;
    let rollup_ctx = PulseRollupContext {
        heartbeat,
        anchor: &anchor,
        ledger_evidence,
        deployment_handle: &deployment_handle,
        brief_expansion_cost,
    };
    let historical_health = historical_health::project(&snapshot.historical_health)?;
    facets.push(make_facet(
        "facet:historical-health",
        FacetSemanticOwner::HistoricalHealth,
        historical_health.cells.clone(),
        FacetCoverageHealth::not_applicable(!historical_health.degradation.is_empty()),
        historical_health.unknown.clone(),
        historical_health.at_risk.clone(),
        Vec::new(),
        historical_health.degradation.clone(),
        historical_health.proof_roots.clone(),
        Vec::new(),
        Vec::new(),
        Vec::new(),
    ));
    proof_roots.extend(historical_health.proof_roots);
    degradation.extend(historical_health.degradation);
    let sensor_liveness = liveness::project(&snapshot.sensor_liveness)?;
    facets.push(make_facet(
        "facet:sensor-liveness",
        FacetSemanticOwner::SensorLiveness,
        sensor_liveness.cells.clone(),
        FacetCoverageHealth::not_applicable(!sensor_liveness.unknown.is_empty()),
        sensor_liveness.unknown.clone(),
        sensor_liveness.at_risk.clone(),
        Vec::new(),
        Vec::new(),
        sensor_liveness.proof_roots.clone(),
        Vec::new(),
        Vec::new(),
        Vec::new(),
    ));
    proof_roots.extend(sensor_liveness.proof_roots);
    {
        let mut sink = PulseRollupSink {
            cells: &mut cells,
            unknown: &mut unknown,
            at_risk: &mut at_risk,
            omissions: &mut pulse_source_omissions,
            handles: &mut pulse_source_handles,
        };
        if let Some(assessment) = &coverage {
            proof_roots.extend(
                assessment
                    .zones
                    .iter()
                    .flat_map(|zone| zone.calibration_invalidations.iter().copied()),
            );
            append_coverage_zones(assessment, &rollup_ctx, &mut sink)?;
        }
        append_historical_health(
            snapshot.historical_health.len(),
            historical_health.cells,
            historical_health.unknown,
            historical_health.at_risk,
            &rollup_ctx,
            &mut sink,
        )?;
        append_sensor_liveness(
            snapshot.sensor_liveness.len(),
            sensor_liveness.cells,
            sensor_liveness.unknown,
            sensor_liveness.at_risk,
            &rollup_ctx,
            &mut sink,
        )?;
    }
    let supervision = supervision::project(snapshot, request, session)?;
    facets.push(make_facet(
        "facet:supervision",
        FacetSemanticOwner::Supervision,
        supervision.cells.clone(),
        FacetCoverageHealth::not_applicable(!supervision.unknown.is_empty()),
        supervision.unknown.clone(),
        supervision.at_risk.clone(),
        supervision.warnings.clone(),
        Vec::new(),
        supervision.proof_roots.clone(),
        Vec::new(),
        Vec::new(),
        supervision.affordances.clone(),
    ));
    cells.extend(supervision.cells);
    proof_roots.extend(supervision.proof_roots);
    unknown.extend(supervision.unknown);
    at_risk.extend(supervision.at_risk);
    warnings.extend(supervision.warnings);
    let learning = learning::project(session)?;
    facets.push(make_facet(
        "facet:captured-learning",
        FacetSemanticOwner::CapturedLearning,
        learning.cells.clone(),
        FacetCoverageHealth::not_applicable(!learning.unknown.is_empty()),
        learning.unknown.clone(),
        learning.at_risk.clone(),
        Vec::new(),
        Vec::new(),
        learning.proof_roots.clone(),
        Vec::new(),
        Vec::new(),
        Vec::new(),
    ));
    cells.extend(learning.cells);
    proof_roots.extend(learning.proof_roots);
    unknown.extend(learning.unknown);
    at_risk.extend(learning.at_risk);
    let memory = trauma_guard::project(advisory_warnings)?;
    facets.push(make_facet(
        "facet:operational-memory",
        FacetSemanticOwner::OperationalMemory,
        memory.cells.clone(),
        FacetCoverageHealth::not_applicable(advisory_warnings.is_none()),
        memory.unknown.clone(),
        memory.at_risk.clone(),
        memory.warnings.clone(),
        Vec::new(),
        memory.proof_roots.clone(),
        Vec::new(),
        Vec::new(),
        Vec::new(),
    ));
    let composed_facets = CognitiveFacetComposer::compose(&facets).map_err(ContractError::from)?;
    cells.extend(memory.cells);
    proof_roots.extend(memory.proof_roots);
    let heartbeat_memory_note = if heartbeat && advisory_warnings.is_none() {
        // Preserve the unavailable-advisory boundary inside mandatory `frame.now[0]` in `Pulse`
        // mode so heartbeat projections stay under the 300-token cap without paying a separate
        // 126-byte hashed `context:unknown` envelope; `Brief` and `EpistemicMap` keep the
        // standalone `unknown` item unchanged.
        (!memory.unknown.is_empty()).then_some(if snapshot.observer_outcomes.is_some() {
            "Advisory memory unavailable. Past harm unknown."
        } else {
            "Advisory memory unavailable (no absence of harmful history)."
        })
    } else {
        unknown.extend(memory.unknown);
        None
    };
    at_risk.extend(memory.at_risk);
    warnings.extend(memory.warnings);
    let restricted_events = if let Some(observer) = snapshot.observer_outcomes.as_deref() {
        append_observer_outcomes(
            snapshot,
            observer,
            request,
            &rollup_ctx,
            &mut cells,
            &mut proof_roots,
            &mut unknown,
            &mut warnings,
            &mut pulse_source_omissions,
            &mut pulse_source_handles,
        )?
    } else {
        BTreeSet::new()
    };
    let mut nominal = BTreeSet::from([CLAIM_LEDGER_HEAD.to_owned(), CLAIM_IMPORTS.to_owned()]);
    if complete_effects {
        nominal.insert(CLAIM_EFFECT_JOURNAL.to_owned());
    }
    if standing_missing {
        if !heartbeat {
            unknown
                .push("Standing alert history unavailable. Reconcile before resending.".to_owned());
        }
        // Compact views preserve warnings even when the epistemic map is elided.
        warnings.push("Standing alerts unknown. Reconcile before resending.".to_owned());
    }
    if !snapshot.effect_journal_present {
        if !heartbeat {
            unknown.push(if has_canonical_obligations {
                "Additional effects and obligations beyond the retained authority records cannot be determined without their durable effect journal.".to_owned()
            } else {
                "Prior effects and outstanding obligations cannot be determined without their durable journal.".to_owned()
            });
            at_risk.push("Durable effect history is unavailable; restore or reconcile that history before preparing or resending effects.".to_owned());
        }
        degradation.push("The effect journal is unavailable at this anchor; empty operation lists are not evidence of no prior effects.".to_owned());
    }

    let corroborated = planned
        .iter()
        .filter(|event| event.retained.corroborated())
        .count();
    let tampered = planned
        .iter()
        .filter(|event| event.retained.tamper.has_open_tamper())
        .count();
    if let Some(top) = headline {
        nominal.insert(CLAIM_EVENTS.to_owned());
        cells.push(known_cell(
            CLAIM_EVENTS,
            format!(
                "{}: {}; {corroborated} corroborated; {tampered} with open sensor tamper; highest \
                 consequence: {}.",
                plural(planned.len(), "published event", "published events"),
                state_counts(&planned),
                top.id()
            ),
            vec![event_evidence],
        )?);
    }

    // Worlds: one aggregate per world kind across every published event, keeping the maximum
    // severity and protection of its members; the per-event worlds hydrate through the handles.
    let (world_classes, memberships) = aggregate_worlds(&planned);
    let aggregated_world_count: usize = world_classes
        .values()
        .map(|class| class.members.len())
        .sum();
    let mut alternatives = Vec::new();
    let mut residuals = vec![PossibleWorld {
        world_id: WORLD_UNOBSERVED_ACTIVITY.to_owned(),
        description: if heartbeat {
            "Unobserved activity."
        } else {
            "Activity outside retained evidence remains possible."
        }
        .to_owned(),
        claim_ids: BTreeSet::from([CLAIM_COVERAGE.to_owned()]),
        evidence: vec![residual_evidence],
        consequence_severity: 4,
        protected: true,
    }];
    for (class_id, class) in &world_classes {
        let world = PossibleWorld {
            world_id: class_id.clone(),
            description: format!(
                "{} of {}: {}",
                class.members.len(),
                plural(planned.len(), "event", "events"),
                class.description
            ),
            claim_ids: BTreeSet::from([CLAIM_EVENTS.to_owned()]),
            evidence: vec![event_evidence],
            consequence_severity: class.severity,
            protected: class.protected,
        };
        if class.residual {
            residuals.push(world);
        } else {
            alternatives.push(world);
        }
    }

    if heartbeat && !planned.is_empty() {
        // The heartbeat folds every protected world into one summary world; the per-kind worlds
        // are inline in brief. Source omissions retain direct event handles or the exact-anchor
        // metadata inventory with separate, basis-checked explanations.
        let severity = alternatives
            .iter()
            .chain(&residuals)
            .filter(|world| world.protected)
            .map(|world| world.consequence_severity)
            .max()
            .unwrap_or(0);
        let folded = alternatives
            .iter()
            .chain(&residuals)
            .filter(|world| world.protected)
            .count();
        residuals = vec![PossibleWorld {
            world_id: WORLD_PROTECTED_SUMMARY.to_owned(),
            description: if snapshot.observer_outcomes.is_some() {
                format!(
                    "{folded} protected kinds, max sev {severity}. Unseen + {aggregated_world_count} event worlds."
                )
            } else {
                format!(
                    "{folded} protected world kinds (max sev {severity}): unobserved + \
                     {aggregated_world_count} event worlds."
                )
            },
            claim_ids: BTreeSet::from([CLAIM_COVERAGE.to_owned(), CLAIM_EVENTS.to_owned()]),
            evidence: vec![ledger_evidence],
            consequence_severity: severity,
            protected: true,
        }];
        alternatives.clear();
    }

    // Aggregated epistemic boundaries: one statement per physical knowledge state.
    let mut by_state: BTreeMap<&str, usize> = BTreeMap::new();
    for event in &planned {
        if event.section.physical_state != KnowledgeState::Known {
            *by_state
                .entry(event.section.physical_state.as_str())
                .or_default() += 1;
        }
    }
    for (state, count) in by_state.iter().filter(|_| !heartbeat) {
        unknown.push(format!(
            "Whether {} real activity is {state}.",
            plural(
                *count,
                "published event reflects",
                "published events reflect"
            )
        ));
    }
    let rejected = planned
        .iter()
        .filter(|event| event.retained.event.state == EventState::Rejected)
        .count();
    if rejected > 0 {
        unknown.push(format!(
            "{} not a certified negative read.",
            plural(rejected, "rejection is", "rejections are")
        ));
    }
    warnings.extend(deletion_warnings(snapshot));
    let uncorroborated = planned.len() - corroborated;
    if uncorroborated > 0 {
        warnings.push(format!(
            "{} single-sensor and not corroborated; none grants alert or effect authority.",
            plural(uncorroborated, "published event is", "published events are")
        ));
    }

    let mut coverage_handles = BTreeSet::from([format!("{deployment_handle}/coverage")]);
    if !heartbeat && let Some(assessment) = &coverage {
        coverage_handles.extend(
            assessment
                .witness_digests()
                .into_iter()
                .map(|digest| format!("fss://coverage/{digest}")),
        );
    }
    let mut inline_ids = Vec::new();
    let mut contradictions = Vec::new();
    let mut epistemic_state = KnowledgeState::Known;
    for event in &planned {
        if severity_rank(event.section.physical_state) > severity_rank(epistemic_state) {
            epistemic_state = event.section.physical_state;
        }
        contradictions.extend(
            event
                .section
                .cells
                .iter()
                .filter(|cell| {
                    !cell.contradictions().is_empty()
                        || cell.knowledge_state() == KnowledgeState::Conflicted
                })
                .map(|cell| cell.claim_id().to_owned()),
        );
        // Legacy projections retain every event root individually. Larger complete catalogues
        // cite the event-bearing ledger record root (which chains all preceding revisions) and
        // expose every individual root through an exact-anchor query. Inline and headline
        // events retain direct proof roots; no conflict or tamper detail is grouped away.
        if planned.len() <= DIRECT_EVENT_EXPANSION_LIMIT
            || event.inline
            || headline.is_some_and(|top| top.id() == event.id())
        {
            proof_roots.insert(event.retained.event_root);
            proof_roots.insert(event.retained.revision_digest);
        }
        if !event.inline {
            continue;
        }
        inline_ids.push(event.id().to_owned());
        nominal.insert(event.section.lifecycle_claim.clone());
        cells.extend(event.section.cells.iter().cloned());
        // The generic event projection must not put withdrawn source and receipt
        // handles back into the capsule. Keep event identity and tamper proofs.
        let revision = &event.retained.event;
        if restricted_events.contains(&revision.event_id) {
            proof_roots.extend([event.retained.event_root, event.retained.revision_digest]);
            proof_roots.extend(event.retained.tamper.open_tamper_roots.iter().copied());
        } else {
            proof_roots.extend(event.section.proof_roots.iter().copied());
        }
        if event.section.contradicted || event.retained.tamper.has_open_tamper() {
            unknown.extend(event.section.unknown.iter().cloned());
            at_risk.extend(event.section.at_risk.iter().cloned());
        }
        coverage_handles.insert(format!("fss://event/{}/coverage", event.id()));
    }
    contradictions.sort();
    contradictions.dedup();

    // Every durable operation, in journal order, as the exact local-state effect cell the guarded
    // reference situation compiles from a receipt (fss-deir9): a prepared operation has not crossed
    // the boundary (`unknown`), a dispatched non-terminal one may already have produced its effect
    // (`indeterminate`), and only a terminal local state is `known`. `orient_deployment` binds each
    // cell to its receipt and seals the situation, so no cell can be dropped or relabeled.
    let mut effect_cells = Vec::with_capacity(snapshot.operations.len());
    for operation in &snapshot.operations {
        let digest = operation.receipt_digest();
        let effect = local_state_effect_cell(operation)?;
        proof_roots.insert(digest);
        cells.push(effect.clone());
        effect_cells.push((
            operation.intent.operation_id.clone(),
            operation.state,
            effect,
        ));
        // A legacy (v1) operation that entered `indeterminate` without a reason keeps the typed
        // `unknown` marker the guarded path projects, never silently dropped (fss-deir9).
        if operation.indeterminate_reason == Some(IndeterminateEffectReason::Unrecorded) {
            let operation_id = operation.intent.operation_id.as_str();
            cells.push(cell(KnowledgeCellParams {
                claim_id: format!("{INDETERMINATE_REASON_UNRECORDED_CLAIM_PREFIX}{operation_id}"),
                statement: format!(
                    "The legacy effect journal recorded no reason when operation {operation_id} \
                     entered indeterminate."
                ),
                knowledge_state: KnowledgeState::Unknown,
                provenance: ProvenanceClass::Derived,
                hypothesis: None,
                evidence: vec![digest],
                contradictions: Vec::new(),
                valid_until: None,
                state_basis: None,
            })?);
        }
    }

    let open_obligations = snapshot.open_obligations();
    let indeterminate = snapshot.indeterminate_operations();
    for obligation in &open_obligations {
        at_risk.push(format!(
            "Obligation {} for operation {} is {}.",
            obligation.obligation_id,
            obligation.operation_id,
            obligation_state_str(obligation.state)
        ));
    }
    for operation in &indeterminate {
        at_risk.push(format!(
            "Operation {} may have occurred; reconcile before any resend.",
            operation.intent.operation_id
        ));
    }
    if snapshot.doctor_verdict == DoctorVerdict::AttentionRequired {
        if snapshot.doctor_inspected {
            // Preserve the canonical ordinary-orientation output and its existing fingerprints.
            at_risk.push("fss doctor: attention_required.".to_owned());
            degradation.push(
                "The deployment doctor reports attention_required; only the committed prefix was read."
                    .to_owned(),
            );
        } else if snapshot.unrooted_spool {
            at_risk.push(
                "Custody unverified. Spool entries exist without a published root.".to_owned(),
            );
            degradation.push(
                "The metadata-only deployment doctor reports attention_required. Spool entries lack a published root. The full spool doctor was not run."
                    .to_owned(),
            );
        } else {
            // Record the inspection scope in both the frame and the envelope. Reserve
            // mandatory risk entries for diagnosed hazards.
            why.push(
                "Only committed metadata was inspected. Spool health is unverified.".to_owned(),
            );
            degradation.push(
                "The full spool doctor was not run; the attention verdict is conservative. Only committed metadata was verified."
                    .to_owned(),
            );
        }
    }
    if snapshot.ledger_tail_uncommitted || snapshot.effect_tail_uncommitted {
        at_risk.push("A journal ends with bytes beyond its committed prefix.".to_owned());
    }

    // Affordances: listed with class, capability, and cost; never executed by orient.
    let all_worlds: BTreeSet<String> = alternatives
        .iter()
        .chain(&residuals)
        .map(|world| world.world_id.clone())
        .collect();
    let deployment_read = read_cost(snapshot.bytes_read, snapshot.files_read)?;
    let anchor_token = crate::agent_follow::snapshot_anchor_token(snapshot);
    let hydration = event_hydration(snapshot, &planned)?;
    let (mut affordances, heartbeat_degradation) = build_capsule_affordances(AffordanceAssembly {
        heartbeat,
        deployment_handle: &deployment_handle,
        deployment_read,
        all_worlds,
        planned: &planned,
        memberships: &memberships,
        cases,
        plans,
        claims,
        findings,
        indeterminate: &indeterminate,
        supervision_affordances: supervision.affordances,
    })?;
    let available_tokens = session
        .and_then(|binding| binding.available_tokens)
        .unwrap_or_else(|| match purpose {
            ProjectionPurpose::AdmittedSession { available_tokens }
            | ProjectionPurpose::AdmittedWorkspace { available_tokens } => available_tokens,
            ProjectionPurpose::Orientation | ProjectionPurpose::AdmittedProbe => request
                .budget_tokens
                .unwrap_or_else(|| u64::from(request.view.maximum_tokens())),
        });
    let session_spent_tokens = session
        .and_then(|binding| binding.spent_tokens)
        .unwrap_or(0);
    let granted_capabilities = session
        .and_then(|binding| binding.capabilities.clone())
        .unwrap_or_else(|| voi_plan::default_granted_capabilities(session.is_some()));
    if voi_mode == voi_plan::VoiPlannerMode::DisabledUncertified {
        degradation.push(
            "VOI probe planner disabled (uncertified baseline); probe affordances are unranked and lack primal/dual bounds."
                .to_owned(),
        );
    }
    if let Some(line) = heartbeat_degradation {
        degradation.push(line);
    }

    let mut obligation_ids: Vec<ObligationId> = open_obligations
        .iter()
        .map(|obligation| obligation.obligation_id.clone())
        .collect();
    obligation_ids.sort();
    obligation_ids.dedup();

    let open_summary = if standing_missing {
        format!(
            "{} known open, standing alerts unknown",
            obligation_ids.len()
        )
    } else {
        format!(
            "{} open",
            plural(obligation_ids.len(), "obligation", "obligations")
        )
    };
    let headline_summary = match headline {
        // In this case the mandatory effect-journal boundary carries the exact
        // known count, the standing-history gap and the reconciliation warning.
        Some(top)
            if heartbeat
                && snapshot.observer_outcomes.is_some()
                && standing_missing
                && snapshot.effect_journal_present =>
        {
            format!(
                "{}, {corroborated} corr. Top {}.",
                state_counts(&planned),
                top.id()
            )
        }
        // The per-state counts already account for every event. Keep room
        // for the independent doctor warning and the redaction boundary.
        Some(top) if heartbeat && snapshot.observer_outcomes.is_some() => format!(
            "{}, {corroborated} corr, {open_summary}. Top {}.",
            state_counts(&planned),
            top.id()
        ),
        Some(top) if heartbeat => format!(
            "{} ({}), {corroborated} corr, {open_summary}; top: {}.",
            plural(planned.len(), "event", "events"),
            state_counts(&planned),
            top.id()
        ),
        Some(top) => format!(
            "{} ({}), {corroborated} corroborated, {open_summary}; top: {}.",
            plural(planned.len(), "event", "events"),
            state_counts(&planned),
            top.id()
        ),
        None => format!(
            "0 events, {}, {open_summary}.",
            plural(snapshot.completed_imports.len(), "import", "imports"),
        ),
    };
    // The first frame item is mandatory in every ContextPack. Keep the full requested
    // mission and objective here; a smaller budget must refuse instead of forgetting the goal.
    let mut summary_line = match mission_context.protected_summary {
        Some(mission) => format!("{mission}\n{headline_summary}"),
        None => headline_summary,
    };
    if let Some(note) = heartbeat_memory_note {
        summary_line.push(' ');
        summary_line.push_str(note);
    }
    let now = vec![summary_line];
    why.push(format!(
        "Compiled read-only from the committed ledger prefix (root {}) and effect journal.",
        snapshot.ledger_root
    ));

    let certified_absences = world_absence::derive_certified_absences(
        &anchor,
        &basis,
        &request.principal,
        coverage.as_ref(),
        snapshot.latest_evidence_time.0,
    )?;
    let envelope_identity = digest_of("fss.reference_orient_worlds.v2", |encoder| {
        encoder.text(&objective_id);
        anchor.encode_canonical(encoder);
        encoder.u64(alternatives.len() as u64);
        for world in alternatives.iter().chain(&residuals) {
            world.encode_canonical(encoder);
        }
        if !certified_absences.is_empty() {
            encoder.u64(certified_absences.len() as u64);
            for abs in &certified_absences {
                encoder.digest(abs.absence_digest);
            }
        }
    });
    let world_envelope = WorldEnvelope {
        envelope_id: format!("worlds:{}", short_identity(envelope_identity)),
        objective_id: objective_id.clone(),
        anchor: anchor.clone(),
        certified_core_claim_ids: nominal.clone(),
        nominal_claim_ids: nominal,
        alternatives,
        adversarial_residuals: residuals,
        common_invariants: BTreeSet::from([
            "invariant:evidence-provenance-retained".to_owned(),
            "invariant:no-alert-authority-from-model-output-alone".to_owned(),
            "invariant:orient-is-read-only".to_owned(),
        ]),
        coverage_boundary_handles: coverage_handles,
    };
    let dro_guard = dro_guard::apply_world_envelope_dro_guard(
        &world_envelope,
        coverage.as_ref(),
        &planned,
        &mut affordances,
    )?;
    // A guard can block a conditional branch or turn a nominal action
    // into a probe. Price and rank exactly the classes the reader will see.
    let raw_next = affordances
        .iter()
        .filter(|candidate| {
            !matches!(
                candidate.class,
                fss_core::AffordanceClass::Blocked | fss_core::AffordanceClass::Unavailable
            )
        })
        .map(|candidate| candidate.affordance_id.clone())
        .collect();
    let voi_plan = voi_plan::plan_orientation_probes(voi_plan::VoiPlanInput {
        anchor: &anchor,
        affordances: &affordances,
        hydration: &hydration,
        cases,
        findings,
        available_tokens,
        session_spent_tokens,
        granted_capabilities,
        mode: voi_mode,
    });
    let next = voi_plan.select_next_affordances(&affordances, raw_next, heartbeat);
    let built_world_envelope = world_absence::verify_world_envelope_contract(
        &world_envelope,
        &cells,
        &certified_absences,
        &affordances,
    )?;
    let world_selection_witness_digest =
        Some(built_world_envelope.selection_witness.witness_digest);
    let mut evidence_handles: BTreeSet<String> = proof_roots
        .iter()
        .map(|digest| format!("fss://proof/{digest}"))
        .collect();
    // A deleted receipt remains addressable as an unavailable reference; only its verified
    // deletion plan is proof material for the literal custody claim.
    evidence_handles.extend(historical_health.reference_handles);
    let identity = digest_of("fss.reference_orient_capsule.v2", |encoder| {
        encoder.digest(basis.basis_digest());
        encoder.text(request.view.id());
        encoder.text(&objective_id);
        request.principal.encode_canonical(encoder);
        anchor.encode_canonical(encoder);
        encoder.digest(envelope_identity);
        for cell in &cells {
            encoder.digest(cell.cell_digest());
        }
        for affordance in &affordances {
            affordance.encode_canonical(encoder);
        }
        for obligation in &obligation_ids {
            obligation.encode_canonical(encoder);
        }
    });
    let frame = SituationFrame {
        frame_id: format!("frame:{}", short_identity(identity)),
        objective_id,
        anchor: anchor.clone(),
        world_envelope,
        knowledge_cells: cells,
        now,
        changed: Vec::new(),
        why,
        unknown,
        at_risk,
        next,
        evidence_handles,
    };
    let capsule = SituationCapsule {
        capsule_id: format!("situation:{identity}"),
        revision: anchor.commit_sequence,
        contract_basis: basis,
        mission_id,
        session_id,
        principal_id: request.principal.clone(),
        anchor,
        previous_anchor: None,
        frame,
        obligations: obligation_ids,
        affordances,
        completeness: if coverage.as_ref().is_some_and(CoverageAssessment::complete) {
            Completeness::Complete
        } else {
            Completeness::Partial
        },
        created_at: snapshot.latest_evidence_time,
        mission_state: mission_context.state,
    };
    capsule.validate()?;
    CognitiveFacetComposer::verify_epistemic_non_strengthening(
        &composed_facets.knowledge_cells,
        &capsule.frame.knowledge_cells,
    )
    .map_err(ContractError::from)?;
    for cell in &capsule.frame.knowledge_cells {
        if severity_rank(cell.knowledge_state()) > severity_rank(epistemic_state) {
            epistemic_state = cell.knowledge_state();
        }
    }

    let folded_worlds = if heartbeat && !planned.is_empty() {
        // Name the protected classes in canonical order. A count and maximum loss alone
        // cannot reveal that a minority class disappeared or was replaced by another.
        let protected = std::iter::once(WORLD_UNOBSERVED_ACTIVITY)
            .chain(
                world_classes
                    .iter()
                    .filter(|(_, class)| class.protected)
                    .map(|(id, _)| id.as_str()),
            )
            .collect::<Vec<_>>()
            .join(", ");
        let cost = BudgetVector::builder()
            .tokens(u64::from(AgentView::Brief.maximum_tokens()))
            .bytes(snapshot.bytes_read)
            .storage_operations(snapshot.files_read)
            .build()
            .map_err(|_| ContractError::BudgetExhausted)?;
        Some(ExpansionHandle {
            handle: format!("{deployment_handle}/worlds"),
            purpose: format!(
                "Per-kind protected worlds ({protected}) via `fss orient --view brief` at this anchor."
            ),
            estimated_cost: cost,
        })
    } else {
        None
    };
    let mut source = source_omissions(
        snapshot,
        request,
        &planned,
        &hydration,
        aggregated_world_count,
        world_classes.len(),
        folded_worlds,
    )?;
    source.omissions.extend(historical_health.source.omissions);
    source.handles.extend(historical_health.source.handles);
    source.omissions.extend(pulse_source_omissions);
    source.handles.extend(pulse_source_handles);
    let candidate_world_count = aggregated_world_count + 1;
    let mut attention =
        attention_frontier(snapshot, &planned, &deployment_handle, coverage.as_ref());
    attention.extend(historical_health.attention);
    attention.extend(sensor_liveness.attention);
    append_terminal_obligations(snapshot, &mut attention, &mut degradation);
    let epistemic_debt = epistemic_debt(snapshot, &planned, coverage.as_ref());
    Ok(CompiledSituation {
        capsule,
        proof_roots,
        degradation,
        warnings,
        source,
        hydration,
        headline_event: headline.map(|top| top.retained.event.event_id.clone()),
        candidate_world_count,
        aggregated_world_count,
        epistemic_state,
        contradictions,
        attention,
        epistemic_debt,
        effect_cells,
        anchor_token,
        coverage,
        certified_absences,
        world_selection_witness_digest,
        composed_facet_count: composed_facets.facet_digests.len(),
        facet_manifest_digest: composed_facets.manifest_digest,
        voi_plan,
        dro_guard,
    })
}

const MAX_INLINE_OBSERVER_OUTCOME_CELLS: usize = 4;

fn select_inline_observer_indices(records: &[ObserverOutcomeRecord], limit: usize) -> Vec<usize> {
    if records.len() <= limit {
        return (0..records.len()).collect();
    }
    let mut picked: BTreeSet<usize> = BTreeSet::new();
    // 1. Always preserve the most recent BeatDerived / AdjudicationDerived record so active or
    //    redacted beat projection is visible inline in Brief view.
    if let Some(idx) = records
        .iter()
        .rposition(|r| r.kind.carries_redactable_detail())
    {
        picked.insert(idx);
    }
    // 2. Preserve the most recent terminal/gap transition (CrashRecoveryGap, BudgetExhausted,
    //    CameraReset, PrioritySaturationGap, InvalidationMarker).
    if let Some(idx) = records.iter().rposition(|r| {
        matches!(
            r.kind,
            ObserverOutcomeKind::CrashRecoveryGap
                | ObserverOutcomeKind::BudgetExhausted
                | ObserverOutcomeKind::CameraReset
                | ObserverOutcomeKind::PrioritySaturationGap
                | ObserverOutcomeKind::InvalidationMarker
        )
    }) {
        picked.insert(idx);
    }
    // 3. Fill remaining inline slots with the newest records in reverse order.
    for idx in (0..records.len()).rev() {
        if picked.len() >= limit {
            break;
        }
        picked.insert(idx);
    }
    picked.into_iter().collect()
}

/// Apply the same disclosure rules to inline detail and an exact event expansion.
fn observer_redaction(
    snapshot: &DeploymentSnapshot,
    observer: &super::types::RetainedObserverOutcomes,
    principal_authorized: bool,
    rec: &ObserverOutcomeRecord,
) -> Option<RedactionReason> {
    if !rec.kind.carries_redactable_detail() {
        return None;
    }
    if observer.withheld_detail.contains(&rec.record_seq)
        || rec
            .source_frame_digest
            .is_some_and(|d| snapshot.deletions.object(d).is_some())
    {
        return Some(RedactionReason::PrivacyProjection);
    }
    (!principal_authorized).then_some(RedactionReason::CapabilityProjection)
}

pub(super) fn event_detail_restricted(
    snapshot: &DeploymentSnapshot,
    principal: &str,
    event_id: &EventId,
) -> bool {
    let Some(observer) = snapshot.observer_outcomes.as_deref() else {
        return false;
    };
    let authorized = observer
        .authorized_principals
        .iter()
        .any(|p| p == principal);
    observer.records.iter().any(|record| {
        record.linked_event_id.as_ref() == Some(event_id)
            && (!record.kind.carries_redactable_detail()
                || observer_redaction(snapshot, observer, authorized, record).is_some())
    })
}

#[allow(clippy::too_many_arguments)]
fn append_observer_outcomes(
    snapshot: &DeploymentSnapshot,
    observer: &super::types::RetainedObserverOutcomes,
    request: &OrientRequest,
    ctx: &PulseRollupContext<'_>,
    cells: &mut Vec<KnowledgeCell>,
    proof_roots: &mut BTreeSet<ContentDigest>,
    unknown: &mut Vec<String>,
    warnings: &mut Vec<String>,
    omissions: &mut Vec<SourceOmission>,
    handles: &mut Vec<ExpansionHandle>,
) -> Result<BTreeSet<EventId>, OrientError> {
    let anchor = ctx.anchor;
    let ledger_evidence = ctx.ledger_evidence;
    let heartbeat = ctx.heartbeat;
    let principal_authorized = observer
        .authorized_principals
        .iter()
        .any(|p| p == request.principal.as_str());
    let privacy_gen = PrivacyGeneration::for_epoch(anchor.privacy_epoch);

    let mut beats = 0_usize;
    let mut adjudications = 0_usize;
    let mut resets = 0_usize;
    let mut budget_exhausted = 0_usize;
    let mut gaps = 0_usize;
    let mut rejected = 0_usize;
    let mut redacted_count = 0_usize;
    let mut privacy_redacted = false;
    let mut capability_redacted = false;
    let mut any_terminal = false;
    let mut any_advisory_refused = false;
    let mut latest_invalidator: Option<&'static str> = None;
    let mut latest_anchor_commit = 0_u64;
    let mut present_kinds: BTreeSet<&'static str> = BTreeSet::new();

    for rec in &observer.records {
        latest_anchor_commit = latest_anchor_commit.max(rec.anchor_commit_sequence);
        present_kinds.insert(rec.kind.as_str());
        if rec.terminal_disposition {
            any_terminal = true;
        }
        if rec.observer_recommended_action.is_some() {
            any_advisory_refused = true;
        }
        if let Some(inv) = rec.invalidator {
            latest_invalidator = Some(inv.as_str());
        }
        match rec.kind {
            ObserverOutcomeKind::BeatDerived => beats += 1,
            ObserverOutcomeKind::AdjudicationDerived => adjudications += 1,
            ObserverOutcomeKind::CameraReset => {
                resets += 1;
                gaps += 1;
            }
            ObserverOutcomeKind::BudgetExhausted => {
                budget_exhausted += 1;
                gaps += 1;
            }
            ObserverOutcomeKind::PrioritySaturationGap
            | ObserverOutcomeKind::CrashRecoveryGap
            | ObserverOutcomeKind::InvalidationMarker => {
                gaps += 1;
            }
            ObserverOutcomeKind::StaleOrLateOutputRejected => rejected += 1,
            ObserverOutcomeKind::SessionOpened | ObserverOutcomeKind::ProviderSwitched => {}
        }
    }
    let pending_crash_gap = observer.pending_crash_stage.is_some();
    if pending_crash_gap {
        gaps += 1;
        any_terminal = true;
        present_kinds.insert(ObserverOutcomeKind::CrashRecoveryGap.as_str());
        latest_invalidator =
            Some(ObserverOutcomeInvalidator::CrashBetweenReceiptAndPublication.as_str());
    }

    let classify_redaction = |rec: &ObserverOutcomeRecord| {
        observer_redaction(snapshot, observer, principal_authorized, rec)
    };

    let mut restricted_events = BTreeSet::new();
    for rec in &observer.records {
        let redaction = classify_redaction(rec);
        if (redaction.is_some() || !rec.kind.carries_redactable_detail())
            && let Some(id) = &rec.linked_event_id
        {
            restricted_events.insert(id.clone());
        }
        if let Some(reason) = redaction {
            redacted_count += 1;
            match reason {
                RedactionReason::PrivacyProjection => privacy_redacted = true,
                RedactionReason::CapabilityProjection => capability_redacted = true,
            }
        }
    }

    let summary_state = if heartbeat && redacted_count > 0 {
        // In Pulse mode when redacted observer records exist, `claim:observer:redacted` carries
        // the mandatory critical epistemic boundary; this summary cell records factual local
        // ledger counts (matching `CLAIM_EVENTS` and `claim:historical-sensor-health:summary`)
        // so Pulse stays within its 300-token ceiling even alongside gaps and open obligations.
        KnowledgeState::Known
    } else if pending_crash_gap || budget_exhausted > 0 || gaps > 0 {
        KnowledgeState::Unknown
    } else if beats > 0 || adjudications > 0 {
        KnowledgeState::Estimated
    } else {
        KnowledgeState::Unknown
    };
    let summary_statement = if heartbeat {
        format!(
            "Obs(zero_effect): b={beats} a={adjudications} g={gaps} red={redacted_count} \
             crash={pending_crash_gap} terminal={any_terminal} inv={}.",
            latest_invalidator.unwrap_or("none")
        )
    } else {
        let kinds_csv: Vec<&str> = present_kinds.into_iter().collect();
        let adv_clause = if any_advisory_refused {
            " advisory_action_refused=zero_effect_authority"
        } else {
            ""
        };
        format!(
            "Observer zero_effect_authority=true auth={principal_authorized} b={beats} \
             a={adjudications} r={resets} bud={budget_exhausted} gap={gaps} rej={rejected} \
             red={redacted_count} crash={pending_crash_gap} terminal={any_terminal} \
             anchor={latest_anchor_commit} inv={} kinds={}{adv_clause}.",
            latest_invalidator.unwrap_or("none"),
            kinds_csv.join(",")
        )
    };
    let summary_evidence = if heartbeat && summary_state == KnowledgeState::Unknown {
        Vec::new()
    } else {
        vec![ledger_evidence]
    };
    cells.push(cell(KnowledgeCellParams {
        claim_id: "claim:observer:summary".to_owned(),
        statement: summary_statement,
        knowledge_state: summary_state,
        provenance: ProvenanceClass::Derived,
        hypothesis: None,
        evidence: summary_evidence,
        contradictions: Vec::new(),
        valid_until: None,
        state_basis: None,
    })?);

    if heartbeat {
        // Pulse view stays strictly compact: emit at most one redacted boundary cell when any
        // observer detail was withheld so token ceilings hold while preserving redaction state.
        if redacted_count > 0 {
            let reason = if privacy_redacted {
                RedactionReason::PrivacyProjection
            } else {
                RedactionReason::CapabilityProjection
            };
            cells.push(cell(KnowledgeCellParams {
                claim_id: "claim:observer:redacted".to_owned(),
                statement: REDACTED_STATEMENT_MARKER.to_owned(),
                knowledge_state: KnowledgeState::Redacted,
                provenance: ProvenanceClass::Derived,
                hypothesis: None,
                evidence: Vec::new(),
                contradictions: Vec::new(),
                valid_until: None,
                state_basis: Some(KnowledgeStateBasis::Redaction(RedactionMarker {
                    reason,
                    privacy_generation: privacy_gen,
                })),
            })?);
        }
        if !observer.records.is_empty() {
            omissions.push(SourceOmission {
                class: "observer_outcome_detail".to_owned(),
                omitted_count: observer.records.len() as u64,
                transform: CompressionTransform {
                    kind: CompressionTransformKind::Aggregate,
                    scope: "observer outcomes".to_owned(),
                    loss_class: CompressionLossClass::DecisionPreserving,
                    details: Some(format!(
                        "{} observer records rolled into claim:observer:summary.",
                        observer.records.len()
                    )),
                },
            });
            handles.push(ExpansionHandle {
                handle: format!("{}/observer", ctx.deployment_handle),
                purpose: "Observer outcome records via brief view.".to_owned(),
                estimated_cost: ctx.brief_expansion_cost,
            });
        }
        return Ok(restricted_events);
    }

    // Brief / EpistemicMap / Case view: include up to 4 highest-signal records inline with
    // compact statements while folding older records honestly via `SourceOmission`.
    let inline_indices =
        select_inline_observer_indices(&observer.records, MAX_INLINE_OBSERVER_OUTCOME_CELLS);
    let folded_count = observer.records.len().saturating_sub(inline_indices.len());
    for idx in inline_indices {
        let rec = &observer.records[idx];
        let claim_id = format!(
            "claim:observer:{}:s{}",
            rec.sensor_id.as_str(),
            rec.record_seq
        );
        if let Some(reason) = classify_redaction(rec) {
            cells.push(cell(KnowledgeCellParams {
                claim_id,
                statement: REDACTED_STATEMENT_MARKER.to_owned(),
                knowledge_state: KnowledgeState::Redacted,
                provenance: ProvenanceClass::Derived,
                hypothesis: None,
                evidence: Vec::new(),
                contradictions: Vec::new(),
                valid_until: None,
                state_basis: Some(KnowledgeStateBasis::Redaction(RedactionMarker {
                    reason,
                    privacy_generation: privacy_gen.clone(),
                })),
            })?);
            continue;
        }
        let rec_digest = rec.record_digest();
        // A gap or deletion proves a lifecycle transition. It does not grant
        // access to a staged receipt or to the object named by a tombstone.
        let detail = rec.kind.carries_redactable_detail();
        let primary_ev = if detail {
            [rec.source_frame_digest, rec.receipt_digest]
                .into_iter()
                .flatten()
                .find(|d| d.bytes() != [0_u8; 32] && !d.is_laboratory())
                .unwrap_or(rec_digest)
        } else {
            rec_digest
        };
        let mut ev_list = vec![primary_ev];
        proof_roots.insert(primary_ev);
        if detail
            && let Some(wd) = rec
                .case_witness_digest
                .filter(|d| d.bytes() != [0_u8; 32] && !d.is_laboratory() && *d != primary_ev)
        {
            ev_list.push(wd);
            proof_roots.insert(wd);
        }
        let (cell_state, state_basis) = match rec.kind {
            ObserverOutcomeKind::StaleOrLateOutputRejected => (
                KnowledgeState::Unknown,
                Some(KnowledgeStateBasis::Unknown(
                    UnknownReason::StaleWithoutObservedBasis,
                )),
            ),
            ObserverOutcomeKind::CameraReset | ObserverOutcomeKind::InvalidationMarker => {
                (KnowledgeState::NotObservable, None)
            }
            ObserverOutcomeKind::BudgetExhausted
            | ObserverOutcomeKind::PrioritySaturationGap
            | ObserverOutcomeKind::CrashRecoveryGap
            | ObserverOutcomeKind::SessionOpened
            | ObserverOutcomeKind::ProviderSwitched => (KnowledgeState::Unknown, None),
            ObserverOutcomeKind::BeatDerived | ObserverOutcomeKind::AdjudicationDerived => {
                let st = if rec.knowledge_state == KnowledgeState::Known
                    || rec.knowledge_state == KnowledgeState::Stale
                    || rec.knowledge_state == KnowledgeState::Redacted
                    || rec.knowledge_state == KnowledgeState::Indeterminate
                {
                    KnowledgeState::Estimated
                } else {
                    rec.knowledge_state
                };
                (st, None)
            }
        };
        let advisory_note = if rec.observer_recommended_action.is_some() {
            " advisory_action_refused=zero_effect_authority"
        } else {
            ""
        };
        let case_note = match &rec.case_id {
            Some(cid) => format!(" case={cid}"),
            None => String::new(),
        };
        let statement = if detail {
            let summary_short: String = rec.summary_tag.chars().take(96).collect();
            format!(
                "{} s={} m={}/{} seq={} prov={} tr={} anchor={} terminal={} inv={} \
                 zero_effect_authority=true{case_note}{advisory_note} {summary_short}",
                rec.kind.as_str(),
                rec.sensor_id.as_str(),
                rec.memory_epoch,
                rec.mask_epoch,
                rec.beat_seq,
                rec.provenance.as_str(),
                rec.transcript_disposition.compact_label(),
                rec.anchor_commit_sequence,
                rec.terminal_disposition,
                rec.invalidator
                    .map_or("none", ObserverOutcomeInvalidator::as_str),
            )
        } else {
            // The claim already identifies the camera and record. Avoid
            // repeating the free-form tag (older deletion tags include a digest).
            format!(
                "{} m={}/{} anchor={} terminal={} inv={}",
                rec.kind.as_str(),
                rec.memory_epoch,
                rec.mask_epoch,
                rec.anchor_commit_sequence,
                rec.terminal_disposition,
                rec.invalidator
                    .map_or("none", ObserverOutcomeInvalidator::as_str),
            )
        };
        cells.push(cell(KnowledgeCellParams {
            claim_id,
            statement,
            knowledge_state: cell_state,
            provenance: rec.provenance,
            hypothesis: None,
            evidence: ev_list,
            contradictions: Vec::new(),
            valid_until: None,
            state_basis,
        })?);
    }

    if folded_count > 0 {
        omissions.push(SourceOmission {
            class: "observer_outcome_history".to_owned(),
            omitted_count: folded_count as u64,
            transform: CompressionTransform {
                kind: CompressionTransformKind::Aggregate,
                scope: "older observer outcomes".to_owned(),
                loss_class: CompressionLossClass::DecisionPreserving,
                details: Some(format!(
                    "{folded_count} older observer outcome(s) summarized in claim:observer:summary."
                )),
            },
        });
        handles.push(ExpansionHandle {
            handle: format!("{}/observer", ctx.deployment_handle),
            purpose: format!("{folded_count} folded observer outcomes."),
            estimated_cost: ctx.brief_expansion_cost,
        });
    }

    if let Some(stage) = &observer.pending_crash_stage {
        cells.push(cell(KnowledgeCellParams {
            claim_id: "claim:observer:crash-gap".to_owned(),
            statement: format!(
                "crash_recovery_gap s={} staged={} m={} pre_commit={} \
                 inv=crash_between_receipt_and_publication terminal=true \
                 zero_effect_authority=true",
                stage.sensor_id.as_str(),
                stage.kind.as_str(),
                stage.memory_epoch,
                stage.pre_commit_sequence,
            ),
            knowledge_state: KnowledgeState::Unknown,
            provenance: ProvenanceClass::Derived,
            hypothesis: None,
            evidence: vec![ledger_evidence],
            contradictions: Vec::new(),
            valid_until: None,
            state_basis: None,
        })?);
        unknown.push(format!(
            "Unreconciled crash between observer receipt and publication on {} (pre_commit={}).",
            stage.sensor_id.as_str(),
            stage.pre_commit_sequence
        ));
    }

    if gaps > 0 {
        unknown.push(format!(
            "Observer recorded {gaps} durable gap/invalidation transition(s) (inv={}); never treated as silence.",
            latest_invalidator.unwrap_or("none")
        ));
    }
    if privacy_redacted {
        warnings.push(format!(
            "Observer outcomes invalidated/redacted under privacy policy (count={redacted_count}, inv={}).",
            latest_invalidator.unwrap_or("privacy_revoked")
        ));
    }
    if capability_redacted {
        warnings.push(format!(
            "Observer detail redacted for principal {} (count={redacted_count}); anchors and gaps preserved.",
            request.principal.as_str()
        ));
    }
    Ok(restricted_events)
}
