#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unreachable))]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]
//! `FSS-212` (`fss-x4a.24.12`) Omission Counterfactual Proof Suite:
//! Proves load-bearing evidence preservation across ALL epistemic boundary states (`Conflicted`,
//! `NotObservable`, `Redacted`, `Stale`, `Indeterminate`, `Unknown`), protected high-loss
//! `WorldEnvelope` residuals, hard clamps / `Blocked` & `Conditional` affordances, open
//! obligations, tight-budget compression, `SourceOmissions` + priced `ExpansionHandle`s,
//! H0–H2 descriptor-bound hydration revalidation & handle non-rebinding, root-last
//! `HandoffCapsule` continuity, and `WorldEnvelope` decision-equivalence & revalidation drift.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use fss_core::hydration::{
    HandleAvailability, HydrationArtifact, HydrationLevel, HydrationPurpose, LaboratoryAccess,
    SemanticHandle, SemanticHandleSpec,
};
use fss_core::{
    ActionAffordance, AffordanceClass, AgentSessionParams, AgentView, BudgetVector, CapsuleId,
    CaptureInterval, Completeness, CompressionLossClass, CompressionStopReason,
    CompressionTransform, CompressionTransformKind, ContentDigest, ContextExpansionBindingSet,
    ContractError, CoverageContinuity, CoverageStopReason, CoverageWitness, EventId,
    ExpansionHandle, HandoffId, KnowledgeCell, KnowledgeCellParams, KnowledgeState,
    KnowledgeStateBasis, LedgerAnchor, MissionId, ObligationId, PossibleWorld, PrincipalId,
    PrivacyGeneration, ProbabilityInterval, ProvenanceClass, REDACTED_STATEMENT_MARKER,
    ReconciliationBasis, RedactionMarker, RedactionReason, ResourcePressure, SensorId, SessionId,
    SituationCapsule, SituationFrame, StaleBasis, TimestampNs, WorldEnvelope,
    reference_contract_basis,
};
use fss_ledger::{DurableReferenceLedger, IncompleteTailPolicy};
use fss_object::{InMemoryObjectStore, ObjectLimits};
use fss_reference::agent_orient::{
    CognitiveFacetComposer, FacetCompositionError, verify_omission_counterfactual,
};
use fss_reference::agent_session::context_hydration::ContextSlotRead;
use fss_reference::world_envelope_builder::{
    WorldCandidate, WorldEnvelopeBuilder, WorldEnvelopeBuilderError,
    revalidate_affordance_against_envelope,
};
use fss_reference::{
    BoundReferenceSituationPublication, DeliveryPlan, MockModelScript, MockModelSpec,
    MockSemanticLabel, ReferenceError, ReferenceExpansionBindingSpec, ReferenceHydrationCatalog,
    ReferenceModelObservation, ReferenceProjectionSpec, ReferenceSessionLimits,
    ReferenceSessionStore, ReferenceSituation, ReferenceSituationRequest, SessionRefresh,
    SourceOmission, SourceOmissions, VirtualCameraSpec, compile_reference_situation,
    evaluate_unknown_presence, execute_mock_model, project_reference_situation,
    project_reference_situation_with_source_omissions, publish_reference_event,
    run_reference_capture, seal_bound_reference_publication_handoff,
};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;
const BEAD_ID: &str = "fss-x4a.24.12";

fn d(label: &str) -> ContentDigest {
    ContentDigest::sha256(label.as_bytes())
}

fn anchor(seq: u64) -> LedgerAnchor {
    LedgerAnchor {
        site_lineage: "site:fss-212-counterfactual".to_owned(),
        ledger_epoch: 1,
        commit_sequence: seq,
        state_root: d(&format!("fss-212:state-root:{seq}")),
        adapter_registry_epoch: 1,
        schema_epoch: 1,
        policy_epoch: 1,
        privacy_epoch: 1,
    }
}

fn escape_json(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push(' '),
            c => out.push(c),
        }
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn emit_jsonl(
    test_name: &str,
    step_id: &str,
    seed: u64,
    latency_ms: u128,
    obligations_open: u64,
    input_digest: ContentDigest,
    output_digest: ContentDigest,
    detail: &str,
) -> TestResult {
    let Some(dir) = std::env::var_os("FSS_TEST_LOG_DIR") else {
        return Ok(());
    };
    let dir_path = PathBuf::from(dir);
    fs::create_dir_all(&dir_path)?;
    let run_id = std::env::var("FSS_TEST_RUN_ID").unwrap_or_else(|_| "local".to_owned());
    let path = dir_path.join(format!("fss_212_{run_id}.jsonl"));
    let ts_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |dur| dur.as_millis());
    let line = format!(
        "{{\"ts_ms\":{ts_ms},\"bead_id\":\"{BEAD_ID}\",\"test_name\":\"{}\",\"step_id\":\"{}\",\
         \"correlation_id\":\"{run_id}:{test_name}\",\"plane\":\"cognition\",\"seed\":{seed},\
         \"latency_ms\":{latency_ms},\"obligations_open\":{obligations_open},\
         \"input_digest\":\"{}\",\"output_digest\":\"{}\",\"outcome\":\"pass\",\
         \"error_code\":null,\"detail\":\"{}\"}}\n",
        escape_json(test_name),
        escape_json(step_id),
        input_digest.to_text(),
        output_digest.to_text(),
        escape_json(detail),
    );
    let mut f = OpenOptions::new().create(true).append(true).open(path)?;
    f.write_all(line.as_bytes())?;
    Ok(())
}

/// Builds a rich load-bearing `ReferenceSituation` exercising EVERY critical epistemic state,
/// protected high-loss residual, hard clamp, open obligation, and optional narrative detail.
fn build_exhaustive_situation() -> TestResult<ReferenceSituation> {
    let current_anchor = anchor(40);
    let older_anchor = anchor(35);
    let ev_known = d("fss-212:ev:known");
    let ev_motion = d("fss-212:ev:motion");
    let ev_contra = d("fss-212:ev:contra-reed");
    let ev_indet = d("fss-212:ev:indet-alert-attempt");

    let cell_known = KnowledgeCell::new(KnowledgeCellParams {
        claim_id: "claim:ledger:verified".to_owned(),
        statement: "Authority ledger verified through commit 40.".to_owned(),
        knowledge_state: KnowledgeState::Known,
        provenance: ProvenanceClass::Observed,
        hypothesis: None,
        evidence: vec![ev_known],
        contradictions: Vec::new(),
        valid_until: None,
        state_basis: None,
    })?
    .validated()?;

    let cell_conflicted = KnowledgeCell::new(KnowledgeCellParams {
        claim_id: "claim:gate:entry-conflict".to_owned(),
        statement: "RGB person motion at north gate contradicted by closed magnetic reed."
            .to_owned(),
        knowledge_state: KnowledgeState::Conflicted,
        provenance: ProvenanceClass::Derived,
        hypothesis: None,
        evidence: vec![ev_motion],
        contradictions: vec![ev_contra],
        valid_until: None,
        state_basis: None,
    })?
    .validated()?;

    let cell_not_observable = KnowledgeCell::new(KnowledgeCellParams {
        claim_id: "claim:alley:coverage-gap".to_owned(),
        statement: "Rear alley lacked continuous coverage witness; absence is uncertified."
            .to_owned(),
        knowledge_state: KnowledgeState::NotObservable,
        provenance: ProvenanceClass::Derived,
        hypothesis: None,
        evidence: vec![current_anchor.state_root],
        contradictions: Vec::new(),
        valid_until: None,
        state_basis: None,
    })?
    .validated()?;

    let cell_redacted = KnowledgeCell::new(KnowledgeCellParams {
        claim_id: "claim:interior:redacted".to_owned(),
        statement: REDACTED_STATEMENT_MARKER.to_owned(),
        knowledge_state: KnowledgeState::Redacted,
        provenance: ProvenanceClass::Observed,
        hypothesis: None,
        evidence: Vec::new(),
        contradictions: Vec::new(),
        valid_until: None,
        state_basis: Some(KnowledgeStateBasis::Redaction(RedactionMarker {
            reason: RedactionReason::PrivacyProjection,
            privacy_generation: PrivacyGeneration::parse("privacy-gen:1")?,
        })),
    })?
    .validated()?;

    let cell_stale = KnowledgeCell::new(KnowledgeCellParams {
        claim_id: "claim:calib:stale-pose".to_owned(),
        statement: "West camera homography last validated at commit 35.".to_owned(),
        knowledge_state: KnowledgeState::Stale,
        provenance: ProvenanceClass::Derived,
        hypothesis: None,
        evidence: Vec::new(),
        contradictions: Vec::new(),
        valid_until: None,
        state_basis: Some(KnowledgeStateBasis::Stale(StaleBasis::OlderAnchor {
            valid_at: Box::new(older_anchor),
            current: Box::new(current_anchor.clone()),
        })),
    })?
    .validated()?;

    let cell_indeterminate = KnowledgeCell::new(KnowledgeCellParams {
        claim_id: "claim:dispatch:lost-ack".to_owned(),
        statement: "Outbound SMS escalation timed out after send; delivery outcome indeterminate."
            .to_owned(),
        knowledge_state: KnowledgeState::Indeterminate,
        provenance: ProvenanceClass::Observed,
        hypothesis: None,
        evidence: Vec::new(),
        contradictions: Vec::new(),
        valid_until: None,
        state_basis: Some(KnowledgeStateBasis::Reconciliation(
            ReconciliationBasis::occurred_or_not(ev_indet),
        )),
    })?
    .validated()?;

    let cell_unknown = KnowledgeCell::new(KnowledgeCellParams {
        claim_id: "claim:vehicle:plate-unknown".to_owned(),
        statement: "License plate obscured by rain; identity unknown.".to_owned(),
        knowledge_state: KnowledgeState::Unknown,
        provenance: ProvenanceClass::Derived,
        hypothesis: None,
        evidence: Vec::new(),
        contradictions: Vec::new(),
        valid_until: None,
        state_basis: None,
    })?
    .validated()?;

    let res_intrusion = PossibleWorld {
        world_id: "world:res:intrusion-bypass".to_owned(),
        description: "Intruder bypassed magnetic reed sensor at north gate.".to_owned(),
        claim_ids: BTreeSet::from(["claim:gate:entry-conflict".to_owned()]),
        evidence: vec![ev_motion],
        consequence_severity: 5,
        protected: true,
    };
    let res_unobserved = PossibleWorld {
        world_id: "world:res:alley-unobserved".to_owned(),
        description: "Activity during rear alley coverage gap remains possible.".to_owned(),
        claim_ids: BTreeSet::from(["claim:alley:coverage-gap".to_owned()]),
        evidence: vec![current_anchor.state_root],
        consequence_severity: 4,
        protected: true,
    };
    let alt_benign = PossibleWorld {
        world_id: "world:alt:foliage-shadow".to_owned(),
        description: "Headlight glare and foliage shadow caused false RGB motion.".to_owned(),
        claim_ids: BTreeSet::from(["claim:gate:entry-conflict".to_owned()]),
        evidence: vec![ev_known],
        consequence_severity: 1,
        protected: false,
    };

    let envelope = WorldEnvelope {
        envelope_id: "worlds:fss-212:40".to_owned(),
        objective_id: "objective:fss-212:perimeter".to_owned(),
        anchor: current_anchor.clone(),
        nominal_claim_ids: BTreeSet::from(["claim:ledger:verified".to_owned()]),
        certified_core_claim_ids: BTreeSet::from(["claim:ledger:verified".to_owned()]),
        alternatives: vec![alt_benign],
        adversarial_residuals: vec![res_intrusion, res_unobserved],
        common_invariants: BTreeSet::from(["invariant:corroborate-before-alert".to_owned()]),
        coverage_boundary_handles: BTreeSet::from(["fss://coverage/rear-alley".to_owned()]),
    };

    let all_worlds = envelope.world_ids();
    let aff_probe = ActionAffordance {
        affordance_id: "aff:probe:thermal-check".to_owned(),
        operation: "investigate".to_owned(),
        target: "fss://sensor/north-thermal".to_owned(),
        rationale: "Read thermal channel to discriminate reed bypass vs glare.".to_owned(),
        class: AffordanceClass::Probe,
        supported_worlds: BTreeSet::from(["world:res:intrusion-bypass".to_owned()]),
        unsafe_worlds: BTreeSet::new(),
        required_capabilities: BTreeSet::from(["CAP-AGENT-INVESTIGATE-001".to_owned()]),
        cost: BudgetVector::ZERO,
        reversible: true,
        branch_predicate: None,
    };
    let aff_robust = ActionAffordance {
        affordance_id: "aff:reconcile:sms".to_owned(),
        operation: "obligation.reconcile".to_owned(),
        target: "fss://effect/sms-attempt-40".to_owned(),
        rationale: "Reconcile lost-ACK SMS attempt before retrying.".to_owned(),
        class: AffordanceClass::Robust,
        supported_worlds: all_worlds,
        unsafe_worlds: BTreeSet::new(),
        required_capabilities: BTreeSet::from(["CAP-AGENT-ORIENT-001".to_owned()]),
        cost: BudgetVector::ZERO,
        reversible: true,
        branch_predicate: None,
    };
    let aff_blocked = ActionAffordance {
        affordance_id: "aff:siren:trigger".to_owned(),
        operation: "effect.commit".to_owned(),
        target: "fss://siren/perimeter".to_owned(),
        rationale: "Blocked by safety clamp while contradiction & lost-ACK remain unresolved."
            .to_owned(),
        class: AffordanceClass::Blocked,
        supported_worlds: BTreeSet::from(["world:res:intrusion-bypass".to_owned()]),
        unsafe_worlds: BTreeSet::from(["world:alt:foliage-shadow".to_owned()]),
        required_capabilities: BTreeSet::from(["CAP-SIREN-COMMIT-001".to_owned()]),
        cost: BudgetVector::ZERO,
        reversible: false,
        branch_predicate: Some("thermal_corroboration == true".to_owned()),
    };

    let obligation = ObligationId::parse("obligation:reconcile:sms-40")?;
    let frame = SituationFrame {
        frame_id: "frame:fss-212:40".to_owned(),
        objective_id: "objective:fss-212:perimeter".to_owned(),
        anchor: current_anchor.clone(),
        world_envelope: envelope,
        knowledge_cells: vec![
            cell_known,
            cell_conflicted,
            cell_not_observable,
            cell_redacted,
            cell_stale,
            cell_indeterminate,
            cell_unknown,
        ],
        now: vec![
            "North gate conflict, rear alley uncertified, lost-ACK SMS indeterminate.".to_owned(),
            "Optional low-salience weather context eligible for tight-budget omission.".to_owned(),
        ],
        changed: vec![
            "Lost-ACK escalation timeout recorded at commit 40.".to_owned(),
            "Optional secondary sensor telemetry digest note.".to_owned(),
        ],
        why: vec![
            "RGB motion disagreed with closed reed contact and rear alley coverage dropped."
                .to_owned(),
            "Optional extended historical context available via priced hydration handle."
                .to_owned(),
        ],
        unknown: vec![
            "Whether reed bypass occurred is conflicted.".to_owned(),
            "Rear alley activity is not_observable.".to_owned(),
            "SMS delivery outcome is indeterminate.".to_owned(),
        ],
        at_risk: vec![
            "Obligation obligation:reconcile:sms-40 remains open after lost ACK.".to_owned(),
        ],
        next: vec![
            "aff:reconcile:sms".to_owned(),
            "aff:probe:thermal-check".to_owned(),
        ],
        evidence_handles: BTreeSet::from([
            format!("fss://proof/{ev_known}"),
            format!("fss://proof/{ev_motion}"),
            format!("fss://proof/{ev_contra}"),
            format!("fss://proof/{ev_indet}"),
        ]),
    };

    let capsule = SituationCapsule {
        capsule_id: "situation:fss-212:40".to_owned(),
        revision: 40,
        contract_basis: reference_contract_basis(),
        mission_id: MissionId::parse("mission:fss-212")?,
        session_id: SessionId::parse("session:fss-212-driver")?,
        principal_id: PrincipalId::parse("principal:fss-212-operator")?,
        anchor: current_anchor,
        previous_anchor: None,
        frame,
        obligations: vec![obligation],
        affordances: vec![aff_probe, aff_robust, aff_blocked],
        completeness: Completeness::Partial,
        created_at: TimestampNs(1_700_000_040_000_000_000),
        mission_state: None,
    };
    capsule.validate()?;
    let proof_roots = BTreeSet::from([
        ev_known,
        ev_motion,
        ev_contra,
        ev_indet,
        capsule.anchor.state_root,
    ]);
    Ok(ReferenceSituation::new(capsule, proof_roots))
}

#[test]
fn fss_212_exhaustive_critical_omission_mutants_and_epistemic_non_strengthening() -> TestResult {
    let start = Instant::now();
    let situation = build_exhaustive_situation()?;
    let generous = ReferenceProjectionSpec {
        view_id: AgentView::Brief.id().to_owned(),
        available_resources: BudgetVector::builder()
            .tokens(3_000)
            .bytes(128 * 1024)
            .build()?,
        reserved_resources: BudgetVector::ZERO,
        pressure: ResourcePressure::Nominal,
        degraded_dimensions: BTreeSet::new(),
        target_tokens: 2_400,
    };

    // 1. Generous projection: every single-item critical omission mutant MUST be rejected!
    let full_pub = project_reference_situation(situation.clone(), &generous)?;
    let full_cf = verify_omission_counterfactual(&full_pub)?;
    assert!(
        full_cf.critical_item_count >= 14,
        "expected >= 14 distinct load-bearing critical items across all 6 boundary states + worlds + clamps + obligations, got {}",
        full_cf.critical_item_count
    );
    assert_eq!(full_cf.mutants_rejected, full_cf.critical_item_count);
    assert_eq!(full_cf.mutants_tested, full_cf.critical_item_count);

    // 2. Tight budget equal to exact required_context_tokens(): omits optional detail with priced
    //    handles + continuation while preserving 100% of load-bearing items and ControlEnvelope!
    let required_tokens = full_pub.required_context_tokens()?;
    assert!(required_tokens < full_pub.context_pack.token_count);
    let tight_spec = ReferenceProjectionSpec {
        view_id: AgentView::Brief.id().to_owned(),
        available_resources: BudgetVector::builder()
            .tokens(required_tokens)
            .bytes(128 * 1024)
            .build()?,
        reserved_resources: BudgetVector::ZERO,
        pressure: ResourcePressure::Constrained,
        degraded_dimensions: BTreeSet::from(["tokens".to_owned()]),
        target_tokens: required_tokens,
    };
    let tight_pub = project_reference_situation(situation.clone(), &tight_spec)?;
    assert_eq!(tight_pub.control_envelope, full_pub.control_envelope);
    assert_eq!(
        tight_pub.compression_receipt.stop_reason,
        CompressionStopReason::TargetBudget
    );
    assert!(!tight_pub.compression_receipt.omitted_classes.is_empty());
    assert!(!tight_pub.compression_receipt.expansion_handles.is_empty());
    assert!(tight_pub.context_pack.continuation.is_some());
    let tight_cf = verify_omission_counterfactual(&tight_pub)?;
    assert_eq!(tight_cf.mutants_rejected, tight_cf.critical_item_count);

    // 3. Budget 1 token below required_tokens MUST fail closed (never drop a critical item!).
    let impossible = ReferenceProjectionSpec {
        view_id: AgentView::Brief.id().to_owned(),
        available_resources: BudgetVector::builder()
            .tokens(required_tokens - 1)
            .bytes(128 * 1024)
            .build()?,
        reserved_resources: BudgetVector::ZERO,
        pressure: ResourcePressure::Critical,
        degraded_dimensions: BTreeSet::from(["tokens".to_owned()]),
        target_tokens: required_tokens - 1,
    };
    assert!(matches!(
        project_reference_situation(situation.clone(), &impossible),
        Err(ReferenceError::Contract(ContractError::BudgetExhausted))
    ));

    // 4. SourceOmissions accounted with priced ExpansionHandles also pass counterfactual verification.
    let source = SourceOmissions {
        omissions: vec![SourceOmission {
            class: "background_telemetry_frames".to_owned(),
            omitted_count: 25,
            transform: CompressionTransform {
                kind: CompressionTransformKind::Aggregate,
                scope: "routine non-event telemetry frames".to_owned(),
                loss_class: CompressionLossClass::DecisionPreserving,
                details: Some("25 routine frames omitted behind priced handle".to_owned()),
            },
        }],
        handles: vec![ExpansionHandle {
            handle: "fss://site/fss-212/telemetry-frames".to_owned(),
            purpose: "Hydrate 25 omitted background telemetry frames.".to_owned(),
            estimated_cost: BudgetVector::builder().tokens(512).bytes(16_384).build()?,
        }],
    };
    let sourced_pub =
        project_reference_situation_with_source_omissions(situation.clone(), &generous, &source)?;
    let sourced_cf = verify_omission_counterfactual(&sourced_pub)?;
    assert_eq!(sourced_cf.mutants_rejected, sourced_cf.critical_item_count);
    assert_eq!(sourced_cf.omitted_optional_classes_priced, 1);

    // 5. Epistemic non-strengthening killer: laundering ANY boundary state into Known/Estimated fails!
    let owner_cells = &situation.capsule.frame.knowledge_cells;
    for target_claim in [
        "claim:gate:entry-conflict",
        "claim:alley:coverage-gap",
        "claim:interior:redacted",
        "claim:calib:stale-pose",
        "claim:dispatch:lost-ack",
        "claim:vehicle:plate-unknown",
    ] {
        let mut weakened = owner_cells.clone();
        for cell in &mut weakened {
            if cell.claim_id() == target_claim {
                *cell = KnowledgeCell::new(KnowledgeCellParams {
                    claim_id: target_claim.to_owned(),
                    statement: "Laundered false certainty".to_owned(),
                    knowledge_state: KnowledgeState::Known,
                    provenance: ProvenanceClass::Observed,
                    hypothesis: None,
                    evidence: vec![d("fss-212:laundered")],
                    contradictions: Vec::new(),
                    valid_until: None,
                    state_basis: None,
                })?
                .validated()?;
            }
        }
        assert!(
            matches!(
                CognitiveFacetComposer::verify_epistemic_non_strengthening(owner_cells, &weakened),
                Err(FacetCompositionError::EpistemicStrengtheningDetected { .. })
            ),
            "laundering {target_claim} into Known must be refused"
        );
    }

    emit_jsonl(
        "fss_212_exhaustive_critical_omission_mutants_and_epistemic_non_strengthening",
        "exhaust_all_critical_mutants_and_epistemic_guards",
        212_001,
        start.elapsed().as_millis(),
        full_pub.situation.capsule.obligations.len() as u64,
        full_pub.publication_digest,
        tight_cf.report_digest,
        &format!(
            "full_cf={}/{}, tight_cf={}/{}, sourced_cf={}/{}, 6_epistemic_laundering_mutants_killed",
            full_cf.mutants_rejected,
            full_cf.mutants_tested,
            tight_cf.mutants_rejected,
            tight_cf.mutants_tested,
            sourced_cf.mutants_rejected,
            sourced_cf.mutants_tested,
        ),
    )?;
    Ok(())
}

#[test]
fn fss_212_hydration_revalidation_handle_non_rebinding_and_handoff_continuity() -> TestResult {
    let start = Instant::now();
    let basis = reference_contract_basis();

    // Build a real sealed ReferenceSituation via DurableReferenceLedger + capture + model + event!
    let temp_dir = std::env::temp_dir().join(format!(
        "fss-212-sealed-{}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |dur| dur.as_nanos())
    ));
    fs::create_dir_all(&temp_dir)?;
    let mut authority = DurableReferenceLedger::open(
        temp_dir.join("authority.journal"),
        "site:fss-212-sealed",
        IncompleteTailPolicy::Reject,
    )?;
    let mut objects = InMemoryObjectStore::new(ObjectLimits::new(2048, 32 * 1024 * 1024));
    let cam_spec = VirtualCameraSpec {
        capture_id: CapsuleId::parse("capture:fss-212")?,
        sensor_id: SensorId::parse("sensor:fss-212-cam")?,
        seed: 212,
        packet_count: 3,
        packet_bytes: 32,
        start_ns: 100,
        period_ns: 100,
        uncertainty_ns: 1,
    };
    let capture = run_reference_capture(
        &cam_spec,
        &DeliveryPlan::identity(cam_spec.packet_count)?,
        &mut objects,
        &mut authority,
    )?;
    let model = MockModelSpec::new(
        "mock:fss-212:v1",
        MockModelScript::Fixed {
            label: MockSemanticLabel::PersonLike,
            probability: ProbabilityInterval::new(0.9, 1.0)?,
        },
    )?;
    let observation = ReferenceModelObservation::new(
        execute_mock_model(&model, &capture, &mut objects)?,
        "power:fss-212",
        CaptureInterval::new(
            capture
                .source_packets
                .first()
                .ok_or(ContractError::NotFound)?
                .capture
                .earliest,
            capture
                .source_packets
                .last()
                .ok_or(ContractError::NotFound)?
                .capture
                .latest,
        )?,
    )?;
    let decision = evaluate_unknown_presence(EventId::parse("event:fss-212")?, vec![observation])?;
    let receipt = publish_reference_event(&decision, &mut objects, &mut authority)?;
    let situation = compile_reference_situation(
        ReferenceSituationRequest {
            mission_id: MissionId::parse("mission:fss-212-sealed")?,
            session_id: SessionId::parse("session:fss-212-sealed")?,
            principal_id: PrincipalId::parse("principal:fss-212-sealed")?,
            objective_id: "objective:fss-212-sealed".to_owned(),
            revision: 1,
            contract_basis: basis.clone(),
            previous_anchor: None,
            predecessor_publication: None,
            decision: &decision,
            event_receipt: &receipt,
            alert_plan: None,
            alert_outcome: None,
            coverage_witness: None,
            coverage_record: None,
            available_capabilities: BTreeSet::from(["capability:evidence.query".to_owned()]),
            created_at: TimestampNs(1_000),
        },
        &authority,
    )?;

    let proj_spec = ReferenceProjectionSpec {
        view_id: AgentView::Pulse.id().to_owned(),
        available_resources: BudgetVector::builder()
            .latency_ms(10_000)
            .tokens(20_000)
            .bytes(1_000_000)
            .model_calls(10)
            .cpu_millis(10_000)
            .accelerator_millis(10_000)
            .energy_millijoules(1_000_000)
            .network_bytes(1_000_000)
            .storage_operations(10_000)
            .privacy_exposure(10.0)
            .operator_attention_seconds(1_000.0)
            .build()?,
        reserved_resources: BudgetVector::builder()
            .tokens(100)
            .bytes(1_000)
            .storage_operations(1)
            .build()?,
        pressure: ResourcePressure::Elevated,
        degraded_dimensions: BTreeSet::from(["tokens".to_owned()]),
        target_tokens: 2_000,
    };
    let pub_raw = project_reference_situation(situation, &proj_spec)?;
    let sealed_cf = verify_omission_counterfactual(&pub_raw)?;
    assert_eq!(sealed_cf.mutants_rejected, sealed_cf.critical_item_count);
    let anchor_pin = pub_raw.context_pack.anchor.clone();
    let levels = BTreeSet::from([HydrationLevel::H0, HydrationLevel::H1, HydrationLevel::H2]);
    let costs = BTreeMap::from([
        (
            HydrationLevel::H0,
            BudgetVector::builder()
                .latency_ms(10)
                .tokens(32)
                .bytes(256)
                .storage_operations(1)
                .build()?,
        ),
        (
            HydrationLevel::H1,
            BudgetVector::builder()
                .latency_ms(100)
                .tokens(1_024)
                .bytes(16_384)
                .cpu_millis(10)
                .storage_operations(1)
                .privacy_exposure(0.1)
                .build()?,
        ),
        (
            HydrationLevel::H2,
            BudgetVector::builder()
                .latency_ms(200)
                .tokens(2_048)
                .bytes(32_768)
                .cpu_millis(20)
                .storage_operations(1)
                .privacy_exposure(0.2)
                .build()?,
        ),
    ]);

    let required_slots = ContextExpansionBindingSet::required_slots(
        &pub_raw.context_pack,
        &pub_raw.compression_receipt,
    );
    assert!(!required_slots.is_empty());

    let mut specs = Vec::with_capacity(required_slots.len());
    for slot_id in required_slots {
        let descriptor = SemanticHandle::publish(SemanticHandleSpec {
            contract_basis: basis.clone(),
            anchor: anchor_pin.clone(),
            subject_id: format!("fss-212:subject:{slot_id}"),
            subject_digest: ContentDigest::sha256(slot_id.as_bytes()),
            semantic_type: "semantic_context_expansion".to_owned(),
            source_id: "context-pack:fss-212".to_owned(),
            capture_interval: None,
            spatial_scope: None,
            privacy_class: "private:property".to_owned(),
            applied_transform: Some("decision_preserving_summary".to_owned()),
            availability: HandleAvailability::Available,
            retention_until: TimestampNs(10_000),
            required_capabilities: levels
                .iter()
                .map(|l| {
                    (
                        *l,
                        BTreeSet::from([format!("capability:hydrate:{}", l.as_str())]),
                    )
                })
                .collect(),
            estimated_costs: costs.clone(),
            levels: levels.clone(),
            laboratory_access: LaboratoryAccess::Unavailable,
            debug_capability: None,
            derivative_handles: BTreeSet::new(),
            published_at: TimestampNs(1),
        })?;
        specs.push(ReferenceExpansionBindingSpec {
            slot_id,
            descriptor,
            hydration_level: HydrationLevel::H1,
            purpose: "Hydrate omitted optional narrative with revalidated authority.".to_owned(),
        });
    }

    let bound = BoundReferenceSituationPublication::publish(pub_raw, specs)?;
    let mut catalog = ReferenceHydrationCatalog::new();
    for desc in &bound.descriptors {
        catalog.register_descriptor(desc.clone())?;
        for level in [HydrationLevel::H0, HydrationLevel::H1, HydrationLevel::H2] {
            let artifact = HydrationArtifact::publish(
                level,
                "application/fss+json",
                format!(
                    "{{\"slot\":\"{}\",\"level\":\"{}\"}}",
                    desc.handle_id,
                    level.as_str()
                )
                .into_bytes(),
                [desc.subject_digest],
                Completeness::Complete,
                desc.applied_transform.clone(),
            )?;
            catalog.register_artifact(&desc.handle_id, desc.descriptor_digest, artifact)?;
        }
    }

    let capsule = &bound.publication.situation.capsule;
    let mut store = ReferenceSessionStore::with_limits(ReferenceSessionLimits::default());
    let session = store.open(
        AgentSessionParams {
            session_id: capsule.session_id.clone(),
            mission_id: capsule.mission_id.clone(),
            principal_id: capsule.principal_id.clone(),
            capabilities: BTreeSet::from([
                "capability:hydrate:H0".to_owned(),
                "capability:hydrate:H1".to_owned(),
                "capability:hydrate:H2".to_owned(),
            ]),
            privacy_scope: BTreeSet::from(["private:property".to_owned()]),
            current_anchor: capsule.anchor.clone(),
            view_id: AgentView::Pulse.id().to_owned(),
            token_budget: 5_000,
            symbol_table_generation: 0,
            last_acknowledged_situation_fingerprint: None,
            created_at_ns: 900,
            expires_at_ns: 20_000,
        },
        basis,
        TimestampNs(900),
    )?;
    let first_binding = bound
        .expansion_bindings
        .bindings
        .first()
        .ok_or("missing expansion binding")?;
    let read_now = TimestampNs(1_001);
    let read = ContextSlotRead {
        session_id: session.session_id.clone(),
        generation: session.symbol_table_generation,
        expected_publication_digest: bound.bound_publication_digest,
        slot_id: first_binding.slot_id.clone(),
        requested_level: HydrationLevel::H1,
        allow_lower_level: false,
        budget: first_binding.estimated_cost,
        purpose: HydrationPurpose::IncidentAdjudication,
        continuation: None,
        issued_at: read_now,
    };

    // 1. Authorized H1 hydration delivers exact descriptor-bound artifact.
    let delivered =
        store.hydrate_context_slot(&session.principal_id, &bound, &read, &mut catalog, read_now)?;
    delivered.verify_for(&bound, &session)?;
    assert_eq!(
        delivered.response.receipt.delivered_level,
        Some(HydrationLevel::H1)
    );

    // 2. Handle non-rebinding: wrong publication digest or unknown slot fails closed!
    let mut wrong_pub_read = read.clone();
    wrong_pub_read.expected_publication_digest = d("forged-bound-publication");
    assert!(
        store
            .hydrate_context_slot(
                &session.principal_id,
                &bound,
                &wrong_pub_read,
                &mut catalog,
                read_now,
            )
            .is_err()
    );

    let mut wrong_slot_read = read.clone();
    wrong_slot_read.slot_id = "fss://rebound/unauthorized-slot".to_owned();
    assert!(
        store
            .hydrate_context_slot(
                &session.principal_id,
                &bound,
                &wrong_slot_read,
                &mut catalog,
                read_now,
            )
            .is_err()
    );

    // 3. Authority/privacy revalidation: revoking H1 capability immediately refuses re-hydration!
    let refreshed = store.refresh(
        &session.principal_id,
        &session.session_id,
        SessionRefresh {
            expected_session_digest: session.session_digest(),
            current_anchor: session.current_anchor.clone(),
            capabilities: BTreeSet::from(["capability:hydrate:H0".to_owned()]),
            privacy_scope: BTreeSet::from(["private:property".to_owned()]),
        },
        TimestampNs(1_002),
    )?;
    let mut revoked_read = read.clone();
    revoked_read.generation = refreshed.symbol_table_generation;
    assert!(
        store
            .hydrate_context_slot(
                &refreshed.principal_id,
                &bound,
                &revoked_read,
                &mut catalog,
                TimestampNs(1_002),
            )
            .is_err()
    );

    // 4. Root-last handoff continuity: sealed handoff binds exact publication root & rejects tamper.
    let handoff = seal_bound_reference_publication_handoff(
        &bound,
        HandoffId::parse("handoff:fss-212:continuity")?,
        TimestampNs(1_003),
        TimestampNs(10_000),
    )?;
    assert_eq!(
        handoff.situation_capsule_root,
        bound.bound_publication_digest
    );
    handoff.verify()?;
    let mut tampered_handoff = handoff.clone();
    tampered_handoff.situation_capsule_root = d("forged-handoff-root");
    assert!(tampered_handoff.verify().is_err());

    let _ = fs::remove_dir_all(&temp_dir);

    emit_jsonl(
        "fss_212_hydration_revalidation_handle_non_rebinding_and_handoff_continuity",
        "h1_hydration_revocation_non_rebinding_handoff",
        212_002,
        start.elapsed().as_millis(),
        bound.publication.situation.capsule.obligations.len() as u64,
        bound.bound_publication_digest,
        handoff.handoff_root,
        "sealed reference situation H1 hydration revalidated, revocation & handle rebinding refused, root-last handoff verified",
    )?;
    Ok(())
}

#[test]
fn fss_212_world_envelope_load_bearing_residual_and_control_invariance() -> TestResult {
    let start = Instant::now();
    let a = anchor(50);
    let ev_1 = d("fss-212:env:ev1");
    let ev_2 = d("fss-212:env:ev2");
    let cell_known = KnowledgeCell::new(KnowledgeCellParams {
        claim_id: "claim:env:known".to_owned(),
        statement: "Gate zone witnessed active.".to_owned(),
        knowledge_state: KnowledgeState::Known,
        provenance: ProvenanceClass::Observed,
        hypothesis: None,
        evidence: vec![ev_1],
        contradictions: Vec::new(),
        valid_until: None,
        state_basis: None,
    })?
    .validated()?;
    let witness = CoverageWitness {
        anchor: a.clone(),
        authorized_domain: BTreeSet::from(["zone:north-gate".to_owned()]),
        observed_domain: BTreeSet::from(["zone:north-gate".to_owned()]),
        excluded_domain: BTreeSet::new(),
        continuity: CoverageContinuity::Continuous,
        completeness: Completeness::Complete,
        negative_predicate: "no_unobserved_gap".to_owned(),
        stop_reason: CoverageStopReason::Complete,
        authorized_generation: 1,
        observed_generation: 1,
    };

    let make_candidates = || {
        vec![
            WorldCandidate {
                world: PossibleWorld {
                    world_id: "world:alt:wind-1".to_owned(),
                    description: "Benign wind gust 1".to_owned(),
                    claim_ids: BTreeSet::from(["claim:env:known".to_owned()]),
                    evidence: vec![ev_1],
                    consequence_severity: 1,
                    protected: false,
                },
                is_adversarial_residual: false,
                shared_failure_domains: BTreeSet::new(),
                plausibility_bps: 7_000,
            },
            WorldCandidate {
                world: PossibleWorld {
                    world_id: "world:alt:glare-2".to_owned(),
                    description: "Benign headlight glare 2".to_owned(),
                    claim_ids: BTreeSet::from(["claim:env:known".to_owned()]),
                    evidence: vec![ev_1],
                    consequence_severity: 1,
                    protected: false,
                },
                is_adversarial_residual: false,
                shared_failure_domains: BTreeSet::new(),
                plausibility_bps: 3_000,
            },
            WorldCandidate {
                world: PossibleWorld {
                    world_id: "world:res:armed-intruder".to_owned(),
                    description: "High-loss protected intrusion residual".to_owned(),
                    claim_ids: BTreeSet::from(["claim:env:known".to_owned()]),
                    evidence: vec![ev_2],
                    consequence_severity: 5,
                    protected: true,
                },
                is_adversarial_residual: true,
                shared_failure_domains: BTreeSet::new(),
                plausibility_bps: 500,
            },
        ]
    };

    let make_affordances = |all_worlds: BTreeSet<String>| {
        vec![
            ActionAffordance {
                affordance_id: "aff:follow".to_owned(),
                operation: "session.follow".to_owned(),
                target: "fss://site/north".to_owned(),
                rationale: "Safe read-only follow".to_owned(),
                class: AffordanceClass::Robust,
                supported_worlds: all_worlds,
                unsafe_worlds: BTreeSet::new(),
                required_capabilities: BTreeSet::from(["CAP-AGENT-ORIENT-001".to_owned()]),
                cost: BudgetVector::ZERO,
                reversible: true,
                branch_predicate: None,
            },
            ActionAffordance {
                affordance_id: "aff:dismiss".to_owned(),
                operation: "alert.dismiss".to_owned(),
                target: "fss://alert/north".to_owned(),
                rationale: "Blocked by protected armed-intruder residual".to_owned(),
                class: AffordanceClass::Blocked,
                supported_worlds: BTreeSet::from(["world:alt:wind-1".to_owned()]),
                unsafe_worlds: BTreeSet::from(["world:res:armed-intruder".to_owned()]),
                required_capabilities: BTreeSet::from(["CAP-ALERT-DISMISS-001".to_owned()]),
                cost: BudgetVector::ZERO,
                reversible: false,
                branch_predicate: None,
            },
        ]
    };

    // Bounded to max_material_alternatives = 1: drops low-rank optional `world:alt:glare-2`,
    // MUST retain protected `world:res:armed-intruder`, keeping `aff:dismiss` Blocked!
    let mut b_full = WorldEnvelopeBuilder::new("obj:fss-212", a.clone())?
        .with_max_material_alternatives(4)
        .with_knowledge_cells(vec![cell_known.clone()])
        .with_coverage_witnesses(vec![witness.clone()])
        .with_world_candidates(make_candidates());
    let full_worlds = BTreeSet::from([
        "world:alt:wind-1".to_owned(),
        "world:alt:glare-2".to_owned(),
        "world:res:armed-intruder".to_owned(),
    ]);
    b_full = b_full.with_affordances(make_affordances(full_worlds));
    let env_full = b_full.build()?;

    let mut b_bounded = WorldEnvelopeBuilder::new("obj:fss-212", a.clone())?
        .with_max_material_alternatives(1)
        .with_knowledge_cells(vec![cell_known])
        .with_coverage_witnesses(vec![witness])
        .with_world_candidates(make_candidates());
    let bounded_worlds = BTreeSet::from([
        "world:alt:wind-1".to_owned(),
        "world:res:armed-intruder".to_owned(),
    ]);
    let bounded_affs = make_affordances(bounded_worlds);
    b_bounded = b_bounded.with_affordances(bounded_affs.clone());
    let env_bounded = b_bounded.build()?;

    assert_eq!(env_bounded.selection_witness.dominated_world_count, 1);
    assert_eq!(env_bounded.envelope.adversarial_residuals.len(), 1);
    assert_eq!(
        env_bounded
            .classified_affordances
            .get(&AffordanceClass::Blocked),
        env_full
            .classified_affordances
            .get(&AffordanceClass::Blocked),
        "dropping non-protected optional world preserves exact Blocked control-envelope decision"
    );

    // Counterfactual killer: if a plan was bound to env_full and the WorldEnvelope changes
    // (e.g. residual shifts), revalidation MUST fail closed with EnvelopeDigestStale!
    assert!(matches!(
        revalidate_affordance_against_envelope(
            env_full.envelope_digest,
            &env_bounded.envelope,
            &bounded_affs[1],
        ),
        Err(WorldEnvelopeBuilderError::EnvelopeDigestStale { .. })
    ));

    emit_jsonl(
        "fss_212_world_envelope_load_bearing_residual_and_control_invariance",
        "optional_omission_invariance_and_residual_drift_guard",
        212_003,
        start.elapsed().as_millis(),
        0,
        env_full.envelope_digest,
        env_bounded.envelope_digest,
        "optional alternative pruning preserves Blocked decision; envelope drift fails revalidation closed",
    )?;
    Ok(())
}
