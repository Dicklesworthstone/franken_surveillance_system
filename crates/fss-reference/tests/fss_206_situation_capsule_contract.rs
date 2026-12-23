#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]
//! `FSS-206` (`fss-x4a.24.6`) & `FSS-207` (`fss-x4a.24.7`) & `FSS-211` (`fss-x4a.24.11`)
//! contract test suite:
//! - Constitutional 13-coordinate `CognitiveFacet` ABI and fail-closed `CognitiveFacetComposer`
//!   (anchor/basis/principal/privacy compatibility, non-authority, evidence non-laundering,
//!   claim conflict refusal, permutation invariance, epistemic non-strengthening).
//! - Cold stateless (`orient_deployment`) and warm durable (`open_session` -> `orient_session`)
//!   `SituationCapsule` composition over a real on-disk `ReferenceDeployment` with contradicted
//!   events, indeterminate effects, open obligations, active investigations/hypotheses, and
//!   anchor-drift workspace invalidation.
//! - Active adversarial `verify_omission_counterfactual` proof confirming that omitting ANY single
//!   required critical item (even with re-forged pack/receipt/publication digests) fails closed.
//! - Emits 14-field JSONL diagnostic records to `FSS_TEST_LOG_DIR`.

use std::collections::BTreeSet;
use std::error::Error;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use fss_core::{
    ActionAffordance, AffordanceClass, AgentView, BatchId, BudgetVector, CaptureInterval,
    ContentDigest, ContextAuthority, DecisionPath, EventEvidence, EventHypothesis, EventId,
    EventKind, EventState, EvidenceClass, EvidenceEdgeRelation, EvidenceOrigin, KnowledgeCell,
    KnowledgeCellParams, KnowledgeState, LedgerAnchor, MissionId, ObjectId, OperationId, Plane,
    PrincipalId, ProbabilityInterval, ProvenanceClass, RootAuthoritySpec, SessionId, TimestampNs,
    reference_contract_basis,
};
use fss_reference::agent_orient::{
    AFFORDANCE_DOCTOR, AFFORDANCE_EXPLAIN_PREFIX, CAPABILITY_SITUATION_READ, CognitiveFacet,
    CognitiveFacetComposer, DeploymentOrientation, FacetCompositionError, FacetCoverageHealth,
    FacetSemanticOwner, OrientCaseBrief, OrientError, OrientLimits, OrientPlanBrief, OrientRequest,
    OrientSessionBinding, orient_deployment, orient_deployment_for,
    orient_deployment_with_advisories, read_deployment, verify_omission_counterfactual,
};
use fss_reference::deployment_session::orient::{OrientSessionRequest, orient_session};
use fss_reference::deployment_session::{OpenSessionRequest, open_session};
use fss_reference::{
    ADP_REPLAY_ROW_ID, ReferenceDeployment, ReferencePolicyAction, ReferencePolicyDecision,
    ReferenceSituationPublication, ReplayCx, ReplayIoAuthority,
};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

struct JsonlLogger {
    path: PathBuf,
}

impl JsonlLogger {
    fn open(tag: &str) -> TestResult<Self> {
        let dir = std::env::var_os("FSS_TEST_LOG_DIR")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                std::env::temp_dir().join(format!("fss-206-logs-{}", std::process::id()))
            });
        fs::create_dir_all(&dir)?;
        let path = dir.join(format!("fss_206_{tag}_{}.jsonl", std::process::id()));
        Ok(Self { path })
    }

    #[allow(clippy::too_many_arguments)]
    fn emit(
        &self,
        bead_id: &str,
        test_name: &str,
        step_id: &str,
        correlation_id: &str,
        plane: &str,
        seed: u64,
        latency_ms: u64,
        obligations_open: u64,
        input_digest: &str,
        output_digest: &str,
        outcome: &str,
        error_code: Option<&str>,
        detail: &str,
    ) -> TestResult {
        let ts_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        let esc = |s: &str| {
            s.replace('\\', "\\\\")
                .replace('"', "\\\"")
                .replace('\n', "\\n")
        };
        let err_json = match error_code {
            Some(c) => format!("\"{}\"", esc(c)),
            None => "null".to_owned(),
        };
        let line = format!(
            "{{\"ts_ms\":{ts_ms},\"bead_id\":\"{}\",\"test_name\":\"{}\",\"step_id\":\"{}\",\"correlation_id\":\"{}\",\"plane\":\"{}\",\"seed\":{seed},\"latency_ms\":{latency_ms},\"obligations_open\":{obligations_open},\"input_digest\":\"{}\",\"output_digest\":\"{}\",\"outcome\":\"{}\",\"error_code\":{err_json},\"detail\":\"{}\"}}\n",
            esc(bead_id),
            esc(test_name),
            esc(step_id),
            esc(correlation_id),
            esc(plane),
            esc(input_digest),
            esc(output_digest),
            esc(outcome),
            esc(detail),
        );
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        f.write_all(line.as_bytes())?;
        Ok(())
    }
}

fn sample_anchor(commit_sequence: u64) -> LedgerAnchor {
    LedgerAnchor {
        site_lineage: "site:fss-206-facet".to_owned(),
        ledger_epoch: 1,
        commit_sequence,
        state_root: ContentDigest::sha256(format!("state-root:{commit_sequence}").as_bytes()),
        adapter_registry_epoch: 1,
        schema_epoch: 1,
        policy_epoch: 1,
        privacy_epoch: 2,
    }
}

fn sample_facet(
    identity: &str,
    owner: FacetSemanticOwner,
    anchor: &LedgerAnchor,
    basis_digest: ContentDigest,
    principal: &PrincipalId,
    cells: Vec<KnowledgeCell>,
) -> CognitiveFacet {
    CognitiveFacet {
        facet_identity: identity.to_owned(),
        semantic_owner: owner,
        basis_anchor: anchor.clone(),
        derived_high_water: anchor.commit_sequence,
        contract_basis_digest: basis_digest,
        principal_id: principal.clone(),
        site_lineage: anchor.site_lineage.clone(),
        capability_projection: BTreeSet::from([CAPABILITY_SITUATION_READ.to_owned()]),
        privacy_epoch: anchor.privacy_epoch,
        valid_until: TimestampNs(1_700_000_000_000_000_000),
        grants_effect_authority: false,
        knowledge_cells: cells,
        coverage_and_health: FacetCoverageHealth::not_applicable(false),
        contradictions: Vec::new(),
        unknowns: Vec::new(),
        at_risk: Vec::new(),
        evidence_handles: BTreeSet::new(),
        expansion_handles: Vec::new(),
        open_obligations: Vec::new(),
        indeterminate_effects: Vec::new(),
        resource_cost: BudgetVector::ZERO,
        affordance_seeds: Vec::new(),
        invalidators: vec!["ledger_head_advance".to_owned()],
        degradation: Vec::new(),
        warnings: Vec::new(),
        source_omissions: Vec::new(),
        proof_roots: BTreeSet::from([anchor.state_root]),
        continuation: None,
    }
}

fn fresh_deployment_dir(tag: &str) -> TestResult<PathBuf> {
    let dir = std::env::temp_dir().join(format!("fss-206-{tag}-{}", std::process::id()));
    match fs::remove_dir_all(&dir) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    Ok(dir)
}

fn make_replay_cx(tag: &str) -> TestResult<ReplayCx> {
    let spec = RootAuthoritySpec {
        trace_id: format!("trace:fss-206-{tag}"),
        operation_id: OperationId::parse(format!("operation:fss-206-{tag}"))?,
        principal: format!("operator:fss-206-{tag}"),
        capabilities: vec![ADP_REPLAY_ROW_ID.to_owned()],
        deadline: None,
        priority: 10,
        budgets: BudgetVector::default(),
        privacy_scope: "privacy:internal".to_owned(),
        retention_scope: "retention:ephemeral".to_owned(),
        anchor_universe: ContentDigest::sha256(b"fss-206-anchor-universe"),
        generation: 1,
    };
    let authority = ContextAuthority::new_root(spec)?;
    let scratch = std::env::temp_dir().join(format!("fss-206-cx-{tag}-{}", std::process::id()));
    Ok(ReplayCx::new(ReplayIoAuthority::from_context_authority(
        &authority, scratch,
    )?))
}

#[test]
fn fss_206_cognitive_facet_composition_compatibility_and_non_laundering() -> TestResult {
    let started = Instant::now();
    let logger = JsonlLogger::open("cognitive_facet")?;
    let anchor = sample_anchor(7);
    let basis_digest = reference_contract_basis().basis_digest();
    let principal = PrincipalId::parse("principal:fss-206-analyst")?;

    let ev_a = ContentDigest::sha256(b"fss-206:evidence:a");
    let ev_b = ContentDigest::sha256(b"fss-206:evidence:b");
    let ev_c = ContentDigest::sha256(b"fss-206:evidence:c");

    let cell_ledger = KnowledgeCell::new(KnowledgeCellParams {
        claim_id: "claim:ledger:head".to_owned(),
        statement: "Ledger head verified at commit 7.".to_owned(),
        knowledge_state: KnowledgeState::Known,
        provenance: ProvenanceClass::Derived,
        hypothesis: None,
        evidence: vec![ev_a],
        contradictions: Vec::new(),
        valid_until: None,
        state_basis: None,
    })?
    .validated()?;
    let cell_coverage = KnowledgeCell::new(KnowledgeCellParams {
        claim_id: "claim:coverage:rear-gate".to_owned(),
        statement: "Rear gate coverage is uncertified at commit 7.".to_owned(),
        knowledge_state: KnowledgeState::NotObservable,
        provenance: ProvenanceClass::Derived,
        hypothesis: None,
        evidence: vec![ev_b],
        contradictions: Vec::new(),
        valid_until: None,
        state_basis: None,
    })?
    .validated()?;
    let cell_conflict = KnowledgeCell::new(KnowledgeCellParams {
        claim_id: "claim:event:front-door".to_owned(),
        statement: "Front-door motion contradicted by secondary contact sensor.".to_owned(),
        knowledge_state: KnowledgeState::Conflicted,
        provenance: ProvenanceClass::Derived,
        hypothesis: None,
        evidence: vec![ev_c],
        contradictions: vec![ContentDigest::sha256(b"fss-206:contradiction:1")],
        valid_until: None,
        state_basis: None,
    })?
    .validated()?;

    let f_ledger = sample_facet(
        "facet:ledger",
        FacetSemanticOwner::AuthorityLedger,
        &anchor,
        basis_digest,
        &principal,
        vec![cell_ledger.clone()],
    );
    let f_cov = sample_facet(
        "facet:coverage",
        FacetSemanticOwner::Coverage,
        &anchor,
        basis_digest,
        &principal,
        vec![cell_coverage.clone()],
    );
    let f_events = sample_facet(
        "facet:events",
        FacetSemanticOwner::DerivedEvents,
        &anchor,
        basis_digest,
        &principal,
        vec![cell_conflict.clone()],
    );

    // 1. Permutation invariance across orderings.
    let composed_abc =
        CognitiveFacetComposer::compose(&[f_ledger.clone(), f_cov.clone(), f_events.clone()])?;
    let composed_cba =
        CognitiveFacetComposer::compose(&[f_events.clone(), f_cov.clone(), f_ledger.clone()])?;
    assert_eq!(composed_abc.manifest_digest, composed_cba.manifest_digest);
    assert_eq!(composed_abc.facet_digests, composed_cba.facet_digests);
    assert_eq!(composed_abc.knowledge_cells.len(), 3);

    // 2. Empty facet set refused.
    assert_eq!(
        CognitiveFacetComposer::compose(&[]),
        Err(FacetCompositionError::EmptyFacetSet)
    );

    // 3. Duplicate facet identity refused.
    assert!(matches!(
        CognitiveFacetComposer::compose(&[f_ledger.clone(), f_ledger.clone()]),
        Err(FacetCompositionError::DuplicateFacetIdentity { .. })
    ));

    // 4. Direct effect authority smuggling refused fail-closed.
    let mut smuggled = f_ledger.clone();
    smuggled.grants_effect_authority = true;
    assert!(matches!(
        CognitiveFacetComposer::compose(&[smuggled]),
        Err(FacetCompositionError::EffectAuthorityForbidden { .. })
    ));

    // 5. Future derived high-water > anchor.commit_sequence refused.
    let mut future_hw = f_cov.clone();
    future_hw.derived_high_water = anchor.commit_sequence + 1;
    assert!(matches!(
        CognitiveFacetComposer::compose(&[f_ledger.clone(), future_hw]),
        Err(FacetCompositionError::FutureHighWater { .. })
    ));

    // 6. Anchor mismatch across facets refused.
    let stale_anchor = sample_anchor(6);
    let f_stale = sample_facet(
        "facet:stale-events",
        FacetSemanticOwner::DerivedEvents,
        &stale_anchor,
        basis_digest,
        &principal,
        Vec::new(),
    );
    assert!(matches!(
        CognitiveFacetComposer::compose(&[f_ledger.clone(), f_stale]),
        Err(FacetCompositionError::AnchorMismatch { .. })
    ));

    // 7. ContractBasis digest mismatch across facets refused.
    let mut wrong_basis = f_cov.clone();
    wrong_basis.contract_basis_digest = ContentDigest::sha256(b"foreign-contract-basis");
    assert!(matches!(
        CognitiveFacetComposer::compose(&[f_ledger.clone(), wrong_basis]),
        Err(FacetCompositionError::ContractBasisMismatch { .. })
    ));

    // 8. Principal scope mismatch across facets refused.
    let other_principal = PrincipalId::parse("principal:fss-206-other")?;
    let f_other_principal = sample_facet(
        "facet:foreign-principal",
        FacetSemanticOwner::OperationalMemory,
        &anchor,
        basis_digest,
        &other_principal,
        Vec::new(),
    );
    assert!(matches!(
        CognitiveFacetComposer::compose(&[f_ledger.clone(), f_other_principal]),
        Err(FacetCompositionError::ScopeMismatch { .. })
    ));

    // 9. Uncapability-gated affordance seed refused.
    let mut ungated = f_events.clone();
    ungated.affordance_seeds.push(ActionAffordance {
        affordance_id: "aff:ungated".to_owned(),
        operation: "plan".to_owned(),
        target: "fss://deployment/site".to_owned(),
        rationale: "attempt without capability".to_owned(),
        class: AffordanceClass::Blocked,
        supported_worlds: BTreeSet::new(),
        unsafe_worlds: BTreeSet::new(),
        required_capabilities: BTreeSet::new(),
        cost: BudgetVector::ZERO,
        reversible: true,
        branch_predicate: None,
    });
    assert!(matches!(
        CognitiveFacetComposer::compose(&[ungated]),
        Err(FacetCompositionError::UncapabilityGatedAffordance { .. })
    ));

    // 10. Conflicting claim under same claim_id refused.
    let conflicting_cell = KnowledgeCell::new(KnowledgeCellParams {
        claim_id: "claim:ledger:head".to_owned(),
        statement: "Ledger head forged at commit 99.".to_owned(),
        knowledge_state: KnowledgeState::Known,
        provenance: ProvenanceClass::Derived,
        hypothesis: None,
        evidence: vec![ev_b],
        contradictions: Vec::new(),
        valid_until: None,
        state_basis: None,
    })?
    .validated()?;
    let f_conflict = sample_facet(
        "facet:forged-ledger",
        FacetSemanticOwner::EffectJournal,
        &anchor,
        basis_digest,
        &principal,
        vec![conflicting_cell],
    );
    assert!(matches!(
        CognitiveFacetComposer::compose(&[f_ledger.clone(), f_conflict]),
        Err(FacetCompositionError::ConflictingFacetClaim { .. })
    ));

    // 11. Cross-facet evidence laundering (Predicted -> Observed on same digest) refused.
    let predicted_ev = ContentDigest::sha256(b"fss-206:predicted-payload");
    let cell_pred = KnowledgeCell::new(KnowledgeCellParams {
        claim_id: "claim:pred:1".to_owned(),
        statement: "Forward model prediction of approach.".to_owned(),
        knowledge_state: KnowledgeState::Estimated,
        provenance: ProvenanceClass::Predicted,
        hypothesis: None,
        evidence: vec![predicted_ev],
        contradictions: Vec::new(),
        valid_until: None,
        state_basis: None,
    })?
    .validated()?;
    let cell_laundered = KnowledgeCell::new(KnowledgeCellParams {
        claim_id: "claim:obs:laundered".to_owned(),
        statement: "Laundered as direct observation.".to_owned(),
        knowledge_state: KnowledgeState::Known,
        provenance: ProvenanceClass::Observed,
        hypothesis: None,
        evidence: vec![predicted_ev],
        contradictions: Vec::new(),
        valid_until: None,
        state_basis: None,
    })?
    .with_evidence_origins(&[EvidenceOrigin::Produced(ProvenanceClass::Predicted)])?
    .validated()?;
    let f_pred = sample_facet(
        "facet:pred",
        FacetSemanticOwner::DerivedEvents,
        &anchor,
        basis_digest,
        &principal,
        vec![cell_pred],
    );
    let f_launder = sample_facet(
        "facet:launder",
        FacetSemanticOwner::SourceEvidence,
        &anchor,
        basis_digest,
        &principal,
        vec![cell_laundered],
    );
    assert!(matches!(
        CognitiveFacetComposer::compose(&[f_pred, f_launder]),
        Err(FacetCompositionError::EvidenceLaundering { .. })
    ));

    // 12. Epistemic strengthening (NotObservable -> Known) refused fail-closed.
    let strengthened = KnowledgeCell::new(KnowledgeCellParams {
        claim_id: "claim:coverage:rear-gate".to_owned(),
        statement: "Rear gate falsely upgraded to Known.".to_owned(),
        knowledge_state: KnowledgeState::Known,
        provenance: ProvenanceClass::Derived,
        hypothesis: None,
        evidence: vec![ev_b],
        contradictions: Vec::new(),
        valid_until: None,
        state_basis: None,
    })?
    .validated()?;
    assert!(matches!(
        CognitiveFacetComposer::verify_epistemic_non_strengthening(
            &composed_abc.knowledge_cells,
            &[strengthened],
        ),
        Err(FacetCompositionError::EpistemicStrengtheningDetected { .. })
    ));

    logger.emit(
        "fss-x4a.24.6",
        "fss_206_cognitive_facet_composition_compatibility_and_non_laundering",
        "cognitive_facet_matrix_complete",
        "corr:fss-206:facet",
        "cognition",
        20601,
        started.elapsed().as_millis() as u64,
        0,
        &basis_digest.to_text(),
        &composed_abc.manifest_digest.to_text(),
        "ok",
        None,
        "12/12 CognitiveFacet compatibility, permutation-invariance, non-authority, non-laundering, and epistemic-non-strengthening checks passed",
    )?;
    Ok(())
}

fn check_critical_items(
    original: &DeploymentOrientation,
    reply: &DeploymentOrientation,
    omitted_probe: Option<&str>,
) -> TestResult {
    let before = original.capsule();
    let after = reply.capsule();
    assert_eq!(before.frame.anchor, after.frame.anchor);
    assert_eq!(before.frame.world_envelope, after.frame.world_envelope);
    assert_eq!(before.affordances, after.affordances);
    assert_eq!(original.contradictions, reply.contradictions);
    let mut expected =
        ReferenceSituationPublication::required_context_item_ids(&original.publication.situation)?;
    if let Some(id) = omitted_probe {
        let probe = before.affordances.iter().find(|a| a.affordance_id == id);
        assert_eq!(probe.map(|a| a.class), Some(AffordanceClass::Probe));
        let funded = original.voi_plan.metadata_for(id).ok_or("unpriced probe")?;
        let limited = reply.voi_plan.metadata_for(id).ok_or("missing probe")?;
        assert!(funded.selected && !limited.selected);
        assert!(expected.remove(&format!("context:affordance:{id}")));
    } else {
        assert_eq!(before.frame.next, after.frame.next);
    }
    let actual =
        ReferenceSituationPublication::required_context_item_ids(&reply.publication.situation)?;
    assert_eq!(actual, expected);
    let items = &reply.publication.context_pack.items;
    for item in &original.publication.context_pack.items {
        if expected.contains(&item.item_id) {
            assert!(items.contains(item), "changed item {}", item.item_id);
        }
    }
    let proof = verify_omission_counterfactual(&reply.publication)?;
    assert_eq!(proof.critical_item_count, expected.len());
    assert_eq!(proof.mutants_rejected, expected.len());
    Ok(())
}

fn check_brief_floor(
    plan: &DeploymentOrientation,
    read: impl Fn(u64) -> Result<DeploymentOrientation, OrientError>,
) -> TestResult {
    let floor = plan.publication.required_context_tokens()?;
    assert!(floor > 1);
    let exact = read(floor)?;
    assert_eq!(exact.publication.context_pack.token_count, floor);
    check_critical_items(plan, &exact, None)?;
    assert!(matches!(
        read(floor - 1),
        Err(OrientError::ContextBudgetExceeded {
            view: AgentView::Brief,
            budget_tokens,
        }) if budget_tokens == floor - 1
    ));
    Ok(())
}

#[test]
fn fss_206_cold_and_warm_reference_deployment_capsule_and_omission_counterfactual() -> TestResult {
    let started = Instant::now();
    let logger = JsonlLogger::open("cold_warm_omission")?;
    let root = fresh_deployment_dir("cold-warm")?;
    let cx = make_replay_cx("cold-warm")?;
    let mut dep = ReferenceDeployment::open(&root, "site:fss-206-ref", &cx)?;

    // Publish a real single-sensor contradicted event through ReferenceDeployment::publish_event.
    let support_digest = dep.stage_payload(b"fss-206:support:cam1")?;
    let contradict_digest = dep.stage_payload(b"fss-206:contradict:cam2")?;
    let event_id = EventId::parse("event:fss-206-perimeter")?;
    let event = EventHypothesis {
        schema: EventHypothesis::SCHEMA.to_owned(),
        event_id: event_id.clone(),
        revision: 1,
        supersedes: None,
        kind: EventKind::PerimeterBreach,
        state: EventState::Witnessed,
        probability: ProbabilityInterval::new(0.45, 0.72)?,
        interval: CaptureInterval::new(TimestampNs(10_000), TimestampNs(20_000))?,
        uncertainty_reason: Some("contradicted single-sensor perimeter hypothesis".to_owned()),
        zone_ids: vec!["zone:north-gate".to_owned()],
        track_ids: Vec::new(),
        evidence: vec![
            EventEvidence {
                digest: support_digest,
                class: EvidenceClass::Derived,
                supports: true,
                relation: EvidenceEdgeRelation::Supports,
                failure_domain: "sensor:cam-north".to_owned(),
                capsule_digest: None,
                identity_digest: None,
            },
            EventEvidence {
                digest: contradict_digest,
                class: EvidenceClass::Derived,
                supports: false,
                relation: EvidenceEdgeRelation::Contradicts,
                failure_domain: "sensor:cam-south".to_owned(),
                capsule_digest: None,
                identity_digest: None,
            },
        ],
        model_receipts: Vec::new(),
        decision_path: DecisionPath {
            policy_generation: ContentDigest::sha256(b"fss-206:policy:v1"),
            fingerprint: ContentDigest::sha256(b"fss-206:decision:1"),
            abstained: true,
            abstention_reason: Some("contradicting evidence prevents alert".to_owned()),
        },
    };
    event.verify()?;
    let decision = ReferencePolicyDecision {
        event,
        action: ReferencePolicyAction::Hold,
    };
    let _ = dep.publish_event(&decision, &cx)?;
    drop(dep);

    let limits = OrientLimits::default();
    let principal = PrincipalId::parse("principal:fss-206-driver")?;
    let snapshot = read_deployment(&root, &limits)?;

    // 1. Cold stateless orientation across Pulse, Brief, and EpistemicMap.
    let brief_req = OrientRequest {
        view: AgentView::Brief,
        principal: principal.clone(),
        budget_tokens: None,
    };
    let brief_1 = orient_deployment(&snapshot, &brief_req, &limits)?;
    let brief_2 = orient_deployment(&snapshot, &brief_req, &limits)?;
    assert_eq!(
        brief_1.capsule().decision_fingerprint()?,
        brief_2.capsule().decision_fingerprint()?
    );
    assert_eq!(brief_1.facet_manifest_digest, brief_2.facet_manifest_digest);
    assert_eq!(brief_1.composed_facet_count, 8);
    assert!(!brief_1.contradictions.is_empty());
    assert!(
        !brief_1
            .capsule()
            .frame
            .world_envelope
            .adversarial_residuals
            .is_empty()
    );
    // Verify NOW/WHY/UNKNOWN/AT-RISK/NEXT SituationFrame grammar (FSS-207).
    assert!(!brief_1.capsule().frame.now.is_empty());
    assert!(!brief_1.capsule().frame.why.is_empty());
    assert!(!brief_1.capsule().frame.unknown.is_empty());
    assert!(!brief_1.capsule().frame.next.is_empty());

    let pulse_res = orient_deployment(
        &snapshot,
        &OrientRequest {
            view: AgentView::Pulse,
            principal: principal.clone(),
            budget_tokens: None,
        },
        &limits,
    );
    // When a contradicted event's mandatory critical context exceeds Pulse's 300-token cap,
    // Pulse MUST refuse fail-closed with ContextBudgetExceeded rather than dropping the
    // contradiction; if it fits, every critical item must survive omission-counterfactual proof.
    match &pulse_res {
        Ok(pulse) => {
            assert!(
                pulse.publication.context_pack.token_count
                    <= u64::from(AgentView::Pulse.maximum_tokens())
            );
            assert_eq!(pulse.composed_facet_count, 8);
            let pulse_cf = verify_omission_counterfactual(&pulse.publication)?;
            assert_eq!(pulse_cf.mutants_rejected, pulse_cf.critical_item_count);
        }
        Err(OrientError::ContextBudgetExceeded {
            view: AgentView::Pulse,
            budget_tokens: 300,
        }) => {}
        Err(other) => return Err(format!("unexpected pulse error: {other}").into()),
    }

    let epistemic_map = orient_deployment(
        &snapshot,
        &OrientRequest {
            view: AgentView::EpistemicMap,
            principal: principal.clone(),
            budget_tokens: None,
        },
        &limits,
    )?;
    assert_eq!(epistemic_map.composed_facet_count, 8);
    let emap_cf = verify_omission_counterfactual(&epistemic_map.publication)?;
    assert!(emap_cf.critical_item_count > 0);
    assert_eq!(emap_cf.mutants_rejected, emap_cf.critical_item_count);

    // 2. Active adversarial omission counterfactual on Brief (FSS-206, FSS-211).
    let brief_cf = verify_omission_counterfactual(&brief_1.publication)?;
    assert!(brief_cf.critical_item_count > 0);
    assert_eq!(brief_cf.mutants_tested, brief_cf.critical_item_count);
    assert_eq!(brief_cf.mutants_rejected, brief_cf.critical_item_count);

    // 3. A stateless limit prices both running probes and describing the
    // chosen plan. The two prices have different boundaries.
    let at_budget = |tokens| OrientRequest {
        budget_tokens: Some(tokens),
        ..brief_req.clone()
    };
    let read = |tokens| orient_deployment(&snapshot, &at_budget(tokens), &limits);
    let explain = format!("{AFFORDANCE_EXPLAIN_PREFIX}{}", event_id.as_str());
    let probe_price = brief_1
        .voi_plan
        .metadata_for(&explain)
        .ok_or("unpriced explanation")?
        .probe_cost_tokens;
    let full_cost = brief_1.publication.required_context_tokens()?;
    assert!(full_cost > probe_price && probe_price > 1);
    let explain_only = read(full_cost - 1)?;
    check_critical_items(&brief_1, &explain_only, Some(AFFORDANCE_DOCTOR))?;

    // Without an advisory read the memory warning is mandatory. The
    // explanation can be affordable to run but too expensive to describe.
    let explain_cost = explain_only.publication.required_context_tokens()?;
    assert!(probe_price < explain_cost && explain_cost < full_cost);
    check_brief_floor(&explain_only, read)?;
    let doctor_only = read(probe_price - 1)?;
    check_critical_items(&brief_1, &doctor_only, Some(&explain))?;
    check_brief_floor(&doctor_only, read)?;

    // A completed, empty advisory read removes that uncertainty. The same
    // one-short request now fits with the explanation still selected.
    let scanned = |request: &OrientRequest| {
        orient_deployment_with_advisories(&snapshot, request, &limits, Some(&[]))
    };
    let known = scanned(&brief_req)?;
    let fits = scanned(&at_budget(explain_cost - 1))?;
    check_critical_items(&known, &fits, Some(AFFORDANCE_DOCTOR))?;
    let memory_unknown = |reply: &DeploymentOrientation| {
        reply
            .publication
            .context_pack
            .items
            .iter()
            .any(|item| item.content == "Memory unavailable: no absence of harmful history.")
    };
    assert!(memory_unknown(&explain_only) && memory_unknown(&doctor_only));
    assert!(!memory_unknown(&fits));

    // 4. Session-bound orientation propagates active_hypotheses, active_investigations, active_plans
    //    and sets real mission_id/session_id before capsule.validate().
    let session_binding = OrientSessionBinding {
        mission_id: MissionId::parse("mission:fss-206-bound")?,
        session_id: SessionId::parse("session:fss-206-bound")?,
        mission: None,
        mission_progress: None,
        cases: vec![OrientCaseBrief {
            case_id: "case:fss-206:1".to_owned(),
            state: "active".to_owned(),
            revision: 1,
            live_hypotheses: vec![
                "hyp:intruder-real".to_owned(),
                "hyp:wildlife-shadow".to_owned(),
            ],
            rebase_required: false,
        }],
        plans: vec![OrientPlanBrief {
            plan_id: "plan:fss-206:1".to_owned(),
            operation_id: "operation:alert:1".to_owned(),
            state: None,
        }],
        claims: Vec::new(),
        findings: Vec::new(),
        supervisions: Some(Vec::new()),
        trauma_warnings: Some(Vec::new()),
        captured_learning: Some(Vec::new()),
        available_tokens: None,
        spent_tokens: None,
        capabilities: None,
    };
    let bound = orient_deployment_for(&snapshot, &brief_req, &limits, Some(&session_binding))?;
    assert_eq!(bound.capsule().mission_id, session_binding.mission_id);
    assert_eq!(bound.capsule().session_id, session_binding.session_id);
    assert_eq!(bound.active_investigations, vec!["case:fss-206:1"]);
    assert_eq!(
        bound.active_hypotheses,
        vec!["hyp:intruder-real", "hyp:wildlife-shadow"]
    );
    assert_eq!(bound.active_plans, vec!["plan:fss-206:1"]);
    let bound_cf = verify_omission_counterfactual(&bound.publication)?;
    assert_eq!(bound_cf.mutants_rejected, bound_cf.critical_item_count);

    // With a fixed session allowance only the context limit changes.
    let fixed = OrientSessionBinding {
        available_tokens: Some(u64::from(AgentView::Brief.maximum_tokens())),
        ..session_binding.clone()
    };
    let funded = orient_deployment_for(&snapshot, &brief_req, &limits, Some(&fixed))?;
    check_brief_floor(&funded, |tokens| {
        orient_deployment_for(&snapshot, &at_budget(tokens), &limits, Some(&fixed))
    })?;

    // 5. Warm durable open_session -> orient_session + unauthorized principal refusal + anchor drift.
    let opened = open_session(
        root.as_path(),
        &OpenSessionRequest {
            mission: "Monitor north perimeter breach contradiction".to_owned(),
            objective: "Keep protected residuals and open obligations intact".to_owned(),
            principal: principal.clone(),
            view: AgentView::Brief,
            token_budget: 64_000,
        },
    )?;
    let warm = orient_session(
        root.as_path(),
        &OrientSessionRequest {
            session_id: opened.session.session_id.clone(),
            principal: principal.clone(),
            view: AgentView::Brief,
            budget_tokens: None,
        },
    )?;
    let warm_2 = orient_session(
        root.as_path(),
        &OrientSessionRequest {
            session_id: opened.session.session_id.clone(),
            principal: principal.clone(),
            view: AgentView::Brief,
            budget_tokens: None,
        },
    )?;
    assert!(!warm.anchor_moved);
    assert_eq!(
        warm.orientation.capsule().mission_id,
        opened.session.mission_id
    );
    assert_eq!(
        warm.orientation.capsule().session_id,
        opened.session.session_id
    );
    assert_eq!(
        warm.orientation.capsule().anchor,
        opened.orientation.capsule().anchor
    );
    assert_eq!(
        warm.orientation.capsule().decision_fingerprint()?,
        warm_2.orientation.capsule().decision_fingerprint()?
    );
    assert_eq!(
        warm.orientation.facet_manifest_digest,
        warm_2.orientation.facet_manifest_digest
    );
    let warm_cf = verify_omission_counterfactual(&warm.orientation.publication)?;
    assert_eq!(warm_cf.mutants_rejected, warm_cf.critical_item_count);

    // Foreign principal cannot orient another principal's durable session.
    let stranger = PrincipalId::parse("principal:fss-206-stranger")?;
    let denied = orient_session(
        root.as_path(),
        &OrientSessionRequest {
            session_id: opened.session.session_id.clone(),
            principal: stranger,
            view: AgentView::Brief,
            budget_tokens: None,
        },
    );
    assert!(
        denied.is_err(),
        "foreign principal must be refused when orienting another principal's session"
    );

    // Advance the authority ledger and confirm orient_session surfaces anchor_moved + invalidations
    // without silently rebasing the workspace.
    let mut dep2 = ReferenceDeployment::open(&root, "site:fss-206-ref", &cx)?;
    let advance_payload = dep2.stage_payload(b"fss-206:advance-payload")?;
    let delta2 = fss_core::EvidenceDelta {
        delta_id: "delta:fss-206:advance:2".to_owned(),
        plane: Plane::Authority,
        family: "sensor_capsule".to_owned(),
        object_id: ObjectId::parse("object:capsule:fss-206:2")?,
        prior_generation: None,
        new_generation: 1,
        payload_digest: advance_payload,
        witness_digest: None,
        validity: CaptureInterval::new(TimestampNs(25_000), TimestampNs(30_000))?,
        operation_id: None,
    };
    let _ = dep2.append_batch(
        BatchId::parse("batch:fss-206:2")?,
        vec![delta2],
        vec![advance_payload],
        &cx,
    )?;
    drop(dep2);

    let drifted = orient_session(
        root.as_path(),
        &OrientSessionRequest {
            session_id: opened.session.session_id.clone(),
            principal: principal.clone(),
            view: AgentView::Brief,
            budget_tokens: None,
        },
    )?;
    assert!(drifted.anchor_moved);
    assert!(!drifted.invalidated.is_empty());
    let drifted_cf = verify_omission_counterfactual(&drifted.orientation.publication)?;
    assert_eq!(drifted_cf.mutants_rejected, drifted_cf.critical_item_count);

    logger.emit(
        "fss-x4a.24.6",
        "fss_206_cold_and_warm_reference_deployment_capsule_and_omission_counterfactual",
        "cold_warm_drift_counterfactual_complete",
        "corr:fss-206:deployment",
        "cognition",
        20602,
        started.elapsed().as_millis() as u64,
        drifted.orientation.open_obligations.len() as u64,
        &brief_1.facet_manifest_digest.to_text(),
        &drifted.orientation.capsule().decision_fingerprint()?.to_text(),
        "ok",
        None,
        &format!(
            "cold/warm/drift orient verified: facets={} brief_cf={}/{} emap_cf={}/{} drifted_cf={}/{}",
            brief_1.composed_facet_count,
            brief_cf.mutants_rejected,
            brief_cf.mutants_tested,
            emap_cf.mutants_rejected,
            emap_cf.mutants_tested,
            drifted_cf.mutants_rejected,
            drifted_cf.mutants_tested,
        ),
    )?;
    fs::remove_dir_all(&root)?;
    Ok(())
}
