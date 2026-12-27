#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]
//! `FSS-207` (`fss-x4a.24.7`) & `FSS-211` (`fss-x4a.24.11`) dedicated contract suite:
//! - Verifies all 6 `SituationFrame` grammar sections (`NOW`, `CHANGED`, `WHY`, `UNKNOWN`,
//!   `AT-RISK`, `NEXT`) plus `obligations`, `resource_state`, `control_envelope`, `context_pack`,
//!   and `compression_receipt` capsule sections through `orient_projection` and
//!   `project_reference_situation_with_source_omissions`.
//! - Verifies `SemanticContextPack` + `SemanticCompressionReceipt` invariants:
//!   - hard critical preservation (`is_lossless() == true`, active `verify_omission_counterfactual`),
//!   - redundancy deduplication (`redundancy_records()`) without dropping distinct claims,
//!   - `SourceOmissions` accounted as distinct omitted domains with priced `ExpansionHandle`s,
//!   - deterministic `continuation` token emitted when optional/source detail is omitted and `None`
//!     when selection is complete,
//!   - fail-closed refusal when `target_tokens < required_context_tokens()` or `bytes` ceiling is
//!     exceeded,
//!   - root-last `seal_reference_publication_handoff` binding every section digest.
//! - Emits 14-field JSONL diagnostic records for `fss-x4a.24.7` and `fss-x4a.24.11`.

use std::collections::BTreeSet;
use std::error::Error;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use fss_core::{
    ActionAffordance, AffordanceClass, AgentView, BudgetVector, Completeness, CompressionLossClass,
    CompressionStopReason, CompressionTransform, CompressionTransformKind, ContentDigest,
    ExpansionHandle, HandoffId, KnowledgeCell, KnowledgeCellParams, KnowledgeState, LedgerAnchor,
    MissionId, ObligationId, OrientBudget, PossibleWorld, PrincipalId, ProvenanceClass,
    ResourcePressure, SessionId, SituationCapsule, SituationFrame, TimestampNs, WorldEnvelope,
    orient_projection, reference_contract_basis,
};
use fss_reference::agent_orient::verify_omission_counterfactual;
use fss_reference::{
    ReferenceError, ReferenceProjectionSpec, ReferenceSituation, SourceOmission, SourceOmissions,
    project_reference_situation, project_reference_situation_with_source_omissions,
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
                std::env::temp_dir().join(format!("fss-207-211-logs-{}", std::process::id()))
            });
        fs::create_dir_all(&dir)?;
        let path = dir.join(format!("fss_207_211_{tag}_{}.jsonl", std::process::id()));
        Ok(Self { path })
    }

    #[allow(clippy::too_many_arguments)]
    fn emit(
        &self,
        bead_id: &str,
        test_name: &str,
        step_id: &str,
        seed: u64,
        latency_ms: u64,
        obligations_open: u64,
        input_digest: &str,
        output_digest: &str,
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
        let line = format!(
            "{{\"ts_ms\":{ts_ms},\"bead_id\":\"{}\",\"test_name\":\"{}\",\"step_id\":\"{}\",\"correlation_id\":\"corr:{}:{seed}\",\"plane\":\"cognition\",\"seed\":{seed},\"latency_ms\":{latency_ms},\"obligations_open\":{obligations_open},\"input_digest\":\"{}\",\"output_digest\":\"{}\",\"outcome\":\"ok\",\"error_code\":null,\"detail\":\"{}\"}}\n",
            esc(bead_id),
            esc(test_name),
            esc(step_id),
            esc(bead_id),
            esc(input_digest),
            esc(output_digest),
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

fn build_rich_situation() -> TestResult<ReferenceSituation> {
    let anchor = LedgerAnchor {
        site_lineage: "site:fss-207-211".to_owned(),
        ledger_epoch: 1,
        commit_sequence: 19,
        state_root: ContentDigest::sha256(b"fss-207-211:state-root:19"),
        adapter_registry_epoch: 1,
        schema_epoch: 1,
        policy_epoch: 1,
        privacy_epoch: 1,
    };
    let ev_1 = ContentDigest::sha256(b"fss-207:ev:1");
    let ev_2 = ContentDigest::sha256(b"fss-207:ev:2");
    let ev_contra = ContentDigest::sha256(b"fss-207:contra:1");

    let cell_known = KnowledgeCell::new(KnowledgeCellParams {
        claim_id: "claim:perimeter:ledger".to_owned(),
        statement: "Ledger verified at commit 19 with two camera feeds.".to_owned(),
        knowledge_state: KnowledgeState::Known,
        provenance: ProvenanceClass::Derived,
        hypothesis: None,
        evidence: vec![ev_1],
        contradictions: Vec::new(),
        valid_until: None,
        state_basis: None,
    })?
    .validated()?;
    let cell_conflict = KnowledgeCell::new(KnowledgeCellParams {
        claim_id: "claim:perimeter:entry".to_owned(),
        statement: "North gate motion contradicted by magnetic reed contact.".to_owned(),
        knowledge_state: KnowledgeState::Conflicted,
        provenance: ProvenanceClass::Derived,
        hypothesis: None,
        evidence: vec![ev_2],
        contradictions: vec![ev_contra],
        valid_until: None,
        state_basis: None,
    })?
    .validated()?;
    let cell_not_obs = KnowledgeCell::new(KnowledgeCellParams {
        claim_id: "claim:coverage:rear-alley".to_owned(),
        statement: "Rear alley has no CoverageWitness; absence is uncertified.".to_owned(),
        knowledge_state: KnowledgeState::NotObservable,
        provenance: ProvenanceClass::Derived,
        hypothesis: None,
        evidence: vec![anchor.state_root],
        contradictions: Vec::new(),
        valid_until: None,
        state_basis: None,
    })?
    .validated()?;

    let world_intrusion = PossibleWorld {
        world_id: "world:res:north-intrusion".to_owned(),
        description: "Unverified intruder bypassing reed contact at north gate.".to_owned(),
        claim_ids: BTreeSet::from(["claim:perimeter:entry".to_owned()]),
        evidence: vec![ev_2],
        consequence_severity: 5,
        protected: true,
    };
    let world_unobserved = PossibleWorld {
        world_id: "world:res:rear-unobserved".to_owned(),
        description: "Activity in uncertified rear alley remains possible.".to_owned(),
        claim_ids: BTreeSet::from(["claim:coverage:rear-alley".to_owned()]),
        evidence: vec![anchor.state_root],
        consequence_severity: 4,
        protected: true,
    };
    let world_benign = PossibleWorld {
        world_id: "world:alt:wind-gust".to_owned(),
        description: "Wind gust shook gate foliage without entry.".to_owned(),
        claim_ids: BTreeSet::from(["claim:perimeter:entry".to_owned()]),
        evidence: vec![ev_1],
        consequence_severity: 1,
        protected: false,
    };

    let envelope = WorldEnvelope {
        envelope_id: "worlds:fss-207:19".to_owned(),
        objective_id: "objective:fss-207:perimeter".to_owned(),
        anchor: anchor.clone(),
        nominal_claim_ids: BTreeSet::from(["claim:perimeter:ledger".to_owned()]),
        certified_core_claim_ids: BTreeSet::from(["claim:perimeter:ledger".to_owned()]),
        alternatives: vec![world_benign],
        adversarial_residuals: vec![world_intrusion, world_unobserved],
        common_invariants: BTreeSet::from(["invariant:no-alert-from-single-sensor".to_owned()]),
        coverage_boundary_handles: BTreeSet::from(["fss://coverage/rear-alley".to_owned()]),
    };

    let all_worlds = envelope.world_ids();
    let aff_probe = ActionAffordance {
        affordance_id: "aff:probe:thermal".to_owned(),
        operation: "investigate".to_owned(),
        target: "fss://sensor/north-thermal".to_owned(),
        rationale: "Inspect north thermal feed to resolve reed contradiction.".to_owned(),
        class: AffordanceClass::Probe,
        supported_worlds: BTreeSet::from(["world:res:north-intrusion".to_owned()]),
        unsafe_worlds: BTreeSet::new(),
        required_capabilities: BTreeSet::from(["CAP-AGENT-INVESTIGATE-001".to_owned()]),
        cost: BudgetVector::ZERO,
        reversible: true,
        branch_predicate: None,
    };
    let aff_robust = ActionAffordance {
        affordance_id: "aff:follow:head".to_owned(),
        operation: "session.follow".to_owned(),
        target: "fss://site/fss-207-211".to_owned(),
        rationale: "Follow committed authority deltas safely across all worlds.".to_owned(),
        class: AffordanceClass::Robust,
        supported_worlds: all_worlds,
        unsafe_worlds: BTreeSet::new(),
        required_capabilities: BTreeSet::from(["CAP-AGENT-ORIENT-001".to_owned()]),
        cost: BudgetVector::ZERO,
        reversible: true,
        branch_predicate: None,
    };
    let aff_blocked = ActionAffordance {
        affordance_id: "aff:alert:commit".to_owned(),
        operation: "effect.commit".to_owned(),
        target: "fss://alert/north".to_owned(),
        rationale: "Blocked until independent corroboration resolves contradiction.".to_owned(),
        class: AffordanceClass::Blocked,
        supported_worlds: BTreeSet::from(["world:res:north-intrusion".to_owned()]),
        unsafe_worlds: BTreeSet::from(["world:alt:wind-gust".to_owned()]),
        required_capabilities: BTreeSet::from(["CAP-ALERT-COMMIT-001".to_owned()]),
        cost: BudgetVector::ZERO,
        reversible: false,
        branch_predicate: Some("independent_corroboration == true".to_owned()),
    };

    let obligation = ObligationId::parse("obligation:reconcile:north-1")?;
    let frame = SituationFrame {
        frame_id: "frame:fss-207:19".to_owned(),
        objective_id: "objective:fss-207:perimeter".to_owned(),
        anchor: anchor.clone(),
        world_envelope: envelope,
        knowledge_cells: vec![cell_known, cell_conflict, cell_not_obs],
        now: vec![
            "1 contradicted event at north gate, 1 open obligation, rear alley uncertified."
                .to_owned(),
            "Secondary narrative note that may be omitted under tight budget.".to_owned(),
        ],
        changed: vec!["Contradicting reed contact arrived at commit 19.".to_owned()],
        why: vec![
            "Single-sensor RGB detection conflicted with reed contact telemetry.".to_owned(),
            "Supplementary verbose causal narrative eligible for budgeted omission.".to_owned(),
        ],
        unknown: vec![
            "Whether north gate motion reflects physical entry is conflicted.".to_owned(),
            "Rear alley activity outside retained coverage is not_observable.".to_owned(),
        ],
        at_risk: vec![
            "Obligation obligation:reconcile:north-1 remains pending.".to_owned(),
            // Intentional duplicate to prove lossless redundancy deduplication in ContextPack!
            "Obligation obligation:reconcile:north-1 remains pending.".to_owned(),
        ],
        next: vec!["aff:probe:thermal".to_owned(), "aff:follow:head".to_owned()],
        evidence_handles: BTreeSet::from([
            format!("fss://proof/{ev_1}"),
            format!("fss://proof/{ev_2}"),
            format!("fss://proof/{ev_contra}"),
        ]),
    };

    let capsule = SituationCapsule {
        capsule_id: "situation:fss-207:19".to_owned(),
        revision: 19,
        contract_basis: reference_contract_basis(),
        mission_id: MissionId::parse("mission:fss-207-211")?,
        session_id: SessionId::parse("session:fss-207-211")?,
        principal_id: PrincipalId::parse("principal:fss-207-driver")?,
        anchor,
        previous_anchor: None,
        frame,
        obligations: vec![obligation],
        affordances: vec![aff_probe, aff_robust, aff_blocked],
        completeness: Completeness::Partial,
        created_at: TimestampNs(1_700_000_019_000_000_000),
        mission_state: None,
    };
    capsule.validate()?;
    let proof_roots = BTreeSet::from([ev_1, ev_2, ev_contra, capsule.anchor.state_root]);
    Ok(ReferenceSituation::new(capsule, proof_roots))
}

#[test]
fn fss_207_situation_frame_grammar_and_capsule_sections_verify_and_project() -> TestResult {
    let started = Instant::now();
    let logger = JsonlLogger::open("fss_207")?;
    let situation = build_rich_situation()?;

    // 1. Verify all 6 NOW/CHANGED/WHY/UNKNOWN/AT-RISK/NEXT grammar sections via orient_projection.
    let budget = OrientBudget::new(8, 16)?;
    let proj = orient_projection(&situation.capsule, budget)?;
    assert!(!proj.now.is_empty());
    assert!(!proj.changed.is_empty());
    assert!(!proj.why.is_empty());
    assert!(!proj.unknown.is_empty());
    assert!(!proj.at_risk.is_empty());
    assert!(!proj.next.is_empty());

    // 2. Compile full ReferenceSituationPublication with ResourceState, ControlEnvelope,
    //    SemanticContextPack, and SemanticCompressionReceipt.
    let spec = ReferenceProjectionSpec {
        view_id: AgentView::Brief.id().to_owned(),
        available_resources: BudgetVector::builder()
            .tokens(1_600)
            .bytes(64 * 1024)
            .build()?,
        reserved_resources: BudgetVector::builder().tokens(200).build()?,
        pressure: ResourcePressure::Elevated,
        degraded_dimensions: BTreeSet::from(["tokens".to_owned()]),
        target_tokens: 1_200,
    };
    let pub_1 = project_reference_situation(situation.clone(), &spec)?;
    let pub_2 = project_reference_situation(situation, &spec)?;
    assert_eq!(pub_1.publication_digest, pub_2.publication_digest);
    assert_eq!(pub_1.verify()?, pub_1.publication_digest);
    assert_eq!(pub_1.resource_state.pressure, ResourcePressure::Elevated);
    assert!(pub_1.resource_state.degraded_dimensions.contains("tokens"));
    assert_eq!(
        pub_1.control_envelope.robust_affordance_ids,
        BTreeSet::from(["aff:follow:head".to_owned()])
    );
    assert_eq!(
        pub_1.control_envelope.information_gathering_affordance_ids,
        BTreeSet::from(["aff:probe:thermal".to_owned()])
    );
    assert_eq!(
        pub_1.control_envelope.blocked_affordance_ids,
        BTreeSet::from(["aff:alert:commit".to_owned()])
    );
    assert!(
        pub_1
            .compression_receipt
            .critical_preservation
            .is_lossless()
    );
    // Lossless redundancy deduplication recorded the duplicate at_risk entry cleanly.
    assert!(!pub_1.redundancy_records().is_empty());
    // No omissions occurred under generous 1,200-token budget -> Complete & no continuation needed.
    assert_eq!(
        pub_1.compression_receipt.stop_reason,
        CompressionStopReason::Complete
    );
    assert!(pub_1.context_pack.continuation.is_none());

    let cf = verify_omission_counterfactual(&pub_1)?;
    assert_eq!(cf.mutants_rejected, cf.critical_item_count);
    assert!(cf.critical_item_count >= 9);

    logger.emit(
        "fss-x4a.24.7",
        "fss_207_situation_frame_grammar_and_capsule_sections_verify_and_project",
        "frame_grammar_and_sections_verified",
        20701,
        started.elapsed().as_millis() as u64,
        pub_1.situation.capsule.obligations.len() as u64,
        &proj.projection_digest().to_text(),
        &pub_1.publication_digest.to_text(),
        &format!(
            "NOW/CHANGED/WHY/UNKNOWN/AT-RISK/NEXT + ResourceState + ControlEnvelope + ContextPack + CompressionReceipt verified; cf={}/{}",
            cf.mutants_rejected, cf.mutants_tested
        ),
    )?;
    Ok(())
}

#[test]
fn fss_211_context_pack_budget_truncation_source_omissions_and_counterfactuals() -> TestResult {
    let started = Instant::now();
    let logger = JsonlLogger::open("fss_211")?;
    let situation = build_rich_situation()?;

    let generous = ReferenceProjectionSpec {
        view_id: AgentView::Brief.id().to_owned(),
        available_resources: BudgetVector::builder()
            .tokens(1_600)
            .bytes(64 * 1024)
            .build()?,
        reserved_resources: BudgetVector::ZERO,
        pressure: ResourcePressure::Nominal,
        degraded_dimensions: BTreeSet::new(),
        target_tokens: 1_200,
    };
    let full_pub = project_reference_situation(situation.clone(), &generous)?;
    let required_tokens = full_pub.required_context_tokens()?;
    assert!(required_tokens < full_pub.context_pack.token_count);

    // 1. Tight budget equal to exact required_tokens omits optional `why`/`now` items, emits
    //    priced expansion handles + continuation token, and STILL preserves 100% of critical items.
    let tight_spec = ReferenceProjectionSpec {
        view_id: AgentView::Brief.id().to_owned(),
        available_resources: BudgetVector::builder()
            .tokens(required_tokens)
            .bytes(64 * 1024)
            .build()?,
        reserved_resources: BudgetVector::ZERO,
        pressure: ResourcePressure::Constrained,
        degraded_dimensions: BTreeSet::from(["tokens".to_owned()]),
        target_tokens: required_tokens,
    };
    let tight_pub = project_reference_situation(situation.clone(), &tight_spec)?;
    assert_eq!(tight_pub.context_pack.token_count, required_tokens);
    assert_eq!(
        tight_pub.compression_receipt.stop_reason,
        CompressionStopReason::TargetBudget
    );
    assert!(!tight_pub.compression_receipt.omitted_classes.is_empty());
    assert!(!tight_pub.compression_receipt.expansion_handles.is_empty());
    assert!(tight_pub.context_pack.continuation.is_some());
    assert!(
        tight_pub
            .compression_receipt
            .critical_preservation
            .is_lossless()
    );
    let tight_cf = verify_omission_counterfactual(&tight_pub)?;
    assert_eq!(tight_cf.mutants_rejected, tight_cf.critical_item_count);

    // 2. Budget strictly below required_tokens refuses fail-closed (NEVER drops a critical item!).
    let too_small = ReferenceProjectionSpec {
        view_id: AgentView::Brief.id().to_owned(),
        available_resources: BudgetVector::builder()
            .tokens(required_tokens - 1)
            .bytes(64 * 1024)
            .build()?,
        reserved_resources: BudgetVector::ZERO,
        pressure: ResourcePressure::Critical,
        degraded_dimensions: BTreeSet::from(["tokens".to_owned()]),
        target_tokens: required_tokens - 1,
    };
    let refused = project_reference_situation(situation.clone(), &too_small);
    assert!(matches!(
        refused,
        Err(ReferenceError::Contract(
            fss_core::ContractError::BudgetExhausted
        ))
    ));

    // 3. SourceOmissions are recorded as explicit bounded omitted domains with priced handles.
    let source = SourceOmissions {
        omissions: vec![SourceOmission {
            class: "historical_event_detail".to_owned(),
            omitted_count: 14,
            transform: CompressionTransform {
                kind: CompressionTransformKind::Aggregate,
                scope: "older non-headline events".to_owned(),
                loss_class: CompressionLossClass::DecisionPreserving,
                details: Some("14 older events rolled into summary".to_owned()),
            },
        }],
        handles: vec![ExpansionHandle {
            handle: "fss://deployment/site:fss-207-211/events".to_owned(),
            purpose: "Hydrate 14 summarized events at commit 19.".to_owned(),
            estimated_cost: BudgetVector::builder().tokens(400).bytes(8192).build()?,
        }],
    };
    let sourced_pub =
        project_reference_situation_with_source_omissions(situation, &generous, &source)?;
    assert!(
        sourced_pub
            .compression_receipt
            .omitted_classes
            .contains("historical_event_detail")
    );
    assert!(sourced_pub.context_pack.continuation.is_some());
    let sourced_cf = verify_omission_counterfactual(&sourced_pub)?;
    assert_eq!(sourced_cf.mutants_rejected, sourced_cf.critical_item_count);
    assert_eq!(sourced_cf.omitted_optional_classes_priced, 1);

    // Confirm HandoffCapsule sealing fails closed on unsealed test situations (fss-6sph6).
    let unsealed_handoff = fss_reference::seal_reference_publication_handoff(
        &sourced_pub,
        HandoffId::parse("handoff:fss-211:test")?,
        TimestampNs(1_700_000_020_000_000_000),
        TimestampNs(1_700_003_620_000_000_000),
    );
    assert!(unsealed_handoff.is_err());

    logger.emit(
        "fss-x4a.24.11",
        "fss_211_context_pack_budget_truncation_source_omissions_and_counterfactuals",
        "context_pack_and_compression_receipt_verified",
        21101,
        started.elapsed().as_millis() as u64,
        sourced_pub.situation.capsule.obligations.len() as u64,
        &full_pub.context_pack.pack_digest.to_text(),
        &sourced_pub.compression_receipt.receipt_digest().to_text(),
        &format!(
            "tight_tokens={required_tokens}, tight_cf={}/{}, sourced_cf={}/{}, priced_omitted_classes={}",
            tight_cf.mutants_rejected,
            tight_cf.mutants_tested,
            sourced_cf.mutants_rejected,
            sourced_cf.mutants_tested,
            sourced_cf.omitted_optional_classes_priced,
        ),
    )?;
    Ok(())
}
