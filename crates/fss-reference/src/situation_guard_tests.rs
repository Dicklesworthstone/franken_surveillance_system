use std::error::Error;
use std::fs;

use fss_core::{
    CapsuleId, CaptureInterval, Completeness, ContentDigest, ContractBasis,
    ContractBasisRegistryBytes, EffectJournal, EffectState, EventId, IdempotencyKey, KnowledgeCell,
    KnowledgeCellParams, KnowledgeState, MissionId, ObligationId, OperationId, PrincipalId,
    ProbabilityInterval, ProvenanceClass, SensorId, SessionId, TimestampNs,
};
use fss_ledger::{DurableReferenceLedger, IncompleteTailPolicy};
use fss_object::{InMemoryObjectStore, ObjectLimits};

use crate::{
    AlertDispatchTimes, DeliveryPlan, MockModelScript, MockModelSpec, MockSemanticLabel,
    PrepareAlertParams, ReferenceAlertPlan, ReferenceError, ReferenceEventReceipt,
    ReferenceModelObservation, ReferencePolicyDecision, ReferenceSituationRequest,
    VirtualCameraSpec, compile_reference_situation,
    compile_reference_situation_with_operation_receipt, evaluate_unknown_presence,
    execute_mock_model, prepare_reference_alert, publish_reference_event, run_reference_capture,
};

const CAPABILITY_EFFECT_RECONCILE: &str = "capability:effect.reconcile";
const EFFECT_STATUS_AFFORDANCE: &str = "affordance:alert:effect-status";

struct GuardHarness {
    path: std::path::PathBuf,
    objects: InMemoryObjectStore,
    authority: DurableReferenceLedger,
}

impl GuardHarness {
    fn new(name: &str) -> Result<Self, Box<dyn Error>> {
        let path = std::env::temp_dir().join(format!(
            "fss-reference-situation-guard-{}-{name}.journal",
            std::process::id()
        ));
        let _ = fs::remove_file(&path);
        Ok(Self {
            authority: DurableReferenceLedger::open(
                &path,
                format!("site:situation-guard:{name}"),
                IncompleteTailPolicy::Reject,
            )?,
            objects: InMemoryObjectStore::new(ObjectLimits::new(2048, 32 * 1024 * 1024)),
            path,
        })
    }

    fn corroborated(
        &mut self,
        name: &str,
    ) -> Result<(ReferencePolicyDecision, ReferenceEventReceipt), Box<dyn Error>> {
        let mut observations = Vec::new();
        for (index, domain) in ["power:alpha", "power:beta"].iter().enumerate() {
            let spec = VirtualCameraSpec {
                capture_id: CapsuleId::parse(format!("capture:situation-guard:{name}:{index}"))?,
                sensor_id: SensorId::parse(format!("sensor:situation-guard:{name}:{index}"))?,
                seed: 71 + index as u64,
                packet_count: 3,
                packet_bytes: 32,
                start_ns: 1_000_000 * index as i128,
                period_ns: 1_000_000,
                uncertainty_ns: 100,
            };
            let capture = run_reference_capture(
                &spec,
                &DeliveryPlan::identity(spec.packet_count)?,
                &mut self.objects,
                &mut self.authority,
            )?;
            let result = execute_mock_model(
                &MockModelSpec::new(
                    format!("mock:situation-guard:{name}:{index}:v1"),
                    MockModelScript::Fixed {
                        label: MockSemanticLabel::PersonLike,
                        probability: ProbabilityInterval::new(0.9, 1.0)?,
                    },
                )?,
                &capture,
                &mut self.objects,
            )?;
            let first = capture
                .source_packets
                .first()
                .ok_or(ReferenceError::InvalidSpec("source_packet_count"))?;
            let last = capture
                .source_packets
                .last()
                .ok_or(ReferenceError::InvalidSpec("source_packet_count"))?;
            observations.push(ReferenceModelObservation::new(
                result,
                *domain,
                CaptureInterval::new(first.capture.earliest, last.capture.latest)?,
            )?);
        }
        let decision = evaluate_unknown_presence(
            EventId::parse(format!("event:situation-guard:{name}"))?,
            observations,
        )?;
        let receipt = publish_reference_event(&decision, &mut self.objects, &mut self.authority)?;
        Ok((decision, receipt))
    }

    fn cleanup(self) {
        let path = self.path.clone();
        drop(self);
        let _ = fs::remove_file(path);
    }
}

fn request<'a>(
    decision: &'a ReferencePolicyDecision,
    receipt: &'a ReferenceEventReceipt,
    capabilities: &[&str],
) -> Result<ReferenceSituationRequest<'a>, fss_core::ContractError> {
    Ok(ReferenceSituationRequest {
        mission_id: MissionId::parse("mission:situation-guard:test")?,
        session_id: SessionId::parse("session:situation-guard:test")?,
        principal_id: PrincipalId::parse("principal:situation-guard:test")?,
        objective_id: "objective:protect-reference-boundary".to_owned(),
        revision: 1,
        contract_basis: ContractBasis::from_registry_bytes(
            ContractBasisRegistryBytes::new(
                b"schemas",
                b"operations",
                b"views",
                b"capabilities",
                b"errors",
                b"costs",
                "fss-reference:test",
            )
            .with_accepted_nightly("nightly-2026-08-31"),
        ),
        previous_anchor: None,
        predecessor_publication: None,
        decision,
        event_receipt: receipt,
        alert_plan: None,
        alert_outcome: None,
        coverage_witness: None,
        coverage_record: None,
        available_capabilities: capabilities
            .iter()
            .map(|value| (*value).to_owned())
            .collect(),
        created_at: TimestampNs(1_000),
    })
}

fn prepare(
    decision: &ReferencePolicyDecision,
    receipt: &ReferenceEventReceipt,
    authority: &DurableReferenceLedger,
    journal: &mut EffectJournal,
    name: &str,
) -> Result<ReferenceAlertPlan, Box<dyn Error>> {
    Ok(prepare_reference_alert(
        PrepareAlertParams {
            decision,
            event_receipt: receipt,
            authority,
            operation_id: OperationId::parse(format!("operation:situation-guard:{name}"))?,
            idempotency_key: IdempotencyKey::parse(format!("idempotency:situation-guard:{name}"))?,
            obligation_id: ObligationId::parse(format!("obligation:situation-guard:{name}"))?,
            channel: "operator:oncall".to_owned(),
            now: TimestampNs(100),
        },
        journal,
    )?)
}

#[test]
fn plan_without_receipt_never_exposes_commit() -> Result<(), Box<dyn Error>> {
    let mut harness = GuardHarness::new("missing-receipt")?;
    let (decision, receipt) = harness.corroborated("missing-receipt")?;
    let mut journal = EffectJournal::new();
    let plan = prepare(
        &decision,
        &receipt,
        &harness.authority,
        &mut journal,
        "missing-receipt",
    )?;
    let mut projection_request = request(
        &decision,
        &receipt,
        &["capability:alert.commit", CAPABILITY_EFFECT_RECONCILE],
    )?;
    projection_request.alert_plan = Some(&plan);
    let situation = compile_reference_situation(projection_request, &harness.authority)?;

    assert!(
        situation
            .capsule
            .affordances
            .iter()
            .all(|affordance| affordance.operation != "commit")
    );
    assert_eq!(
        situation.capsule.frame.next,
        vec![EFFECT_STATUS_AFFORDANCE.to_owned()]
    );
    assert_eq!(situation.capsule.completeness, Completeness::Partial);
    harness.cleanup();
    Ok(())
}

#[test]
fn exact_prepared_receipt_preserves_commit() -> Result<(), Box<dyn Error>> {
    let mut harness = GuardHarness::new("prepared")?;
    let (decision, receipt) = harness.corroborated("prepared")?;
    let mut journal = EffectJournal::new();
    let plan = prepare(
        &decision,
        &receipt,
        &harness.authority,
        &mut journal,
        "prepared",
    )?;
    let operation_receipt = journal
        .operation(&plan.intent.operation_id)
        .ok_or(fss_core::ContractError::NotFound)?
        .clone();
    let mut projection_request = request(
        &decision,
        &receipt,
        &["capability:alert.commit", CAPABILITY_EFFECT_RECONCILE],
    )?;
    projection_request.alert_plan = Some(&plan);
    let situation = compile_reference_situation_with_operation_receipt(
        projection_request,
        &operation_receipt,
        &harness.authority,
        &journal,
    )?;

    assert_eq!(operation_receipt.state, EffectState::Prepared);
    assert!(
        situation
            .capsule
            .affordances
            .iter()
            .any(|affordance| affordance.operation == "commit")
    );
    assert!(
        situation
            .proof_roots
            .contains(&operation_receipt.receipt_digest())
    );
    harness.cleanup();
    Ok(())
}

#[test]
fn forged_prepared_receipt_is_rejected() -> Result<(), Box<dyn Error>> {
    let mut harness = GuardHarness::new("forged")?;
    let (decision, receipt) = harness.corroborated("forged")?;
    let mut journal = EffectJournal::new();
    let plan = prepare(
        &decision,
        &receipt,
        &harness.authority,
        &mut journal,
        "forged",
    )?;
    let mut forged = journal
        .operation(&plan.intent.operation_id)
        .ok_or(fss_core::ContractError::NotFound)?
        .clone();
    forged.committed_at = Some(TimestampNs(101));
    let mut projection_request = request(
        &decision,
        &receipt,
        &["capability:alert.commit", CAPABILITY_EFFECT_RECONCILE],
    )?;
    projection_request.alert_plan = Some(&plan);

    assert!(matches!(
        compile_reference_situation_with_operation_receipt(
            projection_request,
            &forged,
            &harness.authority,
            &journal,
        ),
        Err(ReferenceError::InvalidSpec(
            "situation_operation_receipt_integrity"
        ))
    ));
    harness.cleanup();
    Ok(())
}

#[test]
fn committed_receipt_exposes_status_instead_of_commit() -> Result<(), Box<dyn Error>> {
    let mut harness = GuardHarness::new("committed")?;
    let (decision, receipt) = harness.corroborated("committed")?;
    let mut journal = EffectJournal::new();
    let plan = prepare(
        &decision,
        &receipt,
        &harness.authority,
        &mut journal,
        "committed",
    )?;
    let operation_receipt = journal
        .transition(
            &plan.intent.operation_id,
            EffectState::Committed,
            TimestampNs(101),
            None,
            None,
        )?
        .clone();
    let mut projection_request = request(
        &decision,
        &receipt,
        &["capability:alert.commit", CAPABILITY_EFFECT_RECONCILE],
    )?;
    projection_request.alert_plan = Some(&plan);
    let situation = compile_reference_situation_with_operation_receipt(
        projection_request,
        &operation_receipt,
        &harness.authority,
        &journal,
    )?;

    assert!(
        situation
            .capsule
            .affordances
            .iter()
            .all(|affordance| affordance.operation != "commit")
    );
    assert_eq!(
        situation.capsule.frame.next,
        vec![EFFECT_STATUS_AFFORDANCE.to_owned()]
    );
    assert!(
        situation
            .capsule
            .frame
            .at_risk
            .iter()
            .any(|statement| statement.contains("before any new dispatch"))
    );
    harness.cleanup();
    Ok(())
}

// fss-deir9 G1: the local-state cell records the local journal state, not a proved external
// outcome, so a non-terminal local receipt is never a terminal effect.

pub(crate) fn guard_projection_spec() -> Result<crate::ReferenceProjectionSpec, Box<dyn Error>> {
    Ok(crate::ReferenceProjectionSpec {
        view_id: "AVIEW-001".to_owned(),
        available_resources: fss_core::BudgetVector::builder()
            .latency_ms(10_000)
            .tokens(50_000)
            .bytes(2_000_000)
            .model_calls(10)
            .cpu_millis(10_000)
            .accelerator_millis(10_000)
            .energy_millijoules(1_000_000)
            .network_bytes(1_000_000)
            .storage_operations(10_000)
            .privacy_exposure(10.0)
            .operator_attention_seconds(1_000.0)
            .build()?,
        reserved_resources: fss_core::BudgetVector::builder()
            .latency_ms(100)
            .tokens(100)
            .bytes(1_000)
            .storage_operations(1)
            .build()?,
        pressure: fss_core::ResourcePressure::Nominal,
        degraded_dimensions: std::collections::BTreeSet::new(),
        target_tokens: 25_000,
    })
}

/// The cancel-request evidence of a dispatch refused before the authority ledger moved: the
/// prepared authority anchor is also the anchor at refusal (fss-thzlz).
fn unmoved_cancel_evidence(plan: &ReferenceAlertPlan) -> fss_core::ContentDigest {
    crate::alert_cancel_proof(
        &plan.intent.operation_id,
        &plan.authority_anchor,
        &plan.authority_anchor,
    )
}

/// Drives the plan's operation through legal journal transitions into `state`.
fn receipt_in_state(
    journal: &mut EffectJournal,
    plan: &ReferenceAlertPlan,
    state: EffectState,
) -> Result<fss_core::OperationReceipt, Box<dyn Error>> {
    let observed = fss_core::ContentDigest::sha256(b"situation-guard-observation");
    let committed = (EffectState::Committed, None, None);
    let accepted = (EffectState::AdapterAccepted, None, None);
    let observation = (EffectState::Observed, Some(observed), None);
    let steps: Vec<(EffectState, Option<fss_core::ContentDigest>, Option<String>)> = match state {
        EffectState::Prepared => Vec::new(),
        EffectState::Committed => vec![committed],
        EffectState::AdapterAccepted => vec![committed, accepted],
        EffectState::Observed => vec![committed, accepted, observation],
        EffectState::Verified => vec![
            committed,
            accepted,
            observation,
            (EffectState::Verified, Some(observed), None),
        ],
        EffectState::Failed => vec![
            committed,
            (
                EffectState::Failed,
                Some(observed),
                Some("provider_rejected".to_owned()),
            ),
        ],
        EffectState::Indeterminate => vec![
            committed,
            (
                EffectState::Indeterminate,
                None,
                Some("provider_timeout".to_owned()),
            ),
        ],
        // A cancellation carries its cancel-request evidence, never a bare digest (fss-thzlz).
        EffectState::Cancelled => Vec::new(),
    };
    let mut now = 100;
    for (next, digest, error) in steps {
        now += 1;
        let _ = journal.transition(
            &plan.intent.operation_id,
            next,
            TimestampNs(now),
            digest,
            error,
        )?;
    }
    if state == EffectState::Cancelled {
        let _ = journal.cancel(
            &plan.intent.operation_id,
            TimestampNs(101),
            unmoved_cancel_evidence(plan),
            None,
        )?;
    }
    Ok(journal
        .operation(&plan.intent.operation_id)
        .ok_or(fss_core::ContractError::NotFound)?
        .clone())
}

/// Compares the plan-only publication with the publication bound to a local receipt in `state`
/// and no canonical outcome.
fn local_receipt_delta(state: EffectState) -> Result<fss_core::MeaningfulDelta, Box<dyn Error>> {
    let name = format!("local-{}", state.as_str().replace('_', "-"));
    local_receipt_delta_via(&name, |journal, plan| {
        let operation_receipt = receipt_in_state(journal, plan, state)?;
        assert_eq!(operation_receipt.state, state);
        Ok(operation_receipt)
    })
}

type ReceiptResult = Result<fss_core::OperationReceipt, Box<dyn Error>>;

/// Like [`local_receipt_delta`], with the local receipt produced by `build` from the prepared plan.
fn local_receipt_delta_via<F>(
    name: &str,
    build: F,
) -> Result<fss_core::MeaningfulDelta, Box<dyn Error>>
where
    F: FnOnce(&mut EffectJournal, &ReferenceAlertPlan) -> ReceiptResult,
{
    let mut harness = GuardHarness::new(name)?;
    let (decision, receipt) = harness.corroborated(name)?;
    let mut journal = EffectJournal::new();
    let plan = prepare(&decision, &receipt, &harness.authority, &mut journal, name)?;
    let operation_receipt = build(&mut journal, &plan)?;
    let capabilities = ["capability:alert.commit", CAPABILITY_EFFECT_RECONCILE];

    let mut basis_request = request(&decision, &receipt, &capabilities)?;
    basis_request.alert_plan = Some(&plan);
    let basis = crate::project_reference_situation(
        compile_reference_situation(basis_request, &harness.authority)?,
        &guard_projection_spec()?,
    )?;
    let mut result_request = request(&decision, &receipt, &capabilities)?;
    result_request.alert_plan = Some(&plan);
    result_request.predecessor_publication = Some(basis.publication_digest);
    crate::record_reference_publication(&mut harness.authority, &basis)?;
    let result = crate::project_reference_situation(
        compile_reference_situation_with_operation_receipt(
            result_request,
            &operation_receipt,
            &harness.authority,
            &journal,
        )?,
        &guard_projection_spec()?,
    )?;
    crate::record_reference_publication(&mut harness.authority, &result)?;
    let delta = crate::classify_reference_meaningful_delta_in_lineage(
        &basis,
        &result,
        &harness.authority,
        None,
    )?;
    harness.cleanup();
    Ok(delta)
}

/// The reviewer's probe, extended to every operation state the guard accepts short of a terminal
/// one: the local receipt is effect uncertainty and never a terminal transition.
#[test]
fn non_terminal_local_receipt_without_outcome_is_effect_uncertainty_not_terminal()
-> Result<(), Box<dyn Error>> {
    for state in [
        EffectState::Prepared,
        EffectState::Committed,
        EffectState::AdapterAccepted,
        EffectState::Observed,
        EffectState::Indeterminate,
    ] {
        let delta = local_receipt_delta(state)?;
        assert!(
            !delta
                .classes
                .contains(&fss_core::MeaningfulDeltaClass::TerminalTransition),
            "{} local receipt without an outcome is not terminal: {:?}",
            state.as_str(),
            delta.classes
        );
        assert!(
            delta
                .classes
                .contains(&fss_core::MeaningfulDeltaClass::EffectUncertainty),
            "{} local receipt without an outcome is effect uncertainty: {:?}",
            state.as_str(),
            delta.classes
        );
        assert!(
            delta
                .effect_uncertainty_changes
                .iter()
                .any(|change| change.contains(":local-state")),
            "{} local receipt must name the local-state claim: {:?}",
            state.as_str(),
            delta.effect_uncertainty_changes
        );
        delta.validate()?;
    }
    Ok(())
}

/// Control: a terminal local receipt is a proved terminal postcondition.
#[test]
fn terminal_local_receipt_is_a_terminal_effect() -> Result<(), Box<dyn Error>> {
    // A cancelled local receipt is terminal only when the guard admits its cancellation: a v2
    // cancellation read from the durable journal (asserted in the v2 durable test). A v3
    // cancellation the ledger did not displace is refused, never projected (fss-thzlz, rthz2 H2).
    for state in [EffectState::Verified, EffectState::Failed] {
        let delta = local_receipt_delta(state)?;
        assert!(
            delta
                .classes
                .contains(&fss_core::MeaningfulDeltaClass::TerminalTransition),
            "{} local receipt is terminal: {:?}",
            state.as_str(),
            delta.classes
        );
        assert!(
            !delta
                .effect_uncertainty_changes
                .iter()
                .any(|change| change.contains(":local-state")),
            "{} local receipt carries no local-state uncertainty: {:?}",
            state.as_str(),
            delta.effect_uncertainty_changes
        );
        delta.validate()?;
    }
    Ok(())
}

// fss-deir9 F3/F4: the guard accepts exactly the receipts the effect journal produces.

/// The receipt the journal reaches through reconciliation: committed, indeterminate with a
/// reason, then observed and reconciled to verified, keeping the reason as provenance.
fn reconciled_verified_receipt(
    journal: &mut EffectJournal,
    plan: &ReferenceAlertPlan,
) -> ReceiptResult {
    let operation_id = &plan.intent.operation_id;
    let observed = fss_core::ContentDigest::sha256(b"situation-guard-reconciled-observation");
    let _ = journal.transition(
        operation_id,
        EffectState::Committed,
        TimestampNs(101),
        None,
        None,
    )?;
    let _ = journal.mark_indeterminate(operation_id, TimestampNs(102), "provider_timeout")?;
    let _ = journal.transition(
        operation_id,
        EffectState::Observed,
        TimestampNs(103),
        Some(observed),
        None,
    )?;
    let reconciled = journal
        .reconcile_verified(operation_id, observed, TimestampNs(104))?
        .clone();
    assert_eq!(reconciled.state, EffectState::Verified);
    assert_eq!(reconciled.error_code.as_deref(), Some("provider_timeout"));
    assert_eq!(
        reconciled.indeterminate_reason,
        Some(fss_core::IndeterminateEffectReason::Recorded(
            "provider_timeout".to_owned()
        ))
    );
    Ok(reconciled)
}

#[test]
fn reconciled_verified_receipt_compiles_to_a_terminal_effect() -> Result<(), Box<dyn Error>> {
    let delta = local_receipt_delta_via("reconciled-verified", reconciled_verified_receipt)?;
    assert!(
        delta
            .classes
            .contains(&fss_core::MeaningfulDeltaClass::TerminalTransition),
        "a reconciled verified receipt is terminal: {:?}",
        delta.classes
    );
    assert!(
        !delta
            .effect_uncertainty_changes
            .iter()
            .any(|change| change.contains(":local-state")),
        "a reconciled verified receipt carries no local-state uncertainty: {:?}",
        delta.effect_uncertainty_changes
    );
    delta.validate()?;
    Ok(())
}

#[test]
fn cancelled_receipt_must_carry_the_journal_cancellation_proof() -> Result<(), Box<dyn Error>> {
    let name = "cancelled-proofless";
    let mut harness = GuardHarness::new(name)?;
    let (decision, receipt) = harness.corroborated(name)?;
    let mut journal = EffectJournal::new();
    let plan = prepare(&decision, &receipt, &harness.authority, &mut journal, name)?;
    // The journal refuses to cancel without a cancellation proof digest ...
    let refused = journal.transition(
        &plan.intent.operation_id,
        EffectState::Cancelled,
        TimestampNs(101),
        None,
        None,
    );
    assert!(
        matches!(refused, Err(fss_core::ContractError::EvidenceRequired)),
        "{refused:?}"
    );
    // ... so the guard refuses the same digest-less receipt built by hand.
    let mut forged = journal
        .operation(&plan.intent.operation_id)
        .ok_or(fss_core::ContractError::NotFound)?
        .clone();
    forged.state = EffectState::Cancelled;
    forged.updated_at = TimestampNs(101);
    let mut projection_request = request(
        &decision,
        &receipt,
        &["capability:alert.commit", CAPABILITY_EFFECT_RECONCILE],
    )?;
    projection_request.alert_plan = Some(&plan);
    let compiled = compile_reference_situation_with_operation_receipt(
        projection_request,
        &forged,
        &harness.authority,
        &journal,
    );
    assert!(
        matches!(
            compiled,
            Err(ReferenceError::InvalidSpec(
                "situation_operation_receipt_integrity"
            ))
        ),
        "{compiled:?}"
    );
    harness.cleanup();
    Ok(())
}

#[test]
fn indeterminate_without_a_reason_is_refused_by_journal_and_guard() -> Result<(), Box<dyn Error>> {
    let name = "indeterminate-reasonless";
    let mut harness = GuardHarness::new(name)?;
    let (decision, receipt) = harness.corroborated(name)?;
    let mut journal = EffectJournal::new();
    let plan = prepare(&decision, &receipt, &harness.authority, &mut journal, name)?;
    let operation_id = &plan.intent.operation_id;
    let committed = journal
        .transition(
            operation_id,
            EffectState::Committed,
            TimestampNs(101),
            None,
            None,
        )?
        .clone();
    let validated = journal.validate_transition(
        operation_id,
        EffectState::Indeterminate,
        TimestampNs(102),
        None,
        None,
    );
    assert!(
        matches!(validated, Err(fss_core::ContractError::EvidenceRequired)),
        "validate_transition: {validated:?}"
    );
    let refused = journal.transition(
        operation_id,
        EffectState::Indeterminate,
        TimestampNs(102),
        None,
        None,
    );
    assert!(
        matches!(refused, Err(fss_core::ContractError::EvidenceRequired)),
        "transition: {refused:?}"
    );

    let capabilities = ["capability:alert.commit", CAPABILITY_EFFECT_RECONCILE];
    let mut forged = committed;
    forged.state = EffectState::Indeterminate;
    forged.updated_at = TimestampNs(102);
    let mut forged_request = request(&decision, &receipt, &capabilities)?;
    forged_request.alert_plan = Some(&plan);
    let compiled = compile_reference_situation_with_operation_receipt(
        forged_request,
        &forged,
        &harness.authority,
        &journal,
    );
    assert!(
        matches!(
            compiled,
            Err(ReferenceError::InvalidSpec(
                "situation_operation_receipt_integrity"
            ))
        ),
        "guard: {compiled:?}"
    );

    // With a reason both the journal and the guard accept the indeterminate receipt.
    let marked = journal
        .mark_indeterminate(operation_id, TimestampNs(102), "provider_timeout")?
        .clone();
    let mut marked_request = request(&decision, &receipt, &capabilities)?;
    marked_request.alert_plan = Some(&plan);
    let _ = compile_reference_situation_with_operation_receipt(
        marked_request,
        &marked,
        &harness.authority,
        &journal,
    )?;
    harness.cleanup();
    Ok(())
}

/// Compiles a situation bound to a `Committed` local receipt with no canonical outcome, so its
/// `local-state` effect cell is `indeterminate`, and returns that cell's claim identity.
fn indeterminate_local_situation(
    name: &str,
) -> Result<(GuardHarness, crate::ReferenceSituation, String), Box<dyn Error>> {
    let mut harness = GuardHarness::new(name)?;
    let (decision, receipt) = harness.corroborated(name)?;
    let mut journal = EffectJournal::new();
    let plan = prepare(&decision, &receipt, &harness.authority, &mut journal, name)?;
    let operation_receipt = receipt_in_state(&mut journal, &plan, EffectState::Committed)?;
    let mut compile_request = request(
        &decision,
        &receipt,
        &["capability:alert.commit", CAPABILITY_EFFECT_RECONCILE],
    )?;
    compile_request.alert_plan = Some(&plan);
    let situation = compile_reference_situation_with_operation_receipt(
        compile_request,
        &operation_receipt,
        &harness.authority,
        &journal,
    )?;
    let claim_id = format!("claim:effect:operation:situation-guard:{name}:local-state");
    let cell = situation
        .capsule
        .frame
        .knowledge_cells
        .iter()
        .find(|cell| cell.claim_id() == claim_id)
        .ok_or(ReferenceError::InvalidSpec("missing_local_state_cell"))?;
    assert_eq!(
        cell.knowledge_state(),
        fss_core::KnowledgeState::Indeterminate
    );
    assert_eq!(
        situation.effect_cell_kind(&claim_id),
        Some(crate::EffectCellKind::LocalState)
    );
    situation.verify()?;
    Ok((harness, situation, claim_id))
}

/// Asserts that `situation` is refused with `expected` by situation `verify`, by projection, and
/// by publication `verify` once the tampered situation is swapped into a verified publication.
fn assert_effect_tamper_refused(
    genuine: &crate::ReferenceSituation,
    tampered: crate::ReferenceSituation,
    expected: &ReferenceError,
) -> Result<(), Box<dyn Error>> {
    let same = |result: &Result<_, ReferenceError>| {
        result
            .as_ref()
            .err()
            .is_some_and(|error: &ReferenceError| error.to_string() == expected.to_string())
    };
    let verified = tampered.verify();
    assert!(same(&verified), "situation verify: {verified:?}");
    let projected = crate::project_reference_situation(tampered.clone(), &guard_projection_spec()?)
        .map(|publication| publication.publication_digest);
    assert!(same(&projected), "projection: {projected:?}");
    let mut publication =
        crate::project_reference_situation(genuine.clone(), &guard_projection_spec()?)?;
    publication.situation = tampered;
    let published = publication.verify();
    assert!(same(&published), "publication verify: {published:?}");
    Ok(())
}

/// fss-6sph6: a compiled indeterminate effect cell cannot be dropped from the frame.
#[test]
fn compiled_indeterminate_effect_cannot_be_dropped() -> Result<(), Box<dyn Error>> {
    let (harness, genuine, claim_id) = indeterminate_local_situation("drop-effect")?;
    let mut tampered = genuine.clone();
    tampered
        .capsule
        .frame
        .knowledge_cells
        .retain(|cell| cell.claim_id() != claim_id);
    assert_effect_tamper_refused(
        &genuine,
        tampered,
        &ReferenceError::InvalidSpec("situation_effect_cell_dropped"),
    )?;
    harness.cleanup();
    Ok(())
}

/// fss-6sph6: an indeterminate compiled effect cannot be relabeled, neither as an unproved state
/// that would park it nor as `known` that would terminalize it.
#[test]
fn compiled_indeterminate_effect_cannot_be_relabeled() -> Result<(), Box<dyn Error>> {
    let (harness, genuine, claim_id) = indeterminate_local_situation("relabel-effect")?;
    for state in [
        fss_core::KnowledgeState::Unknown,
        fss_core::KnowledgeState::NotApplicable,
        fss_core::KnowledgeState::Known,
    ] {
        let mut tampered = genuine.clone();
        for cell in &mut tampered.capsule.frame.knowledge_cells {
            if cell.claim_id() == claim_id {
                let mut params = cell.to_params();
                params.knowledge_state = state;
                params.state_basis = None;
                *cell = fss_core::KnowledgeCell::new(params)?;
            }
        }
        assert_effect_tamper_refused(
            &genuine,
            tampered,
            &ReferenceError::InvalidSpec("situation_effect_cell_relabeled"),
        )?;
    }
    harness.cleanup();
    Ok(())
}

/// fss-6sph6: a second cell under a bound effect claim cannot shadow the compiled one.
#[test]
fn compiled_effect_cannot_be_shadowed_by_a_duplicate_claim() -> Result<(), Box<dyn Error>> {
    let (harness, genuine, claim_id) = indeterminate_local_situation("shadow-effect")?;
    let mut tampered = genuine.clone();
    let shadow_cell = tampered
        .capsule
        .frame
        .knowledge_cells
        .iter()
        .find(|cell| cell.claim_id() == claim_id)
        .ok_or(ReferenceError::InvalidSpec("missing_local_state_cell"))?;
    let mut params = shadow_cell.to_params();
    params.knowledge_state = fss_core::KnowledgeState::Known;
    params.state_basis = None;
    let shadow = fss_core::KnowledgeCell::new(params)?;
    tampered.capsule.frame.knowledge_cells.push(shadow);
    assert_effect_tamper_refused(
        &genuine,
        tampered,
        &ReferenceError::InvalidSpec("situation_effect_cell_duplicated"),
    )?;
    harness.cleanup();
    Ok(())
}

/// fss-6sph6: a bound effect's evidence root cannot be dropped from the proof roots, which would
/// seal a handoff without the receipt it cites.
#[test]
fn compiled_effect_evidence_cannot_leave_the_proof_roots() -> Result<(), Box<dyn Error>> {
    let (harness, genuine, claim_id) = indeterminate_local_situation("root-effect")?;
    let evidence = genuine
        .capsule
        .frame
        .knowledge_cells
        .iter()
        .find(|cell| cell.claim_id() == claim_id)
        .map(|cell| cell.evidence().to_vec())
        .ok_or(ReferenceError::InvalidSpec("missing_local_state_cell"))?;
    assert!(!evidence.is_empty());
    let mut tampered = genuine.clone();
    for root in &evidence {
        tampered.proof_roots.remove(&root.digest);
    }
    assert_effect_tamper_refused(
        &genuine,
        tampered,
        &ReferenceError::Contract(fss_core::ContractError::IncompletePublicationGraph),
    )?;
    harness.cleanup();
    Ok(())
}

/// Compiles a guarded situation for `plan`, bound to `operation_receipt` when one is given and
/// carrying the canonical `outcome` when one is given, before any projection.
fn guarded_situation(
    harness: &GuardHarness,
    decision: &ReferencePolicyDecision,
    receipt: &ReferenceEventReceipt,
    plan: &ReferenceAlertPlan,
    operation_receipt: Option<&fss_core::OperationReceipt>,
    outcome: Option<&crate::ReferenceAlertOutcomeReceipt>,
    journal: &EffectJournal,
) -> Result<crate::ReferenceSituation, Box<dyn Error>> {
    guarded_situation_after(
        harness,
        decision,
        receipt,
        plan,
        GuardedEffects {
            operation_receipt,
            outcome,
            journal,
        },
        None,
    )
}

/// The alert effect state a guarded situation is compiled against.
#[derive(Clone, Copy)]
struct GuardedEffects<'a> {
    operation_receipt: Option<&'a fss_core::OperationReceipt>,
    outcome: Option<&'a crate::ReferenceAlertOutcomeReceipt>,
    journal: &'a EffectJournal,
}

/// Like [`guarded_situation`], continuing the publication `predecessor` when one is given.
fn guarded_situation_after(
    harness: &GuardHarness,
    decision: &ReferencePolicyDecision,
    receipt: &ReferenceEventReceipt,
    plan: &ReferenceAlertPlan,
    effects: GuardedEffects<'_>,
    continues: Option<&crate::ReferenceSituationPublication>,
) -> Result<crate::ReferenceSituation, Box<dyn Error>> {
    let GuardedEffects {
        operation_receipt,
        outcome,
        journal,
    } = effects;
    let mut compile_request = request(
        decision,
        receipt,
        &["capability:alert.commit", CAPABILITY_EFFECT_RECONCILE],
    )?;
    compile_request.alert_plan = Some(plan);
    compile_request.alert_outcome = outcome;
    compile_request.predecessor_publication =
        continues.map(|predecessor| predecessor.publication_digest);
    Ok(match operation_receipt {
        Some(operation_receipt) => compile_reference_situation_with_operation_receipt(
            compile_request,
            operation_receipt,
            &harness.authority,
            journal,
        )?,
        None => compile_reference_situation(compile_request, &harness.authority)?,
    })
}

/// Compiles and projects a guarded publication for `plan` (see [`guarded_situation`]).
fn guarded_publication(
    harness: &GuardHarness,
    decision: &ReferencePolicyDecision,
    receipt: &ReferenceEventReceipt,
    plan: &ReferenceAlertPlan,
    operation_receipt: Option<&fss_core::OperationReceipt>,
    outcome: Option<&crate::ReferenceAlertOutcomeReceipt>,
    journal: &EffectJournal,
) -> Result<crate::ReferenceSituationPublication, Box<dyn Error>> {
    Ok(crate::project_reference_situation(
        guarded_situation(
            harness,
            decision,
            receipt,
            plan,
            operation_receipt,
            outcome,
            journal,
        )?,
        &guard_projection_spec()?,
    )?)
}

/// One real alert lifecycle: publications bound to the prepared and to the dispatched receipt
/// (compiled before the outcome exists), and the verified receipt with its published outcome.
struct Lifecycle {
    harness: GuardHarness,
    journal: EffectJournal,
    decision: ReferencePolicyDecision,
    receipt: ReferenceEventReceipt,
    plan: ReferenceAlertPlan,
    prepared: crate::ReferenceSituationPublication,
    dispatched: crate::ReferenceSituationPublication,
    dispatched_situation: crate::ReferenceSituation,
    verified_receipt: fss_core::OperationReceipt,
    outcome: crate::ReferenceAlertOutcomeReceipt,
}

impl Lifecycle {
    fn new(name: &str) -> Result<Self, Box<dyn Error>> {
        let mut harness = GuardHarness::new(name)?;
        let (decision, receipt) = harness.corroborated(name)?;
        let mut journal = EffectJournal::new();
        let plan = prepare(&decision, &receipt, &harness.authority, &mut journal, name)?;
        let current = |journal: &EffectJournal| {
            journal
                .operation(&plan.intent.operation_id)
                .cloned()
                .ok_or(fss_core::ContractError::NotFound)
        };
        let prepared_receipt = current(&journal)?;
        let prepared = guarded_publication(
            &harness,
            &decision,
            &receipt,
            &plan,
            Some(&prepared_receipt),
            None,
            &journal,
        )?;
        let mut provider = crate::ReferenceAlertProvider::with_provider_id(format!(
            "provider:test:situation-guard:{name}"
        ));
        let _ = crate::dispatch_reference_alert(
            &plan,
            &harness.authority,
            &harness.objects,
            crate::ReferenceProviderBehavior::Deliver,
            AlertDispatchTimes::new(TimestampNs(101), TimestampNs(102)),
            &mut journal,
            &mut provider,
        )?;
        let dispatched_receipt = current(&journal)?;
        let dispatched_situation = guarded_situation(
            &harness,
            &decision,
            &receipt,
            &plan,
            Some(&dispatched_receipt),
            None,
            &journal,
        )?;
        let dispatched = crate::project_reference_situation(
            dispatched_situation.clone(),
            &guard_projection_spec()?,
        )?;
        let provider_receipt = provider
            .lookup(&plan.intent)?
            .ok_or(ReferenceError::InvalidSpec("missing_provider_receipt"))?;
        let _ = crate::observe_reference_alert(
            &plan,
            provider_receipt.receipt_digest(),
            TimestampNs(103),
            &mut journal,
            &provider,
        )?;
        let _ = crate::verify_reference_alert(&plan, TimestampNs(104), &mut journal, &provider)?;
        let verified_receipt = current(&journal)?;
        let outcome = crate::publish_reference_alert_outcome(
            &plan,
            &journal,
            &mut harness.objects,
            &mut harness.authority,
            &provider,
        )?;
        Ok(Self {
            harness,
            journal,
            decision,
            receipt,
            plan,
            prepared,
            dispatched,
            dispatched_situation,
            verified_receipt,
            outcome,
        })
    }

    /// The verified situation as compiled, before projection adds its roots.
    fn verified_situation(
        &self,
        with_receipt: bool,
    ) -> Result<crate::ReferenceSituation, Box<dyn Error>> {
        guarded_situation(
            &self.harness,
            &self.decision,
            &self.receipt,
            &self.plan,
            with_receipt.then_some(&self.verified_receipt),
            Some(&self.outcome),
            &self.journal,
        )
    }

    /// The verified publication continuing `predecessor`, bound to the verified local receipt when
    /// `with_receipt`.
    fn verified_after(
        &self,
        with_receipt: bool,
        predecessor: &crate::ReferenceSituationPublication,
    ) -> Result<crate::ReferenceSituationPublication, Box<dyn Error>> {
        Ok(crate::project_reference_situation(
            guarded_situation_after(
                &self.harness,
                &self.decision,
                &self.receipt,
                &self.plan,
                GuardedEffects {
                    operation_receipt: with_receipt.then_some(&self.verified_receipt),
                    outcome: Some(&self.outcome),
                    journal: &self.journal,
                },
                Some(predecessor),
            )?,
            &guard_projection_spec()?,
        )?)
    }

    /// The verified publication, bound to the verified local receipt when `with_receipt`.
    fn verified(
        &self,
        with_receipt: bool,
    ) -> Result<crate::ReferenceSituationPublication, Box<dyn Error>> {
        guarded_publication(
            &self.harness,
            &self.decision,
            &self.receipt,
            &self.plan,
            with_receipt.then_some(&self.verified_receipt),
            Some(&self.outcome),
            &self.journal,
        )
    }
}

fn mentions_local_state(changes: &[String]) -> bool {
    changes.iter().any(|change| change.contains(":local-state"))
}

/// fss-6sph6 F1: dropping the local-state cell of an operation that the outcome cell still proves,
/// with the same outcome, is neither a proved-effect alarm nor an invalidated premise.
#[test]
fn dropping_a_cell_of_a_still_proved_operation_is_not_an_alarm() -> Result<(), Box<dyn Error>> {
    let mut lifecycle = Lifecycle::new("f1-drop")?;
    let basis = lifecycle.verified(true)?;
    crate::record_reference_publication(&mut lifecycle.harness.authority, &basis)?;
    let result = lifecycle.verified_after(false, &basis)?;
    crate::record_reference_publication(&mut lifecycle.harness.authority, &result)?;
    let delta = crate::classify_reference_meaningful_delta_in_lineage(
        &basis,
        &result,
        &lifecycle.harness.authority,
        None,
    )?;
    // Both sides stay `Partial` for reasons unrelated to the effect, so coverage loss is judged by
    // what it names, not by its class.
    for class in [
        fss_core::MeaningfulDeltaClass::TerminalTransition,
        fss_core::MeaningfulDeltaClass::PlanInvalidation,
        fss_core::MeaningfulDeltaClass::EffectUncertainty,
    ] {
        assert!(!delta.classes.contains(&class), "{class:?} in {:?}", delta);
    }
    assert!(
        !mentions_local_state(&delta.invalidated_assumptions),
        "{delta:?}"
    );
    assert!(!mentions_local_state(&delta.coverage_changes), "{delta:?}");
    delta.validate()?;
    lifecycle.harness.cleanup();
    Ok(())
}

/// fss-6sph6 F1 mirror: adding a local-state cell to an operation the basis already proved is not
/// a second terminal transition.
#[test]
fn adding_a_cell_to_an_already_proved_operation_is_not_terminal() -> Result<(), Box<dyn Error>> {
    let mut lifecycle = Lifecycle::new("f1-add")?;
    let basis = lifecycle.verified(false)?;
    crate::record_reference_publication(&mut lifecycle.harness.authority, &basis)?;
    let result = lifecycle.verified_after(true, &basis)?;
    crate::record_reference_publication(&mut lifecycle.harness.authority, &result)?;
    let delta = crate::classify_reference_meaningful_delta_in_lineage(
        &basis,
        &result,
        &lifecycle.harness.authority,
        None,
    )?;
    for class in [
        fss_core::MeaningfulDeltaClass::TerminalTransition,
        fss_core::MeaningfulDeltaClass::EffectUncertainty,
    ] {
        assert!(!delta.classes.contains(&class), "{class:?} in {:?}", delta);
    }
    delta.validate()?;
    lifecycle.harness.cleanup();
    Ok(())
}

/// fss-6sph6 F1: an indeterminate local-state cell superseded by a proved outcome for the same
/// operation resolves it; the operation is terminal and nothing reports it as still uncertain.
#[test]
fn proved_outcome_resolves_the_indeterminate_local_cell_it_supersedes() -> Result<(), Box<dyn Error>>
{
    let mut lifecycle = Lifecycle::new("f1-resolve")?;
    crate::record_reference_publication(&mut lifecycle.harness.authority, &lifecycle.dispatched)?;
    let result = lifecycle.verified_after(false, &lifecycle.dispatched)?;
    crate::record_reference_publication(&mut lifecycle.harness.authority, &result)?;
    let delta = crate::classify_reference_meaningful_delta_in_lineage(
        &lifecycle.dispatched,
        &result,
        &lifecycle.harness.authority,
        None,
    )?;
    assert!(
        delta
            .classes
            .contains(&fss_core::MeaningfulDeltaClass::TerminalTransition),
        "{delta:?}"
    );
    assert!(
        delta.effect_uncertainty_changes.iter().any(|change| change
            .starts_with("effect uncertainty resolved: indeterminate effect ")
            && change.contains(":local-state")),
        "{delta:?}"
    );
    assert!(
        !delta
            .effect_uncertainty_changes
            .iter()
            .any(|change| change.starts_with("effect uncertainty remains: ")),
        "{delta:?}"
    );
    assert!(!mentions_local_state(&delta.coverage_changes), "{delta:?}");
    delta.validate()?;
    lifecycle.harness.cleanup();
    Ok(())
}

/// fss-6sph6 F1: an unproved (prepared) local-state cell superseded by a proved outcome for the
/// same operation is not reported as an unproved effect that disappeared.
#[test]
fn proved_outcome_supersedes_the_unproved_local_cell() -> Result<(), Box<dyn Error>> {
    let mut lifecycle = Lifecycle::new("f1-supersede")?;
    crate::record_reference_publication(&mut lifecycle.harness.authority, &lifecycle.prepared)?;
    let result = lifecycle.verified_after(false, &lifecycle.prepared)?;
    crate::record_reference_publication(&mut lifecycle.harness.authority, &result)?;
    let delta = crate::classify_reference_meaningful_delta_in_lineage(
        &lifecycle.prepared,
        &result,
        &lifecycle.harness.authority,
        None,
    )?;
    assert!(
        delta
            .classes
            .contains(&fss_core::MeaningfulDeltaClass::TerminalTransition),
        "{delta:?}"
    );
    assert!(
        !mentions_local_state(&delta.effect_uncertainty_changes),
        "{delta:?}"
    );
    assert!(!mentions_local_state(&delta.coverage_changes), "{delta:?}");
    delta.validate()?;
    lifecycle.harness.cleanup();
    Ok(())
}

/// fss-6sph6 F2: the same operation proved succeeded in the basis and failed in the result is a
/// contradiction of its terminal proof, never a near-silent material change.
#[test]
fn terminal_outcome_flip_of_one_operation_is_a_contradiction() -> Result<(), Box<dyn Error>> {
    let name = "f2-flip";
    let mut harness = GuardHarness::new(name)?;
    let (decision, receipt) = harness.corroborated(name)?;
    let mut verified_journal = EffectJournal::new();
    let mut failed_journal = EffectJournal::new();
    let plan = prepare(
        &decision,
        &receipt,
        &harness.authority,
        &mut verified_journal,
        name,
    )?;
    let failed_plan = prepare(
        &decision,
        &receipt,
        &harness.authority,
        &mut failed_journal,
        name,
    )?;
    assert_eq!(plan, failed_plan);
    let verified = receipt_in_state(&mut verified_journal, &plan, EffectState::Verified)?;
    let failed = receipt_in_state(&mut failed_journal, &plan, EffectState::Failed)?;
    let basis = guarded_publication(
        &harness,
        &decision,
        &receipt,
        &plan,
        Some(&verified),
        None,
        &verified_journal,
    )?;
    crate::record_reference_publication(&mut harness.authority, &basis)?;
    let result = crate::project_reference_situation(
        guarded_situation_after(
            &harness,
            &decision,
            &receipt,
            &plan,
            GuardedEffects {
                operation_receipt: Some(&failed),
                outcome: None,
                journal: &failed_journal,
            },
            Some(&basis),
        )?,
        &guard_projection_spec()?,
    )?;
    crate::record_reference_publication(&mut harness.authority, &result)?;
    let delta = crate::classify_reference_meaningful_delta_in_lineage(
        &basis,
        &result,
        &harness.authority,
        None,
    )?;
    let expected = format!(
        "effect outcome contradicted: operation {} was proved succeeded and is now proved failed",
        plan.intent.operation_id.as_str()
    );
    assert!(delta.silence_certificate.is_none(), "{delta:?}");
    for class in [
        fss_core::MeaningfulDeltaClass::Contradiction,
        fss_core::MeaningfulDeltaClass::EffectUncertainty,
    ] {
        assert!(
            delta.classes.contains(&class),
            "{class:?} missing: {delta:?}"
        );
    }
    assert!(
        delta.effect_uncertainty_changes.contains(&expected),
        "missing {expected:?} in {:?}",
        delta.effect_uncertainty_changes
    );
    assert!(
        !delta
            .classes
            .contains(&fss_core::MeaningfulDeltaClass::TerminalTransition),
        "{delta:?}"
    );
    delta.validate()?;
    harness.cleanup();
    Ok(())
}

/// Review probe P2: bindings are sealed to the situation they were compiled for. A verified outcome
/// cell transplanted into the prepared capsule, where commit is still exposed, and a mission
/// relabel of a compiled situation are both refused, so a terminal proof never sits beside a live
/// re-dispatch affordance (fss-6sph6).
#[test]
fn bound_effect_cells_are_sealed_to_their_situation() -> Result<(), Box<dyn Error>> {
    let lifecycle = Lifecycle::new("p2-seal")?;
    let verified = lifecycle.verified(false)?;
    let verified_situation = lifecycle.verified_situation(false)?;
    let prepared = &lifecycle.prepared;
    let is_commit = |affordance: &&fss_core::ActionAffordance| affordance.operation == "commit";
    assert!(
        !verified
            .situation
            .capsule
            .affordances
            .iter()
            .any(|a| is_commit(&a)),
        "{:?}",
        verified.situation.capsule.affordances
    );
    assert!(
        prepared
            .situation
            .capsule
            .affordances
            .iter()
            .filter(is_commit)
            .any(|affordance| affordance.class == fss_core::AffordanceClass::Conditional),
        "{:?}",
        prepared.situation.capsule.affordances
    );
    let expected = ReferenceError::InvalidSpec("situation_effect_binding_seal");

    let mut transplanted = verified_situation.clone();
    let outcome_cells: Vec<_> = transplanted
        .capsule
        .frame
        .knowledge_cells
        .iter()
        .filter(|cell| cell.claim_id().starts_with("claim:effect:"))
        .cloned()
        .collect();
    assert!(!outcome_cells.is_empty());
    let mut capsule = prepared.situation.capsule.clone();
    capsule
        .frame
        .knowledge_cells
        .retain(|cell| !cell.claim_id().starts_with("claim:effect:"));
    capsule.frame.knowledge_cells.extend(outcome_cells);
    transplanted.capsule = capsule;
    transplanted
        .proof_roots
        .extend(prepared.situation.proof_roots.iter().copied());
    assert_effect_tamper_refused(&verified_situation, transplanted, &expected)?;

    let mut relabeled = verified_situation.clone();
    relabeled.capsule.mission_id = fss_core::MissionId::parse("mission:elsewhere")?;
    assert_effect_tamper_refused(&verified_situation, relabeled, &expected)?;
    lifecycle.harness.cleanup();
    Ok(())
}

/// Returns whether `result` is a refusal carrying exactly `expected`.
fn refused_with<T>(result: &Result<T, ReferenceError>, expected: &ReferenceError) -> bool {
    result
        .as_ref()
        .err()
        .is_some_and(|error| error.to_string() == expected.to_string())
}

/// Review probe RR4: a compiled situation rebuilt through the public constructor loses its seal.
/// Rebuilt without its bound indeterminate cell it is an unsealed hand-built situation, which no
/// handoff accepts and whose publication digest differs; rebuilt under another mission with the
/// cell kept, it is refused because the cell is no longer bound (fss-6sph6).
#[test]
fn rebuilt_situation_cannot_hand_off_or_keep_a_compiled_effect() -> Result<(), Box<dyn Error>> {
    let lifecycle = Lifecycle::new("rr4-rebuild")?;
    let genuine = &lifecycle.dispatched;
    assert!(genuine.situation.is_sealed());
    let local = genuine
        .situation
        .capsule
        .frame
        .knowledge_cells
        .iter()
        .find(|cell| cell.claim_id().ends_with(":local-state"))
        .cloned()
        .ok_or(ReferenceError::InvalidSpec("missing_local_state_cell"))?;
    assert_eq!(
        local.knowledge_state(),
        fss_core::KnowledgeState::Indeterminate
    );
    let created_at = TimestampNs(1_001);
    let expires_at = TimestampNs(2_000);
    crate::seal_reference_handoff(
        &lifecycle.dispatched_situation,
        fss_core::HandoffId::parse("handoff:rr4:genuine")?,
        created_at,
        expires_at,
    )?;
    crate::seal_reference_publication_handoff(
        genuine,
        fss_core::HandoffId::parse("handoff:rr4:genuine-publication")?,
        created_at,
        expires_at,
    )?;

    let unsealed = ReferenceError::InvalidSpec("situation_handoff_unsealed");
    let mut capsule = genuine.situation.capsule.clone();
    capsule
        .frame
        .knowledge_cells
        .retain(|cell| cell.claim_id() != local.claim_id());
    let stripped = crate::ReferenceSituation::new(capsule, genuine.situation.proof_roots.clone());
    assert!(!stripped.is_sealed());
    let handoff = crate::seal_reference_handoff(
        &stripped,
        fss_core::HandoffId::parse("handoff:rr4:strip")?,
        created_at,
        expires_at,
    );
    assert!(refused_with(&handoff, &unsealed), "{:?}", handoff.is_ok());
    let stripped_publication =
        crate::project_reference_situation(stripped, &guard_projection_spec()?)?;
    assert_ne!(
        stripped_publication.publication_digest,
        genuine.publication_digest
    );
    let handoff = crate::seal_reference_publication_handoff(
        &stripped_publication,
        fss_core::HandoffId::parse("handoff:rr4:strip-publication")?,
        created_at,
        expires_at,
    );
    assert!(refused_with(&handoff, &unsealed), "{:?}", handoff.is_ok());

    let unbound = ReferenceError::InvalidSpec("situation_effect_cell_unbound");
    let mut relabeled = genuine.situation.capsule.clone();
    relabeled.mission_id = MissionId::parse("mission:elsewhere")?;
    let relabeled =
        crate::ReferenceSituation::new(relabeled, genuine.situation.proof_roots.clone());
    let verified = relabeled.verify();
    assert!(refused_with(&verified, &unbound), "{verified:?}");
    let projected = crate::project_reference_situation(relabeled, &guard_projection_spec()?)
        .map(|publication| publication.publication_digest);
    assert!(refused_with(&projected, &unbound), "{projected:?}");
    lifecycle.harness.cleanup();
    Ok(())
}

/// Review probe RR5: the seal records the proof roots the compile path gathered, so replacing the
/// roots with the bound evidence plus a made-up digest, which would let a handoff drop the event
/// evidence, is refused (fss-6sph6).
#[test]
fn sealed_proof_roots_cannot_be_replaced() -> Result<(), Box<dyn Error>> {
    let lifecycle = Lifecycle::new("rr5-roots")?;
    let verified = lifecycle.verified_situation(true)?;
    let mut tampered = verified.clone();
    let mut roots: std::collections::BTreeSet<fss_core::ContentDigest> = tampered
        .capsule
        .frame
        .knowledge_cells
        .iter()
        .filter(|cell| cell.claim_id().starts_with("claim:effect:"))
        .flat_map(|cell| cell.evidence().iter().map(|r| r.digest))
        .collect();
    roots.insert(fss_core::ContentDigest::sha256(b"rr5-foreign-root"));
    assert!(tampered.proof_roots.difference(&roots).count() > 0);
    tampered.proof_roots = roots;
    assert_effect_tamper_refused(
        &verified,
        tampered,
        &ReferenceError::InvalidSpec("situation_sealed_proof_root_removed"),
    )?;
    lifecycle.harness.cleanup();
    Ok(())
}

/// Review probe RR6: the publication digest commits to the compile path's seal. A compiled
/// publication and the same capsule rebuilt unsealed never share a digest, so swapping the unsealed
/// situation into the sealed publication is refused; a rebuilt capsule that still carries a
/// compiled effect cell is refused outright (fss-6sph6).
#[test]
fn publication_digest_commits_to_the_seal() -> Result<(), Box<dyn Error>> {
    let name = "rr6-digest";
    let mut harness = GuardHarness::new(name)?;
    let (decision, receipt) = harness.corroborated(name)?;
    let compile_request = request(&decision, &receipt, &["capability:alert.prepare"])?;
    let genuine = crate::project_reference_situation(
        compile_reference_situation(compile_request, &harness.authority)?,
        &guard_projection_spec()?,
    )?;
    assert!(genuine.situation.is_sealed());
    // The seal holds even with no effect binding: editing the compiled capsule breaks it.
    let mut relabeled = genuine.situation.clone();
    relabeled.capsule.mission_id = MissionId::parse("mission:elsewhere")?;
    let verified = relabeled.verify();
    assert!(
        refused_with(
            &verified,
            &ReferenceError::InvalidSpec("situation_effect_binding_seal")
        ),
        "{verified:?}"
    );
    let rebuilt = crate::ReferenceSituation::new(
        genuine.situation.capsule.clone(),
        genuine.situation.proof_roots.clone(),
    );
    let rebuilt_publication =
        crate::project_reference_situation(rebuilt.clone(), &guard_projection_spec()?)?;
    assert_ne!(
        rebuilt_publication.publication_digest,
        genuine.publication_digest
    );
    let mut swapped = genuine.clone();
    swapped.situation = rebuilt;
    let verified = swapped.verify();
    assert!(
        refused_with(
            &verified,
            &ReferenceError::Contract(fss_core::ContractError::DigestMismatch)
        ),
        "{verified:?}"
    );
    harness.cleanup();

    let lifecycle = Lifecycle::new("rr6-prepared")?;
    let prepared = &lifecycle.prepared;
    let rebuilt = crate::ReferenceSituation::new(
        prepared.situation.capsule.clone(),
        prepared.situation.proof_roots.clone(),
    );
    let projected = crate::project_reference_situation(rebuilt, &guard_projection_spec()?)
        .map(|publication| publication.publication_digest);
    assert!(
        refused_with(
            &projected,
            &ReferenceError::InvalidSpec("situation_effect_cell_unbound")
        ),
        "{projected:?}"
    );
    lifecycle.harness.cleanup();
    Ok(())
}

/// Rebuilds `publication`'s capsule through the public constructor after `edit_capsule`, so the
/// result is unsealed, and projects it.
fn unsealed_rebuild(
    publication: &crate::ReferenceSituationPublication,
    edit_capsule: impl FnOnce(&mut fss_core::SituationCapsule),
) -> Result<crate::ReferenceSituationPublication, Box<dyn Error>> {
    let mut capsule = publication.situation.capsule.clone();
    edit_capsule(&mut capsule);
    let rebuilt =
        crate::ReferenceSituation::new(capsule, publication.situation.proof_roots.clone());
    Ok(crate::project_reference_situation(
        rebuilt,
        &guard_projection_spec()?,
    )?)
}

fn strip_effect_cells(capsule: &mut fss_core::SituationCapsule) {
    capsule
        .frame
        .knowledge_cells
        .retain(|cell| !cell.claim_id().starts_with("claim:effect:"));
}

/// Asserts that both bound routes refuse `publication` with the exact unsealed refusal: publishing
/// it as a bound publication, and a bound handoff from `genuine_bound` with its base publication
/// swapped for it and its bound digest recomputed.
fn assert_bound_routes_refuse(
    genuine_bound: &crate::BoundReferenceSituationPublication,
    publication: crate::ReferenceSituationPublication,
) -> Result<(), Box<dyn Error>> {
    let expected = crate::ReferenceContextBindingError::Reference(Box::new(
        ReferenceError::InvalidSpec("situation_bound_publication_unsealed"),
    ))
    .to_string();
    let specs = crate::context_binding_tests::binding_specs(&publication)?;
    let published = crate::BoundReferenceSituationPublication::publish(publication.clone(), specs);
    assert_eq!(
        published.as_ref().err().map(ToString::to_string),
        Some(expected.clone()),
        "bound publish accepted: {}",
        published.is_ok()
    );
    let mut swapped = genuine_bound.clone();
    swapped.publication = publication;
    swapped.bound_publication_digest = swapped.computed_digest();
    let handoff = crate::seal_bound_reference_publication_handoff(
        &swapped,
        fss_core::HandoffId::parse("handoff:bound:swapped")?,
        TimestampNs(1_001),
        TimestampNs(2_000),
    );
    assert_eq!(
        handoff.as_ref().err().map(ToString::to_string),
        Some(expected),
        "bound handoff accepted: {}",
        handoff.is_ok()
    );
    Ok(())
}

/// Review round 4 F1: a dispatched situation stripped of its indeterminate local-state cell, the
/// same with the effect-status affordances dropped and the commit affordance restored, and a
/// prepared situation stripped of its effect cells are all unsealed rebuilds. The plain handoff
/// and both bound routes refuse each of them, so none can carry a live re-dispatch affordance to
/// another principal (fss-6sph6).
#[test]
fn bound_routes_refuse_unsealed_rebuilds() -> Result<(), Box<dyn Error>> {
    let lifecycle = Lifecycle::new("bound-rebuild")?;
    let dispatched = &lifecycle.dispatched;
    let prepared = &lifecycle.prepared;
    let genuine_bound = crate::BoundReferenceSituationPublication::publish(
        dispatched.clone(),
        crate::context_binding_tests::binding_specs(dispatched)?,
    )?;
    crate::seal_bound_reference_publication_handoff(
        &genuine_bound,
        fss_core::HandoffId::parse("handoff:bound:genuine")?,
        TimestampNs(1_001),
        TimestampNs(2_000),
    )?;

    let commit = prepared
        .situation
        .capsule
        .affordances
        .iter()
        .find(|affordance| affordance.operation == "commit")
        .cloned()
        .ok_or(ReferenceError::InvalidSpec("missing_commit_affordance"))?;
    let stripped = unsealed_rebuild(dispatched, strip_effect_cells)?;
    let restored = unsealed_rebuild(dispatched, |capsule| {
        strip_effect_cells(capsule);
        capsule.affordances.retain(|affordance| {
            affordance.affordance_id != EFFECT_STATUS_AFFORDANCE
                && affordance.affordance_id != "affordance:alert:reconcile"
        });
        capsule.affordances.push(commit);
        capsule
            .affordances
            .sort_by(|left, right| left.affordance_id.cmp(&right.affordance_id));
        capsule.frame.next = capsule
            .affordances
            .iter()
            .filter(|affordance| {
                matches!(
                    affordance.class,
                    fss_core::AffordanceClass::Robust
                        | fss_core::AffordanceClass::Conditional
                        | fss_core::AffordanceClass::Probe
                        | fss_core::AffordanceClass::Wait
                )
            })
            .map(|affordance| affordance.affordance_id.clone())
            .collect();
    })?;
    let prepared_stripped = unsealed_rebuild(prepared, strip_effect_cells)?;
    for rebuilt in [&restored, &prepared_stripped] {
        assert!(
            rebuilt
                .situation
                .capsule
                .affordances
                .iter()
                .any(|affordance| affordance.operation == "commit")
        );
    }
    let unsealed = ReferenceError::InvalidSpec("situation_handoff_unsealed");
    for (label, rebuilt) in [
        ("stripped", stripped),
        ("commit restored", restored),
        ("prepared stripped", prepared_stripped),
    ] {
        assert!(!rebuilt.situation.is_sealed(), "{label}");
        let handoff = crate::seal_reference_publication_handoff(
            &rebuilt,
            fss_core::HandoffId::parse("handoff:plain:rebuilt")?,
            TimestampNs(1_001),
            TimestampNs(2_000),
        );
        assert!(
            refused_with(&handoff, &unsealed),
            "{label}: {:?}",
            handoff.is_ok()
        );
        assert_bound_routes_refuse(&genuine_bound, rebuilt)?;
    }
    lifecycle.harness.cleanup();
    Ok(())
}

/// Round 5 N2: an unsealed rebuild that clears a compiled situation's obligations reports their
/// removal but never discharges them as a terminal transition; only a sealed result can.
#[test]
fn unsealed_rebuild_never_discharges_compiled_obligations() -> Result<(), Box<dyn Error>> {
    let mut lifecycle = Lifecycle::new("rebuild-discharge")?;
    let dispatched = &lifecycle.dispatched;
    assert!(!dispatched.situation.capsule.obligations.is_empty());
    let cleared = unsealed_rebuild(dispatched, |capsule| {
        strip_effect_cells(capsule);
        capsule.obligations.clear();
    })?;
    crate::record_reference_publication(&mut lifecycle.harness.authority, dispatched)?;
    let delta = crate::classify_reference_meaningful_delta_in_lineage(
        dispatched,
        &cleared,
        &lifecycle.harness.authority,
        None,
    )?;
    assert!(
        delta
            .classes
            .contains(&fss_core::MeaningfulDeltaClass::Obligation),
        "{:?}",
        delta.classes
    );
    assert!(
        !delta
            .classes
            .contains(&fss_core::MeaningfulDeltaClass::TerminalTransition),
        "{:?}",
        delta.classes
    );
    delta.validate()?;
    lifecycle.harness.cleanup();
    Ok(())
}

/// Round 4 F6: an obligation-namespace cell injected into a compiled situation is refused by
/// verification, projection and publication verification alike; no compile path binds one.
#[test]
fn injected_obligation_cell_is_refused() -> Result<(), Box<dyn Error>> {
    let lifecycle = Lifecycle::new("inject-obligation")?;
    let genuine = &lifecycle.dispatched_situation;
    let root = fss_core::ContentDigest::sha256(b"injected-obligation-root");
    let mut tampered = genuine.clone();
    tampered
        .capsule
        .frame
        .knowledge_cells
        .push(fss_core::KnowledgeCell::new(
            fss_core::KnowledgeCellParams {
                claim_id: "claim:obligation:situation-guard:inject-obligation".to_owned(),
                statement: "The alert obligation was discharged.".to_owned(),
                knowledge_state: fss_core::KnowledgeState::Known,
                provenance: fss_core::ProvenanceClass::Observed,
                hypothesis: Some(fss_core::HypothesisDisposition::Resolved),
                evidence: vec![root],
                contradictions: Vec::new(),
                valid_until: None,
                state_basis: None,
            },
        )?);
    tampered.proof_roots.insert(root);
    assert_effect_tamper_refused(
        genuine,
        tampered,
        &ReferenceError::InvalidSpec("situation_obligation_cell_unbound"),
    )?;
    lifecycle.harness.cleanup();
    Ok(())
}

/// Review round 4 F4: a sealed publication's proof roots are exactly the sealed roots plus the
/// roots projection derived, and the publication digest covers them. A foreign root is refused as
/// a digest mismatch, and still refused once the digest is recomputed to match it (fss-6sph6).
#[test]
fn sealed_publication_proof_roots_are_exact() -> Result<(), Box<dyn Error>> {
    let lifecycle = Lifecycle::new("exact-roots")?;
    let genuine = lifecycle.verified(true)?;
    genuine.verify()?;
    let mut inserted = genuine.clone();
    assert!(
        inserted
            .situation
            .proof_roots
            .insert(fss_core::ContentDigest::sha256(b"round4-foreign-root"))
    );
    let verified = inserted.verify();
    assert!(
        refused_with(
            &verified,
            &ReferenceError::Contract(fss_core::ContractError::DigestMismatch)
        ),
        "{verified:?}"
    );
    inserted.publication_digest = inserted.computed_digest()?;
    assert_ne!(inserted.publication_digest, genuine.publication_digest);
    let verified = inserted.verify();
    assert!(
        refused_with(
            &verified,
            &ReferenceError::InvalidSpec("situation_publication_proof_roots")
        ),
        "{verified:?}"
    );
    lifecycle.harness.cleanup();
    Ok(())
}

/// Pinned v6 seal digest of the fixed compiled publication below.
///
/// Re-pinned for fss-2uftm: every event publication batch now also carries the
/// `sensor_tamper_status` delta witnessing the lineage tamper status, so the authority batch the
/// fixture publishes, and the anchor this publication binds, changed.
///
/// Re-pinned for fss-x4a.30.83.10 (publication v5 and seal v6 digest domains) and fss-nozug
/// (the local-state receipt cell is observed provenance, PROV-001).
/// Re-pinned for fss-gefi6 (KnowledgeCell evidence encodes typed origin per reference; cell
/// digest domain bumped to fss.agent_knowledge_cell.v2).
const GOLDEN_SEAL_DIGEST: &str =
    "sha256:9946f2eaf04282cf4bd05374a5758cdb97eb2a9cc21c3c06d70dfeb7b4761bbe";
/// Pinned v5 publication digest of the fixed compiled publication below.
///
/// Re-pinned for fss-2uftm with the seal digest above (same single cause).
///
/// Re-pinned for fss-x4a.30.83.10 (publication v5 and seal v6 digest domains) and fss-nozug
/// (the local-state receipt cell is observed provenance, PROV-001).
/// Re-pinned for fss-gefi6 with the seal digest above (same single cause).
/// RC-T111 isolated two changes outside the seal. The v2 context frontier
/// binds selector policy, and 45e6798a1 separates supported and unsafe worlds
/// into two branches. Replaying both prior rules reproduces 6507773d… exactly.
const GOLDEN_PUBLICATION_DIGEST: &str =
    "sha256:f042e1fba5035bd7a8fa8cae088c70972cc5dd31330e7e9bc647870c553b72d9";

/// Review round 4 F5: the seal digest and the publication digest of a fixed compiled
/// publication are pinned, so any change to either encoding has to change these goldens on purpose.
#[test]
fn compiled_publication_digests_are_pinned() -> Result<(), Box<dyn Error>> {
    let name = "golden";
    let mut harness = GuardHarness::new(name)?;
    let (decision, receipt) = harness.corroborated(name)?;
    let compile_request = request(&decision, &receipt, &["capability:alert.prepare"])?;
    let publication = crate::project_reference_situation(
        compile_reference_situation(compile_request, &harness.authority)?,
        &guard_projection_spec()?,
    )?;
    assert_eq!(publication.verify()?, publication.publication_digest);
    let receipt = &publication.compression_receipt;
    assert!(receipt.selection_frontier_digest.is_some());
    let conditions = &publication.control_envelope.branch_conditions;
    assert_eq!(conditions.len(), 2);
    let conditional = publication
        .situation
        .capsule
        .affordances
        .iter()
        .find(|a| a.class == fss_core::AffordanceClass::Conditional)
        .ok_or("missing conditional affordance")?;
    let id = &conditional.affordance_id;
    assert!(conditions.iter().any(|branch| {
        branch.world_ids == conditional.supported_worlds
            && branch.enabled_affordance_ids.contains(id)
            && branch.disabled_affordance_ids.is_empty()
    }));
    assert!(conditions.iter().any(|branch| {
        branch.world_ids == conditional.unsafe_worlds
            && branch.disabled_affordance_ids.contains(id)
            && branch.enabled_affordance_ids.is_empty()
    }));
    let seal = publication
        .situation
        .seal_digest()
        .ok_or(ReferenceError::InvalidSpec("missing_seal"))?;
    assert_eq!(
        (seal.to_string(), publication.publication_digest.to_string()),
        (
            GOLDEN_SEAL_DIGEST.to_owned(),
            GOLDEN_PUBLICATION_DIGEST.to_owned()
        )
    );
    harness.cleanup();
    Ok(())
}

/// Round 5 N1: compile paths embed event and operation identities verbatim, and those may contain
/// `:` anywhere, so real lifecycles whose event and operation identities carry `::` or a trailing
/// `:` compile, verify, project and hand off (fss-6sph6).
#[test]
fn lifecycles_with_colon_heavy_ids_compile_and_verify() -> Result<(), Box<dyn Error>> {
    for name in ["zz4::edge", "zz4edge:"] {
        let lifecycle = Lifecycle::new(name)?;
        let event_id = format!("event:situation-guard:{name}");
        let operation_id = format!("operation:situation-guard:{name}");
        assert_eq!(
            lifecycle.decision.event.event_id.as_str(),
            event_id.as_str()
        );
        assert_eq!(
            lifecycle.plan.intent.operation_id.as_str(),
            operation_id.as_str()
        );
        let verified = lifecycle.verified(true)?;
        for publication in [&lifecycle.prepared, &lifecycle.dispatched, &verified] {
            publication.verify()?;
        }
        let claims: Vec<&str> = verified
            .situation
            .capsule
            .frame
            .knowledge_cells
            .iter()
            .map(|cell| cell.claim_id())
            .collect();
        assert!(
            claims
                .iter()
                .any(|claim| claim.starts_with(&format!("claim:event:{event_id}:"))),
            "{claims:?}"
        );
        assert!(
            claims
                .iter()
                .any(|claim| claim.starts_with(&format!("claim:effect:{operation_id}:"))),
            "{claims:?}"
        );
        crate::seal_reference_handoff(
            &lifecycle.dispatched_situation,
            fss_core::HandoffId::parse("handoff:colon-heavy")?,
            TimestampNs(1_001),
            TimestampNs(2_000),
        )?;
        lifecycle.harness.cleanup();
    }
    Ok(())
}

/// Round 5 N3: a sealed situation carries exactly the proof roots its compile path sealed. A
/// foreign root is refused by verification, projection and the situation handoff, and a projected
/// situation, whose projection roots belong only to its publication, cannot hand off on its own.
#[test]
fn sealed_situation_proof_roots_are_exact() -> Result<(), Box<dyn Error>> {
    let lifecycle = Lifecycle::new("situation-roots")?;
    let genuine = &lifecycle.dispatched_situation;
    genuine.verify()?;
    let foreign = ReferenceError::InvalidSpec("situation_foreign_proof_root");
    let handoff_id = fss_core::HandoffId::parse("handoff:situation-roots")?;
    crate::seal_reference_handoff(
        genuine,
        handoff_id.clone(),
        TimestampNs(1_001),
        TimestampNs(2_000),
    )?;

    let mut tampered = genuine.clone();
    assert!(
        tampered
            .proof_roots
            .insert(fss_core::ContentDigest::sha256(b"round5-foreign-root"))
    );
    let verified = tampered.verify();
    assert!(refused_with(&verified, &foreign), "{verified:?}");
    let handoff = crate::seal_reference_handoff(
        &tampered,
        handoff_id.clone(),
        TimestampNs(1_001),
        TimestampNs(2_000),
    );
    assert!(refused_with(&handoff, &foreign), "{:?}", handoff.is_ok());
    let projected = crate::project_reference_situation(tampered, &guard_projection_spec()?)
        .map(|publication| publication.publication_digest);
    assert!(refused_with(&projected, &foreign), "{projected:?}");

    let handoff = crate::seal_reference_handoff(
        &lifecycle.dispatched.situation,
        handoff_id,
        TimestampNs(1_001),
        TimestampNs(2_000),
    );
    assert!(refused_with(&handoff, &foreign), "{:?}", handoff.is_ok());
    lifecycle.harness.cleanup();
    Ok(())
}

/// Pinned v6 seal digest of the fixed compiled publication with effect bindings below.
///
/// Re-pinned for fss-wjisz: the alert intent's precondition digest (a proof root of this
/// situation) now binds the prepare-time authority ledger head (`...alert_precondition.v2`).
///
/// Re-pinned for fss-2uftm: the event publication batch also carries the `sensor_tamper_status`
/// delta, which changes the published batch, its anchor, and the ledger head the precondition
/// binds.
///
/// Re-pinned for fss-deir9: a freshly prepared operation's receipt now uses the v2 encoding and
/// digest domain (`fss.operation_receipt.v2`), and that receipt digest is a proof root and the
/// evidence of the bound local-state cell. Single cause, checked on this tree: with new receipts
/// forced to v1 (and admitted by the guard) the previous pins (0905e4b4..., 22685e54...) pass.
///
/// Re-pinned for fss-x4a.30.83.10 (publication v5 and seal v6 digest domains) and fss-nozug
/// (the local-state receipt cell is observed provenance, PROV-001).
/// Re-pinned for fss-gefi6 (typed evidence origins in the cell encoding; cell digest domain
/// bumped to fss.agent_knowledge_cell.v2).
const GOLDEN_BOUND_SEAL_DIGEST: &str =
    "sha256:3da331754982a73367d2e9b23b1f5af0308dab6c37508469897bf1ca38f0e0ac";
/// Pinned v5 publication digest of the fixed compiled publication with effect bindings below.
///
/// Re-pinned for fss-wjisz, fss-2uftm and fss-deir9 with the seal digest above (same causes).
///
/// Re-pinned for fss-x4a.30.83.10 (publication v5 and seal v6 digest domains) and fss-nozug
/// (the local-state receipt cell is observed provenance, PROV-001).
/// Re-pinned for fss-gefi6 with the bound seal digest above (same single cause).
/// RC-T111 isolated the selector change. The v1 frontier alone reproduces
/// 12c87466… with the same two bound cells and the original v6 seal.
const GOLDEN_BOUND_PUBLICATION_DIGEST: &str =
    "sha256:9757d2f39d781e6fa4cec4d6370390ab3a7c915ffccc6e521bfc26e67548ac85";

/// Round 5: pins the binding part of the seal encoding. The verified publication, bound to its
/// outcome and local-state cells, has a pinned seal digest and publication digest.
#[test]
fn bound_compiled_publication_digests_are_pinned() -> Result<(), Box<dyn Error>> {
    let lifecycle = Lifecycle::new("golden-bound")?;
    let publication = lifecycle.verified(true)?;
    assert_eq!(publication.verify()?, publication.publication_digest);
    let receipt = &publication.compression_receipt;
    assert!(receipt.selection_frontier_digest.is_some());
    let bound_kinds: Vec<_> = publication
        .situation
        .capsule
        .frame
        .knowledge_cells
        .iter()
        .filter_map(|cell| publication.situation.effect_cell_kind(cell.claim_id()))
        .collect();
    assert_eq!(
        bound_kinds,
        vec![
            crate::EffectCellKind::LocalState,
            crate::EffectCellKind::Outcome
        ]
    );
    let seal = publication
        .situation
        .seal_digest()
        .ok_or(ReferenceError::InvalidSpec("missing_seal"))?;
    assert_eq!(
        (seal.to_string(), publication.publication_digest.to_string()),
        (
            GOLDEN_BOUND_SEAL_DIGEST.to_owned(),
            GOLDEN_BOUND_PUBLICATION_DIGEST.to_owned()
        )
    );
    lifecycle.harness.cleanup();
    Ok(())
}

/// Compiles and projects the situation of `decision` with no alert plan, continuing `predecessor`
/// when one is given.
fn planless_publication(
    harness: &GuardHarness,
    decision: &ReferencePolicyDecision,
    receipt: &ReferenceEventReceipt,
    predecessor: Option<&crate::ReferenceSituationPublication>,
) -> Result<crate::ReferenceSituationPublication, Box<dyn Error>> {
    let mut compile_request = request(
        decision,
        receipt,
        &["capability:alert.commit", CAPABILITY_EFFECT_RECONCILE],
    )?;
    compile_request.predecessor_publication =
        predecessor.map(|predecessor| predecessor.publication_digest);
    Ok(crate::project_reference_situation(
        compile_reference_situation(compile_request, &harness.authority)?,
        &guard_projection_spec()?,
    )?)
}

/// A durable effect journal at a fresh temporary path, for the journal-bound tests.
fn durable_journal(
    name: &str,
) -> Result<(crate::DurableEffectJournal, std::path::PathBuf), Box<dyn Error>> {
    let path = std::env::temp_dir().join(format!(
        "fss-reference-guard-journal-{}-{name}.journal",
        std::process::id()
    ));
    let _ = fs::remove_file(&path);
    let journal =
        crate::DurableEffectJournal::open(&path, fss_ledger::IncompleteTailPolicy::Reject)?;
    Ok((journal, path))
}

/// Prepares the alert plan for `decision` in the durable journal (the obligation opens there).
fn durable_prepare(
    journal: &mut crate::DurableEffectJournal,
    harness: &GuardHarness,
    decision: &ReferencePolicyDecision,
    receipt: &ReferenceEventReceipt,
    name: &str,
) -> Result<ReferenceAlertPlan, Box<dyn Error>> {
    Ok(journal.prepare_alert(PrepareAlertParams {
        decision,
        event_receipt: receipt,
        authority: &harness.authority,
        operation_id: OperationId::parse(format!("operation:situation-guard:{name}"))?,
        idempotency_key: IdempotencyKey::parse(format!("idempotency:situation-guard:{name}"))?,
        obligation_id: ObligationId::parse(format!("obligation:situation-guard:{name}"))?,
        channel: "operator:oncall".to_owned(),
        now: TimestampNs(100),
    })?)
}

/// Compiles against the durable journal (sealing its root) and projects.
fn durable_publication(
    harness: &GuardHarness,
    journal: &crate::DurableEffectJournal,
    decision: &ReferencePolicyDecision,
    receipt: &ReferenceEventReceipt,
    plan: Option<&ReferenceAlertPlan>,
    outcome: Option<&crate::ReferenceAlertOutcomeReceipt>,
    continues: Option<&crate::ReferenceSituationPublication>,
) -> Result<crate::ReferenceSituationPublication, Box<dyn Error>> {
    let mut compile_request = request(
        decision,
        receipt,
        &["capability:alert.commit", CAPABILITY_EFFECT_RECONCILE],
    )?;
    compile_request.alert_plan = plan;
    compile_request.alert_outcome = outcome;
    compile_request.predecessor_publication =
        continues.map(|predecessor| predecessor.publication_digest);
    Ok(crate::project_reference_situation(
        crate::compile_reference_situation_with_durable_journal(
            compile_request,
            journal,
            &harness.authority,
        )?,
        &guard_projection_spec()?,
    )?)
}

/// fss-mnlz1 M1 and R5-1: the same event compiled with its alert plan and then without it, against
/// the real durable journal, chained in the authority's lineage. The durable journal still holds
/// the plan's obligation open, so the journal-bound classifier refuses the discharge with the real
/// journal. Against an empty substitute journal whose history holds neither sealed root, without a
/// journal, and through the plain classifier, the removal is reported but never as terminal.
#[test]
fn obligation_removal_is_refused_while_the_journal_holds_it_open() -> Result<(), Box<dyn Error>> {
    let name = "r51-open";
    let mut harness = GuardHarness::new(name)?;
    let (decision, receipt) = harness.corroborated(name)?;
    let (mut journal, journal_path) = durable_journal(name)?;
    let plan = durable_prepare(&mut journal, &harness, &decision, &receipt, name)?;
    let with_plan = durable_publication(
        &harness,
        &journal,
        &decision,
        &receipt,
        Some(&plan),
        None,
        None,
    )?;
    assert_eq!(
        with_plan.situation.journal_root(),
        Some(journal.last_root())
    );
    crate::record_reference_publication(&mut harness.authority, &with_plan)?;
    let without_plan = durable_publication(
        &harness,
        &journal,
        &decision,
        &receipt,
        None,
        None,
        Some(&with_plan),
    )?;
    crate::record_reference_publication(&mut harness.authority, &without_plan)?;
    let removed = format!("obligation removed: {}", plan.obligation_id);
    let terminal = |delta: &fss_core::MeaningfulDelta| {
        delta
            .classes
            .contains(&fss_core::MeaningfulDeltaClass::TerminalTransition)
    };

    let open = crate::classify_reference_meaningful_delta_in_lineage(
        &with_plan,
        &without_plan,
        &harness.authority,
        Some(&journal),
    );
    assert!(
        matches!(
            open,
            Err(ReferenceError::InvalidSpec(
                "meaningful_delta_obligation_still_open"
            ))
        ),
        "{:?}",
        open.map(|delta| delta.classes)
    );
    // An empty substitute journal holds neither sealed root in its history: the discharge is
    // reported, never refused as an error and never terminal (fss-mnlz1 N3).
    let (substitute, substitute_path) = durable_journal("r51-substitute")?;
    let substituted = crate::classify_reference_meaningful_delta_in_lineage(
        &with_plan,
        &without_plan,
        &harness.authority,
        Some(&substitute),
    )?;
    assert!(
        !terminal(&substituted),
        "substitute: {:?}",
        substituted.classes
    );
    assert!(
        substituted.obligation_changes.contains(&removed),
        "substitute: {substituted:?}"
    );
    substituted.validate()?;
    for (label, delta) in [
        (
            "bound without journal",
            crate::classify_reference_meaningful_delta_in_lineage(
                &with_plan,
                &without_plan,
                &harness.authority,
                None,
            )?,
        ),
        (
            "plain",
            crate::classify_reference_meaningful_delta(&with_plan, &without_plan)?,
        ),
    ] {
        assert!(!terminal(&delta), "{label}: {:?}", delta.classes);
        assert!(
            delta.obligation_changes.contains(&removed),
            "{label}: {delta:?}"
        );
        assert!(delta.silence_certificate.is_none(), "{label}");
        delta.validate()?;
    }
    drop(substitute);
    let _ = fs::remove_file(substitute_path);
    drop(journal);
    let _ = fs::remove_file(journal_path);
    harness.cleanup();
    Ok(())
}

/// fss-mnlz1 R5-3 and M2: a stale basis cannot replay a terminal transition, and a publication has
/// one successor. The dispatched publication, its verified successor, and a later successor of that
/// are recorded in order: the first step is terminal, the second is not (the effect was already
/// proved), and the stale dispatched basis against the later successor is not terminal, because the
/// lineage records no such succession.
#[test]
fn stale_basis_replay_never_re_terminalizes() -> Result<(), Box<dyn Error>> {
    let mut lifecycle = Lifecycle::new("r53-stale")?;
    let first = &lifecycle.dispatched;
    crate::record_reference_publication(&mut lifecycle.harness.authority, first)?;
    let second = lifecycle.verified_after(false, first)?;
    crate::record_reference_publication(&mut lifecycle.harness.authority, &second)?;
    let third = lifecycle.verified_after(true, &second)?;
    crate::record_reference_publication(&mut lifecycle.harness.authority, &third)?;
    let terminal = |delta: &fss_core::MeaningfulDelta| {
        delta
            .classes
            .contains(&fss_core::MeaningfulDeltaClass::TerminalTransition)
    };
    let step = crate::classify_reference_meaningful_delta_in_lineage(
        first,
        &second,
        &lifecycle.harness.authority,
        None,
    )?;
    assert!(terminal(&step), "first step: {:?}", step.classes);
    let step = crate::classify_reference_meaningful_delta_in_lineage(
        &second,
        &third,
        &lifecycle.harness.authority,
        None,
    )?;
    assert!(!terminal(&step), "second step: {:?}", step.classes);
    let replay = crate::classify_reference_meaningful_delta_in_lineage(
        first,
        &third,
        &lifecycle.harness.authority,
        None,
    )?;
    assert!(!terminal(&replay), "stale replay: {:?}", replay.classes);
    assert!(
        replay
            .classes
            .contains(&fss_core::MeaningfulDeltaClass::MaterialState),
        "stale replay: {:?}",
        replay.classes
    );
    replay.validate()?;
    lifecycle.harness.cleanup();
    Ok(())
}

/// Returns whether `result` failed with exactly `expected`.
fn refused_boxed<T>(result: &Result<T, Box<dyn Error>>, expected: &ReferenceError) -> bool {
    result.as_ref().err().is_some_and(|error| {
        error
            .downcast_ref::<ReferenceError>()
            .is_some_and(|actual| actual.to_string() == expected.to_string())
    })
}

/// fss-mnlz1 M2 (the reviewer's two-children probe): two different successors of the dispatched
/// publication both compile while it is the latest, but the lineage records only the first; the
/// second is refused at record time, a third can no longer compile against the superseded
/// predecessor, and only the recorded child is a terminal successor.
#[test]
fn a_publication_has_one_successor() -> Result<(), Box<dyn Error>> {
    let mut lifecycle = Lifecycle::new("mnlz1-children")?;
    let parent = &lifecycle.dispatched;
    crate::record_reference_publication(&mut lifecycle.harness.authority, parent)?;
    let first_child = lifecycle.verified_after(true, parent)?;
    let second_child = lifecycle.verified_after(false, parent)?;
    crate::record_reference_publication(&mut lifecycle.harness.authority, &first_child)?;
    let recorded =
        crate::record_reference_publication(&mut lifecycle.harness.authority, &second_child)
            .map(|_| ());
    assert!(
        refused_with(
            &recorded,
            &ReferenceError::InvalidSpec("lineage_predecessor_not_latest")
        ),
        "{recorded:?}"
    );
    let third_child = lifecycle.verified_after(false, parent);
    assert!(
        refused_boxed(
            &third_child,
            &ReferenceError::InvalidSpec("situation_predecessor_not_latest")
        ),
        "{:?}",
        third_child.map(|publication| publication.publication_digest)
    );
    let terminal = |delta: &fss_core::MeaningfulDelta| {
        delta
            .classes
            .contains(&fss_core::MeaningfulDeltaClass::TerminalTransition)
    };
    let first = crate::classify_reference_meaningful_delta_in_lineage(
        parent,
        &first_child,
        &lifecycle.harness.authority,
        None,
    )?;
    assert!(terminal(&first), "{:?}", first.classes);
    let second = crate::classify_reference_meaningful_delta_in_lineage(
        parent,
        &second_child,
        &lifecycle.harness.authority,
        None,
    )?;
    assert!(!terminal(&second), "{:?}", second.classes);
    second.validate()?;
    lifecycle.harness.cleanup();
    Ok(())
}

/// fss-mnlz1 M3: compile validates a predecessor against the authority's publication lineage. A
/// made-up digest and another event's publication are refused as not the latest publication of
/// this subject; the subject's latest recorded publication is accepted.
#[test]
fn a_predecessor_must_be_the_subjects_latest_recorded_publication() -> Result<(), Box<dyn Error>> {
    let name = "mnlz1-predecessor";
    let mut harness = GuardHarness::new(name)?;
    let (decision, receipt) = harness.corroborated(name)?;
    let (other_decision, other_receipt) = harness.corroborated("mnlz1-other-event")?;
    let genesis = planless_publication(&harness, &decision, &receipt, None)?;
    crate::record_reference_publication(&mut harness.authority, &genesis)?;
    let other = planless_publication(&harness, &other_decision, &other_receipt, None)?;
    crate::record_reference_publication(&mut harness.authority, &other)?;

    let compile = |predecessor: fss_core::ContentDigest|
     -> Result<crate::ReferenceSituation, ReferenceError> {
        let mut compile_request = request(
            &decision,
            &receipt,
            &["capability:alert.commit", CAPABILITY_EFFECT_RECONCILE],
        )?;
        compile_request.predecessor_publication = Some(predecessor);
        compile_reference_situation(compile_request, &harness.authority)
    };
    let not_latest = ReferenceError::InvalidSpec("situation_predecessor_not_latest");
    let junk = compile(fss_core::ContentDigest::sha256(b"zz6-junk-predecessor")).map(|_| ());
    assert!(refused_with(&junk, &not_latest), "{junk:?}");
    let cross_event = compile(other.publication_digest).map(|_| ());
    assert!(refused_with(&cross_event, &not_latest), "{cross_event:?}");
    compile(genesis.publication_digest)?;
    harness.cleanup();
    Ok(())
}

/// fss-mnlz1 M1 positive control: once the durable journal closes the obligation (the alert is
/// dispatched, verified and its outcome published), the verified publication continuing the
/// prepared one discharges it as a terminal, critical transition that refuses to coalesce,
/// checked against the real journal whose root it sealed.
#[test]
fn durable_discharge_is_terminal_once_the_journal_closes_it() -> Result<(), Box<dyn Error>> {
    let name = "mnlz1-discharge";
    let mut harness = GuardHarness::new(name)?;
    let (decision, receipt) = harness.corroborated(name)?;
    let (mut journal, journal_path) = durable_journal(name)?;
    let plan = durable_prepare(&mut journal, &harness, &decision, &receipt, name)?;
    let prepared = durable_publication(
        &harness,
        &journal,
        &decision,
        &receipt,
        Some(&plan),
        None,
        None,
    )?;
    crate::record_reference_publication(&mut harness.authority, &prepared)?;
    let mut provider = crate::ReferenceAlertProvider::with_provider_id(format!(
        "provider:test:situation-guard:{name}"
    ));
    let _ = journal.dispatch_alert(
        &plan,
        &harness.authority,
        &harness.objects,
        crate::ReferenceProviderBehavior::Deliver,
        AlertDispatchTimes::new(TimestampNs(101), TimestampNs(102)),
        &mut provider,
    )?;
    let provider_receipt = provider
        .lookup(&plan.intent)?
        .ok_or(ReferenceError::InvalidSpec("missing_provider_receipt"))?;
    let _ = journal.observe_alert(
        &plan,
        provider_receipt.receipt_digest(),
        TimestampNs(103),
        &provider,
    )?;
    let _ = journal.verify_alert(&plan, TimestampNs(104), &provider)?;
    let outcome = journal.publish_alert_outcome(
        &plan,
        &mut harness.objects,
        &mut harness.authority,
        &provider,
    )?;
    let verified = durable_publication(
        &harness,
        &journal,
        &decision,
        &receipt,
        Some(&plan),
        Some(&outcome),
        Some(&prepared),
    )?;
    crate::record_reference_publication(&mut harness.authority, &verified)?;
    assert!(
        !verified
            .situation
            .capsule
            .obligations
            .contains(&plan.obligation_id)
    );
    let delta = crate::classify_reference_meaningful_delta_in_lineage(
        &prepared,
        &verified,
        &harness.authority,
        Some(&journal),
    )?;
    for class in [
        fss_core::MeaningfulDeltaClass::Obligation,
        fss_core::MeaningfulDeltaClass::TerminalTransition,
    ] {
        assert!(
            delta.classes.contains(&class),
            "{class:?}: {:?}",
            delta.classes
        );
    }
    assert_eq!(delta.priority, fss_core::DeltaPriority::Critical);
    assert!(delta.is_non_coalescible());
    // fss-mnlz1 N3: the journal advancing past both sealed roots (an unrelated alert prepared after
    // the verified compile) is accepted, not refused, and leaves the classification unchanged. The
    // verified outcome is terminal through the effect rule too, so that the discharge itself stays
    // terminal is pinned by `a_discharge_is_checked_against_a_prefix_of_the_journal_history`.
    let later = "mnlz1-discharge-later";
    let (later_decision, later_receipt) = harness.corroborated(later)?;
    let _ = durable_prepare(
        &mut journal,
        &harness,
        &later_decision,
        &later_receipt,
        later,
    )?;
    assert_ne!(verified.situation.journal_root(), Some(journal.last_root()));
    let advanced = crate::classify_reference_meaningful_delta_in_lineage(
        &prepared,
        &verified,
        &harness.authority,
        Some(&journal),
    )?;
    assert_eq!(advanced.classes, delta.classes);
    let next = crate::classify_reference_meaningful_delta(&verified, &verified)?;
    assert!(!delta.can_coalesce_with(&next)?);
    assert!(
        delta
            .coalesce(
                &next,
                "delta:coalesced",
                "continuation:coalesced",
                fss_core::ContentDigest::sha256(b"coalesced"),
            )
            .is_err()
    );
    delta.validate()?;
    drop(journal);
    let _ = fs::remove_file(journal_path);
    harness.cleanup();
    Ok(())
}

/// fss-mnlz1: the authority's publication lineage fails closed on a crash mid-record and replays
/// deterministically. A successor torn halfway through its record is refused on reopen under
/// `Reject`; under `Truncate` only the complete prefix replays, so the successor is absent (never
/// half-recorded), every reopen yields the same commitment, and the successor can then be recorded
/// again.
#[test]
fn lineage_fails_closed_on_a_torn_record_and_replays_deterministically()
-> Result<(), Box<dyn Error>> {
    let name = "mnlz1-torn";
    let mut lifecycle = Lifecycle::new(name)?;
    let parent = lifecycle.dispatched.clone();
    let subject = parent
        .situation
        .subject()
        .map(|(event, objective)| (event.clone(), objective.to_owned()))
        .ok_or(ReferenceError::InvalidSpec("missing_subject"))?;
    crate::record_reference_publication(&mut lifecycle.harness.authority, &parent)?;
    let child = lifecycle.verified_after(true, &parent)?;
    let path = lifecycle.harness.path.clone();
    let committed = fs::metadata(&path)?.len();
    let genesis_commitment = lifecycle.harness.authority.journal_root();
    crate::record_reference_publication(&mut lifecycle.harness.authority, &child)?;
    // Close the authority without removing it, then tear the child's record in half.
    drop(lifecycle);
    let full = fs::metadata(&path)?.len();
    assert!(full > committed + 1);
    fs::OpenOptions::new()
        .write(true)
        .open(&path)?
        .set_len(committed + (full - committed) / 2)?;

    let site = format!("site:situation-guard:{name}");
    let open = |policy| DurableReferenceLedger::open(&path, site.clone(), policy);
    assert!(open(IncompleteTailPolicy::Reject).is_err());
    let replayed = open(IncompleteTailPolicy::Truncate)?;
    assert_eq!(
        crate::latest_reference_publication(&replayed, &subject.0, &subject.1)?,
        Some(parent.publication_digest)
    );
    assert_eq!(replayed.journal_root(), genesis_commitment);
    drop(replayed);
    let mut again = open(IncompleteTailPolicy::Reject)?;
    assert_eq!(again.journal_root(), genesis_commitment);
    crate::record_reference_publication(&mut again, &child)?;
    assert_eq!(
        crate::latest_reference_publication(&again, &subject.0, &subject.1)?,
        Some(child.publication_digest)
    );
    drop(again);
    let _ = fs::remove_file(&path);
    Ok(())
}

/// fss-1s6ac: offers `batch`, which writes the sealed lineage namespace, to the authority's public
/// append and requires exactly the typed gate refusal naming the batch and its first namespace
/// delta, with the ledger unchanged.
fn assert_gate_refuses(
    ledger: &mut DurableReferenceLedger,
    batch: &fss_core::EvidenceDeltaBatch,
) -> Result<(), Box<dyn Error>> {
    let before = ledger.current().clone();
    let expected_delta = batch
        .deltas
        .iter()
        .find(|delta| fss_ledger::is_sealed_lineage_delta(delta))
        .map(|delta| delta.delta_id.clone())
        .ok_or(ReferenceError::InvalidSpec("batch_outside_the_namespace"))?;
    let Err(error) = ledger.append(batch.clone()).map(|_| ()) else {
        return Err("the public append admitted a raw lineage batch".into());
    };
    assert_eq!(
        error.stable_id(),
        Some(fss_ledger::ERR_LEDGER_SEALED_NAMESPACE_001),
        "{error:?}"
    );
    assert!(
        matches!(
            &error,
            fss_ledger::DurableLedgerError::SealedLineageNamespace { batch_id, delta_id }
                if *batch_id == batch.batch_id && *delta_id == expected_delta
        ),
        "{error:?}"
    );
    assert_eq!(ledger.current(), &before);
    Ok(())
}

/// fss-1s6ac: writes the refused `batch` into the authority journal the way only a writer of the
/// journal file can (a raw batch from before the gate, or bytes written directly): its deltas are
/// re-prepared at the current head (each object's next generation), the evidence-batch record
/// (kind 1) is appended to the file, and the handle is reopened over it.
fn plant_bypassing_the_gate(
    ledger: &mut DurableReferenceLedger,
    refused: &fss_core::EvidenceDeltaBatch,
) -> Result<(), Box<dyn Error>> {
    let mut deltas = refused.deltas.clone();
    for delta in &mut deltas {
        let prior = ledger
            .current()
            .objects
            .get(&delta.object_id)
            .map(|revision| revision.generation);
        delta.prior_generation = prior;
        delta.new_generation = match prior {
            Some(generation) => generation
                .checked_add(1)
                .ok_or(ReferenceError::ArithmeticOverflow)?,
            None => 1,
        };
    }
    let batch = &ledger.prepare_batch(
        refused.batch_id.clone(),
        deltas,
        refused.children.iter().copied(),
    )?;
    let path = ledger.path().to_path_buf();
    let site = ledger.current().anchor.site_lineage.clone();
    let pin = ledger.store_pin();
    let mut journal = fss_ledger::Journal::open(&path, IncompleteTailPolicy::Reject)?;
    let _ = journal.append(1, &fss_ledger::encode_batch(batch)?)?;
    drop(journal);
    *ledger = DurableReferenceLedger::open(&path, site, IncompleteTailPolicy::Reject)?;
    assert_eq!(ledger.current().anchor, batch.new_anchor);
    // The same file: the reopened handle keeps its store pin.
    assert_eq!(ledger.store_pin(), pin);
    Ok(())
}

/// Builds a raw lineage record of `publication`, continuing `predecessor`, as any holder of a
/// ledger could before fss-1s6ac, and requires the public append to refuse it at the gate.
/// Returns the refused batch, so a test can plant it with [`plant_bypassing_the_gate`].
fn raw_lineage_refused(
    ledger: &mut DurableReferenceLedger,
    publication: &crate::ReferenceSituationPublication,
    predecessor: Option<fss_core::ContentDigest>,
    generations: (Option<u64>, u64),
) -> Result<fss_core::EvidenceDeltaBatch, Box<dyn Error>> {
    let (event_id, objective_id) = publication
        .situation
        .subject()
        .ok_or(ReferenceError::InvalidSpec("missing_subject"))?;
    let digest = publication.publication_digest;
    let delta = crate::situation_sections::lineage_delta(
        crate::situation_sections::lineage_object_id(event_id, objective_id)?,
        generations,
        digest,
        predecessor,
        publication.situation.capsule.created_at,
    )?;
    let batch = ledger.prepare_batch(
        fss_core::BatchId::parse(format!("batch:raw-lineage:{digest}"))?,
        vec![delta],
        [digest],
    )?;
    assert_gate_refuses(ledger, &batch)?;
    Ok(batch)
}

/// fss-mnlz1 N2 (the reviewer's two-store probe): only the authority whose lineage compile reads
/// vouches for a successor. A second store is refused as a recorder, so compile sees no lineage it
/// holds. Raw lineage records of a rival child in a second store never make the rival terminal,
/// because that store never committed the authority anchors both publications sealed. A raw second
/// child appended to the authority itself does not extend the replayed lineage, so it vouches for
/// nothing while the recorded child stays the terminal successor and the latest publication.
#[test]
fn only_the_compiling_authority_lineage_vouches_for_a_successor() -> Result<(), Box<dyn Error>> {
    let name = "n2-two-stores";
    let mut lifecycle = Lifecycle::new(name)?;
    let parent = lifecycle.dispatched.clone();
    let terminal = |delta: &fss_core::MeaningfulDelta| {
        delta
            .classes
            .contains(&fss_core::MeaningfulDeltaClass::TerminalTransition)
    };
    let second_path = std::env::temp_dir().join(format!(
        "fss-reference-guard-second-store-{}.journal",
        std::process::id()
    ));
    let _ = fs::remove_file(&second_path);
    let mut second = DurableReferenceLedger::open(
        &second_path,
        format!("site:situation-guard:{name}"),
        IncompleteTailPolicy::Reject,
    )?;

    let foreign = crate::record_reference_publication(&mut second, &parent).map(|_| ());
    assert!(
        refused_with(
            &foreign,
            &ReferenceError::InvalidSpec("lineage_foreign_authority")
        ),
        "{foreign:?}"
    );
    let unrecorded = lifecycle.verified_after(true, &parent);
    assert!(
        refused_boxed(
            &unrecorded,
            &ReferenceError::InvalidSpec("situation_predecessor_not_latest")
        ),
        "{:?}",
        unrecorded.map(|publication| publication.publication_digest)
    );

    crate::record_reference_publication(&mut lifecycle.harness.authority, &parent)?;
    let child = lifecycle.verified_after(true, &parent)?;
    let rival = lifecycle.verified_after(false, &parent)?;
    crate::record_reference_publication(&mut lifecycle.harness.authority, &child)?;
    let genuine = crate::classify_reference_meaningful_delta_in_lineage(
        &parent,
        &child,
        &lifecycle.harness.authority,
        None,
    )?;
    assert!(terminal(&genuine), "{:?}", genuine.classes);

    // fss-1s6ac: the public append refuses both raw records at the gate; planted past it, they
    // still vouch for nothing in a store that never committed either sealed anchor.
    let first_raw = raw_lineage_refused(&mut second, &parent, None, (None, 1))?;
    plant_bypassing_the_gate(&mut second, &first_raw)?;
    let second_raw = raw_lineage_refused(
        &mut second,
        &rival,
        Some(parent.publication_digest),
        (Some(1), 2),
    )?;
    plant_bypassing_the_gate(&mut second, &second_raw)?;
    let second_store =
        crate::classify_reference_meaningful_delta_in_lineage(&parent, &rival, &second, None)?;
    assert!(
        !terminal(&second_store),
        "second store: {:?}",
        second_store.classes
    );
    second_store.validate()?;

    let (event_id, objective_id) = rival
        .situation
        .subject()
        .ok_or(ReferenceError::InvalidSpec("missing_subject"))?;
    let generation = lifecycle
        .harness
        .authority
        .current()
        .objects
        .get(&crate::situation_sections::lineage_object_id(
            event_id,
            objective_id,
        )?)
        .map(|revision| revision.generation)
        .ok_or(ReferenceError::InvalidSpec("missing_lineage"))?;
    let raw_child = raw_lineage_refused(
        &mut lifecycle.harness.authority,
        &rival,
        Some(parent.publication_digest),
        (
            Some(generation),
            generation
                .checked_add(1)
                .ok_or(ReferenceError::ArithmeticOverflow)?,
        ),
    )?;
    // The gate refused the raw second child, so it vouches for nothing, and the recorded child
    // stays the terminal successor and the latest publication (fss-mnlz1 N2-D, fss-1s6ac).
    let forged = crate::classify_reference_meaningful_delta_in_lineage(
        &parent,
        &rival,
        &lifecycle.harness.authority,
        None,
    )?;
    assert!(!terminal(&forged), "raw second child: {:?}", forged.classes);
    forged.validate()?;
    let recorded = crate::classify_reference_meaningful_delta_in_lineage(
        &parent,
        &child,
        &lifecycle.harness.authority,
        None,
    )?;
    assert!(
        terminal(&recorded),
        "recorded child: {:?}",
        recorded.classes
    );
    assert_eq!(
        crate::latest_reference_publication(&lifecycle.harness.authority, event_id, objective_id)?,
        Some(child.publication_digest)
    );
    // fss-1s6ac: planted past the gate, the raw second child is never skipped silently: every
    // reader of the subject's lineage refuses it, typed.
    plant_bypassing_the_gate(&mut lifecycle.harness.authority, &raw_child)?;
    assert_unsealed_refusal(&crate::classify_reference_meaningful_delta_in_lineage(
        &parent,
        &child,
        &lifecycle.harness.authority,
        None,
    ));
    assert_unsealed_refusal(&crate::latest_reference_publication(
        &lifecycle.harness.authority,
        event_id,
        objective_id,
    ));
    drop(second);
    let _ = fs::remove_file(second_path);
    lifecycle.harness.cleanup();
    Ok(())
}

/// fss-mnlz1 N1 (the reviewer's fresh-journal probe): the successor that drops the plan's
/// obligation is compiled against another durable journal, one that never recorded the obligation
/// but has a committed record of its own. Checked against either journal the discharge is reported,
/// never terminal: the compile journal's history does not hold the result's root, and the other
/// journal's history does not hold the basis's.
#[test]
fn a_result_sealed_from_another_journal_never_discharges() -> Result<(), Box<dyn Error>> {
    let name = "n1-foreign-journal";
    let mut harness = GuardHarness::new(name)?;
    let (decision, receipt) = harness.corroborated(name)?;
    let (mut journal, journal_path) = durable_journal(name)?;
    let plan = durable_prepare(&mut journal, &harness, &decision, &receipt, name)?;
    let with_plan = durable_publication(
        &harness,
        &journal,
        &decision,
        &receipt,
        Some(&plan),
        None,
        None,
    )?;
    crate::record_reference_publication(&mut harness.authority, &with_plan)?;
    let (mut foreign, foreign_path) = durable_journal("n1-foreign-journal-other")?;
    let _ = foreign.prepare(
        fss_core::EffectIntent {
            operation_id: OperationId::parse("operation:situation-guard:n1-unrelated")?,
            idempotency_key: IdempotencyKey::parse("idempotency:situation-guard:n1-unrelated")?,
            effect_class: "alert.dispatch".to_owned(),
            request_digest: fss_core::ContentDigest::sha256(b"n1-unrelated-request"),
            precondition_digest: fss_core::ContentDigest::sha256(b"n1-unrelated-preconditions"),
        },
        ObligationId::parse("obligation:situation-guard:n1-unrelated")?,
        "the unrelated alert reaches a terminal outcome",
        TimestampNs(100),
    )?;
    assert!(foreign.obligation(&plan.obligation_id).is_none());
    let without_plan = durable_publication(
        &harness,
        &foreign,
        &decision,
        &receipt,
        None,
        None,
        Some(&with_plan),
    )?;
    assert_eq!(
        without_plan.situation.journal_root(),
        Some(foreign.last_root())
    );
    crate::record_reference_publication(&mut harness.authority, &without_plan)?;
    let removed = format!("obligation removed: {}", plan.obligation_id);
    for (label, checked) in [
        ("compile journal", &journal),
        ("result's journal", &foreign),
    ] {
        let delta = crate::classify_reference_meaningful_delta_in_lineage(
            &with_plan,
            &without_plan,
            &harness.authority,
            Some(checked),
        )?;
        assert!(
            !delta
                .classes
                .contains(&fss_core::MeaningfulDeltaClass::TerminalTransition),
            "{label}: {:?}",
            delta.classes
        );
        assert!(
            delta.obligation_changes.contains(&removed),
            "{label}: {delta:?}"
        );
        delta.validate()?;
    }
    drop(foreign);
    let _ = fs::remove_file(foreign_path);
    drop(journal);
    let _ = fs::remove_file(journal_path);
    harness.cleanup();
    Ok(())
}

/// Builds one raw write of the lineage object `object_id` (`payload` under `family`, witnessing
/// `witness`, at the object's next generation) as any holder of a ledger could before fss-1s6ac,
/// and requires the public append to refuse it at the gate. Returns the refused batch, so a test
/// can plant it with [`plant_bypassing_the_gate`].
fn raw_record_refused(
    ledger: &mut DurableReferenceLedger,
    object_id: &fss_core::ObjectId,
    family: &str,
    payload: fss_core::ContentDigest,
    witness: Option<fss_core::ContentDigest>,
) -> Result<fss_core::EvidenceDeltaBatch, Box<dyn Error>> {
    let prior = ledger
        .current()
        .objects
        .get(object_id)
        .map(|revision| revision.generation);
    let next = match prior {
        Some(generation) => generation
            .checked_add(1)
            .ok_or(ReferenceError::ArithmeticOverflow)?,
        None => 1,
    };
    let mut delta = crate::situation_sections::lineage_delta(
        object_id.clone(),
        (prior, next),
        payload,
        witness,
        TimestampNs(1_000),
    )?;
    family.clone_into(&mut delta.family);
    delta.delta_id = format!("delta:raw-lineage:{payload}:{next}");
    let batch = ledger.prepare_batch(
        fss_core::BatchId::parse(format!("batch:raw-lineage:{payload}:{next}"))?,
        vec![delta],
        [payload],
    )?;
    assert_gate_refuses(ledger, &batch)?;
    Ok(batch)
}

/// Requires `result` to be refused with exactly the typed `lineage_unsealed_write` refusal
/// (fss-1s6ac): a lineage holding a write outside its one writer is never read.
fn assert_unsealed_refusal<T: std::fmt::Debug>(result: &Result<T, ReferenceError>) {
    assert!(
        matches!(
            result,
            Err(ReferenceError::InvalidSpec("lineage_unsealed_write"))
        ),
        "{result:?}"
    );
}

/// The lineage object of `publication`'s subject.
fn lineage_object_of(
    publication: &crate::ReferenceSituationPublication,
) -> Result<fss_core::ObjectId, Box<dyn Error>> {
    let (event_id, objective_id) = publication
        .situation
        .subject()
        .ok_or(ReferenceError::InvalidSpec("missing_subject"))?;
    Ok(crate::situation_sections::lineage_object_id(
        event_id,
        objective_id,
    )?)
}

/// The latest publication of `publication`'s subject in `authority`'s replayed lineage.
fn latest_of(
    authority: &DurableReferenceLedger,
    publication: &crate::ReferenceSituationPublication,
) -> Result<Option<fss_core::ContentDigest>, Box<dyn Error>> {
    let (event_id, objective_id) = publication
        .situation
        .subject()
        .ok_or(ReferenceError::InvalidSpec("missing_subject"))?;
    Ok(crate::latest_reference_publication(
        authority,
        event_id,
        objective_id,
    )?)
}

fn is_terminal(delta: &fss_core::MeaningfulDelta) -> bool {
    delta
        .classes
        .contains(&fss_core::MeaningfulDeltaClass::TerminalTransition)
}

/// fss-mnlz1 N2-D (the reviewer's freeze probe): one raw lineage batch naming a digest that is no
/// publication, witnessed by the parent at the next generation, never freezes the subject: the
/// public append refuses it at the gate (fss-1s6ac), so the parent's recorded child stays terminal
/// and latest, and a successor of the child still compiles and records. A raw record extending the
/// latest publication, which before fss-1s6ac could not be told from a recorded step and became the
/// latest, is refused at the gate too: nothing can continue it. Planted past the gate, it is never
/// credited: every reader of the subject's lineage refuses it, typed.
#[test]
fn a_raw_lineage_batch_never_freezes_a_subject() -> Result<(), Box<dyn Error>> {
    let mut lifecycle = Lifecycle::new("n2d-freeze")?;
    let parent = lifecycle.dispatched.clone();
    crate::record_reference_publication(&mut lifecycle.harness.authority, &parent)?;
    let child = lifecycle.verified_after(false, &parent)?;
    crate::record_reference_publication(&mut lifecycle.harness.authority, &child)?;
    let object_id = lineage_object_of(&parent)?;

    let _ = raw_record_refused(
        &mut lifecycle.harness.authority,
        &object_id,
        crate::situation_sections::LINEAGE_FAMILY,
        fss_core::ContentDigest::sha256(b"zz9-raw-rival-child"),
        Some(parent.publication_digest),
    )?;
    let delta = crate::classify_reference_meaningful_delta_in_lineage(
        &parent,
        &child,
        &lifecycle.harness.authority,
        None,
    )?;
    assert!(is_terminal(&delta), "{:?}", delta.classes);
    assert_eq!(
        latest_of(&lifecycle.harness.authority, &parent)?,
        Some(child.publication_digest)
    );
    let grandchild = lifecycle.verified_after(true, &child)?;
    crate::record_reference_publication(&mut lifecycle.harness.authority, &grandchild)?;
    assert_eq!(
        latest_of(&lifecycle.harness.authority, &parent)?,
        Some(grandchild.publication_digest)
    );

    let extension = fss_core::ContentDigest::sha256(b"zz9-raw-extension");
    let raw_extension = raw_record_refused(
        &mut lifecycle.harness.authority,
        &object_id,
        crate::situation_sections::LINEAGE_FAMILY,
        extension,
        Some(grandchild.publication_digest),
    )?;
    assert_eq!(
        latest_of(&lifecycle.harness.authority, &parent)?,
        Some(grandchild.publication_digest)
    );
    let continue_from =
        |predecessor: fss_core::ContentDigest,
         authority: &DurableReferenceLedger|
         -> Result<Result<crate::ReferenceSituation, ReferenceError>, Box<dyn Error>> {
            let mut compile_request = request(
                &lifecycle.decision,
                &lifecycle.receipt,
                &["capability:alert.commit", CAPABILITY_EFFECT_RECONCILE],
            )?;
            compile_request.alert_plan = Some(&lifecycle.plan);
            compile_request.alert_outcome = Some(&lifecycle.outcome);
            compile_request.predecessor_publication = Some(predecessor);
            Ok(compile_reference_situation(compile_request, authority))
        };
    let unrecorded = continue_from(extension, &lifecycle.harness.authority)?;
    assert!(
        matches!(
            unrecorded,
            Err(ReferenceError::InvalidSpec(
                "situation_predecessor_not_latest"
            ))
        ),
        "{:?}",
        unrecorded.map(|situation| situation.capsule.capsule_id)
    );
    let continued = crate::project_reference_situation(
        continue_from(grandchild.publication_digest, &lifecycle.harness.authority)??,
        &guard_projection_spec()?,
    )?;

    // Planted past the gate, the extension is refused by every reader, typed: the latest
    // publication, a compile continuing either publication, a record, and a classification.
    plant_bypassing_the_gate(&mut lifecycle.harness.authority, &raw_extension)?;
    let (event_id, objective_id) = parent
        .situation
        .subject()
        .ok_or(ReferenceError::InvalidSpec("missing_subject"))?;
    assert_unsealed_refusal(&crate::latest_reference_publication(
        &lifecycle.harness.authority,
        event_id,
        objective_id,
    ));
    assert_unsealed_refusal(&continue_from(extension, &lifecycle.harness.authority)?);
    assert_unsealed_refusal(&continue_from(
        grandchild.publication_digest,
        &lifecycle.harness.authority,
    )?);
    assert_unsealed_refusal(&crate::record_reference_publication(
        &mut lifecycle.harness.authority,
        &continued,
    ));
    assert_unsealed_refusal(&crate::classify_reference_meaningful_delta_in_lineage(
        &parent,
        &child,
        &lifecycle.harness.authority,
        None,
    ));
    lifecycle.harness.cleanup();
    Ok(())
}

/// fss-mnlz1 Mu2: a raw record naming a publication the lineage already recorded never makes the
/// parent latest again, even when it witnesses the latest publication; otherwise the loop would
/// let a raw second child of it through. Since fss-1s6ac the public append refuses both raw records
/// at the gate, and the loop record planted past the gate makes every reader refuse, typed.
#[test]
fn a_raw_record_repeating_a_recorded_publication_is_skipped() -> Result<(), Box<dyn Error>> {
    let mut lifecycle = Lifecycle::new("mu2-loop")?;
    let parent = lifecycle.dispatched.clone();
    crate::record_reference_publication(&mut lifecycle.harness.authority, &parent)?;
    let child = lifecycle.verified_after(true, &parent)?;
    let rival = lifecycle.verified_after(false, &parent)?;
    crate::record_reference_publication(&mut lifecycle.harness.authority, &child)?;
    let object_id = lineage_object_of(&parent)?;
    let raw_loop = raw_record_refused(
        &mut lifecycle.harness.authority,
        &object_id,
        crate::situation_sections::LINEAGE_FAMILY,
        parent.publication_digest,
        Some(child.publication_digest),
    )?;
    let _ = raw_record_refused(
        &mut lifecycle.harness.authority,
        &object_id,
        crate::situation_sections::LINEAGE_FAMILY,
        rival.publication_digest,
        Some(parent.publication_digest),
    )?;
    assert_eq!(
        latest_of(&lifecycle.harness.authority, &parent)?,
        Some(child.publication_digest)
    );
    let forged = crate::classify_reference_meaningful_delta_in_lineage(
        &parent,
        &rival,
        &lifecycle.harness.authority,
        None,
    )?;
    assert!(!is_terminal(&forged), "{:?}", forged.classes);
    let recorded = crate::classify_reference_meaningful_delta_in_lineage(
        &parent,
        &child,
        &lifecycle.harness.authority,
        None,
    )?;
    assert!(is_terminal(&recorded), "{:?}", recorded.classes);
    plant_bypassing_the_gate(&mut lifecycle.harness.authority, &raw_loop)?;
    assert_unsealed_refusal(&crate::classify_reference_meaningful_delta_in_lineage(
        &parent,
        &rival,
        &lifecycle.harness.authority,
        None,
    ));
    lifecycle.harness.cleanup();
    Ok(())
}

/// fss-mnlz1 Mu2: a write of the lineage object under another family never becomes the latest
/// publication, never vouches for a successor, and never blocks the genuine one. Since fss-1s6ac
/// the gate covers every write of a lineage object, whatever its family; planted past the gate,
/// such a write makes every reader refuse, typed.
#[test]
fn a_raw_write_of_another_family_is_skipped() -> Result<(), Box<dyn Error>> {
    let mut lifecycle = Lifecycle::new("mu2-family")?;
    let parent = lifecycle.dispatched.clone();
    crate::record_reference_publication(&mut lifecycle.harness.authority, &parent)?;
    let child = lifecycle.verified_after(true, &parent)?;
    let rival = lifecycle.verified_after(false, &parent)?;
    let raw_family = raw_record_refused(
        &mut lifecycle.harness.authority,
        &lineage_object_of(&parent)?,
        "situation_publication_lineage_forged",
        rival.publication_digest,
        Some(parent.publication_digest),
    )?;
    assert_eq!(
        latest_of(&lifecycle.harness.authority, &parent)?,
        Some(parent.publication_digest)
    );
    let forged = crate::classify_reference_meaningful_delta_in_lineage(
        &parent,
        &rival,
        &lifecycle.harness.authority,
        None,
    )?;
    assert!(!is_terminal(&forged), "{:?}", forged.classes);
    crate::record_reference_publication(&mut lifecycle.harness.authority, &child)?;
    let recorded = crate::classify_reference_meaningful_delta_in_lineage(
        &parent,
        &child,
        &lifecycle.harness.authority,
        None,
    )?;
    assert!(is_terminal(&recorded), "{:?}", recorded.classes);
    plant_bypassing_the_gate(&mut lifecycle.harness.authority, &raw_family)?;
    assert_unsealed_refusal(&crate::classify_reference_meaningful_delta_in_lineage(
        &parent,
        &child,
        &lifecycle.harness.authority,
        None,
    ));
    lifecycle.harness.cleanup();
    Ok(())
}

/// fss-mnlz1: a batch squatting the identity a lineage record would first try cannot block the
/// record, which takes the next unused identity.
#[test]
fn a_squatted_lineage_batch_identity_never_blocks_a_record() -> Result<(), Box<dyn Error>> {
    let mut lifecycle = Lifecycle::new("n2d-squat")?;
    let parent = lifecycle.dispatched.clone();
    crate::record_reference_publication(&mut lifecycle.harness.authority, &parent)?;
    let child = lifecycle.verified_after(true, &parent)?;
    let squat_root = fss_core::ContentDigest::sha256(b"zz9-squat");
    let squat = fss_core::EvidenceDelta {
        delta_id: "delta:raw-lineage:squat".to_owned(),
        family: "squat".to_owned(),
        object_id: fss_core::ObjectId::parse("object:raw-lineage:squat")?,
        prior_generation: None,
        new_generation: 1,
        validity: CaptureInterval::new(TimestampNs(1_000), TimestampNs(1_000))?,
        plane: fss_core::Plane::Cognition,
        payload_digest: squat_root,
        witness_digest: None,
        operation_id: None,
    };
    let batch = lifecycle.harness.authority.prepare_batch(
        fss_core::BatchId::parse(format!(
            "batch:situation-lineage:{}:0",
            child.publication_digest
        ))?,
        vec![squat],
        [squat_root],
    )?;
    let _ = lifecycle.harness.authority.append(batch)?;
    crate::record_reference_publication(&mut lifecycle.harness.authority, &child)?;
    assert_eq!(
        latest_of(&lifecycle.harness.authority, &parent)?,
        Some(child.publication_digest)
    );
    let delta = crate::classify_reference_meaningful_delta_in_lineage(
        &parent,
        &child,
        &lifecycle.harness.authority,
        None,
    )?;
    assert!(is_terminal(&delta), "{:?}", delta.classes);
    lifecycle.harness.cleanup();
    Ok(())
}

/// fss-mnlz1 N1-T (the reviewer's byte-swap probe): the classifier checks the journal handle it is
/// given, not whatever file now sits at its path. The real journal holds the plan's obligation
/// pending; a fork of it is advanced (the alert dispatched, observed and verified) and the planless
/// result is compiled against the fork; then the fork's bytes are copied over the real file while
/// the real handle is still open. Classifying with the real handle is refused as an external
/// mutation of that journal, with exactly the handle's and the file's committed lengths.
#[test]
fn journal_bytes_swapped_under_the_handle_are_refused() -> Result<(), Box<dyn Error>> {
    let name = "n1t-swap";
    let mut harness = GuardHarness::new(name)?;
    let (decision, receipt) = harness.corroborated(name)?;
    let (mut journal, journal_path) = durable_journal(name)?;
    let plan = durable_prepare(&mut journal, &harness, &decision, &receipt, name)?;
    let with_plan = durable_publication(
        &harness,
        &journal,
        &decision,
        &receipt,
        Some(&plan),
        None,
        None,
    )?;
    crate::record_reference_publication(&mut harness.authority, &with_plan)?;

    let fork_path = std::env::temp_dir().join(format!(
        "fss-reference-guard-journal-fork-{}-{name}.journal",
        std::process::id()
    ));
    let _ = fs::remove_file(&fork_path);
    fs::copy(&journal_path, &fork_path)?;
    let mut fork = crate::DurableEffectJournal::open(&fork_path, IncompleteTailPolicy::Reject)?;
    let mut provider = crate::ReferenceAlertProvider::with_provider_id(format!(
        "provider:test:situation-guard:{name}"
    ));
    let _ = fork.dispatch_alert(
        &plan,
        &harness.authority,
        &harness.objects,
        crate::ReferenceProviderBehavior::Deliver,
        AlertDispatchTimes::new(TimestampNs(101), TimestampNs(102)),
        &mut provider,
    )?;
    let provider_receipt = provider
        .lookup(&plan.intent)?
        .ok_or(ReferenceError::InvalidSpec("missing_provider_receipt"))?;
    let _ = fork.observe_alert(
        &plan,
        provider_receipt.receipt_digest(),
        TimestampNs(103),
        &provider,
    )?;
    let _ = fork.verify_alert(&plan, TimestampNs(104), &provider)?;
    let without_plan = durable_publication(
        &harness,
        &fork,
        &decision,
        &receipt,
        None,
        None,
        Some(&with_plan),
    )?;
    crate::record_reference_publication(&mut harness.authority, &without_plan)?;
    drop(fork);
    assert_eq!(
        journal
            .obligation(&plan.obligation_id)
            .map(|obligation| obligation.state),
        Some(fss_core::ObligationState::Pending)
    );

    let expected = journal.committed_len();
    fs::copy(&fork_path, &journal_path)?;
    let observed = fs::metadata(&journal_path)?.len();
    assert_ne!(expected, observed);
    let swapped = crate::classify_reference_meaningful_delta_in_lineage(
        &with_plan,
        &without_plan,
        &harness.authority,
        Some(&journal),
    );
    assert!(
        matches!(
            &swapped,
            Err(ReferenceError::Publication(
                fss_publication::PublicationError::Ledger(
                    fss_ledger::DurableLedgerError::Journal(
                        fss_ledger::JournalError::ExternalMutation {
                            expected_len,
                            observed_len,
                            kind: fss_ledger::ExternalMutationKind::LengthDivergence,
                        }
                    )
                )
            )) if *expected_len == expected && *observed_len == observed
        ),
        "{:?}",
        swapped.map(|delta| delta.classes)
    );
    drop(journal);
    let _ = fs::remove_file(journal_path);
    let _ = fs::remove_file(fork_path);
    harness.cleanup();
    Ok(())
}

/// fss-mnlz1 (the reviewer's six-step replay probe): a raw lineage record that puts a stale sibling
/// back at the head of the lineage never lets the operation terminalize a second time. (1) The
/// prepared publication P is recorded; (2) after dispatch, a sibling S is compiled continuing P
/// while P is latest (the effect still indeterminate); (3) after the outcome is published, the
/// genuine child L continuing P is compiled and recorded, and P to L is terminal; (4) one raw
/// lineage record names S with L as witness, which before fss-1s6ac made S the latest publication
/// (and the next step from S a displaced basis, fss-mnlz1 R5-B). Now (4) the public append refuses
/// it at the gate, so L stays the latest; (5) a next step G continuing S no longer compiles; (6) P
/// to L stays the plain delta plus its terminal transition. Planted past the gate, the raw record
/// displaces nothing: the lineage is refused, typed, rather than read with S at its head.
#[test]
fn a_raw_record_never_makes_a_stale_sibling_a_terminal_basis() -> Result<(), Box<dyn Error>> {
    let name = "basis-in-place";
    let mut harness = GuardHarness::new(name)?;
    let (decision, receipt) = harness.corroborated(name)?;
    let mut journal = EffectJournal::new();
    let plan = prepare(&decision, &receipt, &harness.authority, &mut journal, name)?;
    let current = |journal: &EffectJournal| {
        journal
            .operation(&plan.intent.operation_id)
            .cloned()
            .ok_or(fss_core::ContractError::NotFound)
    };
    let spec = guard_projection_spec()?;

    // (1) The prepared publication P, recorded.
    let prepared = crate::project_reference_situation(
        guarded_situation_after(
            &harness,
            &decision,
            &receipt,
            &plan,
            GuardedEffects {
                operation_receipt: Some(&current(&journal)?),
                outcome: None,
                journal: &journal,
            },
            None,
        )?,
        &spec,
    )?;
    crate::record_reference_publication(&mut harness.authority, &prepared)?;

    // (2) Dispatched: the sibling S continuing P, compiled while P is latest, not recorded.
    let mut provider = crate::ReferenceAlertProvider::with_provider_id(format!(
        "provider:test:situation-guard:{name}"
    ));
    let _ = crate::dispatch_reference_alert(
        &plan,
        &harness.authority,
        &harness.objects,
        crate::ReferenceProviderBehavior::Deliver,
        AlertDispatchTimes::new(TimestampNs(101), TimestampNs(102)),
        &mut journal,
        &mut provider,
    )?;
    let sibling = crate::project_reference_situation(
        guarded_situation_after(
            &harness,
            &decision,
            &receipt,
            &plan,
            GuardedEffects {
                operation_receipt: Some(&current(&journal)?),
                outcome: None,
                journal: &journal,
            },
            Some(&prepared),
        )?,
        &spec,
    )?;

    // (3) Observed, verified and published: the genuine child L continuing P, recorded; P to L is
    // terminal.
    let provider_receipt = provider
        .lookup(&plan.intent)?
        .ok_or(ReferenceError::InvalidSpec("missing_provider_receipt"))?;
    let _ = crate::observe_reference_alert(
        &plan,
        provider_receipt.receipt_digest(),
        TimestampNs(103),
        &mut journal,
        &provider,
    )?;
    let _ = crate::verify_reference_alert(&plan, TimestampNs(104), &mut journal, &provider)?;
    let outcome = crate::publish_reference_alert_outcome(
        &plan,
        &journal,
        &mut harness.objects,
        &mut harness.authority,
        &provider,
    )?;
    let child = crate::project_reference_situation(
        guarded_situation_after(
            &harness,
            &decision,
            &receipt,
            &plan,
            GuardedEffects {
                operation_receipt: Some(&current(&journal)?),
                outcome: Some(&outcome),
                journal: &journal,
            },
            Some(&prepared),
        )?,
        &spec,
    )?;
    crate::record_reference_publication(&mut harness.authority, &child)?;
    let genuine = crate::classify_reference_meaningful_delta_in_lineage(
        &prepared,
        &child,
        &harness.authority,
        None,
    )?;
    let mut expected = crate::classify_reference_meaningful_delta(&prepared, &child)?.classes;
    expected.insert(fss_core::MeaningfulDeltaClass::TerminalTransition);
    assert_eq!(genuine.classes, expected);

    // (4) One raw lineage record names S with L as witness: refused at the gate (fss-1s6ac), so L
    // stays the latest publication.
    let raw_displacement = raw_record_refused(
        &mut harness.authority,
        &lineage_object_of(&prepared)?,
        crate::situation_sections::LINEAGE_FAMILY,
        sibling.publication_digest,
        Some(child.publication_digest),
    )?;
    assert_eq!(
        latest_of(&harness.authority, &prepared)?,
        Some(child.publication_digest)
    );

    // (5) A next step G continuing S no longer compiles: S is not the latest publication.
    let continue_sibling =
        |harness: &GuardHarness| -> Result<crate::ReferenceSituation, Box<dyn Error>> {
            guarded_situation_after(
                harness,
                &decision,
                &receipt,
                &plan,
                GuardedEffects {
                    operation_receipt: Some(&current(&journal)?),
                    outcome: Some(&outcome),
                    journal: &journal,
                },
                Some(&sibling),
            )
        };
    let next = continue_sibling(&harness);
    assert!(
        refused_boxed(
            &next,
            &ReferenceError::InvalidSpec("situation_predecessor_not_latest")
        ),
        "{:?}",
        next.map(|situation| situation.capsule.capsule_id)
    );

    // (6) The recorded step P to L stays terminal.
    let still = crate::classify_reference_meaningful_delta_in_lineage(
        &prepared,
        &child,
        &harness.authority,
        None,
    )?;
    assert_eq!(still.classes, expected);

    // Planted past the gate, the displacement is refused, typed, by every reader: the latest
    // publication, a compile continuing S, and the classification of the recorded step.
    plant_bypassing_the_gate(&mut harness.authority, &raw_displacement)?;
    let (event_id, objective_id) = prepared
        .situation
        .subject()
        .ok_or(ReferenceError::InvalidSpec("missing_subject"))?;
    assert_unsealed_refusal(&crate::latest_reference_publication(
        &harness.authority,
        event_id,
        objective_id,
    ));
    let next = continue_sibling(&harness);
    assert!(
        refused_boxed(
            &next,
            &ReferenceError::InvalidSpec("lineage_unsealed_write")
        ),
        "{:?}",
        next.map(|situation| situation.capsule.capsule_id)
    );
    assert_unsealed_refusal(&crate::classify_reference_meaningful_delta_in_lineage(
        &prepared,
        &child,
        &harness.authority,
        None,
    ));
    harness.cleanup();
    Ok(())
}

/// fss-mnlz1 R5-A (the reviewer's planless-step probe, no raw write): a planless publication in
/// the middle of the lineage never lets an operation terminalize a second time. P is recorded; the
/// outcome is published and L continuing P is recorded, and P to L is terminal. A planless X
/// continuing L is recorded; L to X drops the proved effect and is reported as effect uncertainty,
/// not terminal. G with the outcome continuing X is recorded; X to G is not terminal, and the
/// operation is reported as already proved on the lineage, since L, an earlier entry of the
/// lineage, first proved it.
#[test]
fn a_planless_step_never_lets_an_operation_terminalize_again() -> Result<(), Box<dyn Error>> {
    let mut lifecycle = Lifecycle::new("r5a-planless")?;
    let prepared = lifecycle.dispatched.clone();
    crate::record_reference_publication(&mut lifecycle.harness.authority, &prepared)?;
    let proved = lifecycle.verified_after(false, &prepared)?;
    crate::record_reference_publication(&mut lifecycle.harness.authority, &proved)?;
    let first = crate::classify_reference_meaningful_delta_in_lineage(
        &prepared,
        &proved,
        &lifecycle.harness.authority,
        None,
    )?;
    assert!(is_terminal(&first), "P to L: {:?}", first.classes);

    let planless = planless_publication(
        &lifecycle.harness,
        &lifecycle.decision,
        &lifecycle.receipt,
        Some(&proved),
    )?;
    crate::record_reference_publication(&mut lifecycle.harness.authority, &planless)?;
    let dropped = crate::classify_reference_meaningful_delta_in_lineage(
        &proved,
        &planless,
        &lifecycle.harness.authority,
        None,
    )?;
    assert!(!is_terminal(&dropped), "L to X: {:?}", dropped.classes);
    assert!(
        dropped
            .classes
            .contains(&fss_core::MeaningfulDeltaClass::EffectUncertainty),
        "L to X: {:?}",
        dropped.classes
    );

    let again = lifecycle.verified_after(true, &planless)?;
    crate::record_reference_publication(&mut lifecycle.harness.authority, &again)?;
    let replay = crate::classify_reference_meaningful_delta_in_lineage(
        &planless,
        &again,
        &lifecycle.harness.authority,
        None,
    )?;
    assert!(!is_terminal(&replay), "X to G: {:?}", replay.classes);
    let operation = lifecycle.plan.intent.operation_id.as_str();
    let already = format!(
        "effect already proved on the lineage: operation {operation} was first proved by publication {}",
        proved.publication_digest
    );
    assert_eq!(
        replay
            .effect_uncertainty_changes
            .iter()
            .filter(|change| **change == already)
            .count(),
        1,
        "{:?}",
        replay.effect_uncertainty_changes
    );
    assert!(
        replay
            .classes
            .contains(&fss_core::MeaningfulDeltaClass::EffectUncertainty),
        "X to G: {:?}",
        replay.classes
    );
    replay.validate()?;
    lifecycle.harness.cleanup();
    Ok(())
}

/// fss-mnlz1 R5-B (the reviewer's displaced-basis probe): P is recorded; a sibling S continuing P
/// is compiled while P is latest; after dispatch L continuing P is recorded; one raw lineage record
/// would promote S (witness L), so that G continuing S, the effect's first-ever proof, would be a
/// step from a displaced basis whose terminal transition is downgraded. fss-1s6ac closes it at the
/// write: the public append refuses the raw record at the gate, G continuing S no longer compiles,
/// and the genuine first proof continuing L is the terminal step, announced exactly once. Planted
/// past the gate, the raw record is refused, typed, by every reader rather than displacing L.
#[test]
fn a_displaced_basis_is_refused_not_silently_downgraded() -> Result<(), Box<dyn Error>> {
    let name = "r5b-displaced";
    let mut harness = GuardHarness::new(name)?;
    let (decision, receipt) = harness.corroborated(name)?;
    let mut journal = EffectJournal::new();
    let plan = prepare(&decision, &receipt, &harness.authority, &mut journal, name)?;
    let current = |journal: &EffectJournal| {
        journal
            .operation(&plan.intent.operation_id)
            .cloned()
            .ok_or(fss_core::ContractError::NotFound)
    };
    let spec = guard_projection_spec()?;
    let prepared = crate::project_reference_situation(
        guarded_situation_after(
            &harness,
            &decision,
            &receipt,
            &plan,
            GuardedEffects {
                operation_receipt: Some(&current(&journal)?),
                outcome: None,
                journal: &journal,
            },
            None,
        )?,
        &spec,
    )?;
    crate::record_reference_publication(&mut harness.authority, &prepared)?;
    let sibling = crate::project_reference_situation(
        guarded_situation_after(
            &harness,
            &decision,
            &receipt,
            &plan,
            GuardedEffects {
                operation_receipt: Some(&current(&journal)?),
                outcome: None,
                journal: &journal,
            },
            Some(&prepared),
        )?,
        &spec,
    )?;
    let mut provider = crate::ReferenceAlertProvider::with_provider_id(format!(
        "provider:test:situation-guard:{name}"
    ));
    let _ = crate::dispatch_reference_alert(
        &plan,
        &harness.authority,
        &harness.objects,
        crate::ReferenceProviderBehavior::Deliver,
        AlertDispatchTimes::new(TimestampNs(101), TimestampNs(102)),
        &mut journal,
        &mut provider,
    )?;
    let child = crate::project_reference_situation(
        guarded_situation_after(
            &harness,
            &decision,
            &receipt,
            &plan,
            GuardedEffects {
                operation_receipt: Some(&current(&journal)?),
                outcome: None,
                journal: &journal,
            },
            Some(&prepared),
        )?,
        &spec,
    )?;
    crate::record_reference_publication(&mut harness.authority, &child)?;
    let raw_promotion = raw_record_refused(
        &mut harness.authority,
        &lineage_object_of(&prepared)?,
        crate::situation_sections::LINEAGE_FAMILY,
        sibling.publication_digest,
        Some(child.publication_digest),
    )?;
    assert_eq!(
        latest_of(&harness.authority, &prepared)?,
        Some(child.publication_digest)
    );
    let provider_receipt = provider
        .lookup(&plan.intent)?
        .ok_or(ReferenceError::InvalidSpec("missing_provider_receipt"))?;
    let _ = crate::observe_reference_alert(
        &plan,
        provider_receipt.receipt_digest(),
        TimestampNs(103),
        &mut journal,
        &provider,
    )?;
    let _ = crate::verify_reference_alert(&plan, TimestampNs(104), &mut journal, &provider)?;
    let outcome = crate::publish_reference_alert_outcome(
        &plan,
        &journal,
        &mut harness.objects,
        &mut harness.authority,
        &provider,
    )?;
    let continue_from = |harness: &GuardHarness,
                         basis: &crate::ReferenceSituationPublication|
     -> Result<crate::ReferenceSituation, Box<dyn Error>> {
        guarded_situation_after(
            harness,
            &decision,
            &receipt,
            &plan,
            GuardedEffects {
                operation_receipt: Some(&current(&journal)?),
                outcome: Some(&outcome),
                journal: &journal,
            },
            Some(basis),
        )
    };
    let from_sibling = continue_from(&harness, &sibling);
    assert!(
        refused_boxed(
            &from_sibling,
            &ReferenceError::InvalidSpec("situation_predecessor_not_latest")
        ),
        "{:?}",
        from_sibling.map(|situation| situation.capsule.capsule_id)
    );
    // The genuine first proof continues L and is the terminal step: exactly the plain delta plus
    // the terminal transition, with nothing reported as already proved.
    let next = crate::project_reference_situation(continue_from(&harness, &child)?, &spec)?;
    crate::record_reference_publication(&mut harness.authority, &next)?;
    let first = crate::classify_reference_meaningful_delta_in_lineage(
        &child,
        &next,
        &harness.authority,
        None,
    )?;
    let mut expected = crate::classify_reference_meaningful_delta(&child, &next)?.classes;
    expected.insert(fss_core::MeaningfulDeltaClass::TerminalTransition);
    assert_eq!(first.classes, expected);
    assert!(
        !first
            .effect_uncertainty_changes
            .iter()
            .any(|change| change.starts_with("effect already proved on the lineage")),
        "{:?}",
        first.effect_uncertainty_changes
    );

    plant_bypassing_the_gate(&mut harness.authority, &raw_promotion)?;
    let from_sibling = continue_from(&harness, &sibling);
    assert!(
        refused_boxed(
            &from_sibling,
            &ReferenceError::InvalidSpec("lineage_unsealed_write")
        ),
        "{:?}",
        from_sibling.map(|situation| situation.capsule.capsule_id)
    );
    assert_unsealed_refusal(&crate::classify_reference_meaningful_delta_in_lineage(
        &child,
        &next,
        &harness.authority,
        None,
    ));
    harness.cleanup();
    Ok(())
}

/// fss-mnlz1 R6-A (the reviewer's probe, ordinary API): a planless X continuing P, compiled right
/// after the outcome was published, does not make the first proof on the lineage look old. P is
/// recorded; X continuing P is recorded (P to X is not terminal); G with the outcome continuing X
/// is recorded, and X to G, the first lineage step that ever proves the effect, is terminal: its
/// classes are exactly the plain classifier's plus the terminal transition, with nothing reported
/// as already proved. The next step does not terminalize the operation again, so it terminalizes
/// exactly once along the lineage.
#[test]
fn the_first_proof_after_a_late_planless_basis_stays_terminal() -> Result<(), Box<dyn Error>> {
    let mut lifecycle = Lifecycle::new("r6a-first-proof")?;
    let prepared = lifecycle.dispatched.clone();
    crate::record_reference_publication(&mut lifecycle.harness.authority, &prepared)?;
    let planless = planless_publication(
        &lifecycle.harness,
        &lifecycle.decision,
        &lifecycle.receipt,
        Some(&prepared),
    )?;
    crate::record_reference_publication(&mut lifecycle.harness.authority, &planless)?;
    let dropped = crate::classify_reference_meaningful_delta_in_lineage(
        &prepared,
        &planless,
        &lifecycle.harness.authority,
        None,
    )?;
    assert!(!is_terminal(&dropped), "P to X: {:?}", dropped.classes);

    let proved = lifecycle.verified_after(false, &planless)?;
    crate::record_reference_publication(&mut lifecycle.harness.authority, &proved)?;
    let first = crate::classify_reference_meaningful_delta_in_lineage(
        &planless,
        &proved,
        &lifecycle.harness.authority,
        None,
    )?;
    let mut expected = crate::classify_reference_meaningful_delta(&planless, &proved)?.classes;
    expected.insert(fss_core::MeaningfulDeltaClass::TerminalTransition);
    assert_eq!(first.classes, expected);
    assert!(
        !first
            .effect_uncertainty_changes
            .iter()
            .any(|change| change.starts_with("effect already proved on the lineage")),
        "{:?}",
        first.effect_uncertainty_changes
    );
    first.validate()?;

    let next = lifecycle.verified_after(true, &proved)?;
    crate::record_reference_publication(&mut lifecycle.harness.authority, &next)?;
    let again = crate::classify_reference_meaningful_delta_in_lineage(
        &proved,
        &next,
        &lifecycle.harness.authority,
        None,
    )?;
    assert!(!is_terminal(&again), "G to next: {:?}", again.classes);
    lifecycle.harness.cleanup();
    Ok(())
}

/// fss-mnlz1: a raw proof marker written outside the batch that recorded the publication it names
/// never counts as an earlier proof. A marker naming the recorded planless X, appended on its own,
/// is skipped, so the first lineage step that proves the effect (X to G) stays terminal.
#[test]
fn a_raw_proof_marker_never_suppresses_a_first_proof() -> Result<(), Box<dyn Error>> {
    let mut lifecycle = Lifecycle::new("r6a-raw-marker")?;
    let prepared = lifecycle.dispatched.clone();
    crate::record_reference_publication(&mut lifecycle.harness.authority, &prepared)?;
    let planless = planless_publication(
        &lifecycle.harness,
        &lifecycle.decision,
        &lifecycle.receipt,
        Some(&prepared),
    )?;
    crate::record_reference_publication(&mut lifecycle.harness.authority, &planless)?;
    let (event_id, objective_id) = prepared
        .situation
        .subject()
        .ok_or(ReferenceError::InvalidSpec("missing_subject"))?;
    let marker = crate::situation_sections::lineage_proof_object_id(
        event_id,
        objective_id,
        lifecycle.plan.intent.operation_id.as_str(),
    )?;
    let raw_marker = raw_record_refused(
        &mut lifecycle.harness.authority,
        &marker,
        crate::situation_sections::LINEAGE_PROOF_FAMILY,
        planless.publication_digest,
        None,
    )?;
    let proved = lifecycle.verified_after(false, &planless)?;
    crate::record_reference_publication(&mut lifecycle.harness.authority, &proved)?;
    let first = crate::classify_reference_meaningful_delta_in_lineage(
        &planless,
        &proved,
        &lifecycle.harness.authority,
        None,
    )?;
    assert!(is_terminal(&first), "X to G: {:?}", first.classes);
    // fss-1s6ac: planted past the gate, the raw marker is refused, typed, never skipped silently.
    plant_bypassing_the_gate(&mut lifecycle.harness.authority, &raw_marker)?;
    assert_unsealed_refusal(&crate::classify_reference_meaningful_delta_in_lineage(
        &planless,
        &proved,
        &lifecycle.harness.authority,
        None,
    ));
    lifecycle.harness.cleanup();
    Ok(())
}

/// fss-1s6ac R5-C (the reviewer's junk-first-entry probe): a raw first lineage entry with no
/// witness and a junk payload used to become the subject's lineage head, so the subject's first
/// genuine record was refused and honest callers could continue only by naming the junk digest.
/// The public append refuses it at the gate, the subject's lineage stays empty, and the first
/// genuine record, its successor, and their terminal step go through unchanged. Planted past the
/// gate (on a second subject history), the junk is never the head: recording and reading the
/// lineage are refused, typed.
#[test]
fn a_junk_first_lineage_entry_never_blocks_the_first_genuine_record() -> Result<(), Box<dyn Error>>
{
    let junk = fss_core::ContentDigest::sha256(b"zz9-r5c-junk-first-entry");
    let mut lifecycle = Lifecycle::new("r5c-junk-first")?;
    let parent = lifecycle.dispatched.clone();
    let _ = raw_record_refused(
        &mut lifecycle.harness.authority,
        &lineage_object_of(&parent)?,
        crate::situation_sections::LINEAGE_FAMILY,
        junk,
        None,
    )?;
    assert_eq!(latest_of(&lifecycle.harness.authority, &parent)?, None);
    crate::record_reference_publication(&mut lifecycle.harness.authority, &parent)?;
    assert_eq!(
        latest_of(&lifecycle.harness.authority, &parent)?,
        Some(parent.publication_digest)
    );
    let child = lifecycle.verified_after(false, &parent)?;
    crate::record_reference_publication(&mut lifecycle.harness.authority, &child)?;
    let step = crate::classify_reference_meaningful_delta_in_lineage(
        &parent,
        &child,
        &lifecycle.harness.authority,
        None,
    )?;
    let mut expected = crate::classify_reference_meaningful_delta(&parent, &child)?.classes;
    expected.insert(fss_core::MeaningfulDeltaClass::TerminalTransition);
    assert_eq!(step.classes, expected);
    lifecycle.harness.cleanup();

    let mut planted = Lifecycle::new("r5c-junk-planted")?;
    let parent = planted.dispatched.clone();
    let raw_junk = raw_record_refused(
        &mut planted.harness.authority,
        &lineage_object_of(&parent)?,
        crate::situation_sections::LINEAGE_FAMILY,
        junk,
        None,
    )?;
    plant_bypassing_the_gate(&mut planted.harness.authority, &raw_junk)?;
    let (event_id, objective_id) = parent
        .situation
        .subject()
        .ok_or(ReferenceError::InvalidSpec("missing_subject"))?;
    assert_unsealed_refusal(&crate::latest_reference_publication(
        &planted.harness.authority,
        event_id,
        objective_id,
    ));
    assert_unsealed_refusal(&crate::record_reference_publication(
        &mut planted.harness.authority,
        &parent,
    ));
    planted.harness.cleanup();
    Ok(())
}

/// One raw batch holding the lineage entry `entry` (witnessing `witness`) and a proof marker of
/// `operation` naming it, as a holder of the ledger could write before fss-1s6ac (the R7-A probe).
fn raw_entry_with_marker(
    ledger: &DurableReferenceLedger,
    entry: &crate::ReferenceSituationPublication,
    witness: fss_core::ContentDigest,
    operation: &str,
) -> Result<fss_core::EvidenceDeltaBatch, Box<dyn Error>> {
    let (event_id, objective_id) = entry
        .situation
        .subject()
        .ok_or(ReferenceError::InvalidSpec("missing_subject"))?;
    let digest = entry.publication_digest;
    let generations =
        |object_id: &fss_core::ObjectId| -> Result<(Option<u64>, u64), ReferenceError> {
            let prior = ledger
                .current()
                .objects
                .get(object_id)
                .map(|revision| revision.generation);
            let next = match prior {
                Some(generation) => generation
                    .checked_add(1)
                    .ok_or(ReferenceError::ArithmeticOverflow)?,
                None => 1,
            };
            Ok((prior, next))
        };
    let lineage_object = crate::situation_sections::lineage_object_id(event_id, objective_id)?;
    let lineage_entry = crate::situation_sections::lineage_delta(
        lineage_object.clone(),
        generations(&lineage_object)?,
        digest,
        Some(witness),
        entry.situation.capsule.created_at,
    )?;
    let proof_object =
        crate::situation_sections::lineage_proof_object_id(event_id, objective_id, operation)?;
    let mut marker = crate::situation_sections::lineage_delta(
        proof_object.clone(),
        generations(&proof_object)?,
        digest,
        None,
        entry.situation.capsule.created_at,
    )?;
    crate::situation_sections::LINEAGE_PROOF_FAMILY.clone_into(&mut marker.family);
    marker.delta_id = format!("delta:raw-lineage-proof:{digest}");
    Ok(ledger.prepare_batch(
        fss_core::BatchId::parse(format!("batch:raw-lineage-r7a:{digest}"))?,
        vec![lineage_entry, marker],
        [digest],
    )?)
}

/// fss-1s6ac R7-A (the reviewer's same-batch probe): one raw batch holding a lineage entry X
/// (witness P) and a proof marker naming X satisfied the first-lineage-proof same-batch rule, so
/// the genuine first proof X to L was reported "already proved by X" and its terminal announcement
/// suppressed. The public append refuses that batch at the gate; X recorded through the one writer
/// proves nothing and carries no marker, and X to L is the terminal first proof: exactly the plain
/// delta plus the terminal transition, nothing reported as already proved. Planted past the gate,
/// the same-batch shortcut credits nothing: the first-proof lookup and the lineage are refused,
/// typed.
#[test]
fn a_raw_entry_with_its_own_proof_marker_never_preempts_the_first_proof()
-> Result<(), Box<dyn Error>> {
    let mut lifecycle = Lifecycle::new("r7a-same-batch")?;
    let prepared = lifecycle.dispatched.clone();
    crate::record_reference_publication(&mut lifecycle.harness.authority, &prepared)?;
    let planless = planless_publication(
        &lifecycle.harness,
        &lifecycle.decision,
        &lifecycle.receipt,
        Some(&prepared),
    )?;
    let operation = lifecycle.plan.intent.operation_id.as_str().to_owned();
    let raw = raw_entry_with_marker(
        &lifecycle.harness.authority,
        &planless,
        prepared.publication_digest,
        &operation,
    )?;
    assert_gate_refuses(&mut lifecycle.harness.authority, &raw)?;
    crate::record_reference_publication(&mut lifecycle.harness.authority, &planless)?;
    let proved = lifecycle.verified_after(false, &planless)?;
    crate::record_reference_publication(&mut lifecycle.harness.authority, &proved)?;
    let first = crate::classify_reference_meaningful_delta_in_lineage(
        &planless,
        &proved,
        &lifecycle.harness.authority,
        None,
    )?;
    let mut expected = crate::classify_reference_meaningful_delta(&planless, &proved)?.classes;
    expected.insert(fss_core::MeaningfulDeltaClass::TerminalTransition);
    assert_eq!(first.classes, expected);
    assert!(
        !first
            .effect_uncertainty_changes
            .iter()
            .any(|change| change.starts_with("effect already proved on the lineage")),
        "{:?}",
        first.effect_uncertainty_changes
    );
    let (event_id, objective_id) = prepared
        .situation
        .subject()
        .ok_or(ReferenceError::InvalidSpec("missing_subject"))?;
    assert_eq!(
        crate::situation_sections::first_lineage_proof(
            &lifecycle.harness.authority,
            event_id,
            objective_id,
            &operation,
        )?,
        Some(proved.publication_digest)
    );
    lifecycle.harness.cleanup();

    let mut planted = Lifecycle::new("r7a-same-batch-planted")?;
    let prepared = planted.dispatched.clone();
    crate::record_reference_publication(&mut planted.harness.authority, &prepared)?;
    let planless = planless_publication(
        &planted.harness,
        &planted.decision,
        &planted.receipt,
        Some(&prepared),
    )?;
    let operation = planted.plan.intent.operation_id.as_str().to_owned();
    let raw = raw_entry_with_marker(
        &planted.harness.authority,
        &planless,
        prepared.publication_digest,
        &operation,
    )?;
    assert_gate_refuses(&mut planted.harness.authority, &raw)?;
    plant_bypassing_the_gate(&mut planted.harness.authority, &raw)?;
    let (event_id, objective_id) = prepared
        .situation
        .subject()
        .ok_or(ReferenceError::InvalidSpec("missing_subject"))?;
    assert_unsealed_refusal(&crate::situation_sections::first_lineage_proof(
        &planted.harness.authority,
        event_id,
        objective_id,
        &operation,
    ));
    assert_unsealed_refusal(&crate::record_reference_publication(
        &mut planted.harness.authority,
        &planless,
    ));
    planted.harness.cleanup();
    Ok(())
}

/// fss-1s6ac (the r3 reviewer's ledger-fork probe): a byte copy of the authority ledger reproduces
/// its anchor, state root, and journal root exactly, and a rival child compiled and recorded in
/// the copy used to classify terminal there. The copy is another store: its pin differs. The rival
/// is refused by the original's consumers (recording it, and classifying it against the original),
/// and the copy cannot vouch for the original's publications, while the genuine child recorded in
/// the original stays terminal.
#[test]
fn a_byte_copied_authority_can_neither_record_nor_vouch_for_the_original_lineage()
-> Result<(), Box<dyn Error>> {
    let name = "1s6ac-ledger-fork";
    let mut lifecycle = Lifecycle::new(name)?;
    let parent = lifecycle.dispatched.clone();
    crate::record_reference_publication(&mut lifecycle.harness.authority, &parent)?;
    let fork_path = std::env::temp_dir().join(format!(
        "fss-reference-guard-ledger-fork-{}.journal",
        std::process::id()
    ));
    let _ = fs::remove_file(&fork_path);
    let _ = fs::copy(&lifecycle.harness.path, &fork_path)?;
    let mut fork = DurableReferenceLedger::open(
        &fork_path,
        format!("site:situation-guard:{name}"),
        IncompleteTailPolicy::Reject,
    )?;
    let original_pin = lifecycle.harness.authority.store_pin();
    assert_eq!(fork.current(), lifecycle.harness.authority.current());
    assert_eq!(
        fork.current().anchor,
        lifecycle.harness.authority.current().anchor
    );
    assert_eq!(
        fork.journal_root(),
        lifecycle.harness.authority.journal_root()
    );
    assert!(original_pin.is_some() && fork.store_pin().is_some());
    assert_ne!(fork.store_pin(), original_pin);

    // The rival child, compiled against the copy and recorded in it.
    std::mem::swap(&mut lifecycle.harness.authority, &mut fork);
    let rival = lifecycle.verified_after(false, &parent);
    let recorded_in_copy = rival
        .as_ref()
        .map_err(ToString::to_string)
        .and_then(|rival| {
            crate::record_reference_publication(&mut lifecycle.harness.authority, rival)
                .map_err(|error| error.to_string())
        });
    std::mem::swap(&mut lifecycle.harness.authority, &mut fork);
    let rival = rival?;
    let _ = recorded_in_copy?;
    assert_eq!(rival.situation.authority_pin(), fork.store_pin());
    assert_eq!(latest_of(&fork, &parent)?, Some(rival.publication_digest));

    // Presented to the original: refused as a recorder and as a classifier.
    let recorded = crate::record_reference_publication(&mut lifecycle.harness.authority, &rival);
    assert!(
        refused_with(
            &recorded,
            &ReferenceError::InvalidSpec("lineage_foreign_authority")
        ),
        "{recorded:?}"
    );
    let against_original = crate::classify_reference_meaningful_delta_in_lineage(
        &parent,
        &rival,
        &lifecycle.harness.authority,
        None,
    );
    assert!(
        refused_with(
            &against_original,
            &ReferenceError::InvalidSpec("meaningful_delta_authority_fork")
        ),
        "{:?}",
        against_original.map(|delta| delta.classes)
    );
    // The copy vouches for nothing the original compiled, the rival step included.
    let against_copy =
        crate::classify_reference_meaningful_delta_in_lineage(&parent, &rival, &fork, None);
    assert!(
        refused_with(
            &against_copy,
            &ReferenceError::InvalidSpec("meaningful_delta_authority_fork")
        ),
        "{:?}",
        against_copy.map(|delta| delta.classes)
    );

    // The original's own lineage is untouched: the genuine child records and is terminal.
    assert_eq!(
        latest_of(&lifecycle.harness.authority, &parent)?,
        Some(parent.publication_digest)
    );
    let child = lifecycle.verified_after(true, &parent)?;
    crate::record_reference_publication(&mut lifecycle.harness.authority, &child)?;
    let genuine = crate::classify_reference_meaningful_delta_in_lineage(
        &parent,
        &child,
        &lifecycle.harness.authority,
        None,
    )?;
    assert!(is_terminal(&genuine), "{:?}", genuine.classes);
    drop(fork);
    let _ = fs::remove_file(fork_path);
    lifecycle.harness.cleanup();
    Ok(())
}

/// fss-1s6ac (the r3 reviewer's journal-fork probe): a byte copy of the durable effect journal
/// reproduces its roots exactly; cancelling the plan's operation in the copy and compiling a
/// planless result against it used to discharge the obligation terminally while the real journal
/// holds it Pending. Checked against the copy, the discharge is refused as a fork (the basis
/// recorded the real journal's pin while the copy holds its root); checked against the real
/// journal, the result's root is foreign, so the removal is reported and never terminal. The real
/// journal still holds the obligation Pending.
#[test]
fn a_byte_copied_effect_journal_never_discharges_the_original_obligation()
-> Result<(), Box<dyn Error>> {
    let name = "1s6ac-journal-fork";
    let mut harness = GuardHarness::new(name)?;
    let (decision, receipt) = harness.corroborated(name)?;
    let (mut journal, journal_path) = durable_journal(name)?;
    let plan = durable_prepare(&mut journal, &harness, &decision, &receipt, name)?;
    let with_plan = durable_publication(
        &harness,
        &journal,
        &decision,
        &receipt,
        Some(&plan),
        None,
        None,
    )?;
    crate::record_reference_publication(&mut harness.authority, &with_plan)?;
    let copy_path = std::env::temp_dir().join(format!(
        "fss-reference-guard-journal-fork-{}.journal",
        std::process::id()
    ));
    let _ = fs::remove_file(&copy_path);
    let _ = fs::copy(&journal_path, &copy_path)?;
    let mut copy =
        crate::DurableEffectJournal::open(&copy_path, fss_ledger::IncompleteTailPolicy::Reject)?;
    assert_eq!(copy.last_root(), journal.last_root());
    assert!(journal.store_pin().is_some() && copy.store_pin().is_some());
    assert_ne!(copy.store_pin(), journal.store_pin());
    let _ = copy.cancel(
        &plan.intent.operation_id,
        TimestampNs(101),
        unmoved_cancel_evidence(&plan),
        None,
    )?;
    assert_eq!(
        copy.obligation(&plan.obligation_id)
            .map(|obligation| obligation.state),
        Some(fss_core::ObligationState::Cancelled)
    );
    let planless = durable_publication(
        &harness,
        &copy,
        &decision,
        &receipt,
        None,
        None,
        Some(&with_plan),
    )?;
    assert_eq!(planless.situation.journal_pin(), copy.store_pin());
    crate::record_reference_publication(&mut harness.authority, &planless)?;

    let against_copy = crate::classify_reference_meaningful_delta_in_lineage(
        &with_plan,
        &planless,
        &harness.authority,
        Some(&copy),
    );
    assert!(
        refused_with(
            &against_copy,
            &ReferenceError::InvalidSpec("meaningful_delta_journal_fork")
        ),
        "{:?}",
        against_copy.map(|delta| delta.classes)
    );
    let against_original = crate::classify_reference_meaningful_delta_in_lineage(
        &with_plan,
        &planless,
        &harness.authority,
        Some(&journal),
    )?;
    assert!(
        !is_terminal(&against_original),
        "{:?}",
        against_original.classes
    );
    assert!(
        against_original
            .obligation_changes
            .contains(&format!("obligation removed: {}", plan.obligation_id)),
        "{against_original:?}"
    );
    against_original.validate()?;
    assert_eq!(
        journal
            .obligation(&plan.obligation_id)
            .map(|obligation| obligation.state),
        Some(fss_core::ObligationState::Pending)
    );
    drop(copy);
    let _ = fs::remove_file(copy_path);
    drop(journal);
    let _ = fs::remove_file(journal_path);
    harness.cleanup();
    Ok(())
}

// fss-deir9 re-review: the guard accepts exactly the receipts the effect journal produces, and the
// journal refuses the payload a state may not carry.

type GuardVerdict = Result<(), ReferenceError>;

/// A fresh harness, journal, and prepared alert plan named `name`.
fn prepared_journal(
    name: &str,
) -> Result<(GuardHarness, EffectJournal, ReferenceAlertPlan), Box<dyn Error>> {
    let mut harness = GuardHarness::new(name)?;
    let (decision, receipt) = harness.corroborated(name)?;
    let mut journal = EffectJournal::new();
    let plan = prepare(&decision, &receipt, &harness.authority, &mut journal, name)?;
    Ok((harness, journal, plan))
}

/// Compiles a situation bound to the receipt `build` produces from the prepared plan and returns
/// the guard's verdict.
fn guard_verdict<F>(name: &str, build: F) -> Result<GuardVerdict, Box<dyn Error>>
where
    F: FnOnce(&mut EffectJournal, &ReferenceAlertPlan) -> ReceiptResult,
{
    Ok(guarded_situation_via(name, build)?.map(|_| ()))
}

fn assert_integrity_refusal(verdict: &GuardVerdict, context: &str) {
    assert!(
        matches!(
            verdict,
            Err(ReferenceError::InvalidSpec(
                "situation_operation_receipt_integrity"
            ))
        ),
        "{context}: {verdict:?}"
    );
}

/// fss-thzlz: the guard refuses a cancellation whose proof it cannot verify with the typed error
/// naming the operation, not the generic integrity refusal.
fn assert_unverifiable_cancellation(
    verdict: &GuardVerdict,
    operation_id: &OperationId,
    context: &str,
) {
    assert!(
        matches!(
            verdict,
            Err(ReferenceError::UnverifiableCancellationEvidence {
                operation_id: refused,
                ..
            }) if refused == operation_id
        ),
        "{context}: {verdict:?}"
    );
}

fn committed_receipt(journal: &mut EffectJournal, plan: &ReferenceAlertPlan) -> ReceiptResult {
    Ok(journal
        .transition(
            &plan.intent.operation_id,
            EffectState::Committed,
            TimestampNs(101),
            None,
            None,
        )?
        .clone())
}

/// Committed, adapter-accepted, observed with `observation`, then verified: no indeterminate
/// episode, so the receipt carries no error code.
fn verified_without_indeterminate(
    journal: &mut EffectJournal,
    plan: &ReferenceAlertPlan,
    observation: fss_core::ContentDigest,
) -> ReceiptResult {
    let operation_id = &plan.intent.operation_id;
    let _ = journal.transition(
        operation_id,
        EffectState::Committed,
        TimestampNs(101),
        None,
        None,
    )?;
    let _ = journal.transition(
        operation_id,
        EffectState::AdapterAccepted,
        TimestampNs(102),
        None,
        None,
    )?;
    let _ = journal.transition(
        operation_id,
        EffectState::Observed,
        TimestampNs(103),
        Some(observation),
        None,
    )?;
    Ok(journal
        .reconcile_verified(operation_id, observation, TimestampNs(104))?
        .clone())
}

/// A cancellation of the prepared operation with its cancel-request evidence, as the journal
/// records it (fss-thzlz).
fn cancelled_receipt(journal: &mut EffectJournal, plan: &ReferenceAlertPlan) -> ReceiptResult {
    Ok(journal
        .cancel(
            &plan.intent.operation_id,
            TimestampNs(101),
            unmoved_cancel_evidence(plan),
            None,
        )?
        .clone())
}

#[test]
fn verified_receipt_with_a_hand_set_error_code_is_refused() -> Result<(), Box<dyn Error>> {
    let verdict = guard_verdict("verified-forged-code", |journal, plan| {
        let mut verified = verified_without_indeterminate(
            journal,
            plan,
            fss_core::ContentDigest::sha256(b"verified-forged-code"),
        )?;
        assert_eq!(verified.error_code, None);
        verified.error_code = Some("provider_rejected_forged".to_owned());
        Ok(verified)
    })?;
    assert_integrity_refusal(&verdict, "verified with a hand-set error code");
    let control = guard_verdict("verified-clean", |journal, plan| {
        verified_without_indeterminate(
            journal,
            plan,
            fss_core::ContentDigest::sha256(b"verified-clean"),
        )
    })?;
    assert!(
        control.is_ok(),
        "the journal's verified receipt: {control:?}"
    );
    Ok(())
}

#[test]
fn failed_receipt_relabelled_verified_is_refused() -> Result<(), Box<dyn Error>> {
    let verdict = guard_verdict("failed-relabelled", |journal, plan| {
        let operation_id = &plan.intent.operation_id;
        let _ = committed_receipt(journal, plan)?;
        let mut failed = journal
            .transition(
                operation_id,
                EffectState::Failed,
                TimestampNs(102),
                Some(fss_core::ContentDigest::sha256(b"failed-relabelled")),
                Some("provider_rejected".to_owned()),
            )?
            .clone();
        failed.state = EffectState::Verified;
        Ok(failed)
    })?;
    assert_integrity_refusal(&verdict, "a failed receipt relabelled verified");
    Ok(())
}

#[test]
fn journal_refuses_a_new_error_code_on_an_observed_receipt() -> Result<(), Box<dyn Error>> {
    let (harness, mut journal, plan) = prepared_journal("observed-new-code")?;
    let operation_id = &plan.intent.operation_id;
    let observation = fss_core::ContentDigest::sha256(b"observed-new-code");
    let _ = committed_receipt(&mut journal, &plan)?;
    let _ = journal.transition(
        operation_id,
        EffectState::AdapterAccepted,
        TimestampNs(102),
        None,
        None,
    )?;
    let validated = journal.validate_transition(
        operation_id,
        EffectState::Observed,
        TimestampNs(103),
        Some(observation),
        Some("junk"),
    );
    assert!(
        matches!(
            validated,
            Err(fss_core::ContractError::InvalidEffectTransition)
        ),
        "validate_transition: {validated:?}"
    );
    let refused = journal.transition(
        operation_id,
        EffectState::Observed,
        TimestampNs(103),
        Some(observation),
        Some("junk".to_owned()),
    );
    assert!(
        matches!(
            refused,
            Err(fss_core::ContractError::InvalidEffectTransition)
        ),
        "transition: {refused:?}"
    );
    let observed = journal.transition(
        operation_id,
        EffectState::Observed,
        TimestampNs(103),
        Some(observation),
        None,
    )?;
    assert_eq!(observed.error_code, None);
    harness.cleanup();
    Ok(())
}

#[test]
fn failed_receipt_with_an_empty_reason_is_refused() -> Result<(), Box<dyn Error>> {
    let verdict = guard_verdict("failed-empty-reason", |journal, plan| {
        let proof = fss_core::ContentDigest::sha256(b"failed-empty-reason");
        let mut failed = committed_receipt(journal, plan)?;
        let refused = journal.transition(
            &plan.intent.operation_id,
            EffectState::Failed,
            TimestampNs(102),
            Some(proof),
            Some(String::new()),
        );
        assert!(
            matches!(refused, Err(fss_core::ContractError::EvidenceRequired)),
            "journal: {refused:?}"
        );
        failed.state = EffectState::Failed;
        failed.updated_at = TimestampNs(102);
        failed.result_digest = Some(proof);
        failed.error_code = Some(String::new());
        Ok(failed)
    })?;
    assert_integrity_refusal(&verdict, "a failed receipt with an empty reason");
    Ok(())
}

#[test]
fn indeterminate_receipt_with_an_empty_reason_is_refused() -> Result<(), Box<dyn Error>> {
    let verdict = guard_verdict("indeterminate-empty-reason", |journal, plan| {
        let mut indeterminate = committed_receipt(journal, plan)?;
        indeterminate.state = EffectState::Indeterminate;
        indeterminate.updated_at = TimestampNs(102);
        indeterminate.error_code = Some(String::new());
        Ok(indeterminate)
    })?;
    assert_integrity_refusal(&verdict, "an indeterminate receipt with an empty reason");
    Ok(())
}

#[test]
fn journal_refuses_a_result_or_an_error_on_commit_and_an_error_on_acceptance()
-> Result<(), Box<dyn Error>> {
    let (harness, mut journal, plan) = prepared_journal("commit-payload")?;
    let operation_id = &plan.intent.operation_id;
    let digest = fss_core::ContentDigest::sha256(b"commit-payload");
    // Commit carries neither a result nor an error; acceptance may bind the
    // accepted wire-exchange digest as evidence linkage but never an error.
    let committed_cases: [(&str, Option<fss_core::ContentDigest>, Option<&str>); 2] = [
        ("with an error", None, Some("x")),
        ("with a result", Some(digest), None),
    ];
    for (label, result_digest, error_code) in committed_cases {
        let validated = journal.validate_transition(
            operation_id,
            EffectState::Committed,
            TimestampNs(101),
            result_digest,
            error_code,
        );
        assert!(
            matches!(
                validated,
                Err(fss_core::ContractError::InvalidEffectTransition)
            ),
            "validate committed {label}: {validated:?}"
        );
        let refused = journal.transition(
            operation_id,
            EffectState::Committed,
            TimestampNs(101),
            result_digest,
            error_code.map(str::to_owned),
        );
        assert!(
            matches!(
                refused,
                Err(fss_core::ContractError::InvalidEffectTransition)
            ),
            "transition committed {label}: {refused:?}"
        );
    }
    let _ = journal.transition(
        operation_id,
        EffectState::Committed,
        TimestampNs(101),
        None,
        None,
    )?;
    let accepted_cases: [(&str, Option<fss_core::ContentDigest>, Option<&str>); 2] = [
        ("with an error", None, Some("x")),
        ("with both", Some(digest), Some("x")),
    ];
    for (label, result_digest, error_code) in accepted_cases {
        let validated = journal.validate_transition(
            operation_id,
            EffectState::AdapterAccepted,
            TimestampNs(102),
            result_digest,
            error_code,
        );
        assert!(
            matches!(
                validated,
                Err(fss_core::ContractError::InvalidEffectTransition)
            ),
            "validate accepted {label}: {validated:?}"
        );
        let refused = journal.transition(
            operation_id,
            EffectState::AdapterAccepted,
            TimestampNs(102),
            result_digest,
            error_code.map(str::to_owned),
        );
        assert!(
            matches!(
                refused,
                Err(fss_core::ContractError::InvalidEffectTransition)
            ),
            "transition accepted {label}: {refused:?}"
        );
    }
    // The acceptance evidence linkage itself is lawful and binds the digest.
    let accepted = journal.transition(
        operation_id,
        EffectState::AdapterAccepted,
        TimestampNs(102),
        Some(digest),
        None,
    )?;
    assert_eq!(accepted.state, EffectState::AdapterAccepted);
    assert_eq!(accepted.result_digest, Some(digest));
    harness.cleanup();
    Ok(())
}

#[test]
fn committed_receipt_carrying_a_result_or_an_error_is_refused() -> Result<(), Box<dyn Error>> {
    let digest = fss_core::ContentDigest::sha256(b"committed-carrying");
    let cases: [(&str, Option<fss_core::ContentDigest>, Option<&str>); 2] = [
        ("committed-carrying-error", None, Some("x")),
        ("committed-carrying-result", Some(digest), None),
    ];
    for (name, result_digest, error_code) in cases {
        let verdict = guard_verdict(name, move |journal, plan| {
            let mut committed = committed_receipt(journal, plan)?;
            committed.result_digest = result_digest;
            committed.error_code = error_code.map(str::to_owned);
            Ok(committed)
        })?;
        assert_integrity_refusal(&verdict, name);
    }
    Ok(())
}

#[test]
fn cancelled_receipt_that_was_committed_is_refused() -> Result<(), Box<dyn Error>> {
    let verdict = guard_verdict("cancelled-committed", |journal, plan| {
        let mut cancelled = cancelled_receipt(journal, plan)?;
        cancelled.committed_at = Some(cancelled.updated_at);
        Ok(cancelled)
    })?;
    assert_integrity_refusal(&verdict, "a cancelled receipt with a commit time");
    // The journal's own cancelled receipt passes every structural check: its only refusal is the
    // typed one for its undisplaced evidence, not the committed variant's integrity refusal.
    let control = guard_verdict("cancelled-clean", cancelled_receipt)?;
    assert!(
        matches!(
            control,
            Err(ReferenceError::UnverifiableCancellationEvidence { .. })
        ),
        "the journal's cancelled receipt: {control:?}"
    );
    Ok(())
}

#[test]
fn cancelled_receipt_without_elapsed_time_is_refused() -> Result<(), Box<dyn Error>> {
    let verdict = guard_verdict("cancelled-no-time", |journal, plan| {
        let mut cancelled = journal
            .operation(&plan.intent.operation_id)
            .ok_or(fss_core::ContractError::NotFound)?
            .clone();
        cancelled.state = EffectState::Cancelled;
        cancelled.result_digest = Some(fss_core::ContentDigest::sha256(b"cancelled-no-time"));
        assert_eq!(cancelled.updated_at, cancelled.prepared_at);
        Ok(cancelled)
    })?;
    assert_integrity_refusal(&verdict, "a cancelled receipt with no elapsed time");
    Ok(())
}

#[test]
fn journal_and_guard_refuse_an_empty_cancellation_reason() -> Result<(), Box<dyn Error>> {
    let (harness, mut journal, plan) = prepared_journal("cancelled-empty-reason")?;
    let refused = journal.cancel(
        &plan.intent.operation_id,
        TimestampNs(101),
        unmoved_cancel_evidence(&plan),
        Some(String::new()),
    );
    assert!(
        matches!(refused, Err(fss_core::ContractError::EvidenceRequired)),
        "journal: {refused:?}"
    );
    harness.cleanup();
    let verdict = guard_verdict("cancelled-empty-reason-guard", |journal, plan| {
        let mut cancelled = cancelled_receipt(journal, plan)?;
        cancelled.error_code = Some(String::new());
        Ok(cancelled)
    })?;
    assert_integrity_refusal(&verdict, "a cancelled receipt with an empty reason");
    Ok(())
}

#[test]
fn observed_receipt_with_a_hand_set_error_code_is_refused() -> Result<(), Box<dyn Error>> {
    let verdict = guard_verdict("observed-forged-code", |journal, plan| {
        let operation_id = &plan.intent.operation_id;
        let observation = fss_core::ContentDigest::sha256(b"observed-forged-code");
        let _ = committed_receipt(journal, plan)?;
        let _ = journal.transition(
            operation_id,
            EffectState::AdapterAccepted,
            TimestampNs(102),
            None,
            None,
        )?;
        let mut observed = journal
            .transition(
                operation_id,
                EffectState::Observed,
                TimestampNs(103),
                Some(observation),
                None,
            )?
            .clone();
        assert_eq!(observed.error_code, None);
        observed.error_code = Some("forged_code".to_owned());
        Ok(observed)
    })?;
    assert_integrity_refusal(&verdict, "observed with a hand-set error code");
    Ok(())
}

#[test]
fn verified_receipt_with_a_hand_set_indeterminate_reason_is_refused() -> Result<(), Box<dyn Error>>
{
    for (label, reason) in [
        (
            "unrecorded",
            fss_core::IndeterminateEffectReason::Unrecorded,
        ),
        (
            "recorded",
            fss_core::IndeterminateEffectReason::Recorded("forged".to_owned()),
        ),
    ] {
        let verdict = guard_verdict(
            &format!("verified-forged-reason-{label}"),
            |journal, plan| {
                let mut verified = verified_without_indeterminate(
                    journal,
                    plan,
                    fss_core::ContentDigest::sha256(b"verified-forged-reason"),
                )?;
                assert_eq!(verified.indeterminate_reason, None);
                verified.indeterminate_reason = Some(reason);
                Ok(verified)
            },
        )?;
        assert_integrity_refusal(
            &verdict,
            &format!("verified with a hand-set {label} reason"),
        );
    }
    Ok(())
}

#[test]
fn reconciled_verified_receipt_with_a_forged_error_code_is_refused() -> Result<(), Box<dyn Error>> {
    let verdict = guard_verdict("reconciled-forged-code", |journal, plan| {
        let mut reconciled = reconciled_verified_receipt(journal, plan)?;
        reconciled.error_code = Some("forged_timeout".to_owned());
        Ok(reconciled)
    })?;
    assert_integrity_refusal(&verdict, "reconciled verified with a mismatched error code");

    let verdict = guard_verdict("reconciled-forged-reason", |journal, plan| {
        let mut reconciled = reconciled_verified_receipt(journal, plan)?;
        reconciled.indeterminate_reason = Some(fss_core::IndeterminateEffectReason::Recorded(
            "forged_timeout".to_owned(),
        ));
        Ok(reconciled)
    })?;
    assert_integrity_refusal(
        &verdict,
        "reconciled verified with a mismatched indeterminate reason",
    );
    Ok(())
}

#[test]
fn indeterminate_receipt_with_unrecorded_and_empty_reason_is_refused() -> Result<(), Box<dyn Error>>
{
    let verdict = guard_verdict("indeterminate-unrecorded-empty", |journal, plan| {
        let mut indeterminate = committed_receipt(journal, plan)?;
        indeterminate.state = EffectState::Indeterminate;
        indeterminate.updated_at = TimestampNs(102);
        indeterminate.indeterminate_reason = Some(fss_core::IndeterminateEffectReason::Unrecorded);
        indeterminate.error_code = Some(String::new());
        Ok(indeterminate)
    })?;
    assert_integrity_refusal(
        &verdict,
        "indeterminate with unrecorded and empty string error code",
    );
    Ok(())
}

// fss-deir9 D2 (round 4): `unrecorded` is a legacy (v1) marker only, a v1 receipt exists only as
// the product of the durable journal's versioned replay, and a legacy reason-less receipt read
// from that journal still projects, with the missing reason as a typed marker.

/// The situation compiled from the receipt `build` returns and handed to the guard by the caller,
/// or the guard's refusal.
fn guarded_situation_via<F>(
    name: &str,
    build: F,
) -> Result<Result<crate::ReferenceSituation, ReferenceError>, Box<dyn Error>>
where
    F: FnOnce(&mut EffectJournal, &ReferenceAlertPlan) -> ReceiptResult,
{
    let mut harness = GuardHarness::new(name)?;
    let (decision, receipt) = harness.corroborated(name)?;
    let mut journal = EffectJournal::new();
    let plan = prepare(&decision, &receipt, &harness.authority, &mut journal, name)?;
    let operation_receipt = build(&mut journal, &plan)?;
    let mut projection_request = request(
        &decision,
        &receipt,
        &["capability:alert.commit", CAPABILITY_EFFECT_RECONCILE],
    )?;
    projection_request.alert_plan = Some(&plan);
    let situation = compile_reference_situation_with_operation_receipt(
        projection_request,
        &operation_receipt,
        &harness.authority,
        &journal,
    );
    harness.cleanup();
    Ok(situation)
}

/// The legacy (v1) records of `plan`: prepared, committed, and marked indeterminate with the given
/// missing (absent or empty) reason, exactly as a journal written before fss-deir9 holds them.
fn legacy_records_for(
    plan: &ReferenceAlertPlan,
    error_code: Option<String>,
) -> [fss_core::EffectJournalTransition; 3] {
    let operation_id = plan.intent.operation_id.clone();
    [
        fss_core::EffectJournalTransition::Prepare {
            intent: plan.intent.clone(),
            obligation_id: plan.obligation_id.clone(),
            terminal_predicate: "delivery_proved".to_owned(),
            now: TimestampNs(100),
        },
        fss_core::EffectJournalTransition::Transition {
            operation_id: operation_id.clone(),
            next: EffectState::Committed,
            now: TimestampNs(101),
            result_digest: None,
            error_code: None,
        },
        fss_core::EffectJournalTransition::Transition {
            operation_id,
            next: EffectState::Indeterminate,
            now: TimestampNs(102),
            result_digest: None,
            error_code,
        },
    ]
}

/// A v1 receipt held by the caller rather than read by the guard from a durable journal: legacy
/// records written as a pre-deir9 journal file, replayed by opening that file durably (the only
/// way to obtain a v1 receipt, fss-8dnfo), then the journal's memory cloned out of the durable
/// handle and, if `reconcile`, reconciled to verified in memory only (never durably written).
fn in_memory_v1_receipt(
    plan: &ReferenceAlertPlan,
    error_code: Option<String>,
    reconcile: bool,
) -> ReceiptResult {
    let path = std::env::temp_dir().join(format!(
        "fss-reference-guard-caller-v1-{}-{}.journal",
        std::process::id(),
        plan.intent.operation_id.as_str().replace(':', "-")
    ));
    let _ = fs::remove_file(&path);
    {
        let mut raw = fss_ledger::Journal::open(&path, IncompleteTailPolicy::Reject)?;
        for record in legacy_records_for(plan, error_code) {
            let _ = raw.append(
                crate::EFFECT_TRANSITION_RECORD_KIND,
                &fss_core::CanonicalEncode::try_canonical_bytes(&record)?,
            )?;
        }
    }
    let mut journal = {
        let durable = crate::DurableEffectJournal::open(&path, IncompleteTailPolicy::Reject)?;
        durable.effect_journal().clone()
    };
    let _ = fs::remove_file(&path);
    let operation_id = &plan.intent.operation_id;
    if reconcile {
        let observed = fss_core::ContentDigest::sha256(b"legacy-reconciled-observation");
        let _ = journal.transition(
            operation_id,
            EffectState::Observed,
            TimestampNs(103),
            Some(observed),
            None,
        )?;
        let _ = journal.reconcile_verified(operation_id, observed, TimestampNs(104))?;
    }
    let receipt = journal
        .operation(operation_id)
        .ok_or(fss_core::ContractError::NotFound)?
        .clone();
    assert_eq!(receipt.record_version(), fss_core::EffectRecordVersion::V1);
    Ok(receipt)
}

/// The one typed unrecorded-reason marker cell of `situation`, and its local-state cell.
fn unrecorded_marker_and_local_state(
    situation: &crate::ReferenceSituation,
) -> Result<(fss_core::KnowledgeState, fss_core::KnowledgeState), Box<dyn Error>> {
    let cells = &situation.capsule.frame.knowledge_cells;
    let markers: Vec<_> = cells
        .iter()
        .filter(|cell| {
            cell.claim_id()
                .starts_with(crate::situation_guard::INDETERMINATE_REASON_UNRECORDED_CLAIM_PREFIX)
        })
        .collect();
    let [marker] = markers.as_slice() else {
        return Err(format!("expected one unrecorded marker, found {}", markers.len()).into());
    };
    let local_state = cells
        .iter()
        .find(|cell| cell.claim_id().ends_with(":local-state"))
        .ok_or("missing local-state cell")?;
    assert!(
        marker
            .evidence()
            .iter()
            .all(|reference| situation.proof_roots.contains(&reference.digest))
    );
    Ok((marker.knowledge_state(), local_state.knowledge_state()))
}

/// A legacy journal written as pre-deir9 code wrote it (kind-2 records) for a fresh plan, opened
/// durably (and, if `reconcile`, reconciled to verified after the upgrade), then compiled through
/// the durable journal and classified against the plan-only basis. Returns the situation, the
/// delta, and the receipt the journal holds.
fn legacy_durable_case(
    name: &str,
    error_code: Option<String>,
    reconcile: bool,
) -> Result<
    (
        crate::ReferenceSituation,
        fss_core::MeaningfulDelta,
        fss_core::OperationReceipt,
    ),
    Box<dyn Error>,
> {
    let mut harness = GuardHarness::new(name)?;
    let (decision, receipt) = harness.corroborated(name)?;
    let plan = prepare(
        &decision,
        &receipt,
        &harness.authority,
        &mut EffectJournal::new(),
        name,
    )?;
    let path = std::env::temp_dir().join(format!(
        "fss-reference-guard-legacy-{}-{name}.journal",
        std::process::id()
    ));
    let _ = fs::remove_file(&path);
    {
        let mut raw = fss_ledger::Journal::open(&path, IncompleteTailPolicy::Reject)?;
        for record in legacy_records_for(&plan, error_code) {
            let _ = raw.append(
                crate::EFFECT_TRANSITION_RECORD_KIND,
                &fss_core::CanonicalEncode::try_canonical_bytes(&record)?,
            )?;
        }
    }
    let mut journal = crate::DurableEffectJournal::open(&path, IncompleteTailPolicy::Reject)?;
    let operation_id = &plan.intent.operation_id;
    if reconcile {
        let observed = fss_core::ContentDigest::sha256(b"legacy-reconciled-observation");
        let _ = journal.transition(
            operation_id,
            EffectState::Observed,
            TimestampNs(103),
            Some(observed),
            None,
        )?;
        let _ = journal.reconcile_verified(operation_id, observed, TimestampNs(104))?;
    }
    let held = journal
        .operation(operation_id)
        .ok_or(fss_core::ContractError::NotFound)?
        .clone();

    let capabilities = ["capability:alert.commit", CAPABILITY_EFFECT_RECONCILE];
    let mut basis_request = request(&decision, &receipt, &capabilities)?;
    basis_request.alert_plan = Some(&plan);
    let basis = crate::project_reference_situation(
        compile_reference_situation(basis_request, &harness.authority)?,
        &guard_projection_spec()?,
    )?;
    crate::record_reference_publication(&mut harness.authority, &basis)?;
    let result = durable_publication(
        &harness,
        &journal,
        &decision,
        &receipt,
        Some(&plan),
        None,
        Some(&basis),
    )?;
    crate::record_reference_publication(&mut harness.authority, &result)?;
    let delta = crate::classify_reference_meaningful_delta_in_lineage(
        &basis,
        &result,
        &harness.authority,
        None,
    )?;
    let situation = result.situation.clone();
    harness.cleanup();
    let _ = fs::remove_file(&path);
    Ok((situation, delta, held))
}

#[test]
fn legacy_reasonless_receipts_project_through_the_durable_journal_with_a_typed_marker()
-> Result<(), Box<dyn Error>> {
    for (label, code) in [("none", None), ("empty", Some(String::new()))] {
        // Still indeterminate: an explicitly indeterminate effect, with the typed marker.
        let (situation, _, held) =
            legacy_durable_case(&format!("legacy-durable-ind-{label}"), code.clone(), false)?;
        assert_eq!(held.record_version(), fss_core::EffectRecordVersion::V1);
        assert_eq!(
            held.indeterminate_reason,
            Some(fss_core::IndeterminateEffectReason::Unrecorded)
        );
        assert_eq!(
            unrecorded_marker_and_local_state(&situation)?,
            (
                fss_core::KnowledgeState::Unknown,
                fss_core::KnowledgeState::Indeterminate
            ),
            "{label}"
        );

        // Reconciled after the upgrade: a terminal effect, never silently known without the marker.
        let (situation, delta, held) =
            legacy_durable_case(&format!("legacy-durable-ver-{label}"), code.clone(), true)?;
        assert_eq!(held.state, EffectState::Verified);
        assert_eq!(held.record_version(), fss_core::EffectRecordVersion::V1);
        assert_eq!(held.error_code, code);
        assert_eq!(
            unrecorded_marker_and_local_state(&situation)?,
            (
                fss_core::KnowledgeState::Unknown,
                fss_core::KnowledgeState::Known
            ),
            "{label}"
        );
        assert!(
            delta
                .classes
                .contains(&fss_core::MeaningfulDeltaClass::TerminalTransition),
            "{label}: a reconciled legacy receipt is terminal: {:?}",
            delta.classes
        );
        delta.validate()?;
    }
    Ok(())
}

#[test]
fn hand_set_unrecorded_marker_on_a_v2_receipt_is_refused() -> Result<(), Box<dyn Error>> {
    let unrecorded = || Some(fss_core::IndeterminateEffectReason::Unrecorded);
    for clear_code in [false, true] {
        let verdict = guard_verdict(
            &format!("v2-unrecorded-indeterminate-{clear_code}"),
            move |journal, plan| {
                let _ = committed_receipt(journal, plan)?;
                let mut receipt = journal
                    .mark_indeterminate(
                        &plan.intent.operation_id,
                        TimestampNs(102),
                        "provider_timeout",
                    )?
                    .clone();
                assert_eq!(receipt.record_version(), fss_core::EffectRecordVersion::V3);
                receipt.indeterminate_reason = unrecorded();
                if clear_code {
                    receipt.error_code = None;
                }
                Ok(receipt)
            },
        )?;
        assert_integrity_refusal(
            &verdict,
            &format!("v2 indeterminate relabelled unrecorded (code cleared: {clear_code})"),
        );
    }
    let verdict = guard_verdict("v2-unrecorded-verified", |journal, plan| {
        let mut receipt = verified_without_indeterminate(
            journal,
            plan,
            fss_core::ContentDigest::sha256(b"v2-unrecorded-verified"),
        )?;
        receipt.indeterminate_reason = unrecorded();
        Ok(receipt)
    })?;
    assert_integrity_refusal(
        &verdict,
        "v2 verified relabelled as a legacy reconciled receipt",
    );
    let verdict = guard_verdict("v2-unrecorded-failed", |journal, plan| {
        let _ = committed_receipt(journal, plan)?;
        let mut receipt = journal
            .transition(
                &plan.intent.operation_id,
                EffectState::Failed,
                TimestampNs(102),
                Some(fss_core::ContentDigest::sha256(b"v2-unrecorded-failed")),
                Some("provider_rejected".to_owned()),
            )?
            .clone();
        receipt.indeterminate_reason = unrecorded();
        Ok(receipt)
    })?;
    assert_integrity_refusal(&verdict, "v2 failed relabelled with a legacy marker");
    Ok(())
}

/// fss-deir9 round 4: a v1 receipt reaching the guard any way other than from the durable journal
/// (here, read from a durable file but then held, and reconciled, in memory by the caller,
/// fss-8dnfo) never passes the guard: not with the unrecorded
/// marker, not reconciled, not clean, and not as a verified receipt with a forged recorded reason
/// and matching code. The same legacy shapes pass when read from the durable journal (above).
#[test]
fn v1_receipt_not_from_the_durable_journal_is_refused() -> Result<(), Box<dyn Error>> {
    for (label, code) in [("none", None), ("empty", Some(String::new()))] {
        for reconcile in [false, true] {
            let legacy = code.clone();
            let verdict = guard_verdict(
                &format!("in-memory-v1-{label}-{reconcile}"),
                move |_, plan| in_memory_v1_receipt(plan, legacy, reconcile),
            )?;
            assert_integrity_refusal(
                &verdict,
                &format!("in-memory v1 unrecorded receipt ({label}, reconciled: {reconcile})"),
            );
        }
    }
    let verdict = guard_verdict("in-memory-v1-forged-recorded", |_, plan| {
        let mut receipt = in_memory_v1_receipt(plan, None, true)?;
        receipt.error_code = Some("forged_timeout".to_owned());
        receipt.indeterminate_reason = Some(fss_core::IndeterminateEffectReason::Recorded(
            "forged_timeout".to_owned(),
        ));
        Ok(receipt)
    })?;
    assert_integrity_refusal(
        &verdict,
        "v1 verified with a forged recorded reason and matching code",
    );
    let verdict = guard_verdict("in-memory-v1-clean", |_, plan| {
        let mut receipt = in_memory_v1_receipt(plan, None, true)?;
        receipt.indeterminate_reason = None;
        Ok(receipt)
    })?;
    assert_integrity_refusal(&verdict, "clean v1 verified receipt handed in by a caller");
    Ok(())
}

#[test]
fn effect_journal_receipt_is_observed_and_derived_receipt_cannot_resolve_indeterminate_effect()
-> Result<(), Box<dyn Error>> {
    let lifecycle = Lifecycle::new("receipt-prov-pinned")?;
    let verified = lifecycle.verified(true)?;

    // Find the local state effect cell produced by annotate_operation_receipt
    let local_state_cell = verified
        .situation
        .capsule
        .frame
        .knowledge_cells
        .iter()
        .find(|c| {
            verified.situation.effect_cell_kind(c.claim_id())
                == Some(crate::EffectCellKind::LocalState)
        })
        .ok_or(ReferenceError::InvalidSpec("missing_local_state_cell"))?;

    // 1. Pins that the local effect journal receipt is classified as Observed under PROV-001.
    // Local effect journal receipts are direct canonical effect evidence of local runtime
    // state execution, not cognitive derivations (see AGENT_CONTRACTS.md Note on PROV-001).
    assert_eq!(local_state_cell.provenance(), ProvenanceClass::Observed);
    assert_eq!(local_state_cell.knowledge_state(), KnowledgeState::Known);
    assert!(
        local_state_cell
            .provenance()
            .may_authorize_irreversible_effect()
    );
    assert!(local_state_cell.is_irreversible_effect_premise(verified.situation.capsule.created_at));

    // 2. Pins that a Derived receipt cell can NEVER resolve an Indeterminate effect:
    // Driving the REAL Indeterminate-effect resolution path in meaningful_delta.rs with a Derived
    // receipt cell proves that the effect STAYS unresolved!
    let derived_cell = KnowledgeCell::new(KnowledgeCellParams {
        claim_id: local_state_cell.claim_id().to_string(),
        statement: local_state_cell.statement().to_string(),
        knowledge_state: local_state_cell.knowledge_state(),
        provenance: ProvenanceClass::Derived,
        hypothesis: local_state_cell.hypothesis(),
        evidence: local_state_cell.evidence_digests(),
        contradictions: local_state_cell.contradictions().to_vec(),
        valid_until: local_state_cell.valid_until(),
        state_basis: local_state_cell.state_basis().cloned(),
    })?;
    assert_eq!(derived_cell.validate(), Ok(()));
    assert!(
        !derived_cell
            .provenance()
            .may_authorize_irreversible_effect()
    );
    assert!(
        !derived_cell.is_irreversible_effect_premise(verified.situation.capsule.created_at),
        "Derived receipt cell must not be an irreversible effect premise"
    );

    let bar = crate::meaningful_delta::ProofBar::of(&verified);
    assert_eq!(
        crate::meaningful_delta::indeterminate_effect_successor(local_state_cell, bar),
        crate::meaningful_delta::IndeterminateEffectSuccessor::Resolved,
        "Observed receipt cell resolves indeterminate effect"
    );
    assert_eq!(
        crate::meaningful_delta::indeterminate_effect_successor(&derived_cell, bar),
        crate::meaningful_delta::IndeterminateEffectSuccessor::Unresolved,
        "Derived receipt cell must leave indeterminate effect UNRESOLVED"
    );

    lifecycle.harness.cleanup();
    Ok(())
}

/// fss-gwwqe: a structurally valid but hand-built `Verified` receipt that the journal never
/// recorded is refused with `situation_operation_receipt_integrity`, so no caller-supplied
/// receipt can mint a terminal (`known`) local-state effect cell.
#[test]
fn hand_built_receipt_absent_from_journal_is_refused_fss_gwwqe() -> Result<(), Box<dyn Error>> {
    let mut harness = GuardHarness::new("gwwqe")?;
    let (decision, receipt) = harness.corroborated("gwwqe")?;
    let mut journal = EffectJournal::new();
    let plan = prepare(
        &decision,
        &receipt,
        &harness.authority,
        &mut journal,
        "gwwqe",
    )?;
    let prepared_receipt = journal
        .operation(&plan.intent.operation_id)
        .ok_or(fss_core::ContractError::NotFound)?
        .clone();

    // Structurally valid `Verified` receipt, never recorded by this journal: a fabricated
    // terminal outcome. Fields satisfy every `validate_operation_receipt` shape rule.
    let mut forged = prepared_receipt.clone();
    forged.state = EffectState::Verified;
    forged.committed_at = Some(TimestampNs(150));
    forged.updated_at = TimestampNs(160);
    forged.result_digest = Some(ContentDigest::sha256(b"fabricated-outcome"));

    let mut projection_request = request(
        &decision,
        &receipt,
        &["capability:alert.commit", CAPABILITY_EFFECT_RECONCILE],
    )?;
    projection_request.alert_plan = Some(&plan);

    let res = compile_reference_situation_with_operation_receipt(
        projection_request,
        &forged,
        &harness.authority,
        &journal,
    );
    assert!(
        matches!(
            res,
            Err(ReferenceError::InvalidSpec(
                "situation_operation_receipt_integrity"
            ))
        ),
        "a hand-built receipt absent from the journal must be refused: {res:?}"
    );

    // Control: the journal's own receipt compiles and stays non-terminal at `Prepared`.
    let mut control_request = request(
        &decision,
        &receipt,
        &["capability:alert.commit", CAPABILITY_EFFECT_RECONCILE],
    )?;
    control_request.alert_plan = Some(&plan);
    control_request.predecessor_publication = None;
    let situation = compile_reference_situation_with_operation_receipt(
        control_request,
        &prepared_receipt,
        &harness.authority,
        &journal,
    )?;
    let local = situation
        .capsule
        .frame
        .knowledge_cells
        .iter()
        .find(|cell| cell.claim_id().starts_with("claim:effect:"))
        .ok_or(ReferenceError::InvalidSpec("missing_local_state_cell"))?;
    assert_ne!(
        local.knowledge_state(),
        KnowledgeState::Known,
        "a prepared operation must never compile to a known local-state cell"
    );

    harness.cleanup();
    Ok(())
}

// fss-thzlz: a cancelled receipt's result digest is the proof binding the journal's whole prepared
// record to the evidence that caused the cancel. The journal requires the evidence and re-verifies
// the binding on replay; the guard recomputes the proof from the prepared record and the anchors
// the authority ledger published, never from the receipt's own fields.

const THZLZ_CAPABILITIES: [&str; 2] = ["capability:alert.commit", CAPABILITY_EFFECT_RECONCILE];

/// A plan prepared at 100 in an in-memory journal, with the authority ledger then moved past its
/// prepared anchor by a publication lineage record, which leaves the event current.
struct CancelCase {
    harness: GuardHarness,
    decision: ReferencePolicyDecision,
    receipt: ReferenceEventReceipt,
    journal: EffectJournal,
    plan: ReferenceAlertPlan,
    displacing: fss_core::LedgerAnchor,
}

impl CancelCase {
    fn new(name: &str) -> Result<Self, Box<dyn Error>> {
        let mut harness = GuardHarness::new(name)?;
        let (decision, receipt) = harness.corroborated(name)?;
        let mut journal = EffectJournal::new();
        let plan = prepare(&decision, &receipt, &harness.authority, &mut journal, name)?;
        let displacing = displace_authority(&mut harness, &decision, &receipt, &plan)?;
        Ok(Self {
            harness,
            decision,
            receipt,
            journal,
            plan,
            displacing,
        })
    }

    fn operation_id(&self) -> OperationId {
        self.plan.intent.operation_id.clone()
    }

    /// The evidence of a dispatch of the plan refused at `anchor`.
    fn evidence_at(&self, anchor: &fss_core::LedgerAnchor) -> fss_core::ContentDigest {
        crate::alert_cancel_proof(
            &self.plan.intent.operation_id,
            &self.plan.authority_anchor,
            anchor,
        )
    }

    /// The guard's verdict on `receipt` handed in by the caller, with `journal` the caller's
    /// journal of the operation (fss-gwwqe).
    fn caller_verdict(
        &self,
        receipt: &fss_core::OperationReceipt,
        journal: &EffectJournal,
    ) -> Result<GuardVerdict, Box<dyn Error>> {
        let mut projection_request = request(&self.decision, &self.receipt, &THZLZ_CAPABILITIES)?;
        projection_request.alert_plan = Some(&self.plan);
        Ok(compile_reference_situation_with_operation_receipt(
            projection_request,
            receipt,
            &self.harness.authority,
            journal,
        )
        .map(|_| ()))
    }
}

/// Records a publication lineage batch after the plan's prepared anchor and returns the new
/// (displacing) authority anchor.
fn displace_authority(
    harness: &mut GuardHarness,
    decision: &ReferencePolicyDecision,
    receipt: &ReferenceEventReceipt,
    plan: &ReferenceAlertPlan,
) -> Result<fss_core::LedgerAnchor, Box<dyn Error>> {
    let mut basis_request = request(decision, receipt, &THZLZ_CAPABILITIES)?;
    basis_request.alert_plan = Some(plan);
    let basis = crate::project_reference_situation(
        compile_reference_situation(basis_request, &harness.authority)?,
        &guard_projection_spec()?,
    )?;
    crate::record_reference_publication(&mut harness.authority, &basis)?;
    let displacing = harness.authority.current().anchor.clone();
    assert_ne!(displacing, plan.authority_anchor);
    Ok(displacing)
}

/// The prepared (v3) record and the proof-bound cancel record of an honest cancellation.
fn honest_cancel_records(
    plan: &ReferenceAlertPlan,
    evidence: fss_core::ContentDigest,
    proof: fss_core::ContentDigest,
) -> [fss_core::EffectJournalTransition; 2] {
    [
        fss_core::EffectJournalTransition::Prepare {
            intent: plan.intent.clone(),
            obligation_id: plan.obligation_id.clone(),
            terminal_predicate: crate::REFERENCE_ALERT_TERMINAL_PREDICATE.to_owned(),
            now: TimestampNs(100),
        },
        fss_core::EffectJournalTransition::Cancel {
            operation_id: plan.intent.operation_id.clone(),
            now: TimestampNs(101),
            cancel_request_evidence: evidence,
            proof_digest: proof,
            reason: Some("stale_event_authority".to_owned()),
        },
    ]
}

#[test]
fn honest_cancellation_binds_in_the_journal_and_the_guard_requires_a_displacing_anchor()
-> Result<(), Box<dyn Error>> {
    let mut case = CancelCase::new("thzlz-honest")?;
    let operation_id = case.operation_id();
    let evidence = case.evidence_at(&case.displacing);
    let cancelled = case
        .journal
        .cancel(
            &operation_id,
            TimestampNs(101),
            evidence,
            Some("stale_event_authority".to_owned()),
        )?
        .clone();
    let prepared = case.journal.prepared_record(&operation_id)?;
    let expected = crate::alert::alert_cancellation_proof(
        &prepared,
        &case.plan.authority_anchor,
        &case.displacing,
    );
    assert_eq!(cancelled.state, EffectState::Cancelled);
    assert_eq!(cancelled.result_digest, Some(expected));
    assert_eq!(
        cancelled.record_version(),
        fss_core::EffectRecordVersion::V3
    );
    // The journal re-verifies the binding when it replays the record.
    let replayed = EffectJournal::replay(honest_cancel_records(&case.plan, evidence, expected))?;
    assert_eq!(replayed.operation(&operation_id), Some(&cancelled));
    assert_eq!(replayed.journal_root(), case.journal.journal_root());
    // A publication lineage record changes no revision of the event, so it displaced nothing: the
    // guard refuses the evidence it names, typed (p10 verifies a displaced proof).
    let verdict = case.caller_verdict(&cancelled, &case.journal)?;
    assert_unverifiable_cancellation(&verdict, &operation_id, "evidence at a lineage-only anchor");
    // A refusal before the ledger moved names the prepared anchor itself: the journal records it,
    // and the guard refuses it, typed (rthz2 H2).
    let [prepare_record, _] = honest_cancel_records(&case.plan, evidence, expected);
    let mut unmoved = EffectJournal::replay([prepare_record])?;
    let unmoved_receipt = unmoved
        .cancel(
            &operation_id,
            TimestampNs(101),
            case.evidence_at(&case.plan.authority_anchor),
            None,
        )?
        .clone();
    let verdict = case.caller_verdict(&unmoved_receipt, &unmoved)?;
    assert_unverifiable_cancellation(&verdict, &operation_id, "evidence at the prepared anchor");
    case.harness.cleanup();
    Ok(())
}

#[test]
fn unbound_cancellation_proofs_are_refused_by_the_journal_and_the_guard()
-> Result<(), Box<dyn Error>> {
    let case = CancelCase::new("thzlz-unbound")?;
    let operation_id = case.operation_id();
    let evidence = case.evidence_at(&case.displacing);
    let prepared = case.journal.prepared_record(&operation_id)?;
    let mut honest_journal = case.journal.clone();
    let honest = honest_journal
        .cancel(&operation_id, TimestampNs(101), evidence, None)?
        .clone();
    let other_operation = OperationId::parse("operation:situation-guard:thzlz-elsewhere")?;
    let earlier_anchor = case
        .harness
        .authority
        .batches()
        .first()
        .map(|batch| batch.new_anchor.clone())
        .ok_or("empty authority ledger")?;
    assert_ne!(earlier_anchor, case.plan.authority_anchor);
    let record = |prepared: &fss_core::PreparedEffect, evidence| {
        fss_core::EffectCancellationRecord::for_prepared(prepared, evidence).proof_digest()
    };
    let own_fields = fss_core::ContentDigest::sha256(
        format!("{}:{}", honest.prepared_at.0, honest.updated_at.0).as_bytes(),
    );
    let cases = [
        (
            "forged digest",
            fss_core::ContentDigest::sha256(b"forged-cancellation-proof"),
        ),
        ("bare evidence, as a v2 record holds it", evidence),
        (
            "self-minted from the receipt's own fields",
            record(&prepared, own_fields),
        ),
        (
            "evidence of another operation",
            record(
                &prepared,
                crate::alert_cancel_proof(
                    &other_operation,
                    &case.plan.authority_anchor,
                    &case.displacing,
                ),
            ),
        ),
        (
            "prepared record of another operation",
            record(
                &fss_core::PreparedEffect {
                    intent: fss_core::EffectIntent {
                        operation_id: other_operation.clone(),
                        ..prepared.intent.clone()
                    },
                    ..prepared.clone()
                },
                evidence,
            ),
        ),
        (
            "another plan's prepared anchor",
            record(
                &prepared,
                crate::alert_cancel_proof(&operation_id, &earlier_anchor, &case.displacing),
            ),
        ),
        (
            "a refusal anchor before the prepared anchor",
            case.journal
                .cancellation_proof(&operation_id, case.evidence_at(&earlier_anchor))?,
        ),
        (
            "another plan's obligation",
            record(
                &fss_core::PreparedEffect {
                    obligation_id: ObligationId::parse("obligation:situation-guard:elsewhere")?,
                    ..prepared.clone()
                },
                evidence,
            ),
        ),
        (
            "another terminal predicate",
            record(
                &fss_core::PreparedEffect {
                    terminal_predicate: "delivery_refuted".to_owned(),
                    ..prepared.clone()
                },
                evidence,
            ),
        ),
        (
            "the intent alone",
            fss_core::EffectCancellationRecord::new(prepared.intent.intent_digest(), evidence)
                .proof_digest(),
        ),
    ];
    for (label, proof) in cases {
        assert_ne!(Some(proof), honest.result_digest, "{label}");
        // The journal refuses a record claiming it for the honest evidence ...
        let [_, cancel] = honest_cancel_records(&case.plan, evidence, proof);
        let mut live = case.journal.clone();
        let applied = live.apply_transition(cancel).map(|_| ());
        assert!(
            matches!(applied, Err(fss_core::ContractError::InvalidDigest)),
            "journal, {label}: {applied:?}"
        );
        assert_eq!(live, case.journal, "journal, {label}");
        // ... and the guard refuses the receipt carrying it.
        let mut forged = honest.clone();
        forged.result_digest = Some(proof);
        // No journal holds the forged receipt; the guard's proof check refuses it first, typed.
        assert_unverifiable_cancellation(
            &case.caller_verdict(&forged, &honest_journal)?,
            &operation_id,
            &format!("guard, {label}"),
        );
    }
    // The honest proof names a lineage-only anchor, which displaced nothing, so the guard refuses it
    // too; the journal tells it apart from every forged proof above, and p10 verifies a displaced
    // proof (rthz2 H2).
    let verdict = case.caller_verdict(&honest, &honest_journal)?;
    assert_unverifiable_cancellation(&verdict, &operation_id, "control at a lineage-only anchor");
    case.harness.cleanup();
    Ok(())
}

#[test]
fn cancellation_without_evidence_is_refused_by_the_journal_and_the_guard()
-> Result<(), Box<dyn Error>> {
    let mut case = CancelCase::new("thzlz-no-evidence")?;
    let operation_id = case.operation_id();
    let honest_proof = case
        .journal
        .cancellation_proof(&operation_id, case.evidence_at(&case.displacing))?;
    // The journal: the generic transition carries no evidence, so even the honest proof is
    // refused, and nothing is recorded.
    let before = case.journal.clone();
    for digest in [None, Some(honest_proof)] {
        let validated = case.journal.validate_transition(
            &operation_id,
            EffectState::Cancelled,
            TimestampNs(101),
            digest,
            Some("stale_event_authority"),
        );
        assert!(
            matches!(validated, Err(fss_core::ContractError::EvidenceRequired)),
            "{digest:?}: {validated:?}"
        );
        let applied = case.journal.transition(
            &operation_id,
            EffectState::Cancelled,
            TimestampNs(101),
            digest,
            Some("stale_event_authority".to_owned()),
        );
        assert!(
            matches!(applied, Err(fss_core::ContractError::EvidenceRequired)),
            "{digest:?}: {applied:?}"
        );
    }
    assert_eq!(case.journal, before);
    // The guard: a cancelled receipt with no proof, or with evidence the authority ledger never
    // published, is refused. The journal cannot see the ledger, so it records such evidence as
    // given; only its proof is checked there.
    let fabricated = fss_core::ContentDigest::sha256(b"evidence-no-ledger-published");
    let mut recorded_journal = case.journal.clone();
    let recorded = recorded_journal
        .cancel(&operation_id, TimestampNs(101), fabricated, None)?
        .clone();
    assert_unverifiable_cancellation(
        &case.caller_verdict(&recorded, &recorded_journal)?,
        &operation_id,
        "evidence the ledger never published",
    );
    let mut proofless = recorded.clone();
    proofless.result_digest = None;
    assert_integrity_refusal(
        &case.caller_verdict(&proofless, &recorded_journal)?,
        "no proof at all",
    );
    case.harness.cleanup();
    Ok(())
}

#[test]
fn self_minted_cancellation_is_refused_by_the_guard() -> Result<(), Box<dyn Error>> {
    // The rthz probe, inverted: a receipt the journal never recorded, whose proof is minted from
    // the receipt's own fields and the prepared record the plan names.
    let verdict = guard_verdict("thzlz-self-minted", |journal, plan| {
        let mut receipt = journal
            .operation(&plan.intent.operation_id)
            .ok_or(ReferenceError::InvalidSpec("self_minted_missing"))?
            .clone();
        receipt.state = EffectState::Cancelled;
        receipt.updated_at = TimestampNs(150);
        let prepared = journal.prepared_record(&plan.intent.operation_id)?;
        let own_fields = fss_core::ContentDigest::sha256(
            format!("{}:{}", receipt.prepared_at.0, receipt.updated_at.0).as_bytes(),
        );
        receipt.result_digest = Some(
            fss_core::EffectCancellationRecord::for_prepared(&prepared, own_fields).proof_digest(),
        );
        Ok(receipt)
    })?;
    assert_unverifiable_cancellation(
        &verdict,
        &OperationId::parse("operation:situation-guard:thzlz-self-minted")?,
        "a self-minted cancellation",
    );
    Ok(())
}

#[test]
fn evidence_free_cancellation_is_refused_by_the_journal() -> Result<(), Box<dyn Error>> {
    // The rthz probe, inverted: a cancellation minted from the journal's own prepared record and
    // a caller-chosen time, with no cancel-request evidence.
    let (harness, mut journal, plan) = prepared_journal("thzlz-evidence-free")?;
    let prepared = journal.prepared_record(&plan.intent.operation_id)?;
    let minted = fss_core::EffectCancellationRecord::for_prepared(
        &prepared,
        fss_core::ContentDigest::sha256(b"999"),
    )
    .proof_digest();
    let before = journal.clone();
    let refused = journal.transition(
        &plan.intent.operation_id,
        EffectState::Cancelled,
        TimestampNs(999),
        Some(minted),
        None,
    );
    assert!(
        matches!(refused, Err(fss_core::ContractError::EvidenceRequired)),
        "{refused:?}"
    );
    assert_eq!(journal, before);
    harness.cleanup();
    Ok(())
}

/// Writes `records` as raw durable effect journal records of `kind`, as an earlier release wrote
/// them, and opens the journal.
fn raw_durable_journal(
    name: &str,
    kind: u16,
    records: &[fss_core::EffectJournalTransition],
) -> Result<(crate::DurableEffectJournal, std::path::PathBuf), Box<dyn Error>> {
    let path = std::env::temp_dir().join(format!(
        "fss-reference-guard-thzlz-{}-{name}.journal",
        std::process::id()
    ));
    let _ = fs::remove_file(&path);
    {
        let mut raw = fss_ledger::Journal::open(&path, IncompleteTailPolicy::Reject)?;
        for record in records {
            let _ = raw.append(
                kind,
                &fss_core::CanonicalEncode::try_canonical_bytes(record)?,
            )?;
        }
    }
    let journal = crate::DurableEffectJournal::open(&path, IncompleteTailPolicy::Reject)?;
    Ok((journal, path))
}

/// The records an earlier release wrote for a dispatch refused before the ledger moved: the
/// prepared plan, then a cancellation holding the bare `alert_cancel_proof` digest.
fn unbound_alert_cancel_records(
    plan: &ReferenceAlertPlan,
) -> [fss_core::EffectJournalTransition; 2] {
    [
        fss_core::EffectJournalTransition::Prepare {
            intent: plan.intent.clone(),
            obligation_id: plan.obligation_id.clone(),
            terminal_predicate: crate::REFERENCE_ALERT_TERMINAL_PREDICATE.to_owned(),
            now: TimestampNs(100),
        },
        fss_core::EffectJournalTransition::Transition {
            operation_id: plan.intent.operation_id.clone(),
            next: EffectState::Cancelled,
            now: TimestampNs(101),
            result_digest: Some(unmoved_cancel_evidence(plan)),
            error_code: Some("stale_event_authority".to_owned()),
        },
    ]
}

#[test]
fn v2_alert_cancel_proof_cancellation_opens_and_the_guard_accepts_it_from_the_journal()
-> Result<(), Box<dyn Error>> {
    let name = "thzlz-v2-durable";
    let mut harness = GuardHarness::new(name)?;
    let (decision, receipt) = harness.corroborated(name)?;
    let plan = prepare(
        &decision,
        &receipt,
        &harness.authority,
        &mut EffectJournal::new(),
        name,
    )?;
    let (journal, path) = raw_durable_journal(
        name,
        crate::EFFECT_TRANSITION_V2_RECORD_KIND,
        &unbound_alert_cancel_records(&plan),
    )?;
    let held = journal
        .operation(&plan.intent.operation_id)
        .ok_or(fss_core::ContractError::NotFound)?
        .clone();
    assert_eq!(held.state, EffectState::Cancelled);
    assert_eq!(held.record_version(), fss_core::EffectRecordVersion::V2);
    assert_eq!(held.result_digest, Some(unmoved_cancel_evidence(&plan)));

    // Read from the journal, whose v2 record wrote it, the guard accepts it.
    let published = durable_publication(
        &harness,
        &journal,
        &decision,
        &receipt,
        Some(&plan),
        None,
        None,
    );
    assert!(published.is_ok(), "{:?}", published.err());

    // A v2 record wrote this cancellation, so the guard exempts it, and the local-state cell is a
    // known, terminal effect.
    assert_eq!(
        journal
            .effect_journal()
            .cancellation_record_version(&plan.intent.operation_id),
        Some(fss_core::EffectRecordVersion::V2)
    );
    if let Ok(publication) = &published {
        let local_state = publication
            .situation
            .capsule
            .frame
            .knowledge_cells
            .iter()
            .find(|cell| cell.claim_id().ends_with(":local-state"))
            .ok_or("missing local-state cell")?;
        assert_eq!(local_state.knowledge_state(), KnowledgeState::Known);
    }

    // Handed in by a caller, the same receipt is held to the proof binding and refused.
    let mut projection_request = request(&decision, &receipt, &THZLZ_CAPABILITIES)?;
    projection_request.alert_plan = Some(&plan);
    let verdict = compile_reference_situation_with_operation_receipt(
        projection_request,
        &held,
        &harness.authority,
        journal.effect_journal(),
    )
    .map(|_| ());
    assert_unverifiable_cancellation(
        &verdict,
        &plan.intent.operation_id,
        "a caller's v2 unbound cancellation",
    );

    // The same records written as v3 never open: a v3 cancellation must be bound.
    let (refused, v3_path) = {
        let path = std::env::temp_dir().join(format!(
            "fss-reference-guard-thzlz-{}-{name}-v3.journal",
            std::process::id()
        ));
        let _ = fs::remove_file(&path);
        {
            let mut raw = fss_ledger::Journal::open(&path, IncompleteTailPolicy::Reject)?;
            for record in unbound_alert_cancel_records(&plan) {
                let _ = raw.append(
                    crate::EFFECT_TRANSITION_V3_RECORD_KIND,
                    &fss_core::CanonicalEncode::try_canonical_bytes(&record)?,
                )?;
            }
        }
        (
            crate::DurableEffectJournal::open(&path, IncompleteTailPolicy::Reject),
            path,
        )
    };
    assert!(
        matches!(
            refused,
            Err(crate::DurableEffectError::Contract(
                fss_core::ContractError::EvidenceRequired
            ))
        ),
        "{:?}",
        refused.as_ref().err()
    );
    drop(journal);
    harness.cleanup();
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(&v3_path);
    Ok(())
}

#[test]
fn v1_cancellation_is_refused_from_a_caller_and_accepted_from_the_journal()
-> Result<(), Box<dyn Error>> {
    let name = "thzlz-v1-durable";
    let mut harness = GuardHarness::new(name)?;
    let (decision, receipt) = harness.corroborated(name)?;
    let plan = prepare(
        &decision,
        &receipt,
        &harness.authority,
        &mut EffectJournal::new(),
        name,
    )?;
    let (journal, path) = raw_durable_journal(
        name,
        crate::EFFECT_TRANSITION_RECORD_KIND,
        &unbound_alert_cancel_records(&plan),
    )?;
    let held = journal
        .operation(&plan.intent.operation_id)
        .ok_or(fss_core::ContractError::NotFound)?
        .clone();
    assert_eq!(held.state, EffectState::Cancelled);
    assert_eq!(held.record_version(), fss_core::EffectRecordVersion::V1);

    let published = durable_publication(
        &harness,
        &journal,
        &decision,
        &receipt,
        Some(&plan),
        None,
        None,
    );
    assert!(published.is_ok(), "{:?}", published.err());

    // A caller-supplied v1 receipt is refused (fss-deir9), and so is one held by an in-memory
    // copy of the journal: once it leaves the durable handle it is caller-held (fss-8dnfo). The
    // versioned replay that could label in-memory records v1 is sealed inside fss-core.
    let in_memory = journal.effect_journal().clone();
    let replayed = in_memory
        .operation(&plan.intent.operation_id)
        .ok_or(fss_core::ContractError::NotFound)?;
    assert_eq!(replayed, &held);
    for (candidate, holder) in [(&held, journal.effect_journal()), (replayed, &in_memory)] {
        let mut projection_request = request(&decision, &receipt, &THZLZ_CAPABILITIES)?;
        projection_request.alert_plan = Some(&plan);
        let verdict = compile_reference_situation_with_operation_receipt(
            projection_request,
            candidate,
            &harness.authority,
            holder,
        )
        .map(|_| ());
        assert_integrity_refusal(&verdict, "a caller's v1 cancellation");
    }
    drop(journal);
    harness.cleanup();
    let _ = fs::remove_file(&path);
    Ok(())
}

#[test]
fn durable_bound_cancellation_reopens_and_the_guard_requires_a_displacing_anchor()
-> Result<(), Box<dyn Error>> {
    let name = "thzlz-durable-bound";
    let mut harness = GuardHarness::new(name)?;
    let (decision, receipt) = harness.corroborated(name)?;
    let (mut journal, path) = durable_journal(name)?;
    let plan = durable_prepare(&mut journal, &harness, &decision, &receipt, name)?;
    let displacing = displace_authority(&mut harness, &decision, &receipt, &plan)?;
    let evidence = crate::alert_cancel_proof(
        &plan.intent.operation_id,
        &plan.authority_anchor,
        &displacing,
    );
    let cancelled = journal
        .cancel(
            &plan.intent.operation_id,
            TimestampNs(101),
            evidence,
            Some("stale_event_authority".to_owned()),
        )?
        .clone();
    assert_eq!(
        cancelled.record_version(),
        fss_core::EffectRecordVersion::V3
    );
    let root = journal.last_root();
    drop(journal);
    let reopened = crate::DurableEffectJournal::open(&path, IncompleteTailPolicy::Reject)?;
    assert_eq!(
        reopened.operation(&plan.intent.operation_id),
        Some(&cancelled)
    );
    assert_eq!(reopened.last_root(), root);
    // Reopened, the cancellation is still keyed as written by a v3 record, and its lineage-only
    // anchor displaced nothing: the guard refuses it, typed, from the durable journal.
    assert_eq!(
        reopened
            .effect_journal()
            .cancellation_record_version(&plan.intent.operation_id),
        Some(fss_core::EffectRecordVersion::V3)
    );
    let mut durable_request = request(&decision, &receipt, &THZLZ_CAPABILITIES)?;
    durable_request.alert_plan = Some(&plan);
    let verdict = crate::compile_reference_situation_with_durable_journal(
        durable_request,
        &reopened,
        &harness.authority,
    )
    .map(|_| ());
    assert_unverifiable_cancellation(
        &verdict,
        &plan.intent.operation_id,
        "a durable v3 cancellation at a lineage-only anchor",
    );
    drop(reopened);
    harness.cleanup();
    let _ = fs::remove_file(&path);
    Ok(())
}

/// fss-thzlz: the journal records, the guard verifies. The effect journal holds no ledger, so it
/// records a cancellation whose evidence the authority ledger never published; the situation guard
/// refuses it with the typed error naming the unverifiable cancellation evidence, read from the
/// durable journal or handed in by a caller. The operation therefore never surfaces as cancelled,
/// and never as still pending.
#[test]
fn unpublished_cancellation_evidence_is_refused_typed_never_cancelled_or_pending()
-> Result<(), Box<dyn Error>> {
    let name = "thzlz-unpublished-evidence";
    let mut harness = GuardHarness::new(name)?;
    let (decision, receipt) = harness.corroborated(name)?;
    let (mut journal, path) = durable_journal(name)?;
    let plan = durable_prepare(&mut journal, &harness, &decision, &receipt, name)?;
    let operation_id = plan.intent.operation_id.clone();
    let fabricated = fss_core::ContentDigest::sha256(b"evidence-the-ledger-never-published");

    // The journal records it: its proof binds the journal's own prepared record.
    let recorded = journal
        .cancel(
            &operation_id,
            TimestampNs(101),
            fabricated,
            Some("stale_event_authority".to_owned()),
        )?
        .clone();
    let proof = journal
        .effect_journal()
        .cancellation_proof(&operation_id, fabricated)?;
    assert_eq!(recorded.state, EffectState::Cancelled);
    assert_eq!(recorded.result_digest, Some(proof));
    drop(journal);
    let reopened = crate::DurableEffectJournal::open(&path, IncompleteTailPolicy::Reject)?;
    assert_eq!(reopened.operation(&operation_id), Some(&recorded));

    // Read from the durable journal, the guard refuses it with the typed error: no situation, so
    // no cancelled and no pending projection of the operation.
    let mut durable_request = request(&decision, &receipt, &THZLZ_CAPABILITIES)?;
    durable_request.alert_plan = Some(&plan);
    let refusal = crate::compile_reference_situation_with_durable_journal(
        durable_request,
        &reopened,
        &harness.authority,
    )
    .err()
    .ok_or("the guard projected a cancellation it cannot verify")?;
    assert!(
        matches!(
            &refusal,
            ReferenceError::UnverifiableCancellationEvidence {
                operation_id: refused,
                proof_digest,
            } if *refused == operation_id && *proof_digest == Some(proof)
        ),
        "{refusal:?}"
    );
    let message = refusal.to_string();
    assert!(
        message.contains(operation_id.as_str())
            && message.contains("neither cancelled nor pending"),
        "{message}"
    );

    // Handed in by a caller: the same typed refusal.
    let mut caller_request = request(&decision, &receipt, &THZLZ_CAPABILITIES)?;
    caller_request.alert_plan = Some(&plan);
    let verdict = compile_reference_situation_with_operation_receipt(
        caller_request,
        &recorded,
        &harness.authority,
        reopened.effect_journal(),
    )
    .map(|_| ());
    assert_unverifiable_cancellation(
        &verdict,
        &operation_id,
        "a caller's cancellation with unpublished evidence",
    );
    drop(reopened);
    harness.cleanup();
    let _ = fs::remove_file(&path);
    Ok(())
}

// rthz2 H1/H3: the guard keys its legacy exemption on the version of the record that WROTE the
// cancellation, the same key the journal checks it under, never on the version the operation was
// prepared under. A cancellation written today is a v3 record, so it is verified against published
// evidence even for an operation a v1 or v2 record prepared.

/// An operation prepared by a legacy record of `kind`, cancelled today through the durable journal
/// with evidence the ledger never published: the journal records it as a v3 cancellation, and the
/// guard refuses it, never projecting it as cancelled.
fn legacy_prepared_fabricated_cancel_is_refused(
    name: &str,
    kind: u16,
    prepared_version: fss_core::EffectRecordVersion,
) -> Result<(), Box<dyn Error>> {
    let mut harness = GuardHarness::new(name)?;
    let (decision, receipt) = harness.corroborated(name)?;
    let plan = prepare(
        &decision,
        &receipt,
        &harness.authority,
        &mut EffectJournal::new(),
        name,
    )?;
    let operation_id = plan.intent.operation_id.clone();
    let [prepare_record, _] = unbound_alert_cancel_records(&plan);
    let (mut journal, path) = raw_durable_journal(name, kind, &[prepare_record])?;
    let fabricated = fss_core::ContentDigest::sha256(b"rthz2-evidence-the-ledger-never-published");
    let recorded = journal
        .cancel(
            &operation_id,
            TimestampNs(101),
            fabricated,
            Some("stale_event_authority".to_owned()),
        )?
        .clone();
    assert_eq!(recorded.state, EffectState::Cancelled);
    // The receipt keeps its prepare-time version (and its bytes); the cancellation is a v3 record.
    assert_eq!(recorded.record_version(), prepared_version);
    assert_eq!(
        journal
            .effect_journal()
            .cancellation_record_version(&operation_id),
        Some(fss_core::EffectRecordVersion::V3)
    );
    drop(journal);
    let reopened = crate::DurableEffectJournal::open(&path, IncompleteTailPolicy::Reject)?;
    assert_eq!(
        reopened
            .effect_journal()
            .cancellation_record_version(&operation_id),
        Some(fss_core::EffectRecordVersion::V3)
    );

    // From the durable journal: the typed refusal.
    let mut durable_request = request(&decision, &receipt, &THZLZ_CAPABILITIES)?;
    durable_request.alert_plan = Some(&plan);
    let durable = crate::compile_reference_situation_with_durable_journal(
        durable_request,
        &reopened,
        &harness.authority,
    )
    .map(|_| ());
    assert_unverifiable_cancellation(
        &durable,
        &operation_id,
        &format!("{prepared_version:?}-prepared, fabricated v3 cancel, durable journal"),
    );

    // From a caller: a v2 receipt is held to the proof binding, so the same typed refusal; a v1
    // receipt is never admitted from a caller at all (fss-deir9), so it is refused before its
    // evidence is examined. Either way it never projects as cancelled.
    let mut caller_request = request(&decision, &receipt, &THZLZ_CAPABILITIES)?;
    caller_request.alert_plan = Some(&plan);
    let caller = compile_reference_situation_with_operation_receipt(
        caller_request,
        &recorded,
        &harness.authority,
        reopened.effect_journal(),
    )
    .map(|_| ());
    if prepared_version == fss_core::EffectRecordVersion::V1 {
        assert_integrity_refusal(&caller, "v1-prepared, fabricated v3 cancel, caller");
    } else {
        assert_unverifiable_cancellation(
            &caller,
            &operation_id,
            "v2-prepared, fabricated v3 cancel, caller",
        );
    }
    drop(reopened);
    harness.cleanup();
    let _ = fs::remove_file(&path);
    Ok(())
}

/// The rthz2 H3 probe, inverted.
#[test]
fn v1_prepared_fabricated_v3_cancel_is_refused_typed() -> Result<(), Box<dyn Error>> {
    legacy_prepared_fabricated_cancel_is_refused(
        "thzlz-v1-prepared-fabricated",
        crate::EFFECT_TRANSITION_RECORD_KIND,
        fss_core::EffectRecordVersion::V1,
    )
}

/// The rthz2 H1 probe, inverted.
#[test]
fn v2_prepared_fabricated_v3_cancel_is_refused_typed() -> Result<(), Box<dyn Error>> {
    legacy_prepared_fabricated_cancel_is_refused(
        "thzlz-v2-prepared-fabricated",
        crate::EFFECT_TRANSITION_V2_RECORD_KIND,
        fss_core::EffectRecordVersion::V2,
    )
}

/// The rthz2 H2 probes, inverted: evidence whose "displacing" anchor is the plan's own prepared
/// anchor proves that an anchor was published, not that dispatch was displaced. It is refused,
/// typed, from a caller and from the durable journal.
#[test]
fn undisplaced_anchor_evidence_is_refused_typed_from_caller_and_durable()
-> Result<(), Box<dyn Error>> {
    let verdict = guard_verdict("thzlz-undisplaced-caller", |journal, plan| {
        Ok(journal
            .cancel(
                &plan.intent.operation_id,
                TimestampNs(101),
                unmoved_cancel_evidence(plan),
                Some("stale_event_authority".to_owned()),
            )?
            .clone())
    })?;
    assert_unverifiable_cancellation(
        &verdict,
        &OperationId::parse("operation:situation-guard:thzlz-undisplaced-caller")?,
        "undisplaced-anchor evidence from a caller",
    );

    let name = "thzlz-undisplaced-durable";
    let mut harness = GuardHarness::new(name)?;
    let (decision, receipt) = harness.corroborated(name)?;
    let (mut journal, path) = durable_journal(name)?;
    let plan = durable_prepare(&mut journal, &harness, &decision, &receipt, name)?;
    let _ = journal.cancel(
        &plan.intent.operation_id,
        TimestampNs(101),
        unmoved_cancel_evidence(&plan),
        Some("stale_event_authority".to_owned()),
    )?;
    let mut durable_request = request(&decision, &receipt, &THZLZ_CAPABILITIES)?;
    durable_request.alert_plan = Some(&plan);
    let verdict = crate::compile_reference_situation_with_durable_journal(
        durable_request,
        &journal,
        &harness.authority,
    )
    .map(|_| ());
    assert_unverifiable_cancellation(
        &verdict,
        &plan.intent.operation_id,
        "undisplaced-anchor evidence from the durable journal",
    );
    drop(journal);
    harness.cleanup();
    let _ = fs::remove_file(&path);
    Ok(())
}

/// Revalidation can refuse a dispatch while the authority anchor has not moved (here, a rewritten
/// plan whose prepare-time head is not in the ledger's history): the journal records the
/// cancellation with evidence at the prepared anchor, and the guard surfaces it as unverifiable cancellation evidence, never as
/// cancelled and never as pending (fss-thzlz, rthz2 H2).
#[test]
fn revalidation_refusal_before_the_anchor_moved_is_refused_typed_by_the_guard()
-> Result<(), Box<dyn Error>> {
    let name = "thzlz-unmoved-refusal";
    let mut harness = GuardHarness::new(name)?;
    let (decision, receipt) = harness.corroborated(name)?;
    let mut journal = EffectJournal::new();
    let plan = prepare(&decision, &receipt, &harness.authority, &mut journal, name)?;
    let mut provider = crate::ReferenceAlertProvider::with_provider_id("provider:thzlz:unmoved");
    // Step 7 of revalidation refuses a prepare-time head outside the ledger's history; the plan
    // still names the prepared anchor and the ledger has not moved.
    let mut rewritten = plan.clone();
    rewritten.prepared_head_digest =
        fss_core::ContentDigest::sha256(b"thzlz:rewritten-prepared-head");
    let refused = crate::dispatch_reference_alert(
        &rewritten,
        &harness.authority,
        &harness.objects,
        crate::ReferenceProviderBehavior::Deliver,
        AlertDispatchTimes::new(TimestampNs(101), TimestampNs(102)),
        &mut journal,
        &mut provider,
    );
    assert!(
        matches!(refused, Err(ReferenceError::StaleEventAuthority)),
        "{refused:?}"
    );
    assert_eq!(provider.message_count(), 0);
    assert_eq!(harness.authority.current().anchor, plan.authority_anchor);
    let recorded = journal
        .operation(&plan.intent.operation_id)
        .ok_or(fss_core::ContractError::NotFound)?
        .clone();
    assert_eq!(recorded.state, EffectState::Cancelled);
    assert_eq!(
        recorded.result_digest,
        Some(
            journal
                .cancellation_proof(&plan.intent.operation_id, unmoved_cancel_evidence(&plan))?
        )
    );
    let mut caller_request = request(&decision, &receipt, &THZLZ_CAPABILITIES)?;
    caller_request.alert_plan = Some(&plan);
    let verdict = compile_reference_situation_with_operation_receipt(
        caller_request,
        &recorded,
        &harness.authority,
        &journal,
    )
    .map(|_| ());
    assert_unverifiable_cancellation(
        &verdict,
        &plan.intent.operation_id,
        "a revalidation refusal before the anchor moved",
    );
    harness.cleanup();
    Ok(())
}
