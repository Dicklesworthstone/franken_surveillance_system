use std::collections::BTreeSet;
use std::error::Error;

use fss_core::{
    ActionAffordance, AffordanceClass, BudgetVector, Completeness, ContentDigest, ContractBasis,
    ContractBasisRegistryBytes, ContractError, Generation, HandoffId, KnowledgeCell,
    KnowledgeCellParams, KnowledgeState, KnowledgeStateBasis, LedgerAnchor, MissionId,
    ObligationId, PrincipalId, PrivacyGeneration, ProvenanceClass, REDACTED_STATEMENT_MARKER,
    ReconciliationBasis, RedactionMarker, RedactionReason, ResourcePressure, SessionId,
    SituationCapsule, SituationFrame, StaleBasis, TimestampNs, WorldEnvelope,
};

use crate::{
    ReferenceError, ReferenceProjectionSpec, ReferenceSituation, ReferenceSituationPublication,
    SourceOmission, SourceOmissions, project_reference_situation,
    project_reference_situation_with_source_omissions, seal_reference_publication_handoff,
};

fn basis() -> ContractBasis {
    ContractBasis::from_registry_bytes(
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
    )
}

fn situation(long_optional_why: bool) -> Result<ReferenceSituation, ContractError> {
    situation_with_cells(long_optional_why, Vec::new())
}

pub(crate) fn situation_with_cells(
    long_optional_why: bool,
    extra_cells: Vec<KnowledgeCell>,
) -> Result<ReferenceSituation, ContractError> {
    let anchor = LedgerAnchor::genesis("site:situation-sections");
    let evidence = ContentDigest::sha256(b"retained-evidence");
    let world = fss_core::PossibleWorld {
        world_id: "world:protected".to_owned(),
        description: "A protected high-loss world remains live.".to_owned(),
        claim_ids: BTreeSet::from(["claim:presence".to_owned()]),
        evidence: vec![evidence],
        consequence_severity: 5,
        protected: true,
    };
    let envelope = WorldEnvelope {
        envelope_id: "world-envelope:sections".to_owned(),
        objective_id: "objective:sections".to_owned(),
        anchor: anchor.clone(),
        nominal_claim_ids: BTreeSet::from(["claim:presence".to_owned()]),
        certified_core_claim_ids: BTreeSet::new(),
        alternatives: vec![world],
        adversarial_residuals: Vec::new(),
        common_invariants: BTreeSet::from(["invariant:no-blind-effect".to_owned()]),
        coverage_boundary_handles: BTreeSet::from(["fss://coverage/sections".to_owned()]),
    };
    let retained_worlds = envelope.world_ids();
    let affordance = ActionAffordance {
        affordance_id: "affordance:investigate".to_owned(),
        operation: "investigate".to_owned(),
        target: "fss://event/sections/evidence".to_owned(),
        rationale: "Acquire independent evidence.".to_owned(),
        class: AffordanceClass::Probe,
        supported_worlds: retained_worlds,
        unsafe_worlds: BTreeSet::new(),
        required_capabilities: BTreeSet::from(["capability:evidence.query".to_owned()]),
        cost: BudgetVector::builder()
            .latency_ms(100)
            .tokens(10)
            .bytes(128)
            .cpu_millis(5)
            .accelerator_millis(2)
            .energy_millijoules(7)
            .privacy_exposure(0.1)
            .build()?,
        reversible: true,
        branch_predicate: None,
    };
    let known = KnowledgeCell::new(KnowledgeCellParams {
        claim_id: "claim:policy".to_owned(),
        statement: "Policy currently withholds an effect.".to_owned(),
        knowledge_state: KnowledgeState::Known,
        provenance: ProvenanceClass::Derived,
        hypothesis: None,
        evidence: vec![evidence],
        contradictions: Vec::new(),
        valid_until: None,
        state_basis: None,
    })?;
    let conflicted = KnowledgeCell::new(KnowledgeCellParams {
        claim_id: "claim:presence".to_owned(),
        statement: "Presence remains conflicted.".to_owned(),
        knowledge_state: KnowledgeState::Conflicted,
        provenance: ProvenanceClass::Derived,
        hypothesis: None,
        evidence: vec![evidence],
        contradictions: vec![ContentDigest::sha256(b"contradiction")],
        valid_until: None,
        state_basis: None,
    })?;
    let mut knowledge_cells = vec![known, conflicted];
    knowledge_cells.extend(extra_cells);
    let why = if long_optional_why {
        vec!["optional explanatory detail ".repeat(400)]
    } else {
        vec!["Two retained interpretations remain decision-relevant.".to_owned()]
    };
    let frame = SituationFrame {
        frame_id: "frame:sections".to_owned(),
        objective_id: "objective:sections".to_owned(),
        anchor: anchor.clone(),
        world_envelope: envelope,
        knowledge_cells,
        now: vec!["A candidate event is under investigation.".to_owned()],
        changed: vec!["A contradictory observation arrived.".to_owned()],
        why,
        unknown: vec!["Independent corroboration is still absent.".to_owned()],
        at_risk: vec!["An irreversible alert must remain blocked.".to_owned()],
        next: vec!["affordance:investigate".to_owned()],
        evidence_handles: BTreeSet::from([format!("fss://proof/{evidence}")]),
    };
    let capsule = SituationCapsule {
        capsule_id: "situation:sections".to_owned(),
        revision: 1,
        contract_basis: basis(),
        mission_id: MissionId::parse("mission:sections")?,
        session_id: SessionId::parse("session:sections")?,
        principal_id: PrincipalId::parse("principal:sections")?,
        anchor,
        previous_anchor: None,
        frame,
        obligations: vec![ObligationId::parse("obligation:sections")?],
        affordances: vec![affordance],
        completeness: Completeness::Partial,
        created_at: TimestampNs(1_000),
        mission_state: None,
    };
    capsule.validate()?;
    Ok(ReferenceSituation::new(capsule, BTreeSet::from([evidence])))
}

fn spec(target_tokens: u64) -> ReferenceProjectionSpec {
    ReferenceProjectionSpec {
        view_id: "AVIEW-001".to_owned(),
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
            .build()
            .unwrap_or(BudgetVector::ZERO),
        reserved_resources: BudgetVector::builder()
            .latency_ms(100)
            .tokens(100)
            .bytes(1_000)
            .storage_operations(1)
            .build()
            .unwrap_or(BudgetVector::ZERO),
        pressure: ResourcePressure::Elevated,
        degraded_dimensions: BTreeSet::from(["model_calls".to_owned()]),
        target_tokens,
    }
}

#[test]
fn combined_source_and_selector_expansion_handles_refuse_schema_overflow()
-> Result<(), Box<dyn Error>> {
    let situation = situation(true)?;
    let spec = spec(550);
    let selected = project_reference_situation(situation.clone(), &spec)?;
    let selector_handles = selected.compression_receipt.expansion_handles.len();
    assert!(selector_handles > 0 && selector_handles < 128);
    let maximum = fss_core::SemanticCompressionReceipt::MAX_EXPANSION_HANDLES;
    let cost = BudgetVector::builder()
        .tokens(100)
        .bytes(1_000)
        .storage_operations(1)
        .build()?;
    let source = |count: usize| {
        let omissions = [
            (crate::agent_orient::SOURCE_CLASS_EVENT_DETAIL, 128),
            (
                crate::agent_orient::SOURCE_CLASS_HISTORICAL_HEALTH_DETAIL,
                count - 128,
            ),
        ]
        .into_iter()
        .map(|(class, omitted_count)| SourceOmission {
            class: class.to_owned(),
            omitted_count: omitted_count as u64,
            transform: fss_core::CompressionTransform {
                kind: fss_core::CompressionTransformKind::Summarize,
                scope: class.to_owned(),
                loss_class: fss_core::CompressionLossClass::DecisionPreserving,
                details: Some(
                    "Every omitted item retains its own exact expansion handle.".to_owned(),
                ),
            },
        })
        .collect();
        let handles = (0..count)
            .map(|index| fss_core::ExpansionHandle {
                handle: format!(
                    "fss://proof/{}",
                    ContentDigest::sha256(format!("combined-expansion-{index}").as_bytes())
                ),
                purpose: "Read the exact independently retained historical item.".to_owned(),
                estimated_cost: cost,
            })
            .collect();
        SourceOmissions { omissions, handles }
    };
    let admitted = project_reference_situation_with_source_omissions(
        situation.clone(),
        &spec,
        &source(maximum - selector_handles),
    )?;
    assert_eq!(
        admitted.compression_receipt.expansion_handles.len(),
        maximum
    );
    admitted.verify()?;
    let overflow = project_reference_situation_with_source_omissions(
        situation,
        &spec,
        &source(maximum - selector_handles + 1),
    );
    assert!(matches!(
        overflow,
        Err(ReferenceError::InvalidSpec(
            "semantic_compression_expansion_handle_bound_exceeded"
        ))
    ));
    // The core receipt backstop rejects the same overflow even outside this producer.
    let mut forged = admitted.compression_receipt;
    forged.expansion_handles.push(fss_core::ExpansionHandle {
        handle: "fss://proof/one-extra-distinct-expansion".to_owned(),
        purpose: "This handle must not bypass the shared schema ceiling.".to_owned(),
        estimated_cost: cost,
    });
    assert_eq!(forged.validate(), Err(ContractError::BudgetExhausted));
    Ok(())
}

#[test]
fn complete_sections_are_deterministic_and_cross_verified() -> Result<(), Box<dyn Error>> {
    let first = project_reference_situation(situation(false)?, &spec(10_000))?;
    let second = project_reference_situation(situation(false)?, &spec(10_000))?;

    assert_eq!(first, second);
    assert_eq!(first.verify()?, first.publication_digest);
    assert_eq!(first.resource_state.pressure, ResourcePressure::Elevated);
    assert_eq!(
        first.control_envelope.information_gathering_affordance_ids,
        BTreeSet::from(["affordance:investigate".to_owned()])
    );
    assert_eq!(
        first.compression_receipt.stop_reason,
        fss_core::CompressionStopReason::Complete
    );
    assert!(
        first
            .context_pack
            .items
            .iter()
            .any(|item| item.item_id == "context:obligation:obligation:sections")
    );
    assert!(
        first
            .context_pack
            .items
            .iter()
            .any(|item| item.item_id == "context:world:world:protected")
    );
    Ok(())
}

#[test]
fn fss_217_coverage_and_privacy_survive_the_exact_floor() -> Result<(), Box<dyn Error>> {
    let private = "withheld fixture observation";
    let mut reference = situation_with_cells(
        false,
        vec![
            cell("claim:private", private, KnowledgeState::Redacted)?,
            cell(
                "claim:gap",
                "Sensor offline.",
                KnowledgeState::NotObservable,
            )?,
        ],
    )?;
    let boundaries = &mut reference
        .capsule
        .frame
        .world_envelope
        .coverage_boundary_handles;
    boundaries.insert("fss://coverage/second".to_owned());
    let boundaries = boundaries.clone();
    let full = project_reference_situation(reference.clone(), &spec(10_000))?;
    let floor = full.required_context_tokens()?;
    let tight = project_reference_situation(reference.clone(), &spec(floor))?;
    assert_eq!(tight.context_pack.token_count, floor);
    for handle in boundaries {
        assert!(
            tight
                .context_pack
                .items
                .iter()
                .any(|i| i.basis.contains(&handle)),
            "coverage boundary lost from the hard floor"
        );
    }
    for state in [KnowledgeState::NotObservable, KnowledgeState::Redacted] {
        assert!(
            tight
                .context_pack
                .items
                .iter()
                .any(|i| i.epistemic_state == state)
        );
    }
    assert!(
        tight
            .context_pack
            .items
            .iter()
            .all(|i| !i.content.contains(private))
    );
    assert!(matches!(
        project_reference_situation(reference, &spec(floor - 1)),
        Err(ReferenceError::Contract(ContractError::BudgetExhausted))
    ));
    Ok(())
}

#[test]
fn fss_217_marginal_gain_changes_after_shared_evidence_is_covered() -> Result<(), Box<dyn Error>> {
    let mut reference = situation(false)?;
    let cells = &mut reference.capsule.frame.knowledge_cells;
    for (id, root) in [("a", b"one"), ("b", b"one"), ("c", b"two")] {
        cells.push(KnowledgeCell::new(KnowledgeCellParams {
            claim_id: format!("claim:{id}"),
            statement: format!("Fact {id}."),
            knowledge_state: KnowledgeState::Known,
            provenance: ProvenanceClass::Derived,
            hypothesis: None,
            evidence: vec![ContentDigest::sha256(root)],
            contradictions: Vec::new(),
            valid_until: None,
            state_basis: None,
        })?);
    }
    let full = project_reference_situation(reference.clone(), &spec(10_000))?;
    let mut expected = ReferenceSituationPublication::required_context_item_ids(&reference)?;
    // The three facts have the same cost. A wins the stable tie, then C adds a fresh root.
    expected.insert("context:knowledge:claim:a".to_owned());
    expected.insert("context:knowledge:claim:c".to_owned());
    let items: Vec<_> = full
        .context_pack
        .items
        .into_iter()
        .filter(|i| expected.contains(&i.item_id))
        .collect();
    let target = fss_core::reference_token_count(&items);
    for _ in 0..2 {
        let projected = project_reference_situation(reference.clone(), &spec(target))?;
        assert_eq!(
            item_ids(&projected),
            expected.iter().cloned().collect::<Vec<_>>()
        );
        assert_eq!(projected.context_pack.token_count, target);
        assert!(
            projected
                .compression_receipt
                .omitted_classes
                .contains("knowledge")
        );
        assert!(projected.context_pack.continuation.is_some());
        reference.capsule.frame.knowledge_cells.reverse();
    }
    Ok(())
}

#[test]
fn fss_217_shared_gap_preserves_each_unobservable_domain() -> Result<(), Box<dyn Error>> {
    let mut cells = Vec::new();
    for id in ["claim:east", "claim:west"] {
        cells.push(KnowledgeCell::new(KnowledgeCellParams {
            claim_id: id.to_owned(),
            statement: "No coverage during outage.".to_owned(),
            knowledge_state: KnowledgeState::NotObservable,
            provenance: ProvenanceClass::Derived,
            hypothesis: None,
            evidence: vec![ContentDigest::sha256(b"shared outage")],
            contradictions: Vec::new(),
            valid_until: None,
            state_basis: None,
        })?);
    }
    let reference = situation_with_cells(false, cells)?;
    let full = project_reference_situation(reference.clone(), &spec(10_000))?;
    let tight = project_reference_situation(reference, &spec(full.required_context_tokens()?))?;
    for id in ["claim:east", "claim:west"] {
        assert!(
            tight
                .context_pack
                .items
                .iter()
                .any(|item| item.epistemic_state == KnowledgeState::NotObservable
                    && item.basis.contains(id))
        );
    }
    Ok(())
}

fn pad_pulse(reference: &mut ReferenceSituation) -> Result<(), Box<dyn Error>> {
    // Set the unshared floor just above the registered maximum. The larger
    // projection is an estimator control, never an admitted orient request.
    let raw = project_reference_situation(reference.clone(), &spec(10_000))?;
    let ids = ReferenceSituationPublication::required_context_item_ids(reference)?;
    let raw_bytes: u64 = raw
        .context_pack
        .items
        .iter()
        .filter(|i| ids.contains(&i.item_id))
        .map(fss_core::ContextItem::reference_token_bytes)
        .sum();
    let padding = 1_201_u64
        .checked_sub(raw_bytes)
        .ok_or("fixture floor grew")?;
    reference.capsule.frame.now[0].push_str(&"x".repeat(usize::try_from(padding)?));
    Ok(())
}

#[test]
fn pulse_shares_only_the_mandatory_claims_exact_evidence() -> Result<(), Box<dyn Error>> {
    let mut reference = situation(false)?;
    let claim = "claim:presence";
    let digest = ContentDigest::sha256(claim.as_bytes());
    let frame = &mut reference.capsule.frame;
    frame.knowledge_cells[1] = cell(claim, "Camera offline.", KnowledgeState::NotObservable)?;
    frame.world_envelope.alternatives[0].evidence = vec![digest];
    frame.changed.clear();
    frame.unknown.clear();
    reference.proof_roots.insert(digest);
    pad_pulse(&mut reference)?;
    let ids = ReferenceSituationPublication::required_context_item_ids(&reference)?;

    let full = project_reference_situation(reference.clone(), &spec(10_000))?;
    assert_eq!(full.required_context_tokens()?, 301);
    let bounded = project_reference_situation(reference.clone(), &spec(300))?;
    let required = bounded.required_context_tokens()?;
    let exact = project_reference_situation(reference.clone(), &spec(required))?;
    assert_eq!(exact.verify()?, exact.publication_digest);
    assert_eq!(exact.context_pack.token_count, required);
    assert_eq!(exact.situation.capsule, full.situation.capsule);
    let items = &exact.context_pack.items;
    assert_eq!(
        items
            .iter()
            .map(|i| i.item_id.clone())
            .collect::<BTreeSet<_>>(),
        ids
    );
    assert!(
        items
            .iter()
            .any(|item| item.item_id == "context:world:world:protected"
                && item.basis == BTreeSet::from([claim.to_owned()]))
    );
    assert!(
        items
            .iter()
            .any(|item| item.item_id == "context:epistemic:claim:presence"
                && item.epistemic_state == KnowledgeState::NotObservable
                && item.basis == BTreeSet::from([digest.to_text()]))
    );
    assert!(exact.compression_receipt.transforms.iter().any(|t| {
        t.kind == fss_core::CompressionTransformKind::Deduplicate
            && t.scope == "required context identities v1"
            && t.loss_class == fss_core::CompressionLossClass::Lossless
    }));
    assert!(matches!(
        project_reference_situation(reference.clone(), &spec(required - 1)),
        Err(ReferenceError::Contract(ContractError::BudgetExhausted))
    ));

    // The first claim is optional. Searching for a different matching cell
    // would require the very digest the reader needs to recover.
    let mut multiple = reference.clone();
    multiple.capsule.frame.world_envelope.alternatives[0]
        .claim_ids
        .insert("claim:policy".to_owned());
    let ambiguous = project_reference_situation(multiple, &spec(300))?;
    ambiguous.verify()?;
    assert!(ambiguous.context_pack.items.iter().any(|item| {
        item.kind == "protected_world"
            && item.basis
                == BTreeSet::from([
                    claim.to_owned(),
                    "claim:policy".to_owned(),
                    digest.to_text(),
                ])
    }));
    let mut relabelled = ambiguous;
    relabelled.compression_receipt = exact.compression_receipt.clone();
    assert!(relabelled.verify().is_err());

    // Same statement and link, but a different proof. Both roots must fit.
    let other = ContentDigest::sha256(b"other source");
    reference.proof_roots.insert(other);
    reference.capsule.frame.world_envelope.alternatives[0].evidence = vec![other];
    let different = project_reference_situation(reference.clone(), &spec(300))?;
    different.verify()?;
    assert!(
        different.context_pack.items.iter().any(|item| {
            item.kind == "protected_world" && item.basis.contains(&other.to_text())
        })
    );
    assert!(different.required_context_tokens()? > required);
    assert!(matches!(
        project_reference_situation(reference, &spec(required)),
        Err(ReferenceError::Contract(ContractError::BudgetExhausted))
    ));
    Ok(())
}

#[test]
fn folded_world_shares_only_the_first_claims_visible_root() -> Result<(), Box<dyn Error>> {
    let claim = "claim:coverage";
    let digest = ContentDigest::sha256(claim.as_bytes());
    let mut source = situation(false)?;
    let frame = &mut source.capsule.frame;
    frame.changed.clear();
    frame.unknown.clear();
    frame.at_risk.clear();
    // The event and the coverage boundary can refer to different commits.
    frame.knowledge_cells[0] = cell(claim, "Camera offline.", KnowledgeState::NotObservable)?;
    frame.knowledge_cells[1] = cell("claim:presence", "One event.", KnowledgeState::Known)?;
    let older = ContentDigest::sha256(b"claim:presence");
    let world = &mut frame.world_envelope.alternatives[0];
    world.claim_ids.insert(claim.to_owned());
    world.evidence = vec![digest];
    let claims = world.claim_ids.clone();
    source.proof_roots.extend([digest, older]);

    let mut matching = source.clone();
    pad_pulse(&mut matching)?;
    let bounded = project_reference_situation(matching.clone(), &spec(300))?;
    let floor = bounded.required_context_tokens()?;
    let tight = project_reference_situation(matching.clone(), &spec(floor))?;
    tight.verify()?;
    assert_eq!(tight.situation.capsule, matching.capsule);
    assert_eq!(tight.context_pack.token_count, floor);
    let items = &tight.context_pack.items;
    assert!(
        items.iter().any(|item| {
            item.item_id == "context:world:world:protected" && item.basis == claims
        })
    );
    assert!(items.iter().any(|item| {
        item.item_id == "context:epistemic:claim:coverage"
            && item.basis == BTreeSet::from([digest.to_text()])
    }));
    assert!(
        !items
            .iter()
            .any(|item| item.item_id == "context:knowledge:claim:presence")
    );
    assert!(matches!(
        project_reference_situation(matching, &spec(floor - 1)),
        Err(ReferenceError::Contract(ContractError::BudgetExhausted))
    ));

    // The evidence bytes still match, but the cell cannot be a carrier.
    for state in [KnowledgeState::Redacted, KnowledgeState::Conflicted] {
        let mut blocked = source.clone();
        blocked.capsule.frame.knowledge_cells[0] = cell(claim, "Withheld.", state)?;
        pad_pulse(&mut blocked)?;
        let published = project_reference_situation(blocked, &spec(300))?;
        published.verify()?;
        assert!(published.context_pack.items.iter().any(|item| {
            item.kind == "protected_world" && item.basis.contains(&digest.to_text())
        }));
    }
    Ok(())
}

#[test]
fn pending_warning_shares_only_one_visible_unresolved_operation() -> Result<(), Box<dyn Error>> {
    use fss_core::KnowledgeState::{Conflicted, Indeterminate, Known, Redacted};
    use fss_core::{AgentView, EffectState, OperationId};

    // Drive the same selector as Pulse with enough room to retain a full
    // warning even in the ambiguous cases. The loopback test covers the
    // public 300-token read against a real standing journal.
    let view = AgentView::Brief;
    let maximum = u64::from(view.maximum_tokens());
    let limits = |target| ReferenceProjectionSpec {
        view_id: view.id().to_owned(),
        ..spec(target)
    };
    let op = OperationId::parse("op:standing:receipt")?;
    let claim = format!("claim:effect:{op}:local-state");
    let other = OperationId::parse("op:standing:other")?;
    for (state, knowledge, second, shared) in [
        (EffectState::AdapterAccepted, Indeterminate, false, true),
        (EffectState::Indeterminate, Indeterminate, false, true),
        (EffectState::AdapterAccepted, Indeterminate, true, false),
        (EffectState::Verified, Known, false, false),
        (EffectState::Indeterminate, Conflicted, false, false),
        (EffectState::Indeterminate, Redacted, false, false),
    ] {
        let mut source = situation(false)?;
        let warning = format!(
            "Obligation {} for operation {op} is pending.",
            source.capsule.obligations[0]
        );
        source.capsule.frame.at_risk = vec![warning.clone()];
        let mut bind = |operation: &OperationId, state: EffectState, knowledge| {
            let id = format!("claim:effect:{operation}:local-state");
            let value = cell(&id, state.as_str(), knowledge)?;
            source.bind_effect_cell(crate::EffectCellKind::LocalState, operation, state, &value)?;
            source.proof_roots.extend(value.evidence_digests());
            source.capsule.frame.knowledge_cells.push(value);
            Ok::<_, Box<dyn Error>>(())
        };
        bind(&op, state, knowledge)?;
        if second {
            bind(&other, EffectState::Indeterminate, Indeterminate)?;
        }
        source.seal_effect_bindings()?;
        let raw = project_reference_situation(source.clone(), &limits(10_000))?;
        let bytes = raw.required_context_tokens()? * 4;
        let padding = ((maximum + 1) * 4).checked_sub(bytes).ok_or("floor grew")?;
        source.capsule.frame.now[0].push_str(&"x".repeat(usize::try_from(padding)?));
        source.seal_effect_bindings()?;
        let admitted = project_reference_situation(source.clone(), &limits(maximum))?;
        let floor = admitted.required_context_tokens()?;
        let exact = project_reference_situation(source.clone(), &limits(floor))?;
        exact.verify()?;
        let items = &exact.context_pack.items;
        let risk = items.iter().find(|i| i.kind == "at_risk").ok_or("risk")?;
        let expected = if shared {
            "Pending for sole operation."
        } else {
            &warning
        };
        assert_eq!(risk.content, expected);
        assert_eq!(exact.situation.capsule.frame.at_risk, [warning]);
        if knowledge != Known {
            let key = format!("context:epistemic:{claim}");
            let effect = items.iter().find(|i| i.item_id == key).ok_or("effect")?;
            assert_eq!(effect.epistemic_state, knowledge);
            let digest = ContentDigest::sha256(claim.as_bytes()).to_text();
            assert!(effect.basis.contains(&digest));
            if matches!(knowledge, Conflicted | Redacted) {
                assert!(effect.basis.contains(&claim));
            }
            if knowledge == Redacted {
                assert_eq!(effect.content, REDACTED_STATEMENT_MARKER);
            }
        }
        assert!(matches!(
            project_reference_situation(source, &limits(floor - 1)),
            Err(ReferenceError::Contract(ContractError::BudgetExhausted))
        ));
    }
    Ok(())
}

#[test]
fn fss_217_inline_coverage_stays_bound_to_frame_and_envelope() -> Result<(), Box<dyn Error>> {
    let reference = situation(false)?;
    let full = project_reference_situation(reference.clone(), &spec(10_000))?;
    let frame = &reference.capsule.frame;
    let summary = full
        .context_pack
        .items
        .iter()
        .find(|i| i.kind == "frame")
        .ok_or("missing summary")?;
    assert_eq!(
        summary.basis,
        frame.world_envelope.coverage_boundary_handles
    );
    assert_eq!(
        full.context_pack.situation_fingerprint,
        frame.frame_digest()?
    );
    for change_frame in [true, false] {
        let mut changed = full.clone();
        let frame = &mut changed.situation.capsule.frame;
        if change_frame {
            frame.frame_id.push_str(":replacement");
        } else {
            frame.world_envelope.envelope_id.push_str(":replacement");
        }
        assert_ne!(
            changed.context_pack.situation_fingerprint,
            frame.frame_digest()?
        );
        changed.publication_digest = changed.computed_digest()?;
        assert!(matches!(
            changed.verify(),
            Err(ReferenceError::Contract(ContractError::DigestMismatch))
        ));
    }
    Ok(())
}

#[test]
fn fss_217_summary_pays_for_first_now_once_and_retains_later_detail() -> Result<(), Box<dyn Error>>
{
    let mut reference = situation(false)?;
    let first = reference.capsule.frame.now[0].clone();
    let second = "Additional observation.";
    reference.capsule.frame.now.push(second.to_owned());
    let full = project_reference_situation(reference, &spec(10_000))?;
    let items = &full.context_pack.items;
    assert_eq!(items.iter().filter(|i| i.content == first).count(), 1);
    assert!(
        items
            .iter()
            .any(|i| i.item_id == "context:frame:summary" && i.content == first)
    );
    assert!(items.iter().any(|i| i.kind == "now" && i.content == second));
    Ok(())
}

#[test]
fn fss_217_every_small_token_budget_matches_the_registered_solver() -> Result<(), Box<dyn Error>> {
    use fss_graph_algorithms::{
        set_cover::{CoverBudget, CoverSet, SetCoverProblem},
        submodular::SubmodularProblem,
    };
    use std::collections::BTreeMap;

    let reference = situation(false)?;
    let required = ReferenceSituationPublication::required_context_item_ids(&reference)?;
    let full = project_reference_situation(reference.clone(), &spec(10_000))?;
    let mut sets = Vec::new();
    let mut weights = BTreeMap::new();
    let mut costs = BTreeMap::new();
    let mut mandatory = Vec::new();
    let mut item_ids = BTreeMap::new();
    for (index, item) in full.context_pack.items.iter().enumerate() {
        // Give the independent solver the same stable ordering on exact ties.
        let priority = match item.kind.as_str() {
            "now" => 2,
            "why" => 3,
            "knowledge" => 4,
            "evidence_handle" => 6,
            _ if required.contains(&item.item_id) => 0,
            _ => return Err("unexpected optional item in oracle fixture".into()),
        };
        let action = format!("{priority}:{index:04}");
        let mut features = vec![format!("item:{index}"), format!("kind:{}", item.kind)];
        features.extend(item.basis.iter().map(|id| format!("basis:{id}")));
        sets.push(CoverSet::new(&action, &features)?);
        weights.extend(features.into_iter().map(|key| (key, 1)));
        costs.insert(action.clone(), item.reference_token_bytes());
        if required.contains(&item.item_id) {
            mandatory.push(action.clone());
        }
        item_ids.insert(action, item.item_id.clone());
    }
    let support = SetCoverProblem::new(
        &weights.keys().cloned().collect::<Vec<_>>(),
        &sets,
        &mandatory,
        &[],
        sets.len(),
    )?;
    for target in full.required_context_tokens()?..=full.context_pack.token_count {
        let oracle = SubmodularProblem::new(support.clone(), &weights, &costs, 4 * target)?
            .solve(CoverBudget::default())?;
        let expected: BTreeSet<_> = oracle.selected().iter().map(|id| &item_ids[id]).collect();
        let publication = project_reference_situation(reference.clone(), &spec(target))?;
        let actual: BTreeSet<_> = publication
            .context_pack
            .items
            .iter()
            .map(|i| &i.item_id)
            .collect();
        assert_eq!(actual, expected, "budget {target}");
        assert!(publication.context_pack.token_count <= target);
    }
    Ok(())
}

#[test]
fn fss_217_large_frontiers_preserve_every_boundary_and_receipt_excess_items()
-> Result<(), Box<dyn Error>> {
    let mut reference = situation(false)?;
    let frame = &mut reference.capsule.frame;
    frame.world_envelope.coverage_boundary_handles = (0..=fss_core::ContextItem::MAX_BASIS)
        .map(|i| format!("fss://coverage/{i}"))
        .collect();
    frame.evidence_handles = (0..=fss_core::SemanticContextPack::MAX_ITEMS)
        .map(|i| format!("fss://proof/{i}"))
        .collect();
    let mut generous = spec(200_000);
    generous.available_resources.tokens = 201_000;
    let publication = project_reference_situation(reference, &generous)?;
    let items = &publication.context_pack.items;
    assert_eq!(items.len(), fss_core::SemanticContextPack::MAX_ITEMS);
    assert_eq!(
        publication.compression_receipt.stop_reason,
        fss_core::CompressionStopReason::HardBudget
    );
    let boundaries: BTreeSet<_> = items
        .iter()
        .filter(|i| i.kind == "frame" || i.kind == "coverage_boundary")
        .flat_map(|i| i.basis.iter())
        .filter(|id| id.starts_with("fss://coverage/"))
        .cloned()
        .collect();
    let frame = &publication.situation.capsule.frame;
    assert_eq!(boundaries, frame.world_envelope.coverage_boundary_handles);
    let selected = items.iter().filter(|i| i.kind == "evidence_handle").count();
    let row = publication
        .compression_receipt
        .completeness
        .iter()
        .find(|row| row.domain == "evidence_handle")
        .ok_or("missing handle row")?;
    assert_eq!(
        selected as u64 + row.omitted_count,
        frame.evidence_handles.len() as u64
    );
    assert!(row.omitted_count > 0);
    assert!(publication.context_pack.continuation.is_some());
    Ok(())
}

#[test]
fn fss_217_reserved_bytes_protect_obligations_and_account_for_continuation()
-> Result<(), Box<dyn Error>> {
    let reference = situation(false)?;
    let full = project_reference_situation(reference.clone(), &spec(10_000))?;
    let floor =
        project_reference_situation(reference.clone(), &spec(full.required_context_tokens()?))?;
    let mut limited = spec(10_000);
    limited.available_resources.bytes =
        limited.reserved_resources.bytes + floor.context_pack.encoded_bytes();
    let tight = project_reference_situation(reference.clone(), &limited)?;
    assert_eq!(tight.context_pack.items, floor.context_pack.items);
    assert_eq!(
        tight.compression_receipt.stop_reason,
        fss_core::CompressionStopReason::HardBudget
    );
    assert_eq!(
        tight.context_pack.encoded_bytes(),
        floor.context_pack.encoded_bytes()
    );
    assert!(tight.context_pack.continuation.is_some());
    limited.available_resources.bytes -= 1;
    assert!(matches!(
        project_reference_situation(reference, &limited),
        Err(ReferenceError::Contract(ContractError::BudgetExhausted))
    ));
    Ok(())
}

#[test]
fn fss_217_rejects_rehashed_changes_to_critical_content_or_frontier() -> Result<(), Box<dyn Error>>
{
    let original = project_reference_situation(situation(false)?, &spec(10_000))?;
    for change_content in [true, false] {
        let mut changed = original.clone();
        if change_content {
            let pack = &mut changed.context_pack;
            let warning = pack
                .items
                .iter_mut()
                .find(|i| i.kind == "at_risk")
                .ok_or("no risk")?;
            warning.content = "x".repeat(warning.content.len());
            pack.pack_digest = pack.computed_digest();
            changed.compression_receipt.output_digest = pack.pack_digest;
        } else {
            changed.compression_receipt.selection_frontier_digest =
                Some(ContentDigest::sha256(b"foreign"));
        }
        changed
            .situation
            .proof_roots
            .remove(&original.context_pack.pack_digest);
        changed
            .situation
            .proof_roots
            .remove(&original.compression_receipt.receipt_digest());
        changed
            .situation
            .proof_roots
            .insert(changed.context_pack.pack_digest);
        changed
            .situation
            .proof_roots
            .insert(changed.compression_receipt.receipt_digest());
        changed.publication_digest = changed.computed_digest()?;
        changed
            .compression_receipt
            .validate_for(&changed.context_pack)?;
        assert!(
            changed.verify().is_err(),
            "accepted a substitution under valid outer digests"
        );
    }
    Ok(())
}

#[test]
fn hard_budget_cannot_omit_critical_semantics() -> Result<(), Box<dyn Error>> {
    assert!(matches!(
        project_reference_situation(situation(false)?, &spec(1)),
        Err(ReferenceError::Contract(ContractError::BudgetExhausted))
    ));
    Ok(())
}

#[test]
fn optional_omission_is_receipted_and_hydratable() -> Result<(), Box<dyn Error>> {
    let publication = project_reference_situation(situation(true)?, &spec(2_000))?;

    assert!(
        publication
            .compression_receipt
            .omitted_classes
            .contains("why")
    );
    assert!(
        publication
            .compression_receipt
            .critical_preservation
            .is_lossless()
    );
    assert!(!publication.compression_receipt.expansion_handles.is_empty());
    assert!(publication.context_pack.continuation.is_some());
    assert!(
        publication
            .context_pack
            .items
            .iter()
            .any(|item| item.kind == "contradiction")
    );
    assert!(
        publication
            .context_pack
            .items
            .iter()
            .any(|item| item.kind == "protected_world")
    );
    publication.verify()?;
    Ok(())
}

fn source_omissions(class: &str, handles: &[&str]) -> Result<SourceOmissions, Box<dyn Error>> {
    Ok(SourceOmissions {
        omissions: vec![SourceOmission {
            class: class.to_owned(),
            omitted_count: handles.len() as u64,
            transform: fss_core::CompressionTransform {
                kind: fss_core::CompressionTransformKind::Aggregate,
                scope: "per-subject worlds".to_owned(),
                loss_class: fss_core::CompressionLossClass::DecisionPreserving,
                details: Some("aggregated at the source".to_owned()),
            },
        }],
        handles: handles
            .iter()
            .map(
                |handle| -> Result<fss_core::ExpansionHandle, Box<dyn Error>> {
                    Ok(fss_core::ExpansionHandle {
                        handle: (*handle).to_owned(),
                        purpose: format!("Hydrate {handle}."),
                        estimated_cost: BudgetVector::builder().bytes(64).build()?,
                    })
                },
            )
            .collect::<Result<_, _>>()?,
    })
}

#[test]
fn empty_source_omissions_project_exactly_the_reference_publication() -> Result<(), Box<dyn Error>>
{
    assert_eq!(
        project_reference_situation_with_source_omissions(
            situation(false)?,
            &spec(10_000),
            &SourceOmissions::default()
        )?,
        project_reference_situation(situation(false)?, &spec(10_000))?
    );
    Ok(())
}

#[test]
fn source_omissions_are_receipted_with_every_member_handle() -> Result<(), Box<dyn Error>> {
    let source = source_omissions("world_detail", &["fss://subject/a", "fss://subject/b"])?;
    let publication = project_reference_situation_with_source_omissions(
        situation(false)?,
        &spec(10_000),
        &source,
    )?;
    let receipt = &publication.compression_receipt;
    assert!(receipt.omitted_classes.contains("world_detail"));
    assert!(
        receipt
            .completeness
            .iter()
            .any(|row| row.domain == "world_detail"
                && row.state == Completeness::Bounded
                && row.omitted_count == 2)
    );
    for handle in &source.handles {
        assert!(receipt.expansion_handles.contains(handle));
    }
    assert_eq!(
        receipt.transforms.last(),
        Some(&source.omissions[0].transform)
    );
    assert_eq!(
        receipt.stop_reason,
        fss_core::CompressionStopReason::TargetBudget
    );
    assert!(receipt.critical_preservation.is_lossless());
    assert!(publication.context_pack.continuation.is_some());
    publication.verify()?;
    // The source omissions are bound into the projection identity.
    assert_ne!(
        publication.compression_receipt.receipt_id,
        project_reference_situation(situation(false)?, &spec(10_000))?
            .compression_receipt
            .receipt_id
    );
    Ok(())
}

#[test]
fn source_omissions_without_handles_or_hiding_in_an_item_kind_are_refused()
-> Result<(), Box<dyn Error>> {
    let mut unhydratable = source_omissions("world_detail", &["fss://subject/a"])?;
    unhydratable.handles.clear();
    assert!(matches!(
        project_reference_situation_with_source_omissions(
            situation(false)?,
            &spec(10_000),
            &unhydratable
        ),
        Err(ReferenceError::Contract(ContractError::EvidenceRequired))
    ));
    // A source class named like a selected context-item kind would merge into (and hide inside)
    // that kind's completeness row.
    let colliding = source_omissions("protected_world", &["fss://subject/a"])?;
    assert!(matches!(
        project_reference_situation_with_source_omissions(
            situation(false)?,
            &spec(10_000),
            &colliding
        ),
        Err(ReferenceError::Contract(ContractError::IdempotencyConflict))
    ));
    Ok(())
}

#[test]
fn handoff_root_covers_the_complete_publication() -> Result<(), Box<dyn Error>> {
    // A handoff needs a situation a compile path sealed; the fixture stands in for one.
    let mut sealed = situation(false)?;
    sealed.seal_effect_bindings()?;
    let publication = project_reference_situation(sealed, &spec(10_000))?;
    let handoff = seal_reference_publication_handoff(
        &publication,
        HandoffId::parse("handoff:sections")?,
        TimestampNs(2_000),
        TimestampNs(3_000),
    )?;

    assert_eq!(
        handoff.situation_capsule_root,
        publication.publication_digest
    );
    assert!(
        handoff
            .child_roots
            .contains(&publication.context_pack.pack_digest)
    );
    assert!(
        handoff
            .child_roots
            .contains(&publication.compression_receipt.receipt_digest())
    );
    handoff.verify()?;
    Ok(())
}

#[test]
fn redacted_cells_never_disclose_their_statement() -> Result<(), Box<dyn Error>> {
    let secret = "SECRET-alice-is-home";
    let mut reference = situation(false)?;
    reference
        .capsule
        .frame
        .knowledge_cells
        .push(KnowledgeCell::new(KnowledgeCellParams {
            claim_id: "claim:resident".to_owned(),
            statement: secret.to_owned(),
            knowledge_state: KnowledgeState::Redacted,
            provenance: ProvenanceClass::Observed,
            hypothesis: None,
            evidence: vec![ContentDigest::sha256(b"redacted-evidence")],
            contradictions: Vec::new(),
            valid_until: None,
            state_basis: Some(KnowledgeStateBasis::Redaction(RedactionMarker {
                reason: RedactionReason::PrivacyProjection,
                privacy_generation: PrivacyGeneration::parse("privacy:projection:v7")?,
            })),
        })?);

    let projected = project_reference_situation(reference, &spec(10_000))?;
    let epistemic = projected
        .context_pack
        .items
        .iter()
        .find(|item| item.item_id == "context:epistemic:claim:resident")
        .ok_or("redacted cell missing from the context pack")?;
    assert_eq!(epistemic.content, REDACTED_STATEMENT_MARKER);
    assert_eq!(epistemic.epistemic_state, KnowledgeState::Redacted);
    assert!(
        projected
            .context_pack
            .items
            .iter()
            .all(|item| !item.content.contains(secret))
    );
    assert!(!format!("{projected:?}").contains(secret));
    Ok(())
}

/// Builds a validated cell carrying the typed basis its state requires (`None` otherwise).
fn cell(
    claim_id: &str,
    statement: &str,
    knowledge_state: KnowledgeState,
) -> Result<KnowledgeCell, Box<dyn Error>> {
    let state_basis = match knowledge_state {
        KnowledgeState::Redacted => Some(KnowledgeStateBasis::Redaction(RedactionMarker {
            reason: RedactionReason::PrivacyProjection,
            privacy_generation: PrivacyGeneration::parse("privacy:projection:v7")?,
        })),
        KnowledgeState::Stale => Some(KnowledgeStateBasis::Stale(StaleBasis::OlderGeneration {
            valid_at: Generation(1),
            current: Generation(2),
        })),
        KnowledgeState::Indeterminate => Some(KnowledgeStateBasis::Reconciliation(
            ReconciliationBasis::occurred_or_not(ContentDigest::sha256(claim_id.as_bytes())),
        )),
        KnowledgeState::Known
        | KnowledgeState::Estimated
        | KnowledgeState::Unknown
        | KnowledgeState::Conflicted
        | KnowledgeState::NotObservable
        | KnowledgeState::NotApplicable => None,
    };
    Ok(KnowledgeCell::new(KnowledgeCellParams {
        claim_id: claim_id.to_owned(),
        statement: statement.to_owned(),
        knowledge_state,
        provenance: ProvenanceClass::Derived,
        hypothesis: None,
        evidence: vec![ContentDigest::sha256(claim_id.as_bytes())],
        contradictions: Vec::new(),
        valid_until: None,
        state_basis,
    })?)
}

/// Every knowledge state, spelled out so a new variant forces this test to be revisited.
const ALL_KNOWLEDGE_STATES: [KnowledgeState; 9] = [
    KnowledgeState::Known,
    KnowledgeState::Estimated,
    KnowledgeState::Unknown,
    KnowledgeState::Conflicted,
    KnowledgeState::Stale,
    KnowledgeState::NotObservable,
    KnowledgeState::Redacted,
    KnowledgeState::Indeterminate,
    KnowledgeState::NotApplicable,
];

#[test]
fn every_knowledge_state_cell_lands_in_an_explicit_context_item() -> Result<(), Box<dyn Error>> {
    let cells: Vec<KnowledgeCell> = ALL_KNOWLEDGE_STATES
        .iter()
        .map(|state| {
            cell(
                &format!("claim:state:{}", state.as_str()),
                &format!("A proposition whose knowledge state is {}.", state.as_str()),
                *state,
            )
        })
        .collect::<Result<_, _>>()?;
    let publication =
        project_reference_situation(situation_with_cells(false, cells.clone())?, &spec(10_000))?;
    publication.verify()?;
    assert_eq!(
        publication.compression_receipt.stop_reason,
        fss_core::CompressionStopReason::Complete
    );
    for cell in &cells {
        let carried = publication.context_pack.items.iter().any(|item| {
            item.basis.contains(cell.claim_id()) && item.epistemic_state == cell.knowledge_state()
        });
        assert!(
            carried,
            "{} cell {} vanished from the context pack without an omission or redundancy record",
            cell.knowledge_state().as_str(),
            cell.claim_id()
        );
    }
    let not_applicable = publication
        .context_pack
        .items
        .iter()
        .find(|item| item.item_id == "context:not_applicable:claim:state:not_applicable")
        .ok_or(ReferenceError::InvalidSpec("missing_not_applicable_item"))?;
    assert_eq!(not_applicable.kind, "not_applicable");
    assert_eq!(
        not_applicable.epistemic_state,
        KnowledgeState::NotApplicable
    );
    Ok(())
}

#[test]
fn over_budget_not_applicable_cell_is_a_receipted_hydratable_omission() -> Result<(), Box<dyn Error>>
{
    let long_statement = "not applicable lifecycle detail ".repeat(400);
    let publication = project_reference_situation(
        situation_with_cells(
            false,
            vec![cell(
                "claim:not-applicable",
                &long_statement,
                KnowledgeState::NotApplicable,
            )?],
        )?,
        &spec(2_000),
    )?;
    publication.verify()?;
    assert!(
        publication
            .compression_receipt
            .omitted_classes
            .contains("not_applicable"),
        "an omitted not_applicable cell must be named in the receipt's omitted classes"
    );
    let completeness = publication
        .compression_receipt
        .completeness
        .iter()
        .find(|entry| entry.domain == "not_applicable")
        .ok_or(ReferenceError::InvalidSpec(
            "missing_not_applicable_completeness",
        ))?;
    assert_eq!(completeness.state, Completeness::Bounded);
    assert_eq!(completeness.omitted_count, 1);
    assert!(
        publication
            .compression_receipt
            .expansion_handles
            .iter()
            .any(|handle| handle.purpose.contains("not_applicable"))
    );
    assert_eq!(
        publication.compression_receipt.stop_reason,
        fss_core::CompressionStopReason::TargetBudget
    );
    assert!(publication.context_pack.continuation.is_some());
    assert!(
        publication
            .compression_receipt
            .critical_preservation
            .is_lossless()
    );
    Ok(())
}

#[test]
fn duplicate_not_applicable_cells_are_deduplicated_with_redundancy_record()
-> Result<(), Box<dyn Error>> {
    let statement = "Door-lock telemetry does not apply to this camera-only zone.";
    let first = cell(
        "claim:not-applicable:a",
        statement,
        KnowledgeState::NotApplicable,
    )?;
    let mut params = first.to_params();
    params.claim_id = "claim:not-applicable:b".to_owned();
    let second = KnowledgeCell::new(params)?;
    let publication = project_reference_situation(
        situation_with_cells(false, vec![first, second])?,
        &spec(10_000),
    )?;
    publication.verify()?;
    assert!(
        publication
            .context_pack
            .items
            .iter()
            .any(|item| item.item_id == "context:not_applicable:claim:not-applicable:a")
    );
    assert!(
        publication.redundancy_records().iter().any(|record| {
            record.kind == "not_applicable"
                && record.dropped_item_id == "context:not_applicable:claim:not-applicable:b"
                && record.retained_item_id == "context:not_applicable:claim:not-applicable:a"
        }),
        "the dropped duplicate not_applicable cell must be receipted, not silently removed"
    );
    Ok(())
}

#[test]
fn indeterminate_cell_without_reconciliation_basis_is_refused() -> Result<(), Box<dyn Error>> {
    let params = KnowledgeCellParams {
        claim_id: "claim:basisless:indeterminate".to_string(),
        statement: "An indeterminate proposition carried without its typed basis.".to_string(),
        knowledge_state: KnowledgeState::Indeterminate,
        provenance: ProvenanceClass::Derived,
        hypothesis: None,
        evidence: vec![ContentDigest::sha256(b"basisless-evidence")],
        contradictions: Vec::new(),
        valid_until: None,
        state_basis: None,
    };
    assert_eq!(
        KnowledgeCell::new(params),
        Err(ContractError::ReconciliationBasisRequired)
    );
    Ok(())
}

#[test]
fn redacted_cell_without_marker_is_refused() -> Result<(), Box<dyn Error>> {
    let params = KnowledgeCellParams {
        claim_id: "claim:basisless:redacted".to_string(),
        statement: "A redacted proposition carried without its typed basis.".to_string(),
        knowledge_state: KnowledgeState::Redacted,
        provenance: ProvenanceClass::Derived,
        hypothesis: None,
        evidence: vec![ContentDigest::sha256(b"basisless-evidence")],
        contradictions: Vec::new(),
        valid_until: None,
        state_basis: None,
    };
    assert_eq!(
        KnowledgeCell::new(params),
        Err(ContractError::RedactionMarkerRequired)
    );
    Ok(())
}

#[test]
fn stale_cell_without_basis_is_refused() -> Result<(), Box<dyn Error>> {
    let params = KnowledgeCellParams {
        claim_id: "claim:basisless:stale".to_string(),
        statement: "A stale proposition carried without its typed basis.".to_string(),
        knowledge_state: KnowledgeState::Stale,
        provenance: ProvenanceClass::Derived,
        hypothesis: None,
        evidence: vec![ContentDigest::sha256(b"basisless-evidence")],
        contradictions: Vec::new(),
        valid_until: None,
        state_basis: None,
    };
    assert_eq!(
        KnowledgeCell::new(params),
        Err(ContractError::StaleBasisRequired)
    );
    Ok(())
}

/// A valid redacted cell whose withheld statement is `secret`; evidence is shared across calls.
pub(crate) fn withheld_cell(
    claim_id: &str,
    secret: &str,
    contradictions: Vec<ContentDigest>,
) -> Result<KnowledgeCell, Box<dyn Error>> {
    Ok(KnowledgeCell::new(KnowledgeCellParams {
        claim_id: claim_id.to_owned(),
        statement: secret.to_owned(),
        knowledge_state: KnowledgeState::Redacted,
        provenance: ProvenanceClass::Observed,
        hypothesis: None,
        evidence: vec![ContentDigest::sha256(b"shared-redacted-evidence")],
        contradictions,
        valid_until: None,
        state_basis: Some(KnowledgeStateBasis::Redaction(RedactionMarker {
            reason: RedactionReason::PrivacyProjection,
            privacy_generation: PrivacyGeneration::parse("privacy:projection:v7")?,
        })),
    })?)
}

/// Projects two redacted cells (`claim:r1`, `claim:r2`) that differ only in withheld content.
fn project_withheld_pair(
    first_secret: &str,
    second_secret: &str,
    contradictions: &[ContentDigest],
) -> Result<ReferenceSituationPublication, Box<dyn Error>> {
    let cells = vec![
        withheld_cell("claim:r1", first_secret, contradictions.to_vec())?,
        withheld_cell("claim:r2", second_secret, contradictions.to_vec())?,
    ];
    let publication =
        project_reference_situation(situation_with_cells(false, cells)?, &spec(10_000))?;
    publication.verify()?;
    Ok(publication)
}

fn item_ids(publication: &ReferenceSituationPublication) -> Vec<String> {
    publication
        .context_pack
        .items
        .iter()
        .map(|item| item.item_id.clone())
        .collect()
}

#[test]
fn deduplication_never_reveals_whether_withheld_statements_are_equal() -> Result<(), Box<dyn Error>>
{
    for contradictions in [
        Vec::new(),
        vec![ContentDigest::sha256(b"redacted-contradiction")],
    ] {
        let different = project_withheld_pair(
            "SECRET-alice-is-home",
            "SECRET-bob-is-away",
            &contradictions,
        )?;
        let same = project_withheld_pair(
            "SECRET-alice-is-home",
            "SECRET-alice-is-home",
            &contradictions,
        )?;

        assert_eq!(item_ids(&different), item_ids(&same));
        assert_eq!(
            different.context_pack.items.len(),
            same.context_pack.items.len()
        );
        assert_eq!(different.context_pack.items, same.context_pack.items);
        assert_eq!(different.redundancy_records(), same.redundancy_records());

        // Withheld statements are never asserted identical, so each claim keeps its own item.
        let ids = item_ids(&same);
        for claim in ["claim:r1", "claim:r2"] {
            assert!(ids.contains(&format!("context:epistemic:{claim}")));
            if !contradictions.is_empty() {
                assert!(ids.contains(&format!("context:contradiction:{claim}")));
            }
        }
    }
    Ok(())
}

#[test]
fn redacted_contradiction_item_never_discloses_its_statement() -> Result<(), Box<dyn Error>> {
    let secret = "SECRET-contradicted-resident";
    let publication = project_reference_situation(
        situation_with_cells(
            false,
            vec![withheld_cell(
                "claim:redacted-conflict",
                secret,
                vec![ContentDigest::sha256(b"redacted-contradiction")],
            )?],
        )?,
        &spec(10_000),
    )?;
    publication.verify()?;

    let contradiction = publication
        .context_pack
        .items
        .iter()
        .find(|item| item.item_id == "context:contradiction:claim:redacted-conflict")
        .ok_or("redacted contradiction missing from the context pack")?;
    assert_eq!(contradiction.content, REDACTED_STATEMENT_MARKER);
    assert!(
        publication
            .context_pack
            .items
            .iter()
            .all(|item| !item.content.contains(secret))
    );
    assert!(!format!("{publication:?}").contains(secret));
    Ok(())
}

#[test]
fn redaction_basis_on_known_cell_is_refused() -> Result<(), Box<dyn Error>> {
    let cell = withheld_cell(
        "claim:misattached:known",
        "SECRET-misattached-redaction",
        Vec::new(),
    )?;
    let mut params = cell.to_params();
    params.knowledge_state = KnowledgeState::Known;
    assert_eq!(
        KnowledgeCell::new(params),
        Err(ContractError::KnowledgeStateBasisMismatch)
    );
    Ok(())
}

#[test]
fn redaction_basis_on_stale_cell_is_refused() -> Result<(), Box<dyn Error>> {
    let cell = withheld_cell(
        "claim:misattached:stale",
        "SECRET-misattached-redaction",
        Vec::new(),
    )?;
    let mut params = cell.to_params();
    params.knowledge_state = KnowledgeState::Stale;
    assert_eq!(
        KnowledgeCell::new(params),
        Err(ContractError::StaleBasisRequired)
    );
    Ok(())
}
