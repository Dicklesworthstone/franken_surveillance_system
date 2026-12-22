#![forbid(unsafe_code)]
//! Contract tests for the durable investigation record (fss-x4a.30.83.51).

use fss_core::contract_basis::reference_contract_basis;
use fss_core::{
    CaseDiscriminator, CaseHypothesis, ContentDigest, ContractError, InvestigationLifecycle,
    InvestigationState, InvestigationStateParams, KnowledgeState, KnownStatement, LedgerAnchor,
    MissionId,
};

fn hypothesis(id: &str) -> CaseHypothesis {
    CaseHypothesis {
        hypothesis_id: id.to_owned(),
        description: format!("hypothesis {id}"),
        epistemic_state: KnowledgeState::Estimated,
        predictions: vec![format!("{id} predicts footprints")],
        evidence: vec![ContentDigest::sha256(id.as_bytes())],
        contradictions: vec![],
    }
}

fn params(
    hypotheses: Vec<CaseHypothesis>,
    discriminators: Vec<CaseDiscriminator>,
    stop_rules: Vec<String>,
) -> InvestigationStateParams {
    InvestigationStateParams {
        investigation_id: "investigation:gate".to_owned(),
        contract_basis: reference_contract_basis(),
        mission_id: MissionId::parse("mission:guard").unwrap_or_else(|_| unreachable!()),
        revision: 1,
        state: InvestigationLifecycle::Active,
        question: "Who entered the gate at night?".to_owned(),
        decision_informed: "whether to dispatch a patrol".to_owned(),
        basis_anchor: LedgerAnchor::genesis("site:fss:investigation"),
        hypotheses,
        knowns: vec![KnownStatement {
            statement_id: "statement:gate-latched".to_owned(),
            text: "The gate latch shows fresh scuffing.".to_owned(),
            epistemic_state: KnowledgeState::Estimated,
            basis: vec!["evidence:frame-0042".to_owned()],
        }],
        unknowns: vec![KnownStatement {
            statement_id: "statement:shed-interior".to_owned(),
            text: "The shed interior has not been observed.".to_owned(),
            epistemic_state: KnowledgeState::NotObservable,
            basis: vec!["coverage:shed-gap".to_owned()],
        }],
        discriminators,
        probes: vec!["probe:replay-night-window".to_owned()],
        stop_rules,
        decision_deadline_ns: 9_000,
    }
}

#[test]
fn test_investigation_requires_competition_and_carries_epistemics()
-> Result<(), Box<dyn std::error::Error>> {
    // A single-hypothesis case preserves no alternative: refused.
    let single = vec![hypothesis("hypothesis:intruder")];
    assert_eq!(
        InvestigationState::new(params(single, vec![], vec!["stop after 24h".to_owned()])),
        Err(ContractError::EvidenceRequired)
    );
    // Two competing hypotheses with a separating discriminator: accepted.
    let competing = vec![
        hypothesis("hypothesis:intruder"),
        hypothesis("hypothesis:wildlife"),
    ];
    let discriminator = CaseDiscriminator {
        discriminator_id: "discriminator:gait".to_owned(),
        description: "Bipedal gait separates human from animal.".to_owned(),
        separates: vec![
            "hypothesis:intruder".to_owned(),
            "hypothesis:wildlife".to_owned(),
        ],
        expected_outcomes: vec![
            "bipedal:intruder supported".to_owned(),
            "quadruped:wildlife supported".to_owned(),
        ],
    };
    let record = InvestigationState::new(params(
        competing.clone(),
        vec![discriminator],
        vec![
            "stop after 24h".to_owned(),
            "stop if coverage uncertified".to_owned(),
        ],
    ))?;
    assert_eq!(record.hypotheses.len(), 2);
    assert_eq!(record.state, InvestigationLifecycle::Active);
    // Knowns and unknowns carry their epistemic states explicitly.
    assert_eq!(record.knowns[0].epistemic_state, KnowledgeState::Estimated);
    assert_eq!(
        record.unknowns[0].epistemic_state,
        KnowledgeState::NotObservable
    );
    // Determinism.
    let rebuilt = InvestigationState::new(params(
        competing,
        vec![CaseDiscriminator {
            discriminator_id: "discriminator:gait".to_owned(),
            description: "Bipedal gait separates human from animal.".to_owned(),
            separates: vec![
                "hypothesis:intruder".to_owned(),
                "hypothesis:wildlife".to_owned(),
            ],
            expected_outcomes: vec![
                "bipedal:intruder supported".to_owned(),
                "quadruped:wildlife supported".to_owned(),
            ],
        }],
        vec![
            "stop after 24h".to_owned(),
            "stop if coverage uncertified".to_owned(),
        ],
    ))?;
    assert_eq!(
        rebuilt.investigation_digest(),
        record.investigation_digest()
    );
    Ok(())
}

#[test]
fn test_investigation_discriminators_must_separate_existing_hypotheses()
-> Result<(), Box<dyn std::error::Error>> {
    let competing = vec![
        hypothesis("hypothesis:intruder"),
        hypothesis("hypothesis:wildlife"),
    ];
    // A discriminator naming a hypothesis that does not exist is refused.
    let dangling = vec![CaseDiscriminator {
        discriminator_id: "discriminator:bad".to_owned(),
        description: "Names a ghost hypothesis.".to_owned(),
        separates: vec![
            "hypothesis:intruder".to_owned(),
            "hypothesis:ghost".to_owned(),
        ],
        expected_outcomes: vec!["a".to_owned(), "b".to_owned()],
    }];
    assert_eq!(
        InvestigationState::new(params(competing.clone(), dangling, vec!["stop".to_owned()])),
        Err(ContractError::NotFound)
    );
    // Missing stop rules are refused: no bounded end.
    assert_eq!(
        InvestigationState::new(params(competing, vec![], vec![])),
        Err(ContractError::EvidenceRequired)
    );
    Ok(())
}

fn gate_case() -> InvestigationStateParams {
    let mut person = hypothesis("hypothesis:person");
    person.predictions = vec!["continuous bipedal track".to_owned()];
    let mut animal = hypothesis("hypothesis:animal");
    animal.predictions = vec!["continuous quadruped track".to_owned()];
    let gait = CaseDiscriminator {
        discriminator_id: "discriminator:gait".to_owned(),
        description: "Replay the same unbroken track across the threshold.".to_owned(),
        separates: vec![person.hypothesis_id.clone(), animal.hypothesis_id.clone()],
        expected_outcomes: vec![person.predictions[0].clone(), animal.predictions[0].clone()],
    };
    params(
        vec![person, animal],
        vec![gait],
        vec!["stop on missing coverage".to_owned()],
    )
}

#[test]
fn case_discriminator_requires_distinct_competitors_and_paired_outcomes() {
    let mut case = gate_case();
    case.discriminators[0].separates[1] = case.hypotheses[0].hypothesis_id.clone();
    assert_eq!(
        InvestigationState::new(case),
        Err(ContractError::InvalidIdentifier)
    );
    let mut case = gate_case();
    case.discriminators[0]
        .expected_outcomes
        .push("unpaired".to_owned());
    assert_eq!(
        InvestigationState::new(case),
        Err(ContractError::EvidenceRequired)
    );
    let mut case = gate_case();
    case.discriminators.push(case.discriminators[0].clone());
    assert_eq!(
        InvestigationState::new(case),
        Err(ContractError::InvalidIdentifier)
    );
}

#[test]
fn case_rejects_out_of_bounds_predictions_evidence_and_deadlines() {
    let mut case = gate_case();
    case.hypotheses[0].predictions = vec!["x".repeat(1024); 128];
    case.hypotheses[0].evidence = (0_u32..256)
        .map(|i| ContentDigest::sha256(&i.to_be_bytes()))
        .collect();
    case.hypotheses[1].contradictions = case.hypotheses[0].evidence[..128].to_vec();
    case.decision_deadline_ns = 0;
    assert!(InvestigationState::new(case.clone()).is_ok());
    for excess in 0..3 {
        let mut invalid = case.clone();
        match excess {
            0 => invalid.hypotheses[0].predictions.push("extra".to_owned()),
            1 => invalid.hypotheses[0]
                .evidence
                .push(ContentDigest::sha256(b"extra")),
            _ => invalid.hypotheses[1]
                .contradictions
                .push(ContentDigest::sha256(b"extra")),
        }
        assert_eq!(
            InvestigationState::new(invalid),
            Err(ContractError::CountBoundExceeded)
        );
    }
    for prediction in [String::new(), "x".repeat(1025)] {
        let mut invalid = gate_case();
        invalid.hypotheses[0].predictions[0] = prediction;
        assert_eq!(
            InvestigationState::new(invalid),
            Err(ContractError::InvalidIdentifier)
        );
    }
    case.decision_deadline_ns = -1;
    assert_eq!(
        InvestigationState::new(case),
        Err(ContractError::InvalidIdentifier)
    );
}

#[test]
fn case_falsifying_observation_preserves_the_alternative_and_residual_gap()
-> Result<(), Box<dyn std::error::Error>> {
    let initial = gate_case();
    let before = InvestigationState::new(initial.clone())?;
    let mut revised = initial;
    revised.revision += 1;
    let observed = &revised.discriminators[0].expected_outcomes[1];
    assert!(revised.hypotheses[1].predictions.contains(observed));
    assert!(!revised.hypotheses[0].predictions.contains(observed));
    let track = ContentDigest::sha256(b"retained quadruped track");
    revised.hypotheses[0].contradictions.push(track);
    revised.hypotheses[0].epistemic_state = KnowledgeState::Conflicted;
    revised.hypotheses[1].evidence.push(track);
    let after = InvestigationState::new(revised.clone())?;
    assert_eq!(after.hypotheses[0].contradictions, [track]);
    assert_eq!(
        after.hypotheses[0].epistemic_state,
        KnowledgeState::Conflicted
    );
    assert_eq!(
        after.hypotheses[1].epistemic_state,
        KnowledgeState::Estimated
    );
    assert_eq!(after.unknowns, before.unknowns);
    assert_eq!(
        after.unknowns[0].epistemic_state,
        KnowledgeState::NotObservable
    );
    assert_eq!(after.stop_rules, before.stop_rules);
    assert_eq!(after, InvestigationState::new(revised.clone())?);
    revised.hypotheses[0].contradictions.clear();
    assert_ne!(
        after.investigation_digest(),
        InvestigationState::new(revised)?.investigation_digest()
    );
    Ok(())
}
