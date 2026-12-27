#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unreachable))]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]
//! `FSS-245` (`fss-x4a.24.45`) contract suite:
//! Material-alternative and adversarial-residual world frontier generation with protected
//! high-loss retention, omission-counterfactual action-safety promotion, `FSS-161` causal
//! shared-failure-domain accounting, `FSS-244` uncertified-absence retention, epistemic-gap and
//! model-abstention residual synthesis, order invariance, schema-valid JSON export, and
//! `FSSFGR01` v1 durable codec tamper refusal.

use std::collections::BTreeSet;
use std::error::Error;
use std::fs;
use std::path::PathBuf;

use fss_core::{
    ActionAffordance, AffordanceClass, BudgetVector, Completeness, ContentDigest,
    CoverageContinuity, CoverageStopReason, CoverageWitness, KnowledgeCell, KnowledgeCellParams,
    KnowledgeState, LedgerAnchor, PossibleWorld, ProvenanceClass,
};
use fss_graph_algorithms::coverage::{CoverageObservation, SensorCoverageProjection};
use fss_graph_algorithms::d_separation::{CausalDag, DSeparationBudget};
use fss_graph_algorithms::failure_domains::{FailureDomain, FailureDomainKind};
use fss_graph_algorithms::projection::{AbsenceBoundary, GraphUniverse, ProjectionAuthorityScope};
use fss_reference::certified_absence::{
    AbsenceAuthorizationWitness, AbsenceContinuityWitness, AbsenceCoverageWitnessRef,
    AbsenceDomainSpec, AbsenceInvalidationWitness, AbsenceModelFloorWitness, AbsenceValidityWindow,
    CertifiedAbsenceInput, CertifiedAbsenceObject,
};
use fss_reference::world_envelope_builder::{
    MAX_PROTECTED_RESIDUALS, WorldCandidate, WorldEnvelopeBuilderError,
};
use fss_reference::world_frontier_generator::{
    CorroborationGroup, FrontierGenerationBudget, FrontierGenerationReceipt, ModelAbstentionSignal,
    WORLD_FRONTIER_WIRE_MAGIC, WorldFrontierError, WorldFrontierGenerator, WorldSynthesisKind,
};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

fn anchor(seq: u64) -> LedgerAnchor {
    LedgerAnchor {
        site_lineage: "site:fss-245-estate".to_owned(),
        ledger_epoch: 1,
        commit_sequence: seq,
        state_root: ContentDigest::sha256(format!("fss-245:root:{seq}").as_bytes()),
        adapter_registry_epoch: 1,
        schema_epoch: 1,
        policy_epoch: 3,
        privacy_epoch: 2,
    }
}

fn vec_s(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| (*s).to_owned()).collect()
}

fn build_test_causal_dag(
    a: &LedgerAnchor,
    redacted_domains: &[&str],
) -> Result<CausalDag, Box<dyn Error>> {
    let coverage = SensorCoverageProjection::build(
        "site:fss-245-estate",
        &[
            CoverageObservation {
                sensor_id: "cam-a".to_owned(),
                zone_scope: "rear".to_owned(),
                witnesses: 4,
            },
            CoverageObservation {
                sensor_id: "cam-b".to_owned(),
                zone_scope: "rear".to_owned(),
                witnesses: 4,
            },
            CoverageObservation {
                sensor_id: "cam-c".to_owned(),
                zone_scope: "rear".to_owned(),
                witnesses: 4,
            },
        ],
    )?;
    let domains = vec![
        FailureDomain::new(
            FailureDomainKind::Network,
            "poe-sw-1",
            &vec_s(&["cam-a", "cam-b"]),
        )?,
        FailureDomain::new(
            FailureDomainKind::Power,
            "breaker-1",
            &vec_s(&["cam-a", "cam-b"]),
        )?,
        FailureDomain::new(FailureDomainKind::Power, "ups-2", &vec_s(&["cam-c"]))?,
        FailureDomain::new(FailureDomainKind::Network, "uplink-2", &vec_s(&["cam-c"]))?,
    ];
    let mut auth = ProjectionAuthorityScope::active_for(GraphUniverse::GSensor, 1, 1);
    for r in redacted_domains {
        auth.redacted_node_ids.insert((*r).to_owned());
    }
    let absence = if redacted_domains.is_empty() {
        AbsenceBoundary::CertifiedComplete {
            coverage_witness_digest: ContentDigest::sha256(b"cov:fss-245:complete"),
        }
    } else {
        AbsenceBoundary::UncertifiedOrRedacted {
            redacted_node_count: redacted_domains.len() as u64,
            suppressed_edge_count: 0,
            reason: "privacy_redaction".to_owned(),
        }
    };
    let dag = CausalDag::from_failure_domains(
        &coverage,
        &domains,
        a.clone(),
        ContentDigest::sha256(b"fss-245:history-root"),
        &auth,
        absence,
        false,
    )?;
    Ok(dag)
}

fn uncertified_absence(
    a: &LedgerAnchor,
    id: &str,
) -> Result<CertifiedAbsenceObject, Box<dyn Error>> {
    let w = CoverageWitness {
        anchor: a.clone(),
        authorized_domain: BTreeSet::from(["zone:north".to_owned(), "cam:north-1".to_owned()]),
        observed_domain: BTreeSet::from(["zone:north".to_owned()]),
        excluded_domain: BTreeSet::from(["cam:north-1".to_owned()]),
        continuity: CoverageContinuity::Gapped,
        completeness: Completeness::Partial,
        negative_predicate: "no_vehicle_north_driveway".to_owned(),
        stop_reason: CoverageStopReason::SourceGap,
        authorized_generation: 2,
        observed_generation: 1,
    };
    let obj = CertifiedAbsenceObject::evaluate(
        CertifiedAbsenceInput {
            anchor: a.clone(),
            domain_spec: AbsenceDomainSpec {
                absence_id: id.to_owned(),
                predicate: "no_vehicle_north_driveway".to_owned(),
                domain: "zone:north".to_owned(),
                site_lineage: a.site_lineage.clone(),
                interval_start_ns: 1_000,
                interval_end_ns: 2_000,
                required_sensor_ids: BTreeSet::from(["cam:north-1".to_owned()]),
            },
            continuity: AbsenceContinuityWitness {
                continuity: CoverageContinuity::Gapped,
                gap_intervals_ns: vec![(1_100, 1_900)],
                max_allowable_gap_ns: 250,
                observed_frame_count: 10,
                clock_uncertainty_ns: 10,
                max_clock_uncertainty_ns: 50,
                stream_discontinuities: 1,
            },
            authorization: AbsenceAuthorizationWitness {
                principal_id: "agent:patrol-01".to_owned(),
                contract_basis_digest: ContentDigest::sha256(b"basis:fss-245"),
                capability_ids: BTreeSet::from(["CAP-AGENT-ORIENT-001".to_owned()]),
                authorized_domains: BTreeSet::from(["zone:north".to_owned()]),
                redacted_domains: BTreeSet::new(),
                policy_epoch: a.policy_epoch,
                privacy_epoch: a.privacy_epoch,
                revoked: false,
            },
            coverage: AbsenceCoverageWitnessRef { witnesses: vec![w] },
            model_floor: AbsenceModelFloorWitness {
                model_generation_id: "model:det-v1".to_owned(),
                calibration_generation_id: "cal:det-v1".to_owned(),
                recall_floor_bps: 9_200,
                required_recall_floor_bps: 9_000,
                min_target_pixels: 24,
                observed_effective_pixels: 48,
                model_available: true,
                abstained: false,
            },
            exclusions: Vec::new(),
            validity: AbsenceValidityWindow {
                issued_at_ns: 2_000,
                valid_until_ns: Some(10_000),
                expected_policy_epoch: a.policy_epoch,
                expected_privacy_epoch: a.privacy_epoch,
                expected_calibration_generation_id: "cal:det-v1".to_owned(),
                expected_model_generation_id: "model:det-v1".to_owned(),
            },
            invalidation: AbsenceInvalidationWitness {
                triggers: BTreeSet::from(["new_evidence_delta".to_owned()]),
                invalidated: false,
                invalidated_by_trigger: None,
                invalidated_at_ns: None,
                invalidating_evidence_digest: None,
            },
        },
        2_000,
    )?;
    Ok(obj)
}

fn world_cand(
    id: &str,
    claim: &str,
    severity: u8,
    protected: bool,
    is_residual: bool,
    plausibility_bps: u16,
) -> WorldCandidate {
    WorldCandidate {
        world: PossibleWorld {
            world_id: id.to_owned(),
            description: format!("Candidate world {id}"),
            claim_ids: BTreeSet::from([claim.to_owned()]),
            evidence: vec![ContentDigest::sha256(id.as_bytes())],
            consequence_severity: severity,
            protected,
        },
        is_adversarial_residual: is_residual,
        shared_failure_domains: BTreeSet::new(),
        plausibility_bps,
    }
}

#[test]
fn fss_245_causal_shared_failure_domain_accounting_and_residual_synthesis() -> TestResult {
    let a = anchor(41);
    let dag = build_test_causal_dag(&a, &[])?;

    let cell_known = KnowledgeCell::new(KnowledgeCellParams {
        claim_id: "claim:gate:status".to_owned(),
        statement: "Gate reed sensor closed.".to_owned(),
        knowledge_state: KnowledgeState::Known,
        provenance: ProvenanceClass::Derived,
        hypothesis: None,
        evidence: vec![ContentDigest::sha256(b"ev:reed")],
        contradictions: Vec::new(),
        valid_until: None,
        state_basis: None,
    })?
    .validated()?;
    let cell_conflict = KnowledgeCell::new(KnowledgeCellParams {
        claim_id: "claim:rear:subject".to_owned(),
        statement: "Rear yard subject disputed between delivery and intruder.".to_owned(),
        knowledge_state: KnowledgeState::Conflicted,
        provenance: ProvenanceClass::Derived,
        hypothesis: None,
        evidence: vec![ContentDigest::sha256(b"ev:rear:rgb")],
        contradictions: vec![ContentDigest::sha256(b"ev:rear:thermal")],
        valid_until: None,
        state_basis: None,
    })?
    .validated()?;
    let cell_not_obs = KnowledgeCell::new(KnowledgeCellParams {
        claim_id: "claim:blindspot:east".to_owned(),
        statement: "East corridor occluded by parked van.".to_owned(),
        knowledge_state: KnowledgeState::NotObservable,
        provenance: ProvenanceClass::Derived,
        hypothesis: None,
        evidence: vec![ContentDigest::sha256(b"ev:occlusion")],
        contradictions: Vec::new(),
        valid_until: None,
        state_basis: None,
    })?
    .validated()?;

    let frontier = WorldFrontierGenerator::new("obj:perimeter-defense", a.clone())?
        .with_causal_dag(&dag)
        .with_knowledge_cells([cell_known, cell_conflict, cell_not_obs])
        .with_certified_absences([uncertified_absence(&a, "abs:north-01")?])
        .with_corroboration_groups([
            CorroborationGroup {
                group_id: "corrob:ab-shared".to_owned(),
                claim_ids: BTreeSet::from(["claim:north:clear".to_owned()]),
                sensor_node_ids: vec_s(&["sensor/cam-a", "sensor/cam-b"]),
                conditioned_node_ids: Vec::new(),
                consequence_severity: 5,
                required_clamp_ids: BTreeSet::from(["clamp:dispatch-human-verify".to_owned()]),
            },
            CorroborationGroup {
                group_id: "corrob:ac-independent".to_owned(),
                claim_ids: BTreeSet::from(["claim:rear:corroborated".to_owned()]),
                sensor_node_ids: vec_s(&["sensor/cam-a", "sensor/cam-c"]),
                conditioned_node_ids: Vec::new(),
                consequence_severity: 4,
                required_clamp_ids: BTreeSet::new(),
            },
        ])
        .with_abstention_signals([ModelAbstentionSignal {
            signal_id: "det:glare-cam-a".to_owned(),
            model_generation_digest: ContentDigest::sha256(b"model:yolo-int8:v1"),
            affected_scopes: BTreeSet::from(["zone:rear".to_owned()]),
            reason: "Headlight glare dropped recall below 0.90 floor".to_owned(),
            consequence_severity: 4,
            required_clamp_ids: BTreeSet::from(["clamp:hold-benign-dismissal".to_owned()]),
        }])
        .with_candidates([world_cand(
            "world:alt:benign-delivery",
            "claim:rear:subject",
            1,
            false,
            false,
            9_200,
        )])
        .generate()?;

    assert!(!frontier.grants_effect_authority());
    assert!(!frontier.receipt.grants_effect_authority());
    let retained = frontier.built.envelope.world_ids();

    // 1. Confounded group {cam-a, cam-b} synthesized a protected shared-failure residual with exact fork causes!
    let ab_acc = frontier
        .receipt
        .shared_failure_accounts
        .iter()
        .find(|x| x.group_id == "corrob:ab-shared")
        .ok_or("missing corrob:ab-shared account")?;
    assert_eq!(ab_acc.independence_status, "confounded_by_shared_domains");
    assert!(
        ab_acc
            .shared_fork_causes
            .contains("failure/network/poe-sw-1")
    );
    assert!(
        ab_acc
            .shared_fork_causes
            .contains("failure/power/breaker-1")
    );
    assert_eq!(ab_acc.d_separation_receipt_digests.len(), 1);
    let shared_rid = "world:residual:shared-failure:corrob:ab-shared";
    assert!(retained.contains(shared_rid));
    assert_eq!(
        frontier.receipt.world_provenance.get(shared_rid),
        Some(&WorldSynthesisKind::SharedFailureDomainConfounded)
    );

    // 2. Truly independent group {cam-a, cam-c} synthesized NO spurious confound residual!
    let ac_acc = frontier
        .receipt
        .shared_failure_accounts
        .iter()
        .find(|x| x.group_id == "corrob:ac-independent")
        .ok_or("missing corrob:ac-independent account")?;
    assert_eq!(
        ac_acc.independence_status,
        "independent_on_certified_projection"
    );
    assert_eq!(ac_acc.synthesized_residual_id, None);

    // 3. Uncertified absence, epistemic gap, model abstention, and conflict branch all preserved!
    assert!(retained.contains("world:residual:uncertified-absence:abs:north-01"));
    assert!(retained.contains("world:residual:epistemic-gap:claim:blindspot:east"));
    assert!(retained.contains("world:residual:model-abstention:det:glare-cam-a"));
    assert!(retained.contains("world:alt:conflict:claim:rear:subject"));

    // 4. Redacted causal view MUST downgrade to `uncertified_partial_view` and synthesize residual!
    let redacted_dag =
        build_test_causal_dag(&a, &["failure/network/poe-sw-1", "failure/power/breaker-1"])?;
    let partial_frontier = WorldFrontierGenerator::new("obj:redacted-check", a.clone())?
        .with_causal_dag(&redacted_dag)
        .with_corroboration_groups([CorroborationGroup {
            group_id: "corrob:ab-redacted".to_owned(),
            claim_ids: BTreeSet::from(["claim:north:clear".to_owned()]),
            sensor_node_ids: vec_s(&["sensor/cam-a", "sensor/cam-b"]),
            conditioned_node_ids: Vec::new(),
            consequence_severity: 4,
            required_clamp_ids: BTreeSet::new(),
        }])
        .generate()?;
    assert_eq!(
        partial_frontier.receipt.shared_failure_accounts[0].independence_status,
        "uncertified_partial_view"
    );
    assert!(
        partial_frontier
            .built
            .envelope
            .world_ids()
            .contains("world:residual:partial-corroboration:corrob:ab-redacted")
    );
    Ok(())
}

#[test]
fn fss_245_protected_high_loss_retention_and_omission_counterfactual_safety_promotion() -> TestResult
{
    let a = anchor(55);
    let cov = CoverageWitness {
        anchor: a.clone(),
        authorized_domain: BTreeSet::from(["site:fss-245-estate".to_owned()]),
        observed_domain: BTreeSet::from(["site:fss-245-estate".to_owned()]),
        excluded_domain: BTreeSet::new(),
        continuity: CoverageContinuity::Continuous,
        completeness: Completeness::Complete,
        negative_predicate: "no_unobserved_zone".to_owned(),
        stop_reason: CoverageStopReason::Complete,
        authorized_generation: 1,
        observed_generation: 1,
    };

    // High-plausibility benign worlds vs low-plausibility protected residual AND low-plausibility
    // action-unsafe world. With max_material_alternatives=2:
    // - `world:alt:low-unsafe` MUST be promoted (`DecisionCriticalActionSafetyPromotion`) so the
    //   affordance's unsafe world is NEVER pruned!
    // - `world:residual:high-loss` MUST survive even when `max_material_alternatives` is tiny!
    // - `world:alt:mid-benign` is legitimately omitted and logged in `omitted_alternatives`.
    let aff = ActionAffordance {
        affordance_id: "aff:dismiss-alert".to_owned(),
        operation: "dismiss_alert".to_owned(),
        target: "fss://alert/north-01".to_owned(),
        rationale: "Dismiss only if confirmed benign courier".to_owned(),
        class: AffordanceClass::Conditional,
        supported_worlds: BTreeSet::from(["world:alt:top-benign".to_owned()]),
        unsafe_worlds: BTreeSet::from([
            "world:alt:low-unsafe".to_owned(),
            "world:residual:high-loss".to_owned(),
        ]),
        required_capabilities: BTreeSet::from(["CAP-ALERT-DISMISS".to_owned()]),
        cost: BudgetVector::ZERO,
        reversible: true,
        branch_predicate: Some("badge_verified == true".to_owned()),
    };

    let frontier = WorldFrontierGenerator::new("obj:alert-triage", a.clone())?
        .with_budget(FrontierGenerationBudget {
            max_material_alternatives: 2,
            ..FrontierGenerationBudget::default()
        })
        .with_coverage_witnesses([cov.clone()])
        .with_affordances([aff])
        .with_candidates([
            world_cand(
                "world:alt:top-benign",
                "claim:benign:1",
                1,
                false,
                false,
                9_500,
            ),
            world_cand(
                "world:alt:mid-benign",
                "claim:benign:2",
                1,
                false,
                false,
                8_000,
            ),
            world_cand(
                "world:alt:low-unsafe",
                "claim:unsafe:3",
                1,
                false,
                false,
                150,
            ),
            world_cand(
                "world:residual:high-loss",
                "claim:intrusion:4",
                5,
                true,
                true,
                50,
            ),
        ])
        .generate()?;

    let retained = frontier.built.envelope.world_ids();
    assert!(retained.contains("world:residual:high-loss"));
    assert!(retained.contains("world:alt:low-unsafe"));
    assert!(retained.contains("world:alt:top-benign"));
    assert!(!retained.contains("world:alt:mid-benign"));
    assert_eq!(frontier.receipt.action_safety_promotion_count, 1);
    assert_eq!(
        frontier
            .receipt
            .world_provenance
            .get("world:alt:low-unsafe"),
        Some(&WorldSynthesisKind::DecisionCriticalActionSafetyPromotion)
    );
    assert_eq!(frontier.receipt.omitted_alternatives.len(), 1);
    assert_eq!(
        frontier.receipt.omitted_alternatives[0].world_id,
        "world:alt:mid-benign"
    );
    assert!(frontier.receipt.omitted_alternatives[0].verified_action_safety_invariant);

    // Even with `max_material_alternatives == 0`, protected adversarial residuals STILL survive!
    let zero_alt = WorldFrontierGenerator::new("obj:zero-alt-cap", a)?
        .with_budget(FrontierGenerationBudget {
            max_material_alternatives: 0,
            ..FrontierGenerationBudget::default()
        })
        .with_coverage_witnesses([cov])
        .with_candidates([
            world_cand("world:alt:benign", "claim:b", 1, false, false, 9_900),
            world_cand("world:residual:critical", "claim:c", 5, true, true, 10),
        ])
        .generate()?;
    assert_eq!(zero_alt.built.envelope.alternatives.len(), 0);
    assert_eq!(zero_alt.built.envelope.adversarial_residuals.len(), 1);
    assert_eq!(
        zero_alt.built.envelope.adversarial_residuals[0].world_id,
        "world:residual:critical"
    );
    Ok(())
}

#[test]
fn fss_245_order_invariance_schema_json_and_durable_wire_codec_tamper_refusal() -> TestResult {
    let a = anchor(77);
    let dag = build_test_causal_dag(&a, &[])?;
    let cands = vec![
        world_cand("world:alt:a", "claim:a", 2, false, false, 7_000),
        world_cand("world:alt:b", "claim:b", 3, false, false, 6_000),
        world_cand("world:residual:z", "claim:z", 5, true, true, 100),
    ];
    let mut rev_cands = cands.clone();
    rev_cands.reverse();

    let groups = vec![
        CorroborationGroup {
            group_id: "corrob:g1".to_owned(),
            claim_ids: BTreeSet::from(["claim:g1".to_owned()]),
            sensor_node_ids: vec_s(&["sensor/cam-a", "sensor/cam-b"]),
            conditioned_node_ids: Vec::new(),
            consequence_severity: 4,
            required_clamp_ids: BTreeSet::from(["clamp:g1".to_owned()]),
        },
        CorroborationGroup {
            group_id: "corrob:g2".to_owned(),
            claim_ids: BTreeSet::from(["claim:g2".to_owned()]),
            sensor_node_ids: vec_s(&["sensor/cam-a", "sensor/cam-c"]),
            conditioned_node_ids: Vec::new(),
            consequence_severity: 4,
            required_clamp_ids: BTreeSet::new(),
        },
    ];
    let mut rev_groups = groups.clone();
    rev_groups.reverse();

    let f1 = WorldFrontierGenerator::new("obj:perm-test", a.clone())?
        .with_causal_dag(&dag)
        .with_certified_absences([uncertified_absence(&a, "abs:perm-1")?])
        .with_corroboration_groups(groups)
        .with_candidates(cands)
        .generate()?;
    let f2 = WorldFrontierGenerator::new("obj:perm-test", a)?
        .with_causal_dag(&dag)
        .with_certified_absences([uncertified_absence(&anchor(77), "abs:perm-1")?])
        .with_corroboration_groups(rev_groups)
        .with_candidates(rev_cands)
        .generate()?;

    assert_eq!(f1.built.envelope_digest, f2.built.envelope_digest);
    assert_eq!(f1.receipt.receipt_digest, f2.receipt.receipt_digest);
    assert_eq!(f1.receipt, f2.receipt);

    // Durable wire codec `FSSFGR01` v1 round-trip + tamper/magic refusal.
    let wire = f1.receipt.to_wire_bytes()?;
    assert_eq!(&wire[..8], &WORLD_FRONTIER_WIRE_MAGIC);
    let decoded = FrontierGenerationReceipt::from_wire_bytes(&wire)?;
    assert_eq!(decoded, f1.receipt);

    let mut bad_magic = wire.clone();
    bad_magic[0] ^= 0xFF;
    assert!(FrontierGenerationReceipt::from_wire_bytes(&bad_magic).is_err());

    let mut flipped = wire;
    let mid = flipped.len() / 2;
    flipped[mid] ^= 0x01;
    assert!(FrontierGenerationReceipt::from_wire_bytes(&flipped).is_err());

    // Emit schema-aligned JSON when requested by E2E script for live `schemas/agent_world_envelope.v1.json` validation.
    let schema_json = f1.to_world_envelope_schema_json();
    assert!(schema_json.contains("\"schema\":\"fss.agent_world_envelope.v1\""));
    if let Ok(out_path) = std::env::var("FSS_245_SCHEMA_JSON_OUT") {
        let p = PathBuf::from(out_path);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&p, schema_json)?;
    }
    Ok(())
}

#[test]
fn fss_245_cancellation_budget_and_fail_closed_error_boundaries() -> TestResult {
    let a = anchor(99);

    // 1. Cooperative cancellation returns Cancelled with zero partial output.
    let cancelled = WorldFrontierGenerator::new("obj:cancel", a.clone())?
        .with_budget(FrontierGenerationBudget {
            cancelled: true,
            ..FrontierGenerationBudget::default()
        })
        .generate();
    assert_eq!(cancelled.err(), Some(WorldFrontierError::Cancelled));

    // 2. Corroboration group without attached CausalDag fails closed.
    let no_dag = WorldFrontierGenerator::new("obj:nodag", a.clone())?
        .with_corroboration_groups([CorroborationGroup {
            group_id: "corrob:missing-dag".to_owned(),
            claim_ids: BTreeSet::from(["claim:x".to_owned()]),
            sensor_node_ids: vec_s(&["sensor/cam-a", "sensor/cam-b"]),
            conditioned_node_ids: Vec::new(),
            consequence_severity: 4,
            required_clamp_ids: BTreeSet::new(),
        }])
        .generate();
    assert!(matches!(no_dag, Err(WorldFrontierError::InvalidInput(_))));

    // 3. Exceeding MAX_PROTECTED_RESIDUALS fails closed (NEVER silently drops a protected world!).
    let mut too_many_res = Vec::new();
    for i in 0..=MAX_PROTECTED_RESIDUALS {
        too_many_res.push(world_cand(
            &format!("world:residual:r{i:03}"),
            &format!("claim:r{i:03}"),
            4,
            true,
            true,
            100,
        ));
    }
    let over_res = WorldFrontierGenerator::new("obj:over-res", a.clone())?
        .with_candidates(too_many_res)
        .generate();
    assert!(matches!(
        over_res,
        Err(WorldFrontierError::BudgetExceeded {
            ref dimension,
            ..
        }) if dimension == "protected_residuals"
    ));

    // 4. Unprotected adversarial residual fails closed.
    let unprot = WorldFrontierGenerator::new("obj:unprot", a.clone())?
        .with_candidates([world_cand(
            "world:residual:bad",
            "claim:bad",
            4,
            false,
            true,
            500,
        )])
        .generate();
    assert!(matches!(
        unprot,
        Err(WorldFrontierError::EnvelopeBuilder(
            WorldEnvelopeBuilderError::UnprotectedAdversarialResidual(_)
        ))
    ));

    // 5. Tight d-separation budget fails closed.
    let dag = build_test_causal_dag(&a, &[])?;
    let tight_dsep = WorldFrontierGenerator::new("obj:tight-dsep", a)?
        .with_budget(FrontierGenerationBudget {
            d_separation_budget: DSeparationBudget::new(0),
            ..FrontierGenerationBudget::default()
        })
        .with_causal_dag(&dag)
        .with_corroboration_groups([CorroborationGroup {
            group_id: "corrob:zero-ops".to_owned(),
            claim_ids: BTreeSet::from(["claim:z".to_owned()]),
            sensor_node_ids: vec_s(&["sensor/cam-a", "sensor/cam-b"]),
            conditioned_node_ids: Vec::new(),
            consequence_severity: 4,
            required_clamp_ids: BTreeSet::new(),
        }])
        .generate();
    assert!(matches!(
        tight_dsep,
        Err(WorldFrontierError::CausalAnalysis(_))
    ));
    Ok(())
}
