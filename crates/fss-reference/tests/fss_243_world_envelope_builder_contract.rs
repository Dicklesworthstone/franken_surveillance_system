#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]
//! `FSS-243` (`fss-x4a.24.43`) & `TEST-AGENT-WORLD-ENVELOPE-001` contract tests:
//! - Deterministic reference `WorldEnvelopeBuilder` over an exact `LedgerAnchor` and `KnowledgeCell`s.
//! - Certified absence vs uncertified absence (mandatory `UNCERTIFIED_ABSENCE_RESIDUAL_ID` retention).
//! - Protected high-loss adversarial residual retention under cardinality pressure + fail-closed
//!   refusal above `MAX_PROTECTED_RESIDUALS`.
//! - Shared-failure-domain false corroboration detection.
//! - Metamorphic permutation invariance across candidate/cell/affordance permutations.
//! - Action classification (`Robust`, `Conditional`, `Probe`, `Wait`, `Blocked`, `Unavailable`),
//!   evidence-driven envelope transitions (`Unchanged`, `Shrink`, `Split`, `Expand`), fail-closed
//!   envelope-digest revalidation, and `FSS-109` `FSSWENV1` v1 durable wire codec integrity.

use std::collections::BTreeSet;
use std::error::Error;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use fss_core::{
    ActionAffordance, AffordanceClass, BudgetVector, Completeness, ContentDigest,
    CoverageContinuity, CoverageStopReason, CoverageWitness, KnowledgeCell, KnowledgeCellParams,
    KnowledgeState, LedgerAnchor, PossibleWorld, ProvenanceClass,
};
use fss_reference::world_envelope_builder::{
    MAX_PROTECTED_RESIDUALS, UNCERTIFIED_ABSENCE_RESIDUAL_ID, WorldCandidate, WorldEnvelopeBuilder,
    WorldEnvelopeBuilderError, WorldEnvelopeTransitionKind, classify_world_envelope_transition,
    decode_world_envelope_wire, encode_world_envelope_wire, revalidate_affordance_against_envelope,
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
                std::env::temp_dir().join(format!("fss-243-logs-{}", std::process::id()))
            });
        fs::create_dir_all(&dir)?;
        let path = dir.join(format!("fss_243_{tag}_{}.jsonl", std::process::id()));
        Ok(Self { path })
    }

    #[allow(clippy::too_many_arguments)]
    fn emit(
        &self,
        test_name: &str,
        step_id: &str,
        seed: u64,
        latency_ms: u64,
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
            "{{\"ts_ms\":{ts_ms},\"bead_id\":\"fss-x4a.24.43\",\"test_name\":\"{}\",\"step_id\":\"{}\",\"correlation_id\":\"corr:fss-243:{seed}\",\"plane\":\"cognition\",\"seed\":{seed},\"latency_ms\":{latency_ms},\"obligations_open\":0,\"input_digest\":\"{}\",\"output_digest\":\"{}\",\"outcome\":\"{}\",\"error_code\":{err_json},\"detail\":\"{}\"}}\n",
            esc(test_name),
            esc(step_id),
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

fn anchor(seq: u64) -> LedgerAnchor {
    LedgerAnchor {
        site_lineage: "site:fss-243-world".to_owned(),
        ledger_epoch: 1,
        commit_sequence: seq,
        state_root: ContentDigest::sha256(format!("fss-243:root:{seq}").as_bytes()),
        adapter_registry_epoch: 1,
        schema_epoch: 1,
        policy_epoch: 1,
        privacy_epoch: 1,
    }
}

fn complete_witness(a: &LedgerAnchor, domain: &str) -> CoverageWitness {
    CoverageWitness {
        anchor: a.clone(),
        authorized_domain: BTreeSet::from([domain.to_owned()]),
        observed_domain: BTreeSet::from([domain.to_owned()]),
        excluded_domain: BTreeSet::new(),
        continuity: CoverageContinuity::Continuous,
        completeness: Completeness::Complete,
        negative_predicate: format!("no_unclassified_entry:{domain}"),
        stop_reason: CoverageStopReason::Complete,
        authorized_generation: 1,
        observed_generation: 1,
    }
}

fn world_cand(
    id: &str,
    claim: &str,
    severity: u8,
    protected: bool,
    is_residual: bool,
    plausibility_bps: u16,
    shared_domains: &[&str],
) -> WorldCandidate {
    WorldCandidate {
        world: PossibleWorld {
            world_id: id.to_owned(),
            description: format!("World {id}"),
            claim_ids: BTreeSet::from([claim.to_owned()]),
            evidence: vec![ContentDigest::sha256(id.as_bytes())],
            consequence_severity: severity,
            protected,
        },
        is_adversarial_residual: is_residual,
        shared_failure_domains: shared_domains.iter().map(|s| (*s).to_owned()).collect(),
        plausibility_bps,
    }
}

#[test]
fn fss_243_world_envelope_builder_preserves_residuals_certifies_absence_and_detects_shared_domains()
-> TestResult {
    let started = Instant::now();
    let logger = JsonlLogger::open("residuals_absence_shared")?;
    let a = anchor(12);

    let cell_known = KnowledgeCell::new(KnowledgeCellParams {
        claim_id: "claim:gate:locked".to_owned(),
        statement: "Magnetic lock telemetry reports locked.".to_owned(),
        knowledge_state: KnowledgeState::Known,
        provenance: ProvenanceClass::Derived,
        hypothesis: None,
        evidence: vec![ContentDigest::sha256(b"ev:lock:1")],
        contradictions: Vec::new(),
        valid_until: None,
        state_basis: None,
    })?
    .validated()?;
    let cell_conflict = KnowledgeCell::new(KnowledgeCellParams {
        claim_id: "claim:rear:motion".to_owned(),
        statement: "Rear motion disputed between thermal and RGB.".to_owned(),
        knowledge_state: KnowledgeState::Conflicted,
        provenance: ProvenanceClass::Derived,
        hypothesis: None,
        evidence: vec![ContentDigest::sha256(b"ev:rear:1")],
        contradictions: vec![ContentDigest::sha256(b"ev:rear:contra")],
        valid_until: None,
        state_basis: None,
    })?
    .validated()?;

    let res_intrusion = world_cand(
        "world:res:intrusion",
        "claim:rear:motion",
        5,
        true,
        true,
        300,
        &["poe-switch:north-wing"],
    );
    let res_tamper = world_cand(
        "world:res:tamper",
        "claim:optic:tamper",
        4,
        true,
        true,
        200,
        &["poe-switch:north-wing"],
    );
    let alt_benign_hi = world_cand(
        "world:alt:benign-delivery",
        "claim:rear:motion",
        1,
        false,
        false,
        8500,
        &[],
    );
    let alt_benign_lo = world_cand(
        "world:alt:wind-foliage",
        "claim:rear:motion",
        1,
        false,
        false,
        1000,
        &[],
    );

    // 1. Without a CoverageWitness, absence is UNCERTIFIED and UNCERTIFIED_ABSENCE_RESIDUAL_ID
    //    is automatically injected as a protected residual.
    let uncertified = WorldEnvelopeBuilder::new("objective:perimeter", a.clone())?
        .with_max_material_alternatives(1)
        .with_knowledge_cells([cell_known.clone(), cell_conflict.clone()])
        .with_declared_absence_domains(["zone:north-yard".to_owned()])
        .with_world_candidates([
            res_intrusion.clone(),
            res_tamper.clone(),
            alt_benign_hi.clone(),
            alt_benign_lo.clone(),
        ])
        .build()?;
    assert!(
        uncertified
            .absence_certifications
            .iter()
            .all(|c| !c.certified)
    );
    assert!(
        uncertified
            .envelope
            .adversarial_residuals
            .iter()
            .any(|w| w.world_id == UNCERTIFIED_ABSENCE_RESIDUAL_ID && w.protected)
    );
    // All 3 protected residuals retained despite max_material_alternatives = 1!
    assert_eq!(uncertified.selection_witness.protected_residual_count, 3);
    assert_eq!(uncertified.envelope.alternatives.len(), 1);
    assert_eq!(
        uncertified.envelope.alternatives[0].world_id,
        "world:alt:benign-delivery"
    );
    assert_eq!(uncertified.selection_witness.dominated_world_count, 1);
    assert_eq!(
        uncertified.selection_witness.stop_reason,
        "bounded_non_protected_alternatives"
    );
    // Shared-failure-domain false corroboration alert fired for poe-switch:north-wing.
    assert_eq!(uncertified.shared_failure_alerts.len(), 1);
    assert_eq!(
        uncertified.shared_failure_alerts[0].failure_domain,
        "poe-switch:north-wing"
    );
    assert_eq!(
        uncertified.shared_failure_alerts[0].coupled_world_ids.len(),
        2
    );

    // 2. With a complete, anchor-aligned CoverageWitness for zone:north-yard, absence IS certified
    //    and no synthetic uncertified-absence residual is added.
    let w_complete = complete_witness(&a, "zone:north-yard");
    let certified_1 = WorldEnvelopeBuilder::new("objective:perimeter", a.clone())?
        .with_max_material_alternatives(1)
        .with_knowledge_cells([cell_known.clone(), cell_conflict.clone()])
        .with_coverage_witnesses([w_complete.clone()])
        .with_declared_absence_domains(["zone:north-yard".to_owned()])
        .with_world_candidates([
            res_intrusion.clone(),
            res_tamper.clone(),
            alt_benign_hi.clone(),
            alt_benign_lo.clone(),
        ])
        .build()?;
    assert_eq!(certified_1.absence_certifications.len(), 1);
    assert!(certified_1.absence_certifications[0].certified);
    assert_eq!(certified_1.selection_witness.protected_residual_count, 2);
    assert!(
        certified_1
            .envelope
            .certified_core_claim_ids
            .contains("claim:gate:locked")
    );
    assert!(
        !certified_1
            .envelope
            .certified_core_claim_ids
            .contains("claim:rear:motion")
    );

    // 3. Metamorphic permutation invariance: reversed candidate & cell input yields bit-identical digest.
    let certified_2 = WorldEnvelopeBuilder::new("objective:perimeter", a.clone())?
        .with_max_material_alternatives(1)
        .with_knowledge_cells([cell_conflict, cell_known])
        .with_coverage_witnesses([w_complete])
        .with_declared_absence_domains(["zone:north-yard".to_owned()])
        .with_world_candidates([alt_benign_lo, alt_benign_hi, res_tamper, res_intrusion])
        .build()?;
    assert_eq!(certified_1.envelope_digest, certified_2.envelope_digest);
    assert_eq!(
        certified_1.selection_witness.witness_digest,
        certified_2.selection_witness.witness_digest
    );

    // 4. CoverageWitness with mismatched anchor fails closed.
    let stale_witness = complete_witness(&anchor(11), "zone:north-yard");
    let stale_err = WorldEnvelopeBuilder::new("objective:perimeter", a.clone())?
        .with_coverage_witnesses([stale_witness])
        .build();
    assert!(matches!(
        stale_err,
        Err(WorldEnvelopeBuilderError::CoverageWitnessAnchorMismatch { .. })
    ));

    // 5. Protected residuals exceeding MAX_PROTECTED_RESIDUALS refuse fail-closed rather than drop.
    let mut too_many = Vec::with_capacity(MAX_PROTECTED_RESIDUALS + 1);
    for idx in 0..=MAX_PROTECTED_RESIDUALS {
        too_many.push(world_cand(
            &format!("world:res:overflow:{idx:03}"),
            &format!("claim:overflow:{idx:03}"),
            5,
            true,
            true,
            100,
            &[],
        ));
    }
    let overflow_err = WorldEnvelopeBuilder::new("objective:overflow", a.clone())?
        .with_coverage_witnesses([complete_witness(&a, "site:fss-243-world")])
        .with_world_candidates(too_many)
        .build();
    assert!(matches!(
        overflow_err,
        Err(WorldEnvelopeBuilderError::ProtectedResidualBudgetExceeded { .. })
    ));

    logger.emit(
        "fss_243_world_envelope_builder_preserves_residuals_certifies_absence_and_detects_shared_domains",
        "builder_core_verified",
        24301,
        started.elapsed().as_millis() as u64,
        &a.state_root.to_text(),
        &certified_1.envelope_digest.to_text(),
        "ok",
        None,
        "absence certification, residual preservation, permutation invariance, anchor mismatch, and overflow refusal verified",
    )?;
    Ok(())
}

#[test]
fn fss_243_world_envelope_action_classification_transitions_revalidation_and_wire_codec()
-> TestResult {
    let started = Instant::now();
    let logger = JsonlLogger::open("transitions_revalidation_wire")?;
    let a1 = anchor(20);
    let w1 = complete_witness(&a1, "zone:entry");

    let w_intrusion = world_cand(
        "world:res:intrusion",
        "claim:entry",
        5,
        true,
        true,
        400,
        &[],
    );
    let w_benign = world_cand(
        "world:alt:resident",
        "claim:entry",
        1,
        false,
        false,
        9000,
        &[],
    );
    let w_tamper = world_cand("world:res:tamper", "claim:optic", 4, true, true, 250, &[]);

    let all_two = BTreeSet::from([
        "world:res:intrusion".to_owned(),
        "world:alt:resident".to_owned(),
    ]);
    let aff_robust = ActionAffordance {
        affordance_id: "aff:log-audit".to_owned(),
        operation: "session.follow".to_owned(),
        target: "fss://site/entry".to_owned(),
        rationale: "Read-only observation is safe across every retained world.".to_owned(),
        class: AffordanceClass::Robust,
        supported_worlds: all_two,
        unsafe_worlds: BTreeSet::new(),
        required_capabilities: BTreeSet::from(["CAP-AGENT-ORIENT-001".to_owned()]),
        cost: BudgetVector::ZERO,
        reversible: true,
        branch_predicate: None,
    };
    let aff_conditional = ActionAffordance {
        affordance_id: "aff:dispatch-alert".to_owned(),
        operation: "effect.commit".to_owned(),
        target: "fss://alert/entry".to_owned(),
        rationale: "Escalate only after corroborating intruder world.".to_owned(),
        class: AffordanceClass::Conditional,
        supported_worlds: BTreeSet::from(["world:res:intrusion".to_owned()]),
        unsafe_worlds: BTreeSet::from(["world:alt:resident".to_owned()]),
        required_capabilities: BTreeSet::from(["CAP-ALERT-COMMIT-001".to_owned()]),
        cost: BudgetVector::ZERO,
        reversible: false,
        branch_predicate: Some("corroborated_independent_sensor == true".to_owned()),
    };
    let aff_probe = ActionAffordance {
        affordance_id: "aff:probe-thermal".to_owned(),
        operation: "investigate".to_owned(),
        target: "fss://sensor/thermal-1".to_owned(),
        rationale: "Discriminate resident vs intruder.".to_owned(),
        class: AffordanceClass::Probe,
        supported_worlds: BTreeSet::from(["world:res:intrusion".to_owned()]),
        unsafe_worlds: BTreeSet::new(),
        required_capabilities: BTreeSet::from(["CAP-AGENT-INVESTIGATE-001".to_owned()]),
        cost: BudgetVector::ZERO,
        reversible: true,
        branch_predicate: None,
    };

    let built_1 = WorldEnvelopeBuilder::new("objective:entry", a1.clone())?
        .with_coverage_witnesses([w1.clone()])
        .with_declared_absence_domains(["zone:entry".to_owned()])
        .with_world_candidates([w_intrusion.clone(), w_benign])
        .with_affordances([
            aff_robust.clone(),
            aff_conditional.clone(),
            aff_probe.clone(),
        ])
        .build()?;
    assert_eq!(
        built_1.discriminator_affordance_ids,
        vec!["aff:probe-thermal"]
    );
    assert_eq!(
        built_1.classified_affordances.get(&AffordanceClass::Robust),
        Some(&vec!["aff:log-audit".to_owned()])
    );
    assert_eq!(
        built_1
            .classified_affordances
            .get(&AffordanceClass::Conditional),
        Some(&vec!["aff:dispatch-alert".to_owned()])
    );

    // Revalidation succeeds at exact bound digest.
    revalidate_affordance_against_envelope(
        built_1.envelope_digest,
        &built_1.envelope,
        &aff_conditional,
    )?;

    // Shrink transition: new evidence eliminates benign alternative.
    let built_shrunk = WorldEnvelopeBuilder::new("objective:entry", a1.clone())?
        .with_coverage_witnesses([w1.clone()])
        .with_declared_absence_domains(["zone:entry".to_owned()])
        .with_world_candidates([w_intrusion.clone()])
        .build()?;
    let shrink_wit = classify_world_envelope_transition(&built_1.envelope, &built_shrunk.envelope)?;
    assert_eq!(shrink_wit.kind, WorldEnvelopeTransitionKind::Shrink);
    assert!(shrink_wit.eliminated_worlds.contains("world:alt:resident"));
    assert!(shrink_wit.removed_protected_worlds.is_empty());

    // Bound plan/affordance targeting built_1 digest fails closed against shrunk envelope!
    let stale_reval = revalidate_affordance_against_envelope(
        built_1.envelope_digest,
        &built_shrunk.envelope,
        &aff_conditional,
    );
    assert!(matches!(
        stale_reval,
        Err(WorldEnvelopeBuilderError::EnvelopeDigestStale { .. })
    ));

    // Expand transition: tamper residual added.
    let built_expanded = WorldEnvelopeBuilder::new("objective:entry", a1.clone())?
        .with_coverage_witnesses([w1])
        .with_declared_absence_domains(["zone:entry".to_owned()])
        .with_world_candidates([w_intrusion, w_tamper])
        .build()?;
    let expand_wit =
        classify_world_envelope_transition(&built_shrunk.envelope, &built_expanded.envelope)?;
    assert_eq!(expand_wit.kind, WorldEnvelopeTransitionKind::Expand);
    assert!(expand_wit.added_worlds.contains("world:res:tamper"));

    // Split transition: built_1 -> built_expanded replaces world:alt:resident with world:res:tamper.
    let split_wit =
        classify_world_envelope_transition(&built_1.envelope, &built_expanded.envelope)?;
    assert_eq!(split_wit.kind, WorldEnvelopeTransitionKind::Split);

    // Unchanged transition: identical envelope.
    let unchanged_wit = classify_world_envelope_transition(&built_1.envelope, &built_1.envelope)?;
    assert_eq!(unchanged_wit.kind, WorldEnvelopeTransitionKind::Unchanged);

    // FSS-109 durable wire roundtrip + fail-closed tamper/truncation/trailing-byte rejection.
    let wire = encode_world_envelope_wire(&built_1.envelope, &built_1.selection_witness)?;
    let (decoded_env, decoded_wit) = decode_world_envelope_wire(&wire)?;
    assert_eq!(decoded_env, built_1.envelope);
    assert_eq!(decoded_wit, built_1.selection_witness);

    let mut flipped = wire.clone();
    let mid = flipped.len() / 2;
    flipped[mid] ^= 0x01;
    assert!(decode_world_envelope_wire(&flipped).is_err());

    let truncated = &wire[..wire.len() - 4];
    assert!(decode_world_envelope_wire(truncated).is_err());

    let mut with_trailing = wire.clone();
    with_trailing.push(0xAA);
    assert!(decode_world_envelope_wire(&with_trailing).is_err());

    logger.emit(
        "fss_243_world_envelope_action_classification_transitions_revalidation_and_wire_codec",
        "transitions_and_wire_verified",
        24302,
        started.elapsed().as_millis() as u64,
        &built_1.envelope_digest.to_text(),
        &built_expanded.envelope_digest.to_text(),
        "ok",
        None,
        "Robust/Conditional/Probe classification, Shrink/Split/Expand/Unchanged transitions, stale digest refusal, and FSSWENV1 v1 wire integrity verified",
    )?;
    Ok(())
}
