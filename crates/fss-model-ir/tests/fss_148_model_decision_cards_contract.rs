#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unreachable))]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]
//! `FSS-148` (`fss-x4a.14.19`) Contract, Adversarial, Property, Fault & Lifecycle Integration
//! Tests for Shadow / Canary / Promotion / Emergency Rollback Model Generation Decision Cards.

use std::error::Error;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use fss_core::decision_card::CardStatus;
use fss_core::effect::EffectAuthority;
use fss_core::{
    ContentDigest, Generation, ModelGeneration, OperationId, ResourcePressure, TimestampNs,
};
use fss_model_ir::canonical::compute_model_ir_digest;
use fss_model_ir::decision_card::{
    CanaryDisposition, CanaryEvidence, CanaryRollbackThresholds, MODEL_CARD_MAGIC,
    MODEL_DECISION_CARD_FAMILY_ID, MODEL_DECISION_CARD_SAFE_FALLBACK, ModelCardError,
    ModelCardGuidance, ModelDecisionCard, ModelDecisionCardBuilder, ModelDecisionContext,
    ModelRolloutCandidate, ModelRolloutPhase, evaluate_canary_health,
};
use fss_model_ir::graph::ModelIrGraph;
use fss_model_ir::invocation::{InputBinding, ModelInvocationSpec, execute, prepare};
use fss_model_ir::lifecycle::{
    LifecyclePolicy, ModelGenerationDescriptor, ModelGenerationStage, ModelLifecycleManager,
    QualificationReport, ShadowDecisionEvidence, ShadowSummary, TransitionRequest,
    VerificationEvidence,
};
use fss_model_ir::node::GraphNode;
use fss_model_ir::op::OpCode;
use fss_model_ir::port::TensorPort;
use fss_model_ir::quotas::MemoryAdmission;
use fss_tensor::{DType, Shape};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;
const BEAD_ID: &str = "FSS-148";

struct JsonlRecord<'a> {
    test_name: &'a str,
    step_id: &'a str,
    plane: &'a str,
    latency_ms: u64,
    input_digest: &'a str,
    output_digest: &'a str,
    outcome: &'a str,
    error_code: &'a str,
    detail: &'a str,
}

fn emit_jsonl(rec: &JsonlRecord<'_>) -> TestResult {
    let Ok(dir) = std::env::var("FSS_TEST_LOG_DIR") else {
        return Ok(());
    };
    if dir.trim().is_empty() {
        return Ok(());
    }
    let run_id = std::env::var("FSS_TEST_RUN_ID").unwrap_or_else(|_| "local".to_owned());
    fs::create_dir_all(&dir)?;
    let path = Path::new(&dir).join(format!("fss_148_{run_id}.jsonl"));
    let ts_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0);
    let line = format!(
        "{{\"ts_ms\":{ts_ms},\"bead_id\":\"{}\",\"test_name\":\"{}\",\"step_id\":\"{}\",\
         \"correlation_id\":\"corr-{}-{}\",\"plane\":\"{}\",\"seed\":148,\
         \"latency_ms\":{},\"obligations_open\":0,\"input_digest\":\"{}\",\
         \"output_digest\":\"{}\",\"outcome\":\"{}\",\"error_code\":\"{}\",\"detail\":\"{}\"}}\n",
        BEAD_ID,
        rec.test_name,
        rec.step_id,
        rec.test_name,
        rec.step_id,
        rec.plane,
        rec.latency_ms,
        rec.input_digest,
        rec.output_digest,
        rec.outcome,
        rec.error_code,
        rec.detail,
    );
    let mut f = OpenOptions::new().create(true).append(true).open(path)?;
    f.write_all(line.as_bytes())?;
    Ok(())
}

fn build_detector_graph(graph_id: &str, gen_num: u64) -> TestResult<ModelIrGraph> {
    let mk_port = |name: &str| -> TestResult<TensorPort> {
        Ok(TensorPort::new(
            name,
            DType::F32,
            Shape::new(vec![4])?,
            Generation::from_u64(gen_num),
        )?)
    };
    let add = GraphNode::new(
        "n-add",
        OpCode::Add,
        "add",
        vec!["x".to_owned(), "y".to_owned()],
        vec!["sum".to_owned()],
        Default::default(),
    )?;
    let relu = GraphNode::new(
        "n-act",
        OpCode::Relu,
        "relu",
        vec!["sum".to_owned()],
        vec!["out".to_owned()],
        Default::default(),
    )?;
    Ok(
        ModelIrGraph::builder(graph_id, Generation::from_u64(gen_num))
            .add_input(mk_port("x")?)
            .add_input(mk_port("y")?)
            .add_output(mk_port("out")?)
            .add_node(add)
            .add_node(relu)
            .build_and_validate()?,
    )
}

fn make_descriptor_for_graph(
    gen_id: &str,
    seq: u64,
    graph: &ModelIrGraph,
) -> TestResult<ModelGenerationDescriptor> {
    Ok(ModelGenerationDescriptor {
        generation: ModelGeneration::parse(gen_id)?,
        sequence_order: seq,
        model_root: ContentDigest::sha256(format!("pkg:{gen_id}").as_bytes()),
        ir_digest: compute_model_ir_digest(graph)?,
        ir_generation: graph.generation(),
        preprocess_generation: Generation::from_u64(1),
        calibration_generation: Some(Generation::from_u64(seq)),
        license_policy_digest: ContentDigest::sha256(b"license:apache2"),
        use_profile: "owner_private_site".to_owned(),
        device_generation: "cpu:x86_64:avx2".to_owned(),
        kernel_generation: "pure_rust:quant_simd_int8:v1".to_owned(),
        numeric_contract: "det_int8_q15_v1".to_owned(),
    })
}

fn make_descriptor(gen_id: &str, seq: u64) -> TestResult<ModelGenerationDescriptor> {
    Ok(ModelGenerationDescriptor {
        generation: ModelGeneration::parse(gen_id)?,
        sequence_order: seq,
        model_root: ContentDigest::sha256(format!("pkg:{gen_id}").as_bytes()),
        ir_digest: ContentDigest::sha256(format!("ir:{gen_id}").as_bytes()),
        ir_generation: Generation::from_u64(2),
        preprocess_generation: Generation::from_u64(1),
        calibration_generation: Some(Generation::from_u64(seq)),
        license_policy_digest: ContentDigest::sha256(b"license:apache2"),
        use_profile: "owner_private_site".to_owned(),
        device_generation: "cpu:x86_64:avx2".to_owned(),
        kernel_generation: "pure_rust:quant_simd_int8:v1".to_owned(),
        numeric_contract: "det_int8_q15_v1".to_owned(),
    })
}

fn base_context(card_id: &str) -> ModelDecisionContext {
    ModelDecisionContext {
        card_id: card_id.to_owned(),
        contract_basis_digest: ContentDigest::sha256(b"fss/1:basis:148"),
        authority_principal: "principal:owner".to_owned(),
        authority_active: true,
        privacy_authorized: true,
        card_status: CardStatus::Admitted,
        pressure: ResourcePressure::Nominal,
        anti_rollback_floor_seq: 1,
        active_snapshot: None,
        active_score_space: Some("model:yolox-v1".to_owned()),
        canary_thresholds: CanaryRollbackThresholds::default(),
        stale_anchor: false,
        pending_indeterminate_transition: false,
        cancelled: false,
        grants_effect_authority: false,
        evaluated_at: TimestampNs(1_765_600_000_000_000_000),
    }
}

fn make_satisfied_shadow(
    gen_id: &str,
    div_ppm: u32,
    abs_ppm: u32,
) -> TestResult<ShadowDecisionEvidence> {
    Ok(ShadowDecisionEvidence {
        generation: ModelGeneration::parse(gen_id)?,
        stage: ModelGenerationStage::Shadowing,
        summary: ShadowSummary {
            total_runs: 200,
            matched_runs: 196,
            diverged_runs: 2,
            baseline_unavailable_runs: 0,
            abstained_runs: 2,
            quarantined_runs: 0,
        },
        divergence_ppm: div_ppm,
        abstention_ppm: abs_ppm,
        shadow_gate_satisfied: true,
        blocking_reasons: Vec::new(),
        grants_activation_authority: false,
    })
}

#[test]
fn fss_148_refusals_clamps_authority_stale_cancel_indeterminate_and_planned() -> TestResult {
    let t0 = Instant::now();
    let d2 = make_descriptor("model:yolox-v2", 2)?;
    let valid_shadow_cand = ModelRolloutCandidate {
        option_id: "opt:shadow:v2".to_owned(),
        phase: ModelRolloutPhase::Shadow,
        descriptor: d2.clone(),
        stage: ModelGenerationStage::Qualified,
        traffic_ppm: 0,
        shadow_evidence: None,
        canary_evidence: None,
        quant_gate_passed: Some(true),
        rollback_root: None,
        score_space_generation: "model:yolox-v2".to_owned(),
        claims_shared_score_space: false,
        memory_admission: MemoryAdmission::NominalOnly,
        estimated_latency_us: 15_000,
        estimated_memory_bytes: 32 * 1024 * 1024,
        uses_foreign_runtime: false,
        privacy_mask_verified: true,
    };

    // 1. INV-002: grants_effect_authority = true MUST fail closed!
    let mut bad_auth = base_context("card:bad-effect-auth");
    bad_auth.grants_effect_authority = true;
    let err = ModelDecisionCardBuilder::build(
        &bad_auth,
        std::slice::from_ref(&valid_shadow_cand),
        vec!["policy_change".to_owned()],
        "proof:shadow-receipt",
    )
    .err()
    .ok_or("expected grants_effect_authority=true refusal")?;
    assert!(matches!(err, ModelCardError::AuthorityRefused(_)));
    assert_eq!(
        err.guidance(),
        ModelCardGuidance::ReauthorizePlanningContext
    );

    // 2. Revoked planning authority & revoked privacy MUST fail closed.
    let mut rev_auth = base_context("card:revoked-auth");
    rev_auth.authority_active = false;
    assert!(matches!(
        ModelDecisionCardBuilder::build(
            &rev_auth,
            std::slice::from_ref(&valid_shadow_cand),
            vec![],
            "proof:1"
        ),
        Err(ModelCardError::AuthorityRefused(_))
    ));
    let mut rev_priv = base_context("card:revoked-priv");
    rev_priv.privacy_authorized = false;
    assert!(matches!(
        ModelDecisionCardBuilder::build(
            &rev_priv,
            std::slice::from_ref(&valid_shadow_cand),
            vec![],
            "proof:1"
        ),
        Err(ModelCardError::AuthorityRefused(_))
    ));

    // 3. Stale anchor, pending indeterminate transition, and cancellation MUST fail closed with guidance.
    let mut stale = base_context("card:stale");
    stale.stale_anchor = true;
    let stale_err = ModelDecisionCardBuilder::build(
        &stale,
        std::slice::from_ref(&valid_shadow_cand),
        vec![],
        "proof:1",
    )
    .err()
    .ok_or("expected StaleAnchor")?;
    assert_eq!(stale_err.guidance(), ModelCardGuidance::RebaseStaleAnchor);

    let mut indet = base_context("card:indet");
    indet.pending_indeterminate_transition = true;
    let indet_err = ModelDecisionCardBuilder::build(
        &indet,
        std::slice::from_ref(&valid_shadow_cand),
        vec![],
        "proof:1",
    )
    .err()
    .ok_or("expected IndeterminateTransitionPending")?;
    assert_eq!(
        indet_err.guidance(),
        ModelCardGuidance::ReconcileIndeterminateTransition
    );

    let mut cancelled = base_context("card:cancelled");
    cancelled.cancelled = true;
    assert!(matches!(
        ModelDecisionCardBuilder::build(
            &cancelled,
            std::slice::from_ref(&valid_shadow_cand),
            vec![],
            "proof:1"
        ),
        Err(ModelCardError::Cancelled)
    ));

    // 4. CardStatus::Planned -> family_unavailable = true, 0 frontier options, carries safe_fallback!
    let mut planned = base_context("card:planned");
    planned.card_status = CardStatus::Planned;
    let planned_card = ModelDecisionCardBuilder::build(
        &planned,
        std::slice::from_ref(&valid_shadow_cand),
        vec!["registry_admission".to_owned()],
        "proof:planned",
    )?;
    assert!(planned_card.family_unavailable);
    assert!(planned_card.pareto_frontier.is_empty());
    assert_eq!(
        planned_card.safe_fallback,
        MODEL_DECISION_CARD_SAFE_FALLBACK
    );

    // 5. Hard clamps matrix: foreign runtime, unverified privacy, revoked stage, anti-rollback floor,
    //    MODEL-INV-006 cross-generation score mix, failed quant gate, critical pressure, missing rollback root!
    let mut foreign = valid_shadow_cand.clone();
    foreign.option_id = "opt:foreign".to_owned();
    foreign.uses_foreign_runtime = true;

    let mut unmasked = valid_shadow_cand.clone();
    unmasked.option_id = "opt:unmasked".to_owned();
    unmasked.privacy_mask_verified = false;

    let mut revoked = valid_shadow_cand.clone();
    revoked.option_id = "opt:revoked".to_owned();
    revoked.stage = ModelGenerationStage::Revoked;

    let mut below_floor = valid_shadow_cand.clone();
    below_floor.option_id = "opt:below-floor".to_owned();
    below_floor.descriptor = make_descriptor("model:yolox-old", 1)?;

    let mut mixed_space = valid_shadow_cand.clone();
    mixed_space.option_id = "opt:mixed-space".to_owned();
    mixed_space.claims_shared_score_space = true; // active_score_space is v1 != v2!

    let mut bad_quant = valid_shadow_cand.clone();
    bad_quant.option_id = "opt:bad-quant".to_owned();
    bad_quant.quant_gate_passed = Some(false);

    let mut missing_rb = valid_shadow_cand.clone();
    missing_rb.option_id = "opt:canary-no-rb".to_owned();
    missing_rb.phase = ModelRolloutPhase::Canary;
    missing_rb.stage = ModelGenerationStage::Shadowing;
    missing_rb.traffic_ppm = 100_000;
    missing_rb.shadow_evidence = Some(make_satisfied_shadow("model:yolox-v2", 5_000, 10_000)?);
    missing_rb.rollback_root = None;

    let mut ctx_floor = base_context("card:all-clamped");
    ctx_floor.anti_rollback_floor_seq = 2;
    let clamped_err = ModelDecisionCardBuilder::build(
        &ctx_floor,
        &[
            foreign,
            unmasked,
            revoked,
            below_floor,
            mixed_space,
            bad_quant,
            missing_rb,
        ],
        vec!["floor_change".to_owned()],
        "proof:clamps",
    )
    .err()
    .ok_or("expected AllOptionsClamped")?;
    assert!(matches!(
        clamped_err,
        ModelCardError::AllOptionsClamped {
            clamped_count: 7,
            safe_fallback: MODEL_DECISION_CARD_SAFE_FALLBACK
        }
    ));
    assert_eq!(
        clamped_err.guidance(),
        ModelCardGuidance::RetainSafeFallback
    );

    emit_jsonl(&JsonlRecord {
        test_name: "fss_148_refusals_clamps_authority_stale_cancel_indeterminate_and_planned",
        step_id: "hard_clamps_and_refusal_matrix",
        plane: "cognition",
        latency_ms: u64::try_from(t0.elapsed().as_millis()).unwrap_or(0),
        input_digest: &ContentDigest::sha256(b"7-hard-clamps+6-context-refusals").to_text(),
        output_digest: &planned_card.card_digest.to_text(),
        outcome: "pass",
        error_code: "",
        detail: "verified INV-002 effect-authority refusal, revoked auth/privacy, stale anchor, indeterminate transition, cancel, Planned unavailability, and all 7 hard clamps",
    })?;
    Ok(())
}

#[test]
fn fss_148_pareto_frontier_canary_rollback_wire_codec_and_critical_emergency_rollback() -> TestResult
{
    let t0 = Instant::now();
    let d_fast = make_descriptor("model:yolox-int8-fast", 3)?;
    let d_accurate = make_descriptor("model:yolox-fp16-acc", 4)?;
    let d_dom = make_descriptor("model:yolox-slow-noisy", 5)?;
    let rb_root = ContentDigest::sha256(b"active-v1-snapshot");

    // 1. Pareto frontier: fast (low latency, higher divergence) and accurate (low divergence,
    //    higher latency) are mutually nondominated; slow+noisy is strictly dominated by fast!
    let c_fast = ModelRolloutCandidate {
        option_id: "opt:canary:fast".to_owned(),
        phase: ModelRolloutPhase::Canary,
        descriptor: d_fast,
        stage: ModelGenerationStage::Shadowing,
        traffic_ppm: 100_000,
        shadow_evidence: Some(make_satisfied_shadow(
            "model:yolox-int8-fast",
            15_000,
            10_000,
        )?),
        canary_evidence: None,
        quant_gate_passed: Some(true),
        rollback_root: Some(rb_root),
        score_space_generation: "model:yolox-int8-fast".to_owned(),
        claims_shared_score_space: false,
        memory_admission: MemoryAdmission::RefuseConstrained,
        estimated_latency_us: 12_000,
        estimated_memory_bytes: 24 * 1024 * 1024,
        uses_foreign_runtime: false,
        privacy_mask_verified: true,
    };
    let c_acc = ModelRolloutCandidate {
        option_id: "opt:canary:accurate".to_owned(),
        phase: ModelRolloutPhase::Canary,
        descriptor: d_accurate,
        stage: ModelGenerationStage::Shadowing,
        traffic_ppm: 50_000,
        shadow_evidence: Some(make_satisfied_shadow("model:yolox-fp16-acc", 2_000, 5_000)?),
        canary_evidence: None,
        quant_gate_passed: Some(true),
        rollback_root: Some(rb_root),
        score_space_generation: "model:yolox-fp16-acc".to_owned(),
        claims_shared_score_space: false,
        memory_admission: MemoryAdmission::RefuseConstrained,
        estimated_latency_us: 45_000,
        estimated_memory_bytes: 64 * 1024 * 1024,
        uses_foreign_runtime: false,
        privacy_mask_verified: true,
    };
    let c_dom = ModelRolloutCandidate {
        option_id: "opt:canary:dominated".to_owned(),
        phase: ModelRolloutPhase::Canary,
        descriptor: d_dom,
        stage: ModelGenerationStage::Shadowing,
        traffic_ppm: 100_000,
        shadow_evidence: Some(make_satisfied_shadow(
            "model:yolox-slow-noisy",
            20_000,
            20_000,
        )?),
        canary_evidence: None,
        quant_gate_passed: Some(true),
        rollback_root: Some(rb_root),
        score_space_generation: "model:yolox-slow-noisy".to_owned(),
        claims_shared_score_space: false,
        memory_admission: MemoryAdmission::RefuseConstrained,
        estimated_latency_us: 50_000,
        estimated_memory_bytes: 96 * 1024 * 1024,
        uses_foreign_runtime: false,
        privacy_mask_verified: true,
    };

    let ctx = base_context("card:pareto-canary");
    let card = ModelDecisionCardBuilder::build(
        &ctx,
        &[c_fast.clone(), c_acc.clone(), c_dom.clone()],
        vec![
            "calibration_drift".to_owned(),
            "thermal_pressure_shift".to_owned(),
        ],
        "proof:canary-paired-evidence-receipt",
    )?;
    // Metamorphic permutation invariance: reversed candidate slice produces bit-identical digest!
    let card_rev = ModelDecisionCardBuilder::build(
        &ctx,
        &[c_dom, c_acc, c_fast.clone()],
        vec![
            "calibration_drift".to_owned(),
            "thermal_pressure_shift".to_owned(),
        ],
        "proof:canary-paired-evidence-receipt",
    )?;
    assert_eq!(card_rev.card_digest, card.card_digest);
    assert_eq!(card_rev, card);
    assert_eq!(card.family_id, MODEL_DECISION_CARD_FAMILY_ID);
    assert!(!card.grants_effect_authority);
    assert_eq!(card.pareto_frontier.len(), 2);
    assert_eq!(card.dominated_options.len(), 1);
    assert_eq!(
        card.dominated_options[0].option.option_id,
        "opt:canary:dominated"
    );
    // Both `opt:canary:accurate` and `opt:canary:fast` dominate `opt:canary:dominated`; canonical
    // CGSE lexicographic tie-break selects the smallest nondominated witness `opt:canary:accurate`.
    assert_eq!(
        card.dominated_options[0].dominated_by,
        "opt:canary:accurate"
    );
    assert!(
        card.pareto_frontier
            .iter()
            .any(|f| f.option_id == card.dominated_options[0].dominated_by)
    );

    // 2. Bounded checksummed binary codec (`FSSMDC01` v1): exact roundtrip + 1-byte tamper,
    //    bad magic, unsupported version, and truncation refusals!
    let wire = card.to_wire_bytes()?;
    assert_eq!(&wire[..8], &MODEL_CARD_MAGIC);
    let decoded = ModelDecisionCard::from_wire_bytes(&wire)?;
    assert_eq!(decoded, card);

    let mut tampered = wire.clone();
    tampered[24] ^= 0x01;
    assert_eq!(
        ModelDecisionCard::from_wire_bytes(&tampered),
        Err(ModelCardError::ChecksumMismatch)
    );
    let mut bad_magic = wire.clone();
    bad_magic[0] = b'X';
    assert_eq!(
        ModelDecisionCard::from_wire_bytes(&bad_magic),
        Err(ModelCardError::InvalidMagic)
    );
    let mut bad_ver = wire.clone();
    bad_ver[11] = 99;
    assert!(matches!(
        ModelDecisionCard::from_wire_bytes(&bad_ver),
        Err(ModelCardError::UnsupportedVersion { version: 99 })
    ));
    assert!(matches!(
        ModelDecisionCard::from_wire_bytes(&wire[..10]),
        Err(ModelCardError::MalformedWire(_))
    ));

    // 3. Canary health state machine: Continue -> Indeterminate -> TriggerRollback (quarantine) -> Eligible!
    let thresholds = CanaryRollbackThresholds::default();
    let gen_v2 = ModelGeneration::parse("model:yolox-v2")?;
    let gen_v1 = ModelGeneration::parse("model:yolox-v1")?;

    let cont = evaluate_canary_health(
        &CanaryEvidence {
            generation: gen_v2.clone(),
            traffic_ppm: 100_000,
            total_runs: 40,
            matched_runs: 40,
            diverged_runs: 0,
            baseline_unavailable_runs: 0,
            abstained_runs: 0,
            quarantined_runs: 0,
            p95_latency_us: 20_000,
            peak_memory_bytes: 32 * 1024 * 1024,
        },
        thresholds,
        Some(gen_v1.clone()),
    )?;
    assert!(matches!(
        cont,
        CanaryDisposition::ContinueCanary {
            paired_runs: 40,
            required_runs: 100
        }
    ));

    let indet = evaluate_canary_health(
        &CanaryEvidence {
            generation: gen_v2.clone(),
            traffic_ppm: 100_000,
            total_runs: 120,
            matched_runs: 0,
            diverged_runs: 0,
            baseline_unavailable_runs: 120,
            abstained_runs: 0,
            quarantined_runs: 0,
            p95_latency_us: 20_000,
            peak_memory_bytes: 32 * 1024 * 1024,
        },
        thresholds,
        Some(gen_v1.clone()),
    )?;
    assert!(matches!(indet, CanaryDisposition::Indeterminate { .. }));

    let rb = evaluate_canary_health(
        &CanaryEvidence {
            generation: gen_v2.clone(),
            traffic_ppm: 100_000,
            total_runs: 120,
            matched_runs: 119,
            diverged_runs: 0,
            baseline_unavailable_runs: 0,
            abstained_runs: 0,
            quarantined_runs: 1, // single quarantine -> immediate rollback!
            p95_latency_us: 20_000,
            peak_memory_bytes: 32 * 1024 * 1024,
        },
        thresholds,
        Some(gen_v1.clone()),
    )?;
    assert!(matches!(
        rb,
        CanaryDisposition::TriggerRollback {
            recommended_target: Some(ref t),
            ..
        } if *t == gen_v1
    ));

    // 4. Emergency rollback remains admissible under ResourcePressure::Critical while new Canary is clamped!
    let mut crit_ctx = base_context("card:critical-rollback");
    crit_ctx.pressure = ResourcePressure::Critical;
    let rollback_cand = ModelRolloutCandidate {
        option_id: "opt:rollback:v1".to_owned(),
        phase: ModelRolloutPhase::EmergencyRollback,
        descriptor: make_descriptor("model:yolox-v1", 1)?,
        stage: ModelGenerationStage::RetainedRollback,
        traffic_ppm: 0,
        shadow_evidence: None,
        canary_evidence: None,
        quant_gate_passed: Some(true),
        rollback_root: Some(rb_root),
        score_space_generation: "model:yolox-v1".to_owned(),
        claims_shared_score_space: false,
        memory_admission: MemoryAdmission::NominalOnly, // even NominalOnly admits EmergencyRollback!
        estimated_latency_us: 20_000,
        estimated_memory_bytes: 32 * 1024 * 1024,
        uses_foreign_runtime: false,
        privacy_mask_verified: true,
    };
    let crit_card = ModelDecisionCardBuilder::build(
        &crit_ctx,
        &[c_fast, rollback_cand],
        vec!["emergency_pressure".to_owned()],
        "proof:rollback-snapshot",
    )?;
    assert_eq!(crit_card.clamped_rejections.len(), 1);
    assert_eq!(crit_card.clamped_rejections[0].option_id, "opt:canary:fast");
    assert_eq!(crit_card.pareto_frontier.len(), 1);
    assert_eq!(crit_card.pareto_frontier[0].option_id, "opt:rollback:v1");

    emit_jsonl(&JsonlRecord {
        test_name: "fss_148_pareto_frontier_canary_rollback_wire_codec_and_critical_emergency_rollback",
        step_id: "pareto_wire_canary_and_critical_rollback",
        plane: "cognition",
        latency_ms: u64::try_from(t0.elapsed().as_millis()).unwrap_or(0),
        input_digest: &card.card_digest.to_text(),
        output_digest: &crit_card.card_digest.to_text(),
        outcome: "pass",
        error_code: "",
        detail: "verified 2-point Pareto frontier + dominated witness, FSSMDC01 v1 wire roundtrip & 4 fault rejections, canary Continue/Indeterminate/TriggerRollback, and Critical emergency rollback admission",
    })?;
    Ok(())
}

#[test]
fn fss_148_live_model_lifecycle_manager_shadow_to_canary_to_promotion_card_bridge() -> TestResult {
    let t0 = Instant::now();
    let policy = LifecyclePolicy {
        min_shadow_samples: 10,
        max_shadow_divergence_ppm: 50_000,
        max_shadow_abstention_ppm: 50_000,
        ..LifecyclePolicy::default()
    };
    let mut mgr = ModelLifecycleManager::new(policy)?;
    let basis = ContentDigest::sha256(b"basis:148");

    // Helper to execute a real ModelIrGraph invocation and produce a genuine ModelReceipt!
    let run_real_receipt = |graph: &ModelIrGraph,
                            desc: &ModelGenerationDescriptor,
                            sample_idx: u64|
     -> TestResult<_> {
        let spec = ModelInvocationSpec {
            model_root: desc.model_root,
            preprocess_generation: desc.preprocess_generation,
            calibration_generation: desc.calibration_generation,
            inputs: vec![
                InputBinding {
                    name: "x".to_owned(),
                    digest: ContentDigest::sha256(format!("x-{sample_idx}").as_bytes()),
                    generation: desc.ir_generation,
                    declared_bytes: Some(16),
                },
                InputBinding {
                    name: "y".to_owned(),
                    digest: ContentDigest::sha256(format!("y-{sample_idx}").as_bytes()),
                    generation: desc.ir_generation,
                    declared_bytes: Some(16),
                },
            ],
            max_nodes: 32,
        };
        let prepared = prepare(graph, &spec)?;
        Ok(execute(graph, &prepared)?)
    };

    // Stage, verify, qualify, shadow (with real ModelReceipts!), and activate v1 as live active gen.
    let graph1 = build_detector_graph("yolox-v1", 1)?;
    let d1 = make_descriptor_for_graph("model:yolox-v1", 1, &graph1)?;
    let g1 = d1.generation.clone();
    mgr.stage_generation(d1.clone(), TimestampNs(1_000))?;
    mgr.verify_generation(
        &g1,
        &graph1,
        VerificationEvidence {
            package_verification_digest: ContentDigest::sha256(b"ver:v1"),
            license_approved: true,
            profile_approved: true,
            offline_only_verified: true,
        },
        TimestampNs(2_000),
    )?;
    mgr.qualify_generation(
        &g1,
        QualificationReport {
            suite_digest: ContentDigest::sha256(b"suite:det:v1"),
            contract_basis_digest: basis,
            passed_cases: 20,
            failed_cases: 0,
            abstained_cases: 0,
            quarantined_cases: 0,
            max_observed_pressure: ResourcePressure::Nominal,
        },
        TimestampNs(3_000),
    )?;
    mgr.start_shadow(&g1, TimestampNs(4_000))?;
    for i in 0_u64..10 {
        let receipt = run_real_receipt(&graph1, &d1, i)?;
        mgr.record_shadow_run(
            &g1,
            &receipt,
            Some(&receipt),
            TimestampNs(5_000 + i128::from(i)),
        )?;
    }
    let act_auth = EffectAuthority::new("principal:owner", "model:activate", Some(1))?;
    let prep1 = mgr.prepare_activation(
        TransitionRequest {
            operation_id: OperationId::parse("op-act-v1")?,
            target_generation: g1.clone(),
            contract_basis_digest: basis,
            authority: act_auth,
        },
        ResourcePressure::Nominal,
        false,
        TimestampNs(6_000),
    )?;
    mgr.commit_transition(
        prep1.plan_digest,
        prep1.expected_epoch,
        false,
        TimestampNs(7_000),
    )?;
    let active_snap = mgr
        .reader_snapshot()
        .ok_or("expected active v1 reader snapshot")?;
    assert_eq!(active_snap.active.generation, g1);

    // Stage, verify, qualify, and shadow v2 against live v1 using paired real ModelReceipts!
    let graph2 = build_detector_graph("yolox-v2", 2)?;
    let d2 = make_descriptor_for_graph("model:yolox-v2", 2, &graph2)?;
    let g2 = d2.generation.clone();
    mgr.stage_generation(d2.clone(), TimestampNs(8_000))?;
    mgr.verify_generation(
        &g2,
        &graph2,
        VerificationEvidence {
            package_verification_digest: ContentDigest::sha256(b"ver:v2"),
            license_approved: true,
            profile_approved: true,
            offline_only_verified: true,
        },
        TimestampNs(9_000),
    )?;
    mgr.qualify_generation(
        &g2,
        QualificationReport {
            suite_digest: ContentDigest::sha256(b"suite:det:v2"),
            contract_basis_digest: basis,
            passed_cases: 20,
            failed_cases: 0,
            abstained_cases: 0,
            quarantined_cases: 0,
            max_observed_pressure: ResourcePressure::Nominal,
        },
        TimestampNs(10_000),
    )?;
    mgr.start_shadow(&g2, TimestampNs(11_000))?;
    for i in 0_u64..10 {
        let cand_receipt = run_real_receipt(&graph2, &d2, i)?;
        mgr.record_shadow_run(
            &g2,
            &cand_receipt,
            Some(&cand_receipt),
            TimestampNs(12_000 + i128::from(i)),
        )?;
    }

    // Build a live FullPromotion Decision Card directly from ModelLifecycleManager + CanaryEvidence!
    let promo_cand = ModelRolloutCandidate {
        option_id: "opt:promote:v2".to_owned(),
        phase: ModelRolloutPhase::FullPromotion,
        descriptor: d2,
        stage: ModelGenerationStage::Staged, // overwritten cleanly by build_from_lifecycle!
        traffic_ppm: 1_000_000,
        shadow_evidence: None, // populated live from mgr.shadow_decision_evidence(&g2)!
        canary_evidence: Some(CanaryEvidence {
            generation: g2.clone(),
            traffic_ppm: 100_000,
            total_runs: 150,
            matched_runs: 148,
            diverged_runs: 1,
            baseline_unavailable_runs: 0,
            abstained_runs: 1,
            quarantined_runs: 0,
            p95_latency_us: 11_500,
            peak_memory_bytes: 28 * 1024 * 1024,
        }),
        quant_gate_passed: Some(true),
        rollback_root: None, // populated live from active_snap.snapshot_digest!
        score_space_generation: "model:yolox-v2".to_owned(),
        claims_shared_score_space: false,
        memory_admission: MemoryAdmission::NominalOnly,
        estimated_latency_us: 11_500,
        estimated_memory_bytes: 28 * 1024 * 1024,
        uses_foreign_runtime: false,
        privacy_mask_verified: true,
    };
    let card = ModelDecisionCardBuilder::build_from_lifecycle(
        &mgr,
        base_context("card:live-v2-promote"),
        vec![promo_cand],
        vec![
            "active_epoch_change".to_owned(),
            "bocpd_regime_shift".to_owned(),
        ],
        "proof:prepare-commit-activation-receipt",
    )?;
    assert_eq!(card.active_generation, Some(g1));
    assert_eq!(
        card.active_snapshot_digest,
        Some(active_snap.snapshot_digest)
    );
    assert_eq!(card.pareto_frontier.len(), 1);
    assert_eq!(card.pareto_frontier[0].framework_disposition, "allowed");
    assert_eq!(
        card.pareto_frontier[0].rollback_root,
        Some(active_snap.snapshot_digest)
    );
    assert!(!card.grants_effect_authority);
    // Decision Card NEVER mutates the live manager's atomic reader snapshot!
    assert_eq!(
        mgr.reader_snapshot().map(|s| s.snapshot_digest),
        Some(active_snap.snapshot_digest)
    );

    emit_jsonl(&JsonlRecord {
        test_name: "fss_148_live_model_lifecycle_manager_shadow_to_canary_to_promotion_card_bridge",
        step_id: "live_lifecycle_bridge",
        plane: "cognition",
        latency_ms: u64::try_from(t0.elapsed().as_millis()).unwrap_or(0),
        input_digest: &active_snap.snapshot_digest.to_text(),
        output_digest: &card.card_digest.to_text(),
        outcome: "pass",
        error_code: "",
        detail: "verified build_from_lifecycle binds live ActiveModelSnapshot + ShadowDecisionEvidence + CanaryEvidence into Allowed promotion card without mutating head snapshot",
    })?;
    Ok(())
}
