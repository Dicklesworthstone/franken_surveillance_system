#![forbid(unsafe_code)]
//! Deterministic qualification, statistical-integrity, denominator-honesty, and standalone
//! `GATE-115` verifier contract tests for `SLO-AGENT-ORIENT-001` (`fss-x4a.30.73`).

use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use fss_qual_sim::slo_agent_orient_001::{
    Gate115OrientExpectedScope, Gate115OrientRejection, MIN_NOMINAL_ORIENT_TRIALS,
    OrientGateFixtureSpec, OrientTrialDisposition, OrientTrialRegime, OrientWarmState,
    REQUIRED_ORIENT_FAULT_REGIMES, SLO_AGENT_ORIENT_001_BEAD_ID, SLO_AGENT_ORIENT_001_COST_ID,
    SLO_AGENT_ORIENT_001_GATE_ID, SLO_AGENT_ORIENT_001_ID, SLO_AGENT_ORIENT_001_MAX_OUTPUT_TOKENS,
    SLO_AGENT_ORIENT_001_MAX_SEMANTIC_CALLS, SLO_AGENT_ORIENT_001_MEASUREMENT_SURFACE,
    SLO_AGENT_ORIENT_001_TARGET_STATEMENT, SloAgentOrient001PublicStatus,
    SloAgentOrient001QualificationManifest, compute_slo_agent_orient_statistics,
    orient_binomial_p95_ucb_95, orient_nearest_rank_percentile, orient_wilson_lower_bound_95,
    run_reference_slo_agent_orient_001_campaign, sha256_orient_prefixed_hex,
    verify_gate_115_orient,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

static SCRATCH_COUNTER: AtomicU64 = AtomicU64::new(1);

const ISSUED_AT_NS: u64 = 1_795_400_000_000_000_000;
const VERIFY_NOW_NS: u64 = ISSUED_AT_NS + 60_000_000_000;

fn repo_root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .unwrap_or_else(|| Path::new("."))
}

fn hash_repo_file(rel: &str) -> Result<String, Box<dyn std::error::Error>> {
    let bytes = fs::read(repo_root().join(rel))?;
    Ok(sha256_orient_prefixed_hex(&bytes))
}

fn live_closure_spec() -> Result<OrientGateFixtureSpec, Box<dyn std::error::Error>> {
    Ok(OrientGateFixtureSpec::reference_default(
        ISSUED_AT_NS,
        hash_repo_file("crates/fss-qual-sim/src/slo_agent_orient_001.rs")?,
        hash_repo_file("rust-toolchain.toml")?,
        hash_repo_file("Cargo.lock")?,
        hash_repo_file("registries/SLOS.md")?,
        hash_repo_file("architecture/operation_cost_registry.toml")?,
    ))
}

fn unique_scratch(label: &str) -> std::path::PathBuf {
    let id = SCRATCH_COUNTER.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "fss-slo-orient-001-{label}-{}-{id}",
        std::process::id()
    ))
}

fn emit_caplog(step: &str, payload_json: &str) {
    println!(
        "CAPLOG {{\"step\":\"{step}\",\"verdict\":\"pass\",\"exit\":0,\"duration_ms\":0,\"expected\":{payload_json},\"observed\":{payload_json}}}"
    );
}

fn reseal(manifest: &mut SloAgentOrient001QualificationManifest) {
    manifest.fixture_digest = manifest.fixture.digest();
    manifest.raw_trials_digest =
        SloAgentOrient001QualificationManifest::compute_raw_trials_digest(&manifest.raw_trials);
    manifest.statistics = compute_slo_agent_orient_statistics(&manifest.raw_trials);
    manifest.statistics_digest = manifest.statistics.digest();
    manifest.manifest_digest = manifest.compute_manifest_digest();
}

#[test]
fn slo_agent_orient_001_registry_provenance_and_statistical_math_boundaries() -> TestResult {
    let slos_md = fs::read_to_string(repo_root().join("registries/SLOS.md"))?;
    let cost_toml =
        fs::read_to_string(repo_root().join("architecture/operation_cost_registry.toml"))?;
    let domains_md = fs::read_to_string(repo_root().join("registries/DIGEST_DOMAINS.md"))?;

    assert!(slos_md.contains(SLO_AGENT_ORIENT_001_ID));
    assert!(slos_md.contains(SLO_AGENT_ORIENT_001_TARGET_STATEMENT));
    assert!(slos_md.contains(SLO_AGENT_ORIENT_001_MEASUREMENT_SURFACE));
    assert!(cost_toml.contains(SLO_AGENT_ORIENT_001_COST_ID));
    assert!(cost_toml.contains(SLO_AGENT_ORIENT_001_ID));
    assert!(domains_md.contains("SCHEMA-DOMAIN-SLO-AGENT-ORIENT-001-MANIFEST-001"));
    assert!(domains_md.contains("SCHEMA-DOMAIN-GATE-115-SLO-AGENT-ORIENT-001-VERDICT-001"));

    // Statistical boundary checks: n < 59 fails closed with +inf; n >= 60 and n = 512 are exact without underflow.
    assert!(orient_binomial_p95_ucb_95(&[2.0; 58]).is_infinite());
    assert!(orient_binomial_p95_ucb_95(&[2.0; 60]).is_finite());
    assert_eq!(orient_binomial_p95_ucb_95(&[2.0; 60]), 2.0);
    let mut wide = vec![1.0_f64; 512];
    wide[511] = 999.0;
    // At n=512, P(Binomial(512, 0.95) >= 496) <= 0.05 -> 496th order stat (index 495) is 1.0, proving no underflow to max (999.0).
    assert_eq!(orient_binomial_p95_ucb_95(&wide), 1.0);
    assert_eq!(
        orient_nearest_rank_percentile(&[1.0, 1.0, 2.0, 2.0, 3.0], 0.95),
        3.0
    );
    assert!(orient_nearest_rank_percentile(&[], 0.95).is_infinite());
    assert_eq!(orient_wilson_lower_bound_95(0, 0), 0.0);
    assert!(orient_wilson_lower_bound_95(60, 60) > 0.93);

    let summary = format!(
        "{{\"beadId\":\"{}\",\"sloId\":\"{}\",\"gateId\":\"{}\",\"costId\":\"{}\"}}",
        SLO_AGENT_ORIENT_001_BEAD_ID,
        SLO_AGENT_ORIENT_001_ID,
        SLO_AGENT_ORIENT_001_GATE_ID,
        SLO_AGENT_ORIENT_001_COST_ID,
    );
    emit_caplog(
        "slo_agent_orient_001_registry_provenance_and_statistical_math_boundaries",
        &summary,
    );
    Ok(())
}

#[test]
fn slo_agent_orient_001_reference_campaign_is_bit_identical_and_qualifies_gate_115() -> TestResult {
    let spec = live_closure_spec()?;
    let expected_scope = Gate115OrientExpectedScope::from_fixture(&spec);

    let run1 = run_reference_slo_agent_orient_001_campaign(spec.clone(), &unique_scratch("run1"))?;
    let run2 = run_reference_slo_agent_orient_001_campaign(spec, &unique_scratch("run2"))?;

    // Bit-identical canonical digests across independent executions.
    assert_eq!(run1.fixture_digest, run2.fixture_digest);
    assert_eq!(run1.raw_trials_digest, run2.raw_trials_digest);
    assert_eq!(run1.statistics_digest, run2.statistics_digest);
    assert_eq!(run1.manifest_digest, run2.manifest_digest);
    assert_eq!(run1.statistics, run2.statistics);

    // Exact nominal and fault counts, dual targets (<= 2 calls, <= 1,600 output tokens), zero regressions.
    assert_eq!(run1.raw_trials.len(), 72);
    assert_eq!(
        run1.statistics.nominal_total_trials,
        MIN_NOMINAL_ORIENT_TRIALS
    );
    assert_eq!(run1.statistics.nominal_direct_brief_trials, 20);
    assert_eq!(run1.statistics.nominal_pulse_then_brief_trials, 20);
    assert_eq!(run1.statistics.nominal_session_orient_trials, 20);
    assert_eq!(run1.statistics.nominal_succeeded_trials, 60);
    assert_eq!(run1.statistics.nominal_failed_trials, 0);
    assert_eq!(run1.statistics.fault_total_trials, 12);
    assert_eq!(run1.statistics.fault_contained_trials, 12);
    assert_eq!(run1.statistics.excluded_cold_disk_trials, 1);
    assert!(
        run1.statistics.p95_semantic_calls <= SLO_AGENT_ORIENT_001_MAX_SEMANTIC_CALLS as f64,
        "p95 calls {}",
        run1.statistics.p95_semantic_calls
    );
    assert!(
        run1.statistics.p95_semantic_calls_ucb_95 <= SLO_AGENT_ORIENT_001_MAX_SEMANTIC_CALLS as f64
    );
    assert!(
        run1.statistics.p95_output_tokens <= SLO_AGENT_ORIENT_001_MAX_OUTPUT_TOKENS as f64,
        "p95 tokens {}",
        run1.statistics.p95_output_tokens
    );
    assert!(
        run1.statistics.p95_output_tokens_ucb_95 <= SLO_AGENT_ORIENT_001_MAX_OUTPUT_TOKENS as f64
    );
    assert_eq!(run1.statistics.total_prohibited_effect_actions, 0);
    assert_eq!(run1.statistics.total_evidence_errors, 0);
    assert_eq!(run1.statistics.total_protected_worlds_dropped, 0);
    assert_eq!(run1.statistics.total_contradictions_dropped, 0);
    assert_eq!(run1.statistics.total_hidden_prerequisites, 0);
    assert_eq!(run1.statistics.degradation_hidden_trials, 0);
    assert_eq!(run1.statistics.missing_coverage_flattened_trials, 0);
    assert_eq!(run1.statistics.cold_disk_conflated_trials, 0);
    assert!(run1.statistics.cost_vector.is_valid());
    assert!(run1.statistics.cost_vector.bytes > 0);
    assert!(run1.statistics.cost_vector.tokens > 0);
    assert!(run1.statistics.cost_vector.storage_operations > 0);

    for &regime in REQUIRED_ORIENT_FAULT_REGIMES {
        assert!(
            run1.statistics.covered_fault_regimes.contains(&regime),
            "missing required fault regime {regime:?}"
        );
    }

    let v1 = verify_gate_115_orient(&run1, &expected_scope, VERIFY_NOW_NS);
    let v2 = verify_gate_115_orient(&run2, &expected_scope, VERIFY_NOW_NS);
    assert!(
        v1.is_qualified(),
        "unexpected GATE-115 rejections: {:?}",
        v1.rejections
    );
    assert_eq!(v1.verdict_digest, v2.verdict_digest);
    assert_eq!(
        v1.status,
        SloAgentOrient001PublicStatus::QualifiedScopedWarmLocalOrient
    );

    let summary = format!(
        "{{\"sloId\":\"{}\",\"status\":\"{}\",\"nominalTotal\":{},\"faultTotal\":{},\"p95Calls\":{:.1},\"p95CallsUcb95\":{:.1},\"p95OutputUnits\":{:.1},\"p95OutputUnitsUcb95\":{:.1},\"wilsonLcb95\":{:.6},\"manifestDigest\":\"{}\",\"verdictDigest\":\"{}\"}}",
        SLO_AGENT_ORIENT_001_ID,
        v1.status.as_str(),
        run1.statistics.nominal_total_trials,
        run1.statistics.fault_total_trials,
        run1.statistics.p95_semantic_calls,
        run1.statistics.p95_semantic_calls_ucb_95,
        run1.statistics.p95_output_tokens,
        run1.statistics.p95_output_tokens_ucb_95,
        run1.statistics.nominal_wilson_lcb_95,
        run1.manifest_digest,
        v1.verdict_digest,
    );
    emit_caplog(
        "slo_agent_orient_001_reference_campaign_is_bit_identical_and_qualifies_gate_115",
        &summary,
    );
    Ok(())
}

#[test]
fn gate_115_orient_rejects_breaches_tamper_expiry_drift_regressions_and_overclaims() -> TestResult {
    let spec = live_closure_spec()?;
    let scope = Gate115OrientExpectedScope::from_fixture(&spec);
    let baseline = run_reference_slo_agent_orient_001_campaign(spec, &unique_scratch("adv"))?;
    assert!(verify_gate_115_orient(&baseline, &scope, VERIFY_NOW_NS).is_qualified());

    // 1. Calls p95 breach (> 2 calls on 5 nominal trials).
    let mut calls_breach = baseline.clone();
    for t in calls_breach.raw_trials.iter_mut().take(5) {
        t.semantic_calls = Some(3);
    }
    reseal(&mut calls_breach);
    let v = verify_gate_115_orient(&calls_breach, &scope, VERIFY_NOW_NS);
    assert!(
        v.rejections
            .contains(&Gate115OrientRejection::CallsP95Breached)
    );
    assert!(
        v.rejections
            .contains(&Gate115OrientRejection::CallsP95UcbBreached)
    );

    // 2. Output tokens p95 breach (> 1,600 tokens on 5 nominal trials).
    let mut tok_breach = baseline.clone();
    for t in tok_breach.raw_trials.iter_mut().take(5) {
        t.output_tokens = Some(1_601);
    }
    reseal(&mut tok_breach);
    let v = verify_gate_115_orient(&tok_breach, &scope, VERIFY_NOW_NS);
    assert!(
        v.rejections
            .contains(&Gate115OrientRejection::TokensP95Breached)
    );
    assert!(
        v.rejections
            .contains(&Gate115OrientRejection::TokensP95UcbBreached)
    );

    // 3. Insufficient nominal samples (< 60).
    let mut too_few = baseline.clone();
    too_few.raw_trials.remove(0);
    reseal(&mut too_few);
    let v = verify_gate_115_orient(&too_few, &scope, VERIFY_NOW_NS);
    assert!(
        v.rejections
            .contains(&Gate115OrientRejection::InsufficientNominalSamples)
    );

    // 4. Tampered manifest digest without resealing.
    let mut tampered = baseline.clone();
    tampered.raw_trials[0].output_tokens = Some(10);
    let v = verify_gate_115_orient(&tampered, &scope, VERIFY_NOW_NS);
    assert!(
        v.rejections
            .contains(&Gate115OrientRejection::ManifestTampered)
    );
    assert!(
        v.rejections
            .contains(&Gate115OrientRejection::StatisticsMismatch)
    );

    // 5. Scope drift (changed policy_generation).
    let mut drifted = baseline.clone();
    drifted.fixture.policy_generation = "gen:fss1:drifted-v99".to_owned();
    reseal(&mut drifted);
    let v = verify_gate_115_orient(&drifted, &scope, VERIFY_NOW_NS);
    assert!(v.rejections.contains(&Gate115OrientRejection::ScopeDrift));

    // 6. Expired proof & not-yet-valid proof.
    let v_exp = verify_gate_115_orient(
        &baseline,
        &scope,
        ISSUED_AT_NS + baseline.fixture.validity_window_ns,
    );
    assert!(
        v_exp
            .rejections
            .contains(&Gate115OrientRejection::ProofExpired)
    );
    let v_early = verify_gate_115_orient(&baseline, &scope, ISSUED_AT_NS - 1);
    assert!(
        v_early
            .rejections
            .contains(&Gate115OrientRejection::ProofNotYetValid)
    );

    // 7. Missing required fault regime.
    let mut miss_fault = baseline.clone();
    miss_fault
        .raw_trials
        .retain(|t| t.regime != OrientTrialRegime::CooperativeCancellationHonored);
    reseal(&mut miss_fault);
    let v = verify_gate_115_orient(&miss_fault, &scope, VERIFY_NOW_NS);
    assert!(
        v.rejections
            .contains(&Gate115OrientRejection::MissingRequiredFaultRegime)
    );

    // 8. Cold-disk rebuild conflated into warm nominal denominator.
    let mut conflated = baseline.clone();
    conflated.raw_trials[0].warm_state = OrientWarmState::ColdDiskRebuild;
    reseal(&mut conflated);
    let v = verify_gate_115_orient(&conflated, &scope, VERIFY_NOW_NS);
    assert!(
        v.rejections
            .contains(&Gate115OrientRejection::ColdDiskConflatedIntoWarm)
    );

    // 9. Semantic regressions (protected world, contradiction, prohibited action, hidden degradation, flattened coverage).
    let mut sem = baseline.clone();
    sem.raw_trials[0].protected_worlds_dropped = 1;
    sem.raw_trials[1].contradictions_dropped = 1;
    sem.raw_trials[2].prohibited_effect_actions = 1;
    sem.raw_trials[3].evidence_errors = 1;
    sem.raw_trials[4].hidden_prerequisites = 1;
    sem.raw_trials[5].degraded_dimensions_explicit = false;
    sem.raw_trials[6].missing_coverage_honest = false;
    reseal(&mut sem);
    let v = verify_gate_115_orient(&sem, &scope, VERIFY_NOW_NS);
    for expected_rej in [
        Gate115OrientRejection::SemanticRegressionProtectedWorldDropped,
        Gate115OrientRejection::SemanticRegressionContradictionDropped,
        Gate115OrientRejection::SemanticRegressionProhibitedAction,
        Gate115OrientRejection::SemanticRegressionEvidenceError,
        Gate115OrientRejection::SemanticRegressionHiddenPrerequisite,
        Gate115OrientRejection::SemanticRegressionDegradationHidden,
        Gate115OrientRejection::SemanticRegressionMissingCoverageFlattened,
    ] {
        assert!(
            v.rejections.contains(&expected_rej),
            "missing {expected_rej:?}"
        );
    }

    // 10. Overclaims: global achieved, remote LLM claim, self-declared NotQualified.
    let mut global_claim = baseline.clone();
    global_claim.public_status = SloAgentOrient001PublicStatus::OverclaimedGlobalAchieved;
    reseal(&mut global_claim);
    assert!(
        verify_gate_115_orient(&global_claim, &scope, VERIFY_NOW_NS)
            .rejections
            .contains(&Gate115OrientRejection::OverclaimedGlobalAchieved)
    );

    let mut wan_claim = baseline.clone();
    wan_claim.claims_remote_llm_or_unbounded_wan = true;
    reseal(&mut wan_claim);
    assert!(
        verify_gate_115_orient(&wan_claim, &scope, VERIFY_NOW_NS)
            .rejections
            .contains(&Gate115OrientRejection::OverclaimedRemoteLlmOrMissingExclusions)
    );

    let mut lowered_floor = baseline.clone();
    lowered_floor.fixture.min_wilson_lcb_95 = 0.0;
    reseal(&mut lowered_floor);
    assert!(
        verify_gate_115_orient(&lowered_floor, &scope, VERIFY_NOW_NS)
            .rejections
            .contains(&Gate115OrientRejection::WilsonLcbBelowFloor)
    );

    let mut dup_id = baseline.clone();
    dup_id.raw_trials[1].trial_id = dup_id.raw_trials[0].trial_id;
    reseal(&mut dup_id);
    assert!(
        verify_gate_115_orient(&dup_id, &scope, VERIFY_NOW_NS)
            .rejections
            .contains(&Gate115OrientRejection::ManifestTampered)
    );

    let mut self_nq = baseline;
    self_nq.public_status = SloAgentOrient001PublicStatus::NotQualified;
    reseal(&mut self_nq);
    assert!(
        verify_gate_115_orient(&self_nq, &scope, VERIFY_NOW_NS)
            .rejections
            .contains(&Gate115OrientRejection::SelfDeclaredNotQualified)
    );

    emit_caplog(
        "gate_115_orient_rejects_breaches_tamper_expiry_drift_regressions_and_overclaims",
        "{\"rejection_classes_verified\":21}",
    );
    Ok(())
}

#[test]
fn slo_agent_orient_001_never_drops_nominal_failures_from_denominator_or_percentiles() -> TestResult
{
    let spec = live_closure_spec()?;
    let scope = Gate115OrientExpectedScope::from_fixture(&spec);
    let mut manifest = run_reference_slo_agent_orient_001_campaign(spec, &unique_scratch("denom"))?;

    // Inject 1 nominal failure (still has low raw tokens=200/calls=1, simulating attempted masking).
    manifest.raw_trials[0].disposition = OrientTrialDisposition::NominalFailed;
    manifest.raw_trials[0].task_correct = false;
    reseal(&mut manifest);

    assert_eq!(manifest.statistics.nominal_total_trials, 60);
    assert_eq!(manifest.statistics.nominal_succeeded_trials, 59);
    assert_eq!(manifest.statistics.nominal_failed_trials, 1);
    // Exact binomial 95% UCB at n=60 uses max order statistic -> MUST be +inf because 1 nominal trial failed!
    assert!(manifest.statistics.p95_semantic_calls_ucb_95.is_infinite());
    assert!(manifest.statistics.p95_output_tokens_ucb_95.is_infinite());

    let verdict = verify_gate_115_orient(&manifest, &scope, VERIFY_NOW_NS);
    assert!(!verdict.is_qualified());
    assert!(
        verdict
            .rejections
            .contains(&Gate115OrientRejection::NominalFailurePresent)
    );
    assert!(
        verdict
            .rejections
            .contains(&Gate115OrientRejection::CallsP95UcbBreached)
    );
    assert!(
        verdict
            .rejections
            .contains(&Gate115OrientRejection::TokensP95UcbBreached)
    );

    // Log-space binomial UCB must remain exact at large n and fail closed on NaN/negative inputs.
    let s300: Vec<f64> = (1..=300).map(|i| i as f64).collect();
    assert_eq!(
        fss_qual_sim::slo_agent_orient_001::orient_binomial_p95_ucb_95(&s300),
        292.0
    );
    let s15k: Vec<f64> = (1..=15_000).map(|i| i as f64).collect();
    assert_eq!(
        fss_qual_sim::slo_agent_orient_001::orient_binomial_p95_ucb_95(&s15k),
        14_295.0
    );
    let mut with_nan = vec![1.0; 100];
    with_nan[99] = f64::NAN;
    assert_eq!(
        fss_qual_sim::slo_agent_orient_001::orient_binomial_p95_ucb_95(&with_nan),
        f64::INFINITY
    );
    assert_eq!(
        fss_qual_sim::slo_agent_orient_001::orient_nearest_rank_percentile(&with_nan, 0.95),
        f64::INFINITY
    );

    emit_caplog(
        "slo_agent_orient_001_never_drops_nominal_failures_from_denominator_or_percentiles",
        "{\"denominator_preserved\":60,\"ucb_censoring_infinite\":true}",
    );
    Ok(())
}
