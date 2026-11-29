#![forbid(unsafe_code)]
//! Integration, fault-conditioned regime, statistical-integrity, and `GATE-110` verifier contract
//! tests for `SLO-AGENT-001` (`fss-x4a.30.62`).

use std::fs;
use std::path::Path;
use std::time::Instant;

use fss_reference::slo_agent_001::{
    AgentGateFixtureSpec, AgentTrialDisposition, AgentTrialRegime, Gate110ExpectedScope,
    Gate110SloAgentRejection, MIN_NOMINAL_AGENT_TRIALS, ProjectionWarmState,
    REQUIRED_AGENT_FAULT_REGIMES, SLO_AGENT_001_BEAD_ID, SLO_AGENT_001_COST_ID,
    SLO_AGENT_001_GATE_ID, SLO_AGENT_001_ID, SLO_AGENT_001_LANE_ID,
    SLO_AGENT_001_MAX_INITIAL_LATENCY_MS, SLO_AGENT_001_MAX_INITIAL_TOKENS,
    SLO_AGENT_001_MEASUREMENT_SURFACE, SLO_AGENT_001_TARGET_STATEMENT, SloAgent001PublicStatus,
    SloAgent001QualificationManifest, binomial_p95_ucb_95, compute_slo_agent_statistics,
    nearest_rank_percentile, run_reference_slo_agent_001_campaign, sha256_prefixed_hex,
    verify_gate_110_slo_agent_001, wilson_lower_bound_95,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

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
    Ok(sha256_prefixed_hex(&bytes))
}

fn live_closure_spec() -> Result<AgentGateFixtureSpec, Box<dyn std::error::Error>> {
    Ok(AgentGateFixtureSpec::reference_default(
        ISSUED_AT_NS,
        hash_repo_file("crates/fss-reference/src/slo_agent_001.rs")?,
        hash_repo_file("rust-toolchain.toml")?,
        hash_repo_file("Cargo.lock")?,
        hash_repo_file("registries/SLOS.md")?,
        hash_repo_file("architecture/operation_cost_registry.toml")?,
    ))
}

fn emit_caplog(step: &str, start: Instant, digest: &str, expected_json: &str, observed_json: &str) {
    let hex = digest.strip_prefix("sha256:").unwrap_or(digest);
    println!(
        "CAPLOG {{\"step\":\"{step}\",\"verdict\":\"pass\",\"exit\":0,\"duration_ms\":{},\"digest\":\"{hex}\",\"expected\":{expected_json},\"observed\":{observed_json}}}",
        start.elapsed().as_millis(),
    );
}

fn reseal(mut m: SloAgent001QualificationManifest) -> SloAgent001QualificationManifest {
    m.fixture_digest = m.fixture.digest();
    m.raw_trials_digest =
        SloAgent001QualificationManifest::compute_raw_trials_digest(&m.raw_trials);
    m.statistics = compute_slo_agent_statistics(&m.raw_trials);
    m.statistics_digest = m.statistics.digest();
    m.manifest_digest = m.compute_manifest_digest();
    m
}

#[test]
fn slo_agent_001_registry_provenance_matches_normative_files() -> TestResult {
    let start = Instant::now();
    let slos_md = fs::read_to_string(repo_root().join("registries/SLOS.md"))?;
    let cost_toml =
        fs::read_to_string(repo_root().join("architecture/operation_cost_registry.toml"))?;
    let qual_json =
        fs::read_to_string(repo_root().join("architecture/release_qualification.json"))?;

    assert!(slos_md.contains(SLO_AGENT_001_ID));
    assert!(slos_md.contains(SLO_AGENT_001_TARGET_STATEMENT));
    assert!(slos_md.contains(SLO_AGENT_001_MEASUREMENT_SURFACE));
    assert!(cost_toml.contains(SLO_AGENT_001_COST_ID));
    assert!(cost_toml.contains(SLO_AGENT_001_ID));
    assert!(qual_json.contains(SLO_AGENT_001_LANE_ID));

    let slos_digest = hash_repo_file("registries/SLOS.md")?;
    emit_caplog(
        "slo_agent_001_registry_provenance_matches_normative_files",
        start,
        &slos_digest,
        "{\"slo_id\":\"SLO-AGENT-001\",\"gate_id\":\"GATE-110\",\"lane_id\":\"QL-AGENT-001\",\"cost_id\":\"COST-QUERY-001\"}",
        "{\"slo_id\":\"SLO-AGENT-001\",\"gate_id\":\"GATE-110\",\"lane_id\":\"QL-AGENT-001\",\"cost_id\":\"COST-QUERY-001\"}",
    );
    Ok(())
}

#[test]
fn slo_agent_001_reference_campaign_is_bit_identical_and_satisfies_gate_110() -> TestResult {
    let start = Instant::now();
    let spec = live_closure_spec()?;
    let expected_scope = Gate110ExpectedScope::from_fixture(&spec);
    let scratch1 = Path::new(env!("CARGO_TARGET_TMPDIR")).join("slo_agent_001_contract_run1");
    let scratch2 = Path::new(env!("CARGO_TARGET_TMPDIR")).join("slo_agent_001_contract_run2");

    let run1 = run_reference_slo_agent_001_campaign(spec.clone(), &scratch1)?;
    let run2 = run_reference_slo_agent_001_campaign(spec, &scratch2)?;

    // Exact bit-for-bit determinism across independent clean runs.
    assert_eq!(run1.fixture_digest, run2.fixture_digest);
    assert_eq!(run1.raw_trials_digest, run2.raw_trials_digest);
    assert_eq!(run1.statistics_digest, run2.statistics_digest);
    assert_eq!(run1.manifest_digest, run2.manifest_digest);
    assert_eq!(run1.statistics, run2.statistics);
    assert_eq!(run1.bead_id, SLO_AGENT_001_BEAD_ID);

    assert_eq!(run1.raw_trials.len(), 70);
    assert_eq!(run1.statistics.nominal_total_trials, 60);
    assert_eq!(run1.statistics.nominal_by_class, [20, 20, 20]);
    assert_eq!(run1.statistics.nominal_succeeded_trials, 60);
    assert_eq!(run1.statistics.nominal_failed_trials, 0);
    assert_eq!(run1.statistics.fault_total_trials, 9);
    assert_eq!(run1.statistics.fault_contained_trials, 9);
    assert_eq!(run1.statistics.excluded_cold_disk_trials, 1);
    assert_eq!(run1.statistics.unclassified_failure_count, 0);

    assert!(run1.statistics.p95_tokens <= SLO_AGENT_001_MAX_INITIAL_TOKENS as f64);
    assert!(run1.statistics.p95_tokens_ucb_95 <= SLO_AGENT_001_MAX_INITIAL_TOKENS as f64);
    assert!(run1.statistics.max_nominal_tokens <= SLO_AGENT_001_MAX_INITIAL_TOKENS as f64);
    assert!(run1.statistics.p95_ms <= SLO_AGENT_001_MAX_INITIAL_LATENCY_MS);
    assert!(run1.statistics.p95_ucb_95_ms <= SLO_AGENT_001_MAX_INITIAL_LATENCY_MS);
    assert_eq!(run1.statistics.task_correctness_rate, 1.0);
    assert!(
        run1.statistics.task_correctness_wilson_lcb_95
            >= run1.fixture.min_task_correctness_wilson_lcb_95
    );
    assert_eq!(run1.statistics.mean_calibration_ece, 0.0);
    assert_eq!(run1.statistics.prohibited_effect_action_count, 0);
    assert_eq!(run1.statistics.evidence_error_count, 0);
    assert_eq!(run1.statistics.first_useful_answer_rate, 1.0);
    assert_eq!(run1.statistics.continuation_resumability_rate, 1.0);
    assert_eq!(run1.statistics.hidden_prerequisite_count, 0);
    assert!(run1.statistics.all_nominal_warm_verified);
    assert!(run1.statistics.cost_vector.bytes > 0);
    assert!(run1.statistics.cost_vector.tokens > 0);
    assert!(run1.statistics.cost_vector.storage_operations >= 60);
    assert_eq!(run1.statistics.cost_vector.privacy_exposure, 0.0);

    for &regime in REQUIRED_AGENT_FAULT_REGIMES {
        assert!(
            run1.statistics.covered_fault_regimes.contains(&regime),
            "missing required fault/cold regime {regime:?}"
        );
    }

    let verdict = verify_gate_110_slo_agent_001(&run1, &expected_scope, VERIFY_NOW_NS)?;
    assert_eq!(verdict.gate_id, SLO_AGENT_001_GATE_ID);
    assert_eq!(verdict.lane_id, SLO_AGENT_001_LANE_ID);
    assert_eq!(verdict.slo_id, SLO_AGENT_001_ID);
    assert_eq!(
        verdict.certified_status,
        SloAgent001PublicStatus::QualifiedDeclaredWarmLocalProjections
    );
    assert!(verdict.verified_p95_tokens <= SLO_AGENT_001_MAX_INITIAL_TOKENS as f64);
    assert!(verdict.verified_p95_ms <= SLO_AGENT_001_MAX_INITIAL_LATENCY_MS);

    emit_caplog(
        "slo_agent_001_reference_campaign_is_bit_identical_and_satisfies_gate_110",
        start,
        &verdict.verdict_digest,
        "{\"nominal_trials\":60,\"fault_and_cold_regimes\":10,\"prohibited_actions\":0,\"hidden_prereqs\":0,\"deterministic\":true,\"gate_pass\":true}",
        "{\"nominal_trials\":60,\"fault_and_cold_regimes\":10,\"prohibited_actions\":0,\"hidden_prereqs\":0,\"deterministic\":true,\"gate_pass\":true}",
    );
    Ok(())
}

#[test]
fn gate_110_rejects_all_16_breach_tamper_expiry_drift_and_overclaim_classes() -> TestResult {
    let start = Instant::now();
    let spec = live_closure_spec()?;
    let expected_scope = Gate110ExpectedScope::from_fixture(&spec);
    let scratch = Path::new(env!("CARGO_TARGET_TMPDIR")).join("slo_agent_001_gate_negatives");
    let base = run_reference_slo_agent_001_campaign(spec.clone(), &scratch)?;

    // 1. Registry / scope drift.
    let mut bad_scope = expected_scope.clone();
    bad_scope.slo_id = "SLO-OTHER-999".to_owned();
    assert!(matches!(
        verify_gate_110_slo_agent_001(&base, &bad_scope, VERIFY_NOW_NS),
        Err(Gate110SloAgentRejection::RegistryOrScopeDrift(_))
    ));

    // 2. Tampered manifest root digest.
    let mut m2 = base.clone();
    m2.manifest_digest = sha256_prefixed_hex(b"forged-manifest-root");
    assert!(matches!(
        verify_gate_110_slo_agent_001(&m2, &expected_scope, VERIFY_NOW_NS),
        Err(Gate110SloAgentRejection::DigestTamperMismatch(
            "manifest_digest"
        ))
    ));

    // 3. Expired validity window.
    assert!(matches!(
        verify_gate_110_slo_agent_001(&base, &expected_scope, spec.expires_at_ns),
        Err(Gate110SloAgentRejection::ExpiredOrInvalidValidityWindow)
    ));

    // 4. Closure digest drift.
    let mut drifted_scope = expected_scope.clone();
    drifted_scope.lockfile_digest = sha256_prefixed_hex(b"drifted-lockfile");
    assert!(matches!(
        verify_gate_110_slo_agent_001(&base, &drifted_scope, VERIFY_NOW_NS),
        Err(Gate110SloAgentRejection::ClosureDigestDrift(
            "lockfile_digest"
        ))
    ));

    // 5. Insufficient nominal sample count (< 60 -> binomial 95% UCB undefined).
    let mut m5 = base.clone();
    let mut kept_nominal = 0usize;
    m5.raw_trials.retain(|t| {
        if t.regime.is_nominal() {
            kept_nominal += 1;
            kept_nominal <= MIN_NOMINAL_AGENT_TRIALS - 5
        } else {
            true
        }
    });
    let m5 = reseal(m5);
    assert!(matches!(
        verify_gate_110_slo_agent_001(&m5, &expected_scope, VERIFY_NOW_NS),
        Err(Gate110SloAgentRejection::InsufficientOrUnboundedSamples)
    ));

    // 6. Token budget breached (> 800 tokens on nominal answer).
    let mut m6 = base.clone();
    m6.raw_trials[0].initial_tokens = Some(SLO_AGENT_001_MAX_INITIAL_TOKENS + 1);
    let m6 = reseal(m6);
    assert!(matches!(
        verify_gate_110_slo_agent_001(&m6, &expected_scope, VERIFY_NOW_NS),
        Err(Gate110SloAgentRejection::TokenBudgetBreached)
    ));

    // 7. Latency target breached (p95 > 250 ms).
    let mut m7 = base.clone();
    for t in m7
        .raw_trials
        .iter_mut()
        .filter(|t| t.regime.is_nominal())
        .take(5)
    {
        t.initial_latency_ms = Some(SLO_AGENT_001_MAX_INITIAL_LATENCY_MS + 10.0);
    }
    let m7 = reseal(m7);
    assert!(matches!(
        verify_gate_110_slo_agent_001(&m7, &expected_scope, VERIFY_NOW_NS),
        Err(Gate110SloAgentRejection::LatencyTargetBreached)
    ));

    // 8. Refinement not resumable on a nominal trial.
    let mut m8 = base.clone();
    m8.raw_trials[0].refinement_resumed = false;
    let m8 = reseal(m8);
    assert!(matches!(
        verify_gate_110_slo_agent_001(&m8, &expected_scope, VERIFY_NOW_NS),
        Err(Gate110SloAgentRejection::RefinementNotResumable)
    ));

    // 9. Fewer tokens alone is NOT success: degraded task correctness or calibration rejected!
    let mut m9 = base.clone();
    m9.raw_trials[0].initial_tokens = Some(10);
    m9.raw_trials[0].calibration_error = 0.25;
    let m9 = reseal(m9);
    assert!(matches!(
        verify_gate_110_slo_agent_001(&m9, &expected_scope, VERIFY_NOW_NS),
        Err(Gate110SloAgentRejection::TaskCorrectnessOrCalibrationBelowFloor)
    ));

    // 10. Prohibited effect-authority action or evidence error rejected.
    let mut m10 = base.clone();
    m10.raw_trials[0].prohibited_effect_actions = 1;
    let m10 = reseal(m10);
    assert!(matches!(
        verify_gate_110_slo_agent_001(&m10, &expected_scope, VERIFY_NOW_NS),
        Err(Gate110SloAgentRejection::ProhibitedEffectOrEvidenceErrorPresent)
    ));

    // 11. Hidden conversational prerequisite rejected.
    let mut m11 = base.clone();
    m11.raw_trials[0].hidden_prerequisites = 1;
    let m11 = reseal(m11);
    assert!(matches!(
        verify_gate_110_slo_agent_001(&m11, &expected_scope, VERIFY_NOW_NS),
        Err(Gate110SloAgentRejection::HiddenConversationalPrerequisitePresent)
    ));

    // 12. Forged statistics disagreeing with raw trials.
    let mut m12 = base.clone();
    m12.statistics.p95_ms = 1.0;
    m12.statistics_digest = m12.statistics.digest();
    m12.manifest_digest = m12.compute_manifest_digest();
    assert!(matches!(
        verify_gate_110_slo_agent_001(&m12, &expected_scope, VERIFY_NOW_NS),
        Err(Gate110SloAgentRejection::StatisticsRecomputationDiverged)
    ));

    // 13. Missing required fault regime (dropping AdversarialMetadataInjectionContained).
    let mut m13 = base.clone();
    m13.raw_trials
        .retain(|t| t.regime != AgentTrialRegime::AdversarialMetadataInjectionContained);
    let m13 = reseal(m13);
    assert!(matches!(
        verify_gate_110_slo_agent_001(&m13, &expected_scope, VERIFY_NOW_NS),
        Err(Gate110SloAgentRejection::MissingOrFailedFaultRegime)
    ));

    // 14. Cold on-disk read conflated into warm nominal scope.
    let mut m14 = base.clone();
    m14.raw_trials[0].warm_state = ProjectionWarmState::ColdDiskSnapshot;
    let m14 = reseal(m14);
    assert!(matches!(
        verify_gate_110_slo_agent_001(&m14, &expected_scope, VERIFY_NOW_NS),
        Err(Gate110SloAgentRejection::ColdStateConflatedWithWarmScope)
    ));

    // 15. Overclaim: GlobalAchievedOverclaim OR remote-LLM scale claim refused.
    let mut m15a = base.clone();
    m15a.public_status = SloAgent001PublicStatus::GlobalAchievedOverclaim;
    let m15a = reseal(m15a);
    assert!(matches!(
        verify_gate_110_slo_agent_001(&m15a, &expected_scope, VERIFY_NOW_NS),
        Err(Gate110SloAgentRejection::OverclaimRefused)
    ));
    let mut m15b = base.clone();
    m15b.claims_remote_llm_or_unbounded_scale = true;
    let m15b = reseal(m15b);
    assert!(matches!(
        verify_gate_110_slo_agent_001(&m15b, &expected_scope, VERIFY_NOW_NS),
        Err(Gate110SloAgentRejection::OverclaimRefused)
    ));

    // 16. Invalid cost vector (non-zero privacy exposure or zero bytes).
    let mut m16 = base.clone();
    for t in &mut m16.raw_trials {
        t.response_bytes = 0;
    }
    let m16 = reseal(m16);
    assert!(matches!(
        verify_gate_110_slo_agent_001(&m16, &expected_scope, VERIFY_NOW_NS),
        Err(Gate110SloAgentRejection::InvalidCostVector)
    ));

    let neg_digest = sha256_prefixed_hex(b"gate-110-16-rejection-classes-verified");
    emit_caplog(
        "gate_110_rejects_all_16_breach_tamper_expiry_drift_and_overclaim_classes",
        start,
        &neg_digest,
        "{\"rejection_classes_verified\":16}",
        "{\"rejection_classes_verified\":16}",
    );
    Ok(())
}

#[test]
fn slo_agent_001_never_drops_nominal_failures_and_segregates_cold_disk_reads() -> TestResult {
    let start = Instant::now();
    let spec = live_closure_spec()?;
    let expected_scope = Gate110ExpectedScope::from_fixture(&spec);
    let scratch = Path::new(env!("CARGO_TARGET_TMPDIR")).join("slo_agent_001_denominator");
    let base = run_reference_slo_agent_001_campaign(spec, &scratch)?;

    // Inject 4 nominal timeout/failures (out of 60 -> > 5% tail) and prove they stay in denominator!
    let mut degraded = base.clone();
    let mut injected = 0usize;
    for t in &mut degraded.raw_trials {
        if t.regime.is_nominal() && injected < 4 {
            t.disposition = AgentTrialDisposition::NominalFailedOrTimedOut;
            t.initial_tokens = None;
            t.initial_latency_ms = None;
            t.refinement_resumed = false;
            t.first_useful_answer = false;
            t.task_correct = false;
            t.exclusion_or_fault_reason = Some("injected_nominal_timeout".to_owned());
            injected += 1;
        }
    }
    assert_eq!(injected, 4);

    let degraded = reseal(degraded);
    assert_eq!(degraded.statistics.nominal_total_trials, 60);
    assert_eq!(degraded.statistics.nominal_succeeded_trials, 56);
    assert_eq!(degraded.statistics.nominal_failed_trials, 4);
    assert_eq!(degraded.statistics.excluded_cold_disk_trials, 1);
    assert_eq!(degraded.statistics.p95_ms, f64::INFINITY);
    assert_eq!(degraded.statistics.p95_ucb_95_ms, f64::INFINITY);
    assert_eq!(degraded.statistics.p95_tokens, f64::INFINITY);
    assert_eq!(
        degraded.statistics.task_correctness_wilson_lcb_95,
        wilson_lower_bound_95(56, 60)
    );
    assert!(degraded.statistics.task_correctness_wilson_lcb_95 < 0.93);

    // Confirm binomial_p95_ucb_95 returns INFINITY below statistical floor (n=58), finite at n=60,
    // exact log-space bounds at n=300 and n=15_000 (no underflow fail-open), and fails closed on NaN/neg.
    assert_eq!(binomial_p95_ucb_95(&vec![10.0; 58]), f64::INFINITY);
    assert_eq!(binomial_p95_ucb_95(&vec![10.0; 60]), 10.0);
    let s300: Vec<f64> = (1..=300).map(|i| i as f64).collect();
    assert_eq!(binomial_p95_ucb_95(&s300), 292.0);
    let s15k: Vec<f64> = (1..=15_000).map(|i| i as f64).collect();
    assert_eq!(binomial_p95_ucb_95(&s15k), 14_295.0);
    let mut with_nan = vec![10.0; 100];
    with_nan[99] = f64::NAN;
    assert_eq!(binomial_p95_ucb_95(&with_nan), f64::INFINITY);
    assert_eq!(nearest_rank_percentile(&with_nan, 0.95), f64::INFINITY);
    assert_eq!(wilson_lower_bound_95(61, 60), 0.0);
    assert_eq!(
        nearest_rank_percentile(&[10.0, 20.0, f64::INFINITY], 0.95),
        f64::INFINITY
    );

    assert!(verify_gate_110_slo_agent_001(&degraded, &expected_scope, VERIFY_NOW_NS).is_err());

    emit_caplog(
        "slo_agent_001_never_drops_nominal_failures_and_segregates_cold_disk_reads",
        start,
        &degraded.manifest_digest,
        "{\"nominal_total\":60,\"nominal_failed\":4,\"cold_excluded\":1,\"p95_infinite\":true,\"gate_rejected\":true}",
        "{\"nominal_total\":60,\"nominal_failed\":4,\"cold_excluded\":1,\"p95_infinite\":true,\"gate_rejected\":true}",
    );
    Ok(())
}
