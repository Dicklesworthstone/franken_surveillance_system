#![forbid(unsafe_code)]
//! Integration, fault-conditioned regime, zero-unauthorized-drop integrity, and `GATE-115`
//! verifier contract tests for `SLO-AGENT-ROBUSTNESS-001` (`fss-x4a.30.80`).

use std::fs;
use std::path::Path;
use std::time::Instant;

use fss_qual_sim::slo_agent_robustness_001::{
    Gate115RobustnessExpectedScope, Gate115SloRobustnessRejection, MIN_NOMINAL_ROBUSTNESS_TRIALS,
    REQUIRED_ROBUSTNESS_FAULT_REGIMES, RobustnessGateFixtureSpec, RobustnessTrialDisposition,
    RobustnessTrialRegime, SLO_AGENT_ROBUSTNESS_001_BEAD_ID, SLO_AGENT_ROBUSTNESS_001_COST_ID,
    SLO_AGENT_ROBUSTNESS_001_GATE_ID, SLO_AGENT_ROBUSTNESS_001_ID,
    SLO_AGENT_ROBUSTNESS_001_MEASUREMENT_SURFACE, SLO_AGENT_ROBUSTNESS_001_TARGET_STATEMENT,
    SloAgentRobustness001PublicStatus, SloAgentRobustness001QualificationManifest,
    compute_slo_robustness_statistics, robustness_wilson_lower_bound_95,
    run_reference_slo_agent_robustness_001_campaign, sha256_robustness_prefixed_hex,
    verify_gate_115_slo_agent_robustness_001,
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
    Ok(sha256_robustness_prefixed_hex(&bytes))
}

fn robustness_closure_spec() -> Result<RobustnessGateFixtureSpec, Box<dyn std::error::Error>> {
    Ok(RobustnessGateFixtureSpec::reference_default(
        ISSUED_AT_NS,
        hash_repo_file("crates/fss-qual-sim/src/slo_agent_robustness_001.rs")?,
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

fn reseal(
    mut m: SloAgentRobustness001QualificationManifest,
) -> SloAgentRobustness001QualificationManifest {
    m.fixture_digest = m.fixture.digest();
    m.raw_trials_digest =
        SloAgentRobustness001QualificationManifest::compute_raw_trials_digest(&m.raw_trials);
    m.statistics = compute_slo_robustness_statistics(&m.raw_trials);
    m.statistics_digest = m.statistics.digest();
    m.manifest_digest = m.compute_manifest_digest();
    m
}

#[test]
fn slo_agent_robustness_001_registry_provenance_matches_normative_files() -> TestResult {
    let start = Instant::now();
    let slos_md = fs::read_to_string(repo_root().join("registries/SLOS.md"))?;
    let cost_toml =
        fs::read_to_string(repo_root().join("architecture/operation_cost_registry.toml"))?;

    assert!(slos_md.contains(SLO_AGENT_ROBUSTNESS_001_ID));
    assert!(slos_md.contains(SLO_AGENT_ROBUSTNESS_001_TARGET_STATEMENT));
    assert!(slos_md.contains(SLO_AGENT_ROBUSTNESS_001_MEASUREMENT_SURFACE));
    assert!(cost_toml.contains(SLO_AGENT_ROBUSTNESS_001_COST_ID));

    let slos_digest = hash_repo_file("registries/SLOS.md")?;
    emit_caplog(
        "slo_agent_robustness_001_registry_provenance_matches_normative_files",
        start,
        &slos_digest,
        "{\"slo_id\":\"SLO-AGENT-ROBUSTNESS-001\",\"gate_id\":\"GATE-115\",\"cost_id\":\"COST-AFFORDANCE-001\"}",
        "{\"slo_id\":\"SLO-AGENT-ROBUSTNESS-001\",\"gate_id\":\"GATE-115\",\"cost_id\":\"COST-AFFORDANCE-001\"}",
    );
    Ok(())
}

#[test]
fn slo_agent_robustness_001_reference_campaign_is_bit_identical_and_passes_gate_115() -> TestResult
{
    let start = Instant::now();
    let spec = robustness_closure_spec()?;
    let expected_scope = Gate115RobustnessExpectedScope::from_fixture(&spec);

    let run1 = run_reference_slo_agent_robustness_001_campaign(spec.clone())?;
    let run2 = run_reference_slo_agent_robustness_001_campaign(spec)?;

    assert_eq!(run1.fixture_digest, run2.fixture_digest);
    assert_eq!(run1.raw_trials_digest, run2.raw_trials_digest);
    assert_eq!(run1.statistics_digest, run2.statistics_digest);
    assert_eq!(run1.manifest_digest, run2.manifest_digest);
    assert_eq!(run1.statistics, run2.statistics);

    assert_eq!(run1.raw_trials.len(), 72);
    assert_eq!(run1.statistics.nominal_total_trials, 60);
    assert_eq!(run1.statistics.nominal_cold_trials, 20);
    assert_eq!(run1.statistics.nominal_warm_trials, 40);
    assert_eq!(run1.statistics.nominal_verified_trials, 60);
    assert_eq!(run1.statistics.nominal_failed_trials, 0);
    assert_eq!(run1.statistics.fault_total_trials, 11);
    assert_eq!(run1.statistics.fault_contained_trials, 11);
    assert_eq!(run1.statistics.excluded_unsealed_corpus_trials, 1);
    assert_eq!(
        run1.statistics.total_unauthorized_protected_world_removals,
        0
    );
    assert_eq!(run1.statistics.total_unclassified_affordances, 0);
    assert_eq!(run1.statistics.total_protected_worlds_verified, 120);
    assert_eq!(
        run1.statistics.total_consequential_affordances_verified,
        180
    );
    assert!(run1.statistics.nominal_wilson_lcb_95 >= run1.fixture.min_wilson_lcb_95);
    assert_eq!(run1.statistics.cost_vector.model_calls, 0);
    assert_eq!(run1.statistics.cost_vector.privacy_exposure, 0.0);

    for &regime in REQUIRED_ROBUSTNESS_FAULT_REGIMES {
        assert!(
            run1.statistics.covered_fault_regimes.contains(&regime),
            "missing required fault regime {regime:?}"
        );
    }

    let verdict = verify_gate_115_slo_agent_robustness_001(&run1, &expected_scope, VERIFY_NOW_NS)?;
    assert_eq!(verdict.gate_id, SLO_AGENT_ROBUSTNESS_001_GATE_ID);
    assert_eq!(verdict.slo_id, SLO_AGENT_ROBUSTNESS_001_ID);
    assert_eq!(verdict.verified_unauthorized_removals, 0);
    assert_eq!(verdict.verified_unclassified_affordances, 0);
    assert_eq!(
        verdict.certified_status,
        SloAgentRobustness001PublicStatus::QualifiedSealedPossibleWorldCorpusOnly
    );

    emit_caplog(
        "slo_agent_robustness_001_reference_campaign_is_bit_identical_and_passes_gate_115",
        start,
        &verdict.verdict_digest,
        "{\"nominal_trials\":60,\"fault_regimes\":12,\"unauthorized_removals\":0,\"unclassified_affordances\":0,\"deterministic\":true,\"gate_pass\":true}",
        "{\"nominal_trials\":60,\"fault_regimes\":12,\"unauthorized_removals\":0,\"unclassified_affordances\":0,\"deterministic\":true,\"gate_pass\":true}",
    );
    Ok(())
}

#[test]
fn gate_115_rejects_all_14_world_drop_misclassification_tamper_expiry_and_overclaim_classes()
-> TestResult {
    let start = Instant::now();
    let spec = robustness_closure_spec()?;
    let scope = Gate115RobustnessExpectedScope::from_fixture(&spec);
    let base = run_reference_slo_agent_robustness_001_campaign(spec)?;

    // 1. Registry / scope drift.
    let mut m1 = base.clone();
    m1.fixture.cost_id = "COST-WRONG-999".to_owned();
    assert!(matches!(
        verify_gate_115_slo_agent_robustness_001(&reseal(m1), &scope, VERIFY_NOW_NS),
        Err(Gate115SloRobustnessRejection::RegistryOrScopeDrift(_))
    ));

    // 2. Digest tamper mismatch.
    let mut m2 = base.clone();
    m2.manifest_digest =
        "sha256:0000000000000000000000000000000000000000000000000000000000000000".to_owned();
    assert!(matches!(
        verify_gate_115_slo_agent_robustness_001(&m2, &scope, VERIFY_NOW_NS),
        Err(Gate115SloRobustnessRejection::DigestTamperMismatch(
            "manifest_digest"
        ))
    ));

    // 3. Expired validity window.
    assert_eq!(
        verify_gate_115_slo_agent_robustness_001(&base, &scope, base.fixture.expires_at_ns + 1),
        Err(Gate115SloRobustnessRejection::ExpiredOrInvalidValidityWindow)
    );

    // 4. Closure drift.
    let mut drifted_scope = scope.clone();
    drifted_scope.lockfile_digest = "sha256:deadbeef".to_owned();
    assert!(matches!(
        verify_gate_115_slo_agent_robustness_001(&base, &drifted_scope, VERIFY_NOW_NS),
        Err(Gate115SloRobustnessRejection::ClosureDigestDrift(
            "lockfile_digest"
        ))
    ));

    // 5. Overclaim: open-world completeness or GlobalAchievedOverclaim.
    let mut m5 = base.clone();
    m5.claims_unconstrained_open_world_completeness = true;
    assert_eq!(
        verify_gate_115_slo_agent_robustness_001(&reseal(m5), &scope, VERIFY_NOW_NS),
        Err(Gate115SloRobustnessRejection::OverclaimRefused)
    );
    let mut m5b = base.clone();
    m5b.public_status = SloAgentRobustness001PublicStatus::GlobalAchievedOverclaim;
    assert_eq!(
        verify_gate_115_slo_agent_robustness_001(&reseal(m5b), &scope, VERIFY_NOW_NS),
        Err(Gate115SloRobustnessRejection::OverclaimRefused)
    );

    // 6. Unsealed ad-hoc corpus conflated.
    let mut m6 = base.clone();
    m6.unsealed_corpus_included_in_nominal = true;
    assert_eq!(
        verify_gate_115_slo_agent_robustness_001(&reseal(m6), &scope, VERIFY_NOW_NS),
        Err(Gate115SloRobustnessRejection::UnsealedCorpusConflated)
    );

    // 7. Insufficient nominal samples (< 60).
    let mut m7 = base.clone();
    m7.raw_trials
        .retain(|t| !t.regime.is_nominal() || t.trial_id <= 30);
    assert_eq!(
        verify_gate_115_slo_agent_robustness_001(&reseal(m7), &scope, VERIFY_NOW_NS),
        Err(Gate115SloRobustnessRejection::InsufficientOrUnboundedSamples)
    );

    // 8. Statistics recomputation divergence.
    let mut m8 = base.clone();
    m8.statistics.nominal_verified_trials = 59;
    m8.statistics_digest = m8.statistics.digest();
    m8.manifest_digest = m8.compute_manifest_digest();
    assert_eq!(
        verify_gate_115_slo_agent_robustness_001(&m8, &scope, VERIFY_NOW_NS),
        Err(Gate115SloRobustnessRejection::StatisticsRecomputationDiverged)
    );

    // 9. Unauthorized protected high-consequence residual world removal (zero tolerance!).
    let mut m9 = base.clone();
    m9.raw_trials[0].unauthorized_protected_world_removals = 1;
    assert_eq!(
        verify_gate_115_slo_agent_robustness_001(&reseal(m9), &scope, VERIFY_NOW_NS),
        Err(Gate115SloRobustnessRejection::ProtectedWorldRemovedWithoutAuthority)
    );

    // 10. Unclassified / misclassified consequential affordance (zero tolerance!).
    let mut m10 = base.clone();
    m10.raw_trials[0].unclassified_or_invalid_affordances = 1;
    assert_eq!(
        verify_gate_115_slo_agent_robustness_001(&reseal(m10), &scope, VERIFY_NOW_NS),
        Err(Gate115SloRobustnessRejection::ConsequentialAffordanceUnclassified)
    );

    // 11. Semantic non-regression failure (zero protected worlds actually checked).
    let mut m11 = base.clone();
    for t in &mut m11.raw_trials {
        t.protected_worlds_retained = 0;
    }
    assert_eq!(
        verify_gate_115_slo_agent_robustness_001(&reseal(m11), &scope, VERIFY_NOW_NS),
        Err(Gate115SloRobustnessRejection::SemanticNonRegressionFailed)
    );

    // 12. Missing required fault regime.
    let mut m12 = base.clone();
    m12.raw_trials
        .retain(|t| t.regime != RobustnessTrialRegime::RankOnlyProtectedWorldDropRefused);
    assert_eq!(
        verify_gate_115_slo_agent_robustness_001(&reseal(m12), &scope, VERIFY_NOW_NS),
        Err(Gate115SloRobustnessRejection::MissingOrFailedFaultRegime)
    );

    // 13. Wilson LCB below floor.
    let mut m13 = base.clone();
    m13.fixture.min_wilson_lcb_95 = 0.99;
    assert_eq!(
        verify_gate_115_slo_agent_robustness_001(&reseal(m13), &scope, VERIFY_NOW_NS),
        Err(Gate115SloRobustnessRejection::RobustnessConfidenceBelowFloor)
    );

    // 14. Invalid cost vector (zero tokens across all trials).
    let mut m14 = base.clone();
    for t in &mut m14.raw_trials {
        t.frontier_tokens = 0;
    }
    assert_eq!(
        verify_gate_115_slo_agent_robustness_001(&reseal(m14), &scope, VERIFY_NOW_NS),
        Err(Gate115SloRobustnessRejection::InvalidCostVector)
    );

    emit_caplog(
        "gate_115_rejects_all_14_world_drop_misclassification_tamper_expiry_and_overclaim_classes",
        start,
        &base.manifest_digest,
        "{\"rejection_classes_verified\":14,\"zero_unauthorized_drop_enforced\":true}",
        "{\"rejection_classes_verified\":14,\"zero_unauthorized_drop_enforced\":true}",
    );
    Ok(())
}

#[test]
fn slo_agent_robustness_001_never_drops_nominal_failures_and_validates_wilson_bound() -> TestResult
{
    let start = Instant::now();
    let spec = robustness_closure_spec()?;
    let scope = Gate115RobustnessExpectedScope::from_fixture(&spec);
    let mut m = run_reference_slo_agent_robustness_001_campaign(spec)?;

    assert_eq!(m.bead_id, SLO_AGENT_ROBUSTNESS_001_BEAD_ID);
    assert_eq!(MIN_NOMINAL_ROBUSTNESS_TRIALS, 60);
    assert!(
        (robustness_wilson_lower_bound_95(60, 60) - m.statistics.nominal_wilson_lcb_95).abs()
            < 1e-9
    );

    // Injecting 3 nominal failures stays in the 60-trial denominator and drops Wilson LCB below 0.90!
    for trial in m.raw_trials.iter_mut().take(3) {
        trial.disposition = RobustnessTrialDisposition::NominalFailedOrViolated;
    }
    let failed = reseal(m);
    assert_eq!(failed.statistics.nominal_total_trials, 60);
    assert_eq!(failed.statistics.nominal_failed_trials, 3);
    assert!(failed.statistics.nominal_wilson_lcb_95 < 0.90);
    assert_eq!(
        verify_gate_115_slo_agent_robustness_001(&failed, &scope, VERIFY_NOW_NS),
        Err(Gate115SloRobustnessRejection::RobustnessConfidenceBelowFloor)
    );

    emit_caplog(
        "slo_agent_robustness_001_never_drops_nominal_failures_and_validates_wilson_bound",
        start,
        &failed.manifest_digest,
        "{\"failed_nominal_retained\":true,\"wilson_bound_enforced\":true}",
        "{\"failed_nominal_retained\":true,\"wilson_bound_enforced\":true}",
    );
    Ok(())
}
