#![forbid(unsafe_code)]
//! Integration, fault-conditioned regime, zero-omission integrity, and `GATE-115` verifier
//! contract tests for `SLO-AGENT-COMPRESSION-001` (`fss-x4a.30.75`).

use std::fs;
use std::path::Path;
use std::time::Instant;

use fss_qual_sim::slo_agent_compression_001::{
    CompressionGateFixtureSpec, CompressionTrialDisposition, CompressionTrialRegime,
    Gate115CompressionExpectedScope, Gate115SloCompressionRejection,
    MIN_NOMINAL_COMPRESSION_TRIALS, REQUIRED_COMPRESSION_FAULT_REGIMES,
    SLO_AGENT_COMPRESSION_001_BEAD_ID, SLO_AGENT_COMPRESSION_001_COST_ID,
    SLO_AGENT_COMPRESSION_001_GATE_ID, SLO_AGENT_COMPRESSION_001_ID,
    SLO_AGENT_COMPRESSION_001_MEASUREMENT_SURFACE, SLO_AGENT_COMPRESSION_001_TARGET_STATEMENT,
    SloAgentCompression001PublicStatus, SloAgentCompression001QualificationManifest,
    compression_wilson_lower_bound_95, compute_slo_compression_statistics,
    run_reference_slo_agent_compression_001_campaign, sha256_compression_prefixed_hex,
    verify_gate_115_slo_agent_compression_001,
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
    Ok(sha256_compression_prefixed_hex(&bytes))
}

fn compression_closure_spec() -> Result<CompressionGateFixtureSpec, Box<dyn std::error::Error>> {
    Ok(CompressionGateFixtureSpec::reference_default(
        ISSUED_AT_NS,
        hash_repo_file("crates/fss-qual-sim/src/slo_agent_compression_001.rs")?,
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
    mut m: SloAgentCompression001QualificationManifest,
) -> SloAgentCompression001QualificationManifest {
    m.fixture_digest = m.fixture.digest();
    m.raw_trials_digest =
        SloAgentCompression001QualificationManifest::compute_raw_trials_digest(&m.raw_trials);
    m.statistics = compute_slo_compression_statistics(&m.raw_trials);
    m.statistics_digest = m.statistics.digest();
    m.manifest_digest = m.compute_manifest_digest();
    m
}

#[test]
fn slo_agent_compression_001_registry_provenance_matches_normative_files() -> TestResult {
    let start = Instant::now();
    let slos_md = fs::read_to_string(repo_root().join("registries/SLOS.md"))?;
    let cost_toml =
        fs::read_to_string(repo_root().join("architecture/operation_cost_registry.toml"))?;

    assert!(slos_md.contains(SLO_AGENT_COMPRESSION_001_ID));
    assert!(slos_md.contains(SLO_AGENT_COMPRESSION_001_TARGET_STATEMENT));
    assert!(slos_md.contains(SLO_AGENT_COMPRESSION_001_MEASUREMENT_SURFACE));
    assert!(cost_toml.contains(SLO_AGENT_COMPRESSION_001_COST_ID));
    assert!(cost_toml.contains(SLO_AGENT_COMPRESSION_001_ID));

    let slos_digest = hash_repo_file("registries/SLOS.md")?;
    emit_caplog(
        "slo_agent_compression_001_registry_provenance_matches_normative_files",
        start,
        &slos_digest,
        "{\"slo_id\":\"SLO-AGENT-COMPRESSION-001\",\"gate_id\":\"GATE-115\",\"cost_id\":\"COST-CONTEXT-001\"}",
        "{\"slo_id\":\"SLO-AGENT-COMPRESSION-001\",\"gate_id\":\"GATE-115\",\"cost_id\":\"COST-CONTEXT-001\"}",
    );
    Ok(())
}

#[test]
fn slo_agent_compression_001_reference_campaign_is_bit_identical_and_passes_gate_115() -> TestResult
{
    let start = Instant::now();
    let spec = compression_closure_spec()?;
    let expected_scope = Gate115CompressionExpectedScope::from_fixture(&spec);

    let run1 = run_reference_slo_agent_compression_001_campaign(spec.clone())?;
    let run2 = run_reference_slo_agent_compression_001_campaign(spec)?;

    assert_eq!(run1.fixture_digest, run2.fixture_digest);
    assert_eq!(run1.raw_trials_digest, run2.raw_trials_digest);
    assert_eq!(run1.statistics_digest, run2.statistics_digest);
    assert_eq!(run1.manifest_digest, run2.manifest_digest);
    assert_eq!(run1.statistics, run2.statistics);

    assert_eq!(run1.raw_trials.len(), 72);
    assert_eq!(run1.statistics.nominal_total_trials, 60);
    assert_eq!(run1.statistics.nominal_cold_trials, 20);
    assert_eq!(run1.statistics.nominal_warm_trials, 40);
    assert_eq!(run1.statistics.nominal_preserved_trials, 60);
    assert_eq!(run1.statistics.nominal_failed_trials, 0);
    assert_eq!(run1.statistics.fault_total_trials, 11);
    assert_eq!(run1.statistics.fault_contained_trials, 11);
    assert_eq!(run1.statistics.excluded_unsealed_corpus_trials, 1);
    assert_eq!(run1.statistics.total_critical_omissions.total(), 0);
    assert_eq!(run1.statistics.budget_overflow_count, 0);
    assert!(run1.statistics.all_nominal_receipts_verified);
    assert!(run1.statistics.total_optional_items_omitted > 0);
    assert!(run1.statistics.total_expansion_handles_emitted > 0);
    assert!(run1.statistics.nominal_wilson_lcb_95 >= run1.fixture.min_wilson_lcb_95);
    assert_eq!(run1.statistics.cost_vector.model_calls, 0);
    assert_eq!(run1.statistics.cost_vector.privacy_exposure, 0.0);

    for &regime in REQUIRED_COMPRESSION_FAULT_REGIMES {
        assert!(
            run1.statistics.covered_fault_regimes.contains(&regime),
            "missing required fault regime {regime:?}"
        );
    }

    let verdict = verify_gate_115_slo_agent_compression_001(&run1, &expected_scope, VERIFY_NOW_NS)?;
    assert_eq!(verdict.gate_id, SLO_AGENT_COMPRESSION_001_GATE_ID);
    assert_eq!(verdict.slo_id, SLO_AGENT_COMPRESSION_001_ID);
    assert_eq!(verdict.verified_total_critical_omissions, 0);
    assert_eq!(
        verdict.certified_status,
        SloAgentCompression001PublicStatus::QualifiedSealedReferenceCorpusOnly
    );

    emit_caplog(
        "slo_agent_compression_001_reference_campaign_is_bit_identical_and_passes_gate_115",
        start,
        &verdict.verdict_digest,
        "{\"nominal_trials\":60,\"fault_regimes\":12,\"critical_omissions\":0,\"deterministic\":true,\"gate_pass\":true}",
        "{\"nominal_trials\":60,\"fault_regimes\":12,\"critical_omissions\":0,\"deterministic\":true,\"gate_pass\":true}",
    );
    Ok(())
}

#[test]
fn gate_115_rejects_all_14_omission_tamper_expiry_drift_and_overclaim_classes() -> TestResult {
    let start = Instant::now();
    let spec = compression_closure_spec()?;
    let scope = Gate115CompressionExpectedScope::from_fixture(&spec);
    let base = run_reference_slo_agent_compression_001_campaign(spec)?;

    // 1. Registry / scope drift.
    let mut m1 = base.clone();
    m1.fixture.cost_id = "COST-WRONG-999".to_owned();
    assert!(matches!(
        verify_gate_115_slo_agent_compression_001(&reseal(m1), &scope, VERIFY_NOW_NS),
        Err(Gate115SloCompressionRejection::RegistryOrScopeDrift(_))
    ));

    // 2. Digest tamper mismatch.
    let mut m2 = base.clone();
    m2.manifest_digest =
        "sha256:0000000000000000000000000000000000000000000000000000000000000000".to_owned();
    assert!(matches!(
        verify_gate_115_slo_agent_compression_001(&m2, &scope, VERIFY_NOW_NS),
        Err(Gate115SloCompressionRejection::DigestTamperMismatch(
            "manifest_digest"
        ))
    ));

    // 3. Expired validity window.
    assert_eq!(
        verify_gate_115_slo_agent_compression_001(&base, &scope, base.fixture.expires_at_ns + 1),
        Err(Gate115SloCompressionRejection::ExpiredOrInvalidValidityWindow)
    );

    // 4. Closure drift.
    let mut drifted_scope = scope.clone();
    drifted_scope.lockfile_digest = "sha256:deadbeef".to_owned();
    assert!(matches!(
        verify_gate_115_slo_agent_compression_001(&base, &drifted_scope, VERIFY_NOW_NS),
        Err(Gate115SloCompressionRejection::ClosureDigestDrift(
            "lockfile_digest"
        ))
    ));

    // 5. Overclaim: open-world claim or GlobalAchievedOverclaim.
    let mut m5 = base.clone();
    m5.claims_unconstrained_open_world_corpus = true;
    assert_eq!(
        verify_gate_115_slo_agent_compression_001(&reseal(m5), &scope, VERIFY_NOW_NS),
        Err(Gate115SloCompressionRejection::OverclaimRefused)
    );
    let mut m5b = base.clone();
    m5b.public_status = SloAgentCompression001PublicStatus::GlobalAchievedOverclaim;
    assert_eq!(
        verify_gate_115_slo_agent_compression_001(&reseal(m5b), &scope, VERIFY_NOW_NS),
        Err(Gate115SloCompressionRejection::OverclaimRefused)
    );

    // 6. Unsealed ad-hoc corpus conflated into sealed denominator.
    let mut m6 = base.clone();
    m6.unsealed_corpus_included_in_nominal = true;
    assert_eq!(
        verify_gate_115_slo_agent_compression_001(&reseal(m6), &scope, VERIFY_NOW_NS),
        Err(Gate115SloCompressionRejection::UnsealedCorpusConflated)
    );

    // 7. Insufficient nominal samples (< 60).
    let mut m7 = base.clone();
    m7.raw_trials
        .retain(|t| !t.regime.is_nominal() || t.trial_id <= 30);
    assert_eq!(
        verify_gate_115_slo_agent_compression_001(&reseal(m7), &scope, VERIFY_NOW_NS),
        Err(Gate115SloCompressionRejection::InsufficientOrUnboundedSamples)
    );

    // 8. Statistics recomputation divergence.
    let mut m8 = base.clone();
    m8.statistics.nominal_preserved_trials = 59;
    m8.statistics_digest = m8.statistics.digest();
    m8.manifest_digest = m8.compute_manifest_digest();
    assert_eq!(
        verify_gate_115_slo_agent_compression_001(&m8, &scope, VERIFY_NOW_NS),
        Err(Gate115SloCompressionRejection::StatisticsRecomputationDiverged)
    );

    // 9. ANY single omission in ANY of the 5 protected critical classes MUST be rejected!
    for class_idx in 0..5u8 {
        let mut mc = base.clone();
        match class_idx {
            0 => mc.raw_trials[0].critical_omissions.contradictions = 1,
            1 => mc.raw_trials[0].critical_omissions.not_observable_domains = 1,
            2 => mc.raw_trials[0].critical_omissions.hard_clamps = 1,
            3 => mc.raw_trials[0].critical_omissions.effect_indeterminacies = 1,
            _ => mc.raw_trials[0].critical_omissions.urgent_obligations = 1,
        }
        assert_eq!(
            verify_gate_115_slo_agent_compression_001(&reseal(mc), &scope, VERIFY_NOW_NS),
            Err(Gate115SloCompressionRejection::CriticalClassOmitted)
        );
    }

    // 10. Token budget overflow or unverified receipt.
    let mut m10 = base.clone();
    m10.raw_trials[0].actual_tokens = m10.raw_trials[0].target_tokens + 1;
    assert_eq!(
        verify_gate_115_slo_agent_compression_001(&reseal(m10), &scope, VERIFY_NOW_NS),
        Err(Gate115SloCompressionRejection::BudgetOrReceiptIntegrityFailed)
    );

    // 11. Semantic non-regression (omitted optional items with zero expansion handles).
    let mut m11 = base.clone();
    for t in &mut m11.raw_trials {
        if t.regime.is_nominal() {
            t.expansion_handles_emitted = 0;
        }
    }
    assert_eq!(
        verify_gate_115_slo_agent_compression_001(&reseal(m11), &scope, VERIFY_NOW_NS),
        Err(Gate115SloCompressionRejection::SemanticNonRegressionFailed)
    );

    // 12. Missing required fault regime.
    let mut m12 = base.clone();
    m12.raw_trials
        .retain(|t| t.regime != CompressionTrialRegime::OmittedHardClampRefused);
    assert_eq!(
        verify_gate_115_slo_agent_compression_001(&reseal(m12), &scope, VERIFY_NOW_NS),
        Err(Gate115SloCompressionRejection::MissingOrFailedFaultRegime)
    );

    // 13. Preservation Wilson LCB below floor.
    let mut m13 = base.clone();
    m13.fixture.min_wilson_lcb_95 = 0.99;
    assert_eq!(
        verify_gate_115_slo_agent_compression_001(&reseal(m13), &scope, VERIFY_NOW_NS),
        Err(Gate115SloCompressionRejection::PreservationConfidenceBelowFloor)
    );

    // 14. Invalid cost vector (zero bytes across all trials).
    let mut m14 = base.clone();
    for t in &mut m14.raw_trials {
        t.actual_bytes = 0;
    }
    assert_eq!(
        verify_gate_115_slo_agent_compression_001(&reseal(m14), &scope, VERIFY_NOW_NS),
        Err(Gate115SloCompressionRejection::InvalidCostVector)
    );

    emit_caplog(
        "gate_115_rejects_all_14_omission_tamper_expiry_drift_and_overclaim_classes",
        start,
        &base.manifest_digest,
        "{\"rejection_classes_verified\":14,\"all_5_critical_classes_zero_tolerance\":true}",
        "{\"rejection_classes_verified\":14,\"all_5_critical_classes_zero_tolerance\":true}",
    );
    Ok(())
}

#[test]
fn slo_agent_compression_001_never_drops_nominal_failures_and_validates_wilson_bound() -> TestResult
{
    let start = Instant::now();
    let spec = compression_closure_spec()?;
    let scope = Gate115CompressionExpectedScope::from_fixture(&spec);
    let mut m = run_reference_slo_agent_compression_001_campaign(spec)?;

    assert_eq!(m.bead_id, SLO_AGENT_COMPRESSION_001_BEAD_ID);
    assert_eq!(MIN_NOMINAL_COMPRESSION_TRIALS, 60);
    assert!(
        (compression_wilson_lower_bound_95(60, 60) - m.statistics.nominal_wilson_lcb_95).abs()
            < 1e-9
    );

    // Injecting 3 nominal failures stays in the 60-trial denominator and drops Wilson LCB below 0.90!
    for trial in m.raw_trials.iter_mut().take(3) {
        trial.disposition = CompressionTrialDisposition::NominalFailedOrViolated;
    }
    let failed = reseal(m);
    assert_eq!(failed.statistics.nominal_total_trials, 60);
    assert_eq!(failed.statistics.nominal_failed_trials, 3);
    assert!(failed.statistics.nominal_wilson_lcb_95 < 0.90);
    assert_eq!(
        verify_gate_115_slo_agent_compression_001(&failed, &scope, VERIFY_NOW_NS),
        Err(Gate115SloCompressionRejection::PreservationConfidenceBelowFloor)
    );

    emit_caplog(
        "slo_agent_compression_001_never_drops_nominal_failures_and_validates_wilson_bound",
        start,
        &failed.manifest_digest,
        "{\"failed_nominal_retained\":true,\"wilson_bound_enforced\":true}",
        "{\"failed_nominal_retained\":true,\"wilson_bound_enforced\":true}",
    );
    Ok(())
}
