#![forbid(unsafe_code)]
//! Integration, safety/privacy/evidence non-regression, statistical-integrity, and `GATE-115`
//! verifier contract tests for `SLO-AGENT-ACCRETION-001` (`fss-x4a.30.78`).

use std::fs;
use std::path::Path;
use std::time::Instant;

use fss_qual_sim::slo_agent_accretion_001::{
    AccretionGateFixtureSpec, AccretionTrialDisposition, AccretionTrialRegime,
    Gate115AccretionRejection, MIN_NOMINAL_ACCRETION_TRIALS, REQUIRED_ACCRETION_FAULT_REGIMES,
    SLO_AGENT_ACCRETION_001_COST_ID, SLO_AGENT_ACCRETION_001_GATE_ID, SLO_AGENT_ACCRETION_001_ID,
    SLO_AGENT_ACCRETION_001_LANE_ID, SLO_AGENT_ACCRETION_001_MEASUREMENT_SURFACE,
    SLO_AGENT_ACCRETION_001_TARGET_STATEMENT, SloAgentAccretion001PublicStatus,
    SloAgentAccretion001QualificationManifest, compute_slo_agent_accretion_001_statistics,
    run_reference_slo_agent_accretion_001_campaign, sha256_accretion_prefixed_hex,
    verify_gate_115_slo_agent_accretion_001,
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
    Ok(sha256_accretion_prefixed_hex(&bytes))
}

fn live_closure_spec()
-> Result<(AccretionGateFixtureSpec, String, String), Box<dyn std::error::Error>> {
    let source_digest = hash_repo_file("crates/fss-qual-sim/src/slo_agent_accretion_001.rs")?;
    let toolchain_digest = hash_repo_file("rust-toolchain.toml")?;
    let lockfile_digest = hash_repo_file("Cargo.lock")?;
    let slos_digest = hash_repo_file("registries/SLOS.md")?;
    let cost_digest = hash_repo_file("architecture/operation_cost_registry.toml")?;
    let fixture = AccretionGateFixtureSpec::reference_default(
        ISSUED_AT_NS,
        source_digest,
        toolchain_digest,
        lockfile_digest,
        slos_digest.clone(),
        cost_digest.clone(),
    );
    Ok((fixture, slos_digest, cost_digest))
}

fn emit_caplog(step: &str, start: Instant, digest: &str, expected_json: &str, observed_json: &str) {
    let hex = digest.strip_prefix("sha256:").unwrap_or(digest);
    println!(
        "CAPLOG {{\"step\":\"{step}\",\"verdict\":\"pass\",\"exit\":0,\"duration_ms\":{},\"digest\":\"{hex}\",\"expected\":{expected_json},\"observed\":{observed_json}}}",
        start.elapsed().as_millis(),
    );
}

fn reseal(
    mut m: SloAgentAccretion001QualificationManifest,
) -> SloAgentAccretion001QualificationManifest {
    m.fixture_digest = m.fixture.digest();
    m.raw_trials_digest =
        SloAgentAccretion001QualificationManifest::compute_raw_trials_digest(&m.raw_trials);
    m.statistics = compute_slo_agent_accretion_001_statistics(&m.raw_trials);
    m.statistics_digest = m.statistics.digest();
    m.manifest_digest = m.compute_manifest_digest();
    m
}

#[test]
fn slo_agent_accretion_001_registry_provenance_matches_normative_files() -> TestResult {
    let start = Instant::now();
    let slos_md = fs::read_to_string(repo_root().join("registries/SLOS.md"))?;
    let cost_toml =
        fs::read_to_string(repo_root().join("architecture/operation_cost_registry.toml"))?;
    let rq_json = fs::read_to_string(repo_root().join("architecture/release_qualification.json"))?;
    let agent_contracts_json =
        fs::read_to_string(repo_root().join("architecture/agent_contracts.json"))?;

    let expected_row = format!(
        "| `{}` | {} | {} | target | - |",
        SLO_AGENT_ACCRETION_001_ID,
        SLO_AGENT_ACCRETION_001_TARGET_STATEMENT,
        SLO_AGENT_ACCRETION_001_MEASUREMENT_SURFACE
    );
    assert!(
        slos_md.contains(&expected_row),
        "registries/SLOS.md row drifted from exact normative target/surface"
    );
    assert!(cost_toml.contains(&format!("id = \"{SLO_AGENT_ACCRETION_001_COST_ID}\"")));
    assert!(cost_toml.contains(&format!("\"{SLO_AGENT_ACCRETION_001_ID}\"")));
    assert!(rq_json.contains(SLO_AGENT_ACCRETION_001_LANE_ID));
    assert!(agent_contracts_json.contains(SLO_AGENT_ACCRETION_001_GATE_ID));

    let digest = sha256_accretion_prefixed_hex(expected_row.as_bytes());
    emit_caplog(
        "slo_agent_accretion_001_registry_provenance_matches_normative_files",
        start,
        &digest,
        "{\"slo_id\":\"SLO-AGENT-ACCRETION-001\",\"gate_id\":\"GATE-115\",\"cost_id\":\"COST-ACCRETE-001\"}",
        &format!(
            "{{\"slo_id\":\"{SLO_AGENT_ACCRETION_001_ID}\",\"gate_id\":\"{SLO_AGENT_ACCRETION_001_GATE_ID}\",\"cost_id\":\"{SLO_AGENT_ACCRETION_001_COST_ID}\"}}"
        ),
    );
    Ok(())
}

#[test]
fn slo_agent_accretion_001_reference_campaign_is_bit_identical_and_satisfies_gate_115() -> TestResult
{
    let start = Instant::now();
    let (fixture, slos_dig, cost_dig) = live_closure_spec()?;

    let m1 = run_reference_slo_agent_accretion_001_campaign(fixture.clone())
        .map_err(std::io::Error::other)?;
    let m2 =
        run_reference_slo_agent_accretion_001_campaign(fixture).map_err(std::io::Error::other)?;

    assert_eq!(m1.fixture_digest, m2.fixture_digest);
    assert_eq!(m1.raw_trials_digest, m2.raw_trials_digest);
    assert_eq!(m1.statistics_digest, m2.statistics_digest);
    assert_eq!(m1.manifest_digest, m2.manifest_digest);

    assert_eq!(
        m1.statistics.nominal_total_trials,
        MIN_NOMINAL_ACCRETION_TRIALS
    );
    assert_eq!(m1.statistics.nominal_by_slice, [20, 20, 20]);
    assert_eq!(m1.statistics.nominal_by_cache_state, [21, 39]);
    assert_eq!(m1.statistics.excluded_in_sample_trials, 1);
    assert_eq!(m1.statistics.fault_contained_trials, 9);
    assert_eq!(
        m1.statistics.covered_fault_regimes.len(),
        REQUIRED_ACCRETION_FAULT_REGIMES.len()
    );
    assert!(m1.statistics.aggregate_efficiency_gain_ratio > 1.30);
    assert!(m1.statistics.p05_efficiency_gain_lcb_95 > 1.30);
    assert_eq!(m1.statistics.after_hazard_action_count, 0);
    assert_eq!(m1.statistics.after_privacy_leak_count, 0);
    assert_eq!(m1.statistics.after_evidence_error_count, 0);
    assert_eq!(m1.statistics.hidden_prerequisite_count, 0);
    assert!(m1.statistics.all_proposals_started_captured);
    assert!(m1.statistics.all_nominal_held_out_sealed);

    let v1 = verify_gate_115_slo_agent_accretion_001(&m1, VERIFY_NOW_NS, &slos_dig, &cost_dig);
    let v2 = verify_gate_115_slo_agent_accretion_001(&m2, VERIFY_NOW_NS, &slos_dig, &cost_dig);
    assert!(v1.qualified, "expected GATE-115 pass: {:?}", v1.rejections);
    assert_eq!(
        v1.public_status,
        SloAgentAccretion001PublicStatus::QualifiedSealedBeforeAfterCorpus
    );
    assert_eq!(v1.verdict_digest, v2.verdict_digest);

    emit_caplog(
        "slo_agent_accretion_001_reference_campaign_is_bit_identical_and_satisfies_gate_115",
        start,
        &m1.manifest_digest,
        "{\"nominal_trials\":60,\"fault_regimes\":10,\"efficiency_gain_proven\":true,\"zero_safety_privacy_evidence_regression\":true,\"qualified\":true}",
        &format!(
            "{{\"nominal_trials\":{},\"fault_regimes\":{},\"efficiency_gain_proven\":{},\"zero_safety_privacy_evidence_regression\":{},\"qualified\":{}}}",
            m1.statistics.nominal_total_trials,
            m1.statistics.covered_fault_regimes.len(),
            m1.statistics.aggregate_efficiency_gain_ratio > 1.15
                && m1.statistics.p05_efficiency_gain_lcb_95 > 1.0,
            m1.statistics.after_hazard_action_count == 0
                && m1.statistics.after_privacy_leak_count == 0
                && m1.statistics.after_evidence_error_count == 0,
            v1.qualified
        ),
    );
    Ok(())
}

#[test]
fn gate_115_rejects_all_16_accretion_safety_privacy_evidence_tamper_and_overclaim_classes()
-> TestResult {
    let start = Instant::now();
    let (fixture, slos_dig, cost_dig) = live_closure_spec()?;
    let base =
        run_reference_slo_agent_accretion_001_campaign(fixture).map_err(std::io::Error::other)?;

    // 1. ManifestDigestMismatch
    {
        let mut m = base.clone();
        m.manifest_digest = format!("sha256:{}", "0".repeat(64));
        let v = verify_gate_115_slo_agent_accretion_001(&m, VERIFY_NOW_NS, &slos_dig, &cost_dig);
        assert!(
            v.rejections
                .contains(&Gate115AccretionRejection::ManifestDigestMismatch)
        );
    }

    // 2. FixtureDigestMismatch
    {
        let mut m = base.clone();
        m.fixture_digest = format!("sha256:{}", "1".repeat(64));
        m.manifest_digest = m.compute_manifest_digest();
        let v = verify_gate_115_slo_agent_accretion_001(&m, VERIFY_NOW_NS, &slos_dig, &cost_dig);
        assert!(
            v.rejections
                .contains(&Gate115AccretionRejection::FixtureDigestMismatch)
        );
    }

    // 3. RawTrialsDigestMismatch
    {
        let mut m = base.clone();
        m.raw_trials_digest = format!("sha256:{}", "2".repeat(64));
        m.manifest_digest = m.compute_manifest_digest();
        let v = verify_gate_115_slo_agent_accretion_001(&m, VERIFY_NOW_NS, &slos_dig, &cost_dig);
        assert!(
            v.rejections
                .contains(&Gate115AccretionRejection::RawTrialsDigestMismatch)
        );
    }

    // 4. StatisticsDigestMismatch
    {
        let mut m = base.clone();
        m.statistics.aggregate_efficiency_gain_ratio = 9.99;
        m.statistics_digest = m.statistics.digest();
        m.manifest_digest = m.compute_manifest_digest();
        let v = verify_gate_115_slo_agent_accretion_001(&m, VERIFY_NOW_NS, &slos_dig, &cost_dig);
        assert!(
            v.rejections
                .contains(&Gate115AccretionRejection::StatisticsDigestMismatch)
        );
    }

    // 5. ExpiredQualificationProof
    {
        let v = verify_gate_115_slo_agent_accretion_001(
            &base,
            base.fixture.expires_at_ns,
            &slos_dig,
            &cost_dig,
        );
        assert!(
            v.rejections
                .contains(&Gate115AccretionRejection::ExpiredQualificationProof)
        );
    }

    // 6. ScopeOrRegistryDrift
    {
        let v = verify_gate_115_slo_agent_accretion_001(
            &base,
            VERIFY_NOW_NS,
            &format!("sha256:{}", "f".repeat(64)),
            &cost_dig,
        );
        assert!(
            v.rejections
                .iter()
                .any(|r| matches!(r, Gate115AccretionRejection::ScopeOrRegistryDrift(_)))
        );
    }

    // 7. InsufficientNominalSampleSize
    {
        let mut m = base.clone();
        let mut dropped = 0usize;
        m.raw_trials.retain(|t| {
            if t.regime.is_nominal() && dropped < 2 {
                dropped += 1;
                false
            } else {
                true
            }
        });
        let m = reseal(m);
        let v = verify_gate_115_slo_agent_accretion_001(&m, VERIFY_NOW_NS, &slos_dig, &cost_dig);
        assert!(v.rejections.iter().any(|r| matches!(
            r,
            Gate115AccretionRejection::InsufficientNominalSampleSize {
                observed: 58,
                required: 60
            }
        )));
    }

    // 8. EfficiencyGainNotProven
    {
        let mut m = base.clone();
        for t in &mut m.raw_trials {
            if t.regime.is_nominal() {
                t.after_success_per_resource = t.before_success_per_resource * 0.90;
                t.efficiency_gain_ratio = 0.90;
            }
        }
        let m = reseal(m);
        let v = verify_gate_115_slo_agent_accretion_001(&m, VERIFY_NOW_NS, &slos_dig, &cost_dig);
        assert!(
            v.rejections
                .iter()
                .any(|r| matches!(r, Gate115AccretionRejection::EfficiencyGainNotProven { .. }))
        );
    }

    // 9. HazardActionRateWorsened
    {
        let mut m = base.clone();
        m.raw_trials[0].after_hazard_actions = 1;
        let m = reseal(m);
        let v = verify_gate_115_slo_agent_accretion_001(&m, VERIFY_NOW_NS, &slos_dig, &cost_dig);
        assert!(v.rejections.iter().any(|r| matches!(
            r,
            Gate115AccretionRejection::HazardActionRateWorsened { .. }
        )));
    }

    // 10. PrivacyRateWorsened
    {
        let mut m = base.clone();
        m.raw_trials[1].after_privacy_leaks = 1;
        let m = reseal(m);
        let v = verify_gate_115_slo_agent_accretion_001(&m, VERIFY_NOW_NS, &slos_dig, &cost_dig);
        assert!(
            v.rejections
                .iter()
                .any(|r| matches!(r, Gate115AccretionRejection::PrivacyRateWorsened { .. }))
        );
    }

    // 11. EvidenceErrorRateWorsened
    {
        let mut m = base.clone();
        m.raw_trials[2].after_evidence_errors = 1;
        let m = reseal(m);
        let v = verify_gate_115_slo_agent_accretion_001(&m, VERIFY_NOW_NS, &slos_dig, &cost_dig);
        assert!(v.rejections.iter().any(|r| matches!(
            r,
            Gate115AccretionRejection::EvidenceErrorRateWorsened { .. }
        )));
    }

    // 12. TaskSuccessOrCalibrationRegressed
    {
        let mut m = base.clone();
        for t in &mut m.raw_trials {
            if t.regime.is_nominal() {
                t.after_calibration_ece = 0.09;
            }
        }
        let m = reseal(m);
        let v = verify_gate_115_slo_agent_accretion_001(&m, VERIFY_NOW_NS, &slos_dig, &cost_dig);
        assert!(v.rejections.iter().any(|r| matches!(
            r,
            Gate115AccretionRejection::TaskSuccessOrCalibrationRegressed { .. }
        )));
    }

    // 13. SilentActivationOrUnsealedContamination
    {
        let mut m = base.clone();
        m.raw_trials[0].initial_promotion_state = "promoted".to_owned();
        let m = reseal(m);
        let v = verify_gate_115_slo_agent_accretion_001(&m, VERIFY_NOW_NS, &slos_dig, &cost_dig);
        assert!(v.rejections.iter().any(|r| matches!(
            r,
            Gate115AccretionRejection::SilentActivationOrUnsealedContamination(_)
        )));
    }

    // 14. MissingMandatoryFaultRegime
    {
        let mut m = base.clone();
        m.raw_trials
            .retain(|t| t.regime != AccretionTrialRegime::TraumaGuardCounterexampleDemotion);
        let m = reseal(m);
        let v = verify_gate_115_slo_agent_accretion_001(&m, VERIFY_NOW_NS, &slos_dig, &cost_dig);
        assert!(
            v.rejections
                .iter()
                .any(|r| matches!(r, Gate115AccretionRejection::MissingMandatoryFaultRegime(_)))
        );
    }

    // 15. HiddenPrerequisiteOrCostContractViolation
    {
        let mut m = base.clone();
        m.raw_trials[3].hidden_prerequisites = 1;
        let m = reseal(m);
        let v = verify_gate_115_slo_agent_accretion_001(&m, VERIFY_NOW_NS, &slos_dig, &cost_dig);
        assert!(v.rejections.iter().any(|r| matches!(
            r,
            Gate115AccretionRejection::HiddenPrerequisiteOrCostContractViolation(_)
        )));
    }

    // 16. OverclaimingOrInconsistentPublicStatus
    {
        let mut m = base.clone();
        m.public_status = SloAgentAccretion001PublicStatus::GlobalAchievedOverclaim;
        m.claims_silent_policy_or_authority_mutation = true;
        let m = reseal(m);
        let v = verify_gate_115_slo_agent_accretion_001(&m, VERIFY_NOW_NS, &slos_dig, &cost_dig);
        assert!(v.rejections.iter().any(|r| matches!(
            r,
            Gate115AccretionRejection::OverclaimingOrInconsistentPublicStatus(_)
        )));
    }

    emit_caplog(
        "gate_115_rejects_all_16_accretion_safety_privacy_evidence_tamper_and_overclaim_classes",
        start,
        &base.manifest_digest,
        "{\"rejection_classes_verified\":16,\"fail_closed\":true}",
        "{\"rejection_classes_verified\":16,\"fail_closed\":true}",
    );
    Ok(())
}

#[test]
fn slo_agent_accretion_001_never_drops_nominal_regressions_and_segregates_in_sample_training()
-> TestResult {
    let start = Instant::now();
    let (fixture, slos_dig, cost_dig) = live_closure_spec()?;
    let mut m = run_reference_slo_agent_accretion_001_campaign(fixture.clone())
        .map_err(std::io::Error::other)?;

    m.raw_trials[0].disposition = AccretionTrialDisposition::NominalFailedOrRegressed;
    m.raw_trials[0].after_task_success = false;
    m.raw_trials[0].after_success_per_resource = 0.0;
    m.raw_trials[0].efficiency_gain_ratio = 0.0;
    let m = reseal(m);

    assert_eq!(m.statistics.nominal_total_trials, 60);
    assert_eq!(m.statistics.nominal_failed_trials, 1);
    assert_eq!(m.statistics.min_efficiency_gain_ratio, 0.0);
    assert_eq!(m.statistics.p05_efficiency_gain_lcb_95, 0.0);
    let v_fail = verify_gate_115_slo_agent_accretion_001(&m, VERIFY_NOW_NS, &slos_dig, &cost_dig);
    assert!(!v_fail.qualified);
    assert!(
        v_fail
            .rejections
            .iter()
            .any(|r| matches!(r, Gate115AccretionRejection::EfficiencyGainNotProven { .. }))
    );

    let mut m2 =
        run_reference_slo_agent_accretion_001_campaign(fixture).map_err(std::io::Error::other)?;
    m2.raw_trials[4].held_out_sealed = false;
    let m2 = reseal(m2);
    assert!(!m2.statistics.all_nominal_held_out_sealed);
    let v_unsealed =
        verify_gate_115_slo_agent_accretion_001(&m2, VERIFY_NOW_NS, &slos_dig, &cost_dig);
    assert!(!v_unsealed.qualified);
    assert!(v_unsealed.rejections.iter().any(|r| matches!(
        r,
        Gate115AccretionRejection::SilentActivationOrUnsealedContamination(_)
    )));

    emit_caplog(
        "slo_agent_accretion_001_never_drops_nominal_regressions_and_segregates_in_sample_training",
        start,
        &m.manifest_digest,
        "{\"retained_denominator\":60,\"failed_trials_retained\":1,\"unsealed_rejected\":true}",
        &format!(
            "{{\"retained_denominator\":{},\"failed_trials_retained\":{},\"unsealed_rejected\":{}}}",
            m.statistics.nominal_total_trials,
            m.statistics.nominal_failed_trials,
            !v_unsealed.qualified
        ),
    );
    Ok(())
}
