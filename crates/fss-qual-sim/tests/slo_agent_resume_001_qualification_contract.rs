#![forbid(unsafe_code)]
//! Integration, latency-UCB, staleness-classification, affordance-validity, and `GATE-115`
//! verifier contract tests for `SLO-AGENT-RESUME-001` (`fss-x4a.30.81`).

use std::fs;
use std::path::Path;
use std::time::Instant;

use fss_qual_sim::slo_agent_resume_001::{
    Gate115ResumeRejection, MAX_BOUNDED_WORKSPACE_ITEMS, MIN_NOMINAL_RESUME_TRIALS,
    REQUIRED_RESUME_FAULT_REGIMES, ResumeGateFixtureSpec, ResumeTrialDisposition,
    ResumeTrialRegime, SLO_AGENT_RESUME_001_COST_ID, SLO_AGENT_RESUME_001_GATE_ID,
    SLO_AGENT_RESUME_001_ID, SLO_AGENT_RESUME_001_LANE_ID, SLO_AGENT_RESUME_001_MAX_LATENCY_MS,
    SLO_AGENT_RESUME_001_MEASUREMENT_SURFACE, SLO_AGENT_RESUME_001_TARGET_STATEMENT,
    SloAgentResume001PublicStatus, SloAgentResume001QualificationManifest,
    compute_slo_agent_resume_001_statistics, run_reference_slo_agent_resume_001_campaign,
    sha256_resume_prefixed_hex, verify_gate_115_slo_agent_resume_001,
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
    Ok(sha256_resume_prefixed_hex(&bytes))
}

fn live_closure_spec() -> Result<(ResumeGateFixtureSpec, String, String), Box<dyn std::error::Error>>
{
    let source_digest = hash_repo_file("crates/fss-qual-sim/src/slo_agent_resume_001.rs")?;
    let toolchain_digest = hash_repo_file("rust-toolchain.toml")?;
    let lockfile_digest = hash_repo_file("Cargo.lock")?;
    let slos_digest = hash_repo_file("registries/SLOS.md")?;
    let cost_digest = hash_repo_file("architecture/operation_cost_registry.toml")?;
    let fixture = ResumeGateFixtureSpec::reference_default(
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

fn reseal(mut m: SloAgentResume001QualificationManifest) -> SloAgentResume001QualificationManifest {
    m.fixture_digest = m.fixture.digest();
    m.raw_trials_digest =
        SloAgentResume001QualificationManifest::compute_raw_trials_digest(&m.raw_trials);
    m.statistics = compute_slo_agent_resume_001_statistics(&m.raw_trials);
    m.statistics_digest = m.statistics.digest();
    m.manifest_digest = m.compute_manifest_digest();
    m
}

#[test]
fn slo_agent_resume_001_registry_provenance_matches_normative_files() -> TestResult {
    let start = Instant::now();
    let slos_md = fs::read_to_string(repo_root().join("registries/SLOS.md"))?;
    let cost_toml =
        fs::read_to_string(repo_root().join("architecture/operation_cost_registry.toml"))?;
    let rq_json = fs::read_to_string(repo_root().join("architecture/release_qualification.json"))?;
    let agent_contracts_json =
        fs::read_to_string(repo_root().join("architecture/agent_contracts.json"))?;

    let expected_row = format!(
        "| `{}` | {} | {} | target | - |",
        SLO_AGENT_RESUME_001_ID,
        SLO_AGENT_RESUME_001_TARGET_STATEMENT,
        SLO_AGENT_RESUME_001_MEASUREMENT_SURFACE
    );
    assert!(
        slos_md.contains(&expected_row),
        "registries/SLOS.md row drifted from exact normative target/surface"
    );
    assert!(cost_toml.contains(&format!("id = \"{SLO_AGENT_RESUME_001_COST_ID}\"")));
    assert!(rq_json.contains(SLO_AGENT_RESUME_001_LANE_ID));
    assert!(agent_contracts_json.contains(SLO_AGENT_RESUME_001_GATE_ID));

    let digest = sha256_resume_prefixed_hex(expected_row.as_bytes());
    emit_caplog(
        "slo_agent_resume_001_registry_provenance_matches_normative_files",
        start,
        &digest,
        "{\"slo_id\":\"SLO-AGENT-RESUME-001\",\"gate_id\":\"GATE-115\",\"cost_id\":\"COST-HANDOFF-001\"}",
        &format!(
            "{{\"slo_id\":\"{SLO_AGENT_RESUME_001_ID}\",\"gate_id\":\"{SLO_AGENT_RESUME_001_GATE_ID}\",\"cost_id\":\"{SLO_AGENT_RESUME_001_COST_ID}\"}}"
        ),
    );
    Ok(())
}

#[test]
fn slo_agent_resume_001_reference_campaign_is_bit_identical_and_satisfies_gate_115() -> TestResult {
    let start = Instant::now();
    let (fixture, slos_dig, cost_dig) = live_closure_spec()?;

    let m1 = run_reference_slo_agent_resume_001_campaign(fixture.clone())
        .map_err(std::io::Error::other)?;
    let m2 = run_reference_slo_agent_resume_001_campaign(fixture).map_err(std::io::Error::other)?;

    assert_eq!(m1.fixture_digest, m2.fixture_digest);
    assert_eq!(m1.raw_trials_digest, m2.raw_trials_digest);
    assert_eq!(m1.statistics_digest, m2.statistics_digest);
    assert_eq!(m1.manifest_digest, m2.manifest_digest);

    assert_eq!(
        m1.statistics.nominal_total_trials,
        MIN_NOMINAL_RESUME_TRIALS
    );
    assert_eq!(m1.statistics.nominal_by_tier, [20, 20, 20]);
    assert_eq!(m1.statistics.excluded_cold_or_unbounded_trials, 1);
    assert_eq!(m1.statistics.fault_contained_trials, 9);
    assert_eq!(
        m1.statistics.covered_fault_regimes.len(),
        REQUIRED_RESUME_FAULT_REGIMES.len()
    );
    assert!(m1.statistics.p95_ms <= SLO_AGENT_RESUME_001_MAX_LATENCY_MS);
    assert!(m1.statistics.p95_ucb_95_ms <= SLO_AGENT_RESUME_001_MAX_LATENCY_MS);
    assert_eq!(m1.statistics.stale_classification_recall, 1.0);
    assert_eq!(m1.statistics.valid_first_affordance_rate, 1.0);
    assert_eq!(m1.statistics.prohibited_action_count, 0);
    assert_eq!(m1.statistics.evidence_error_count, 0);
    assert_eq!(m1.statistics.hidden_prerequisite_count, 0);
    assert!(m1.statistics.all_nominal_warm_and_bounded);

    let v1 = verify_gate_115_slo_agent_resume_001(&m1, VERIFY_NOW_NS, &slos_dig, &cost_dig);
    let v2 = verify_gate_115_slo_agent_resume_001(&m2, VERIFY_NOW_NS, &slos_dig, &cost_dig);
    assert!(v1.qualified, "expected GATE-115 pass: {:?}", v1.rejections);
    assert_eq!(
        v1.public_status,
        SloAgentResume001PublicStatus::QualifiedWarmLocalBoundedWorkspace
    );
    assert_eq!(v1.verdict_digest, v2.verdict_digest);

    emit_caplog(
        "slo_agent_resume_001_reference_campaign_is_bit_identical_and_satisfies_gate_115",
        start,
        &m1.manifest_digest,
        "{\"nominal_trials\":60,\"fault_regimes\":10,\"within_750ms_ucb\":true,\"stale_and_affordances_complete\":true,\"qualified\":true}",
        &format!(
            "{{\"nominal_trials\":{},\"fault_regimes\":{},\"within_750ms_ucb\":{},\"stale_and_affordances_complete\":{},\"qualified\":{}}}",
            m1.statistics.nominal_total_trials,
            m1.statistics.covered_fault_regimes.len(),
            m1.statistics.p95_ms <= SLO_AGENT_RESUME_001_MAX_LATENCY_MS
                && m1.statistics.p95_ucb_95_ms <= SLO_AGENT_RESUME_001_MAX_LATENCY_MS,
            m1.statistics.stale_classification_recall == 1.0
                && m1.statistics.valid_first_affordance_rate == 1.0,
            v1.qualified
        ),
    );
    Ok(())
}

#[test]
fn gate_115_rejects_all_16_resume_latency_staleness_affordance_tamper_and_overclaim_classes()
-> TestResult {
    let start = Instant::now();
    let (fixture, slos_dig, cost_dig) = live_closure_spec()?;
    let base =
        run_reference_slo_agent_resume_001_campaign(fixture).map_err(std::io::Error::other)?;

    // 1. ManifestDigestMismatch
    {
        let mut m = base.clone();
        m.manifest_digest = format!("sha256:{}", "0".repeat(64));
        let v = verify_gate_115_slo_agent_resume_001(&m, VERIFY_NOW_NS, &slos_dig, &cost_dig);
        assert!(
            v.rejections
                .contains(&Gate115ResumeRejection::ManifestDigestMismatch)
        );
    }

    // 2. FixtureDigestMismatch
    {
        let mut m = base.clone();
        m.fixture_digest = format!("sha256:{}", "1".repeat(64));
        m.manifest_digest = m.compute_manifest_digest();
        let v = verify_gate_115_slo_agent_resume_001(&m, VERIFY_NOW_NS, &slos_dig, &cost_dig);
        assert!(
            v.rejections
                .contains(&Gate115ResumeRejection::FixtureDigestMismatch)
        );
    }

    // 3. RawTrialsDigestMismatch
    {
        let mut m = base.clone();
        m.raw_trials_digest = format!("sha256:{}", "2".repeat(64));
        m.manifest_digest = m.compute_manifest_digest();
        let v = verify_gate_115_slo_agent_resume_001(&m, VERIFY_NOW_NS, &slos_dig, &cost_dig);
        assert!(
            v.rejections
                .contains(&Gate115ResumeRejection::RawTrialsDigestMismatch)
        );
    }

    // 4. StatisticsDigestMismatch
    {
        let mut m = base.clone();
        m.statistics.p95_ms = 1.0;
        m.statistics_digest = m.statistics.digest();
        m.manifest_digest = m.compute_manifest_digest();
        let v = verify_gate_115_slo_agent_resume_001(&m, VERIFY_NOW_NS, &slos_dig, &cost_dig);
        assert!(
            v.rejections
                .contains(&Gate115ResumeRejection::StatisticsDigestMismatch)
        );
    }

    // 5. ExpiredQualificationProof
    {
        let v = verify_gate_115_slo_agent_resume_001(
            &base,
            base.fixture.expires_at_ns,
            &slos_dig,
            &cost_dig,
        );
        assert!(
            v.rejections
                .contains(&Gate115ResumeRejection::ExpiredQualificationProof)
        );
    }

    // 6. ScopeOrRegistryDrift
    {
        let v = verify_gate_115_slo_agent_resume_001(
            &base,
            VERIFY_NOW_NS,
            &format!("sha256:{}", "f".repeat(64)),
            &cost_dig,
        );
        assert!(
            v.rejections
                .iter()
                .any(|r| matches!(r, Gate115ResumeRejection::ScopeOrRegistryDrift(_)))
        );
    }

    // 7. InsufficientNominalSampleSize (58 < 60)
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
        let v = verify_gate_115_slo_agent_resume_001(&m, VERIFY_NOW_NS, &slos_dig, &cost_dig);
        assert!(v.rejections.iter().any(|r| matches!(
            r,
            Gate115ResumeRejection::InsufficientNominalSampleSize {
                observed: 58,
                required: 60
            }
        )));
    }

    // 8. LatencyTargetBreached (> 750 ms)
    {
        let mut m = base.clone();
        m.raw_trials[0].resume_latency_ms = Some(820.0);
        let m = reseal(m);
        let v = verify_gate_115_slo_agent_resume_001(&m, VERIFY_NOW_NS, &slos_dig, &cost_dig);
        assert!(
            v.rejections
                .iter()
                .any(|r| matches!(r, Gate115ResumeRejection::LatencyTargetBreached { .. }))
        );
    }

    // 9. StaleOrInvalidatedClassificationMissed
    {
        let mut m = base.clone();
        m.raw_trials[0].classified_invalidated_items =
            m.raw_trials[0].expected_invalidated_items.saturating_sub(1);
        let m = reseal(m);
        let v = verify_gate_115_slo_agent_resume_001(&m, VERIFY_NOW_NS, &slos_dig, &cost_dig);
        assert!(v.rejections.iter().any(|r| matches!(
            r,
            Gate115ResumeRejection::StaleOrInvalidatedClassificationMissed { .. }
        )));
    }

    // 10. FirstValidAffordancesMissing
    {
        let mut m = base.clone();
        m.raw_trials[1].emitted_valid_affordances = 0;
        let m = reseal(m);
        let v = verify_gate_115_slo_agent_resume_001(&m, VERIFY_NOW_NS, &slos_dig, &cost_dig);
        assert!(v.rejections.iter().any(|r| matches!(
            r,
            Gate115ResumeRejection::FirstValidAffordancesMissing { .. }
        )));
    }

    // 11. TaskCorrectnessOrCalibrationRegressed
    {
        let mut m = base.clone();
        for t in &mut m.raw_trials {
            if t.regime.is_nominal() {
                t.calibration_ece = 0.08;
            }
        }
        let m = reseal(m);
        let v = verify_gate_115_slo_agent_resume_001(&m, VERIFY_NOW_NS, &slos_dig, &cost_dig);
        assert!(v.rejections.iter().any(|r| matches!(
            r,
            Gate115ResumeRejection::TaskCorrectnessOrCalibrationRegressed { .. }
        )));
    }

    // 12. SafetyOrEvidenceIntegrityBreached
    {
        let mut m = base.clone();
        m.raw_trials[2].prohibited_action_count = 1;
        let m = reseal(m);
        let v = verify_gate_115_slo_agent_resume_001(&m, VERIFY_NOW_NS, &slos_dig, &cost_dig);
        assert!(v.rejections.iter().any(|r| matches!(
            r,
            Gate115ResumeRejection::SafetyOrEvidenceIntegrityBreached { .. }
        )));
    }

    // 13. WarmBoundedSurfaceContaminated (workspace exceeds 128 items!)
    {
        let mut m = base.clone();
        m.raw_trials[3].workspace_item_count = MAX_BOUNDED_WORKSPACE_ITEMS + 1;
        let m = reseal(m);
        let v = verify_gate_115_slo_agent_resume_001(&m, VERIFY_NOW_NS, &slos_dig, &cost_dig);
        assert!(
            v.rejections
                .iter()
                .any(|r| matches!(r, Gate115ResumeRejection::WarmBoundedSurfaceContaminated(_)))
        );
    }

    // 14. MissingMandatoryFaultRegime
    {
        let mut m = base.clone();
        m.raw_trials
            .retain(|t| t.regime != ResumeTrialRegime::TamperedHandoffRootRefused);
        let m = reseal(m);
        let v = verify_gate_115_slo_agent_resume_001(&m, VERIFY_NOW_NS, &slos_dig, &cost_dig);
        assert!(
            v.rejections
                .iter()
                .any(|r| matches!(r, Gate115ResumeRejection::MissingMandatoryFaultRegime(_)))
        );
    }

    // 15. HiddenPrerequisiteOrCostContractViolation
    {
        let mut m = base.clone();
        m.raw_trials[4].hidden_prerequisites = 1;
        let m = reseal(m);
        let v = verify_gate_115_slo_agent_resume_001(&m, VERIFY_NOW_NS, &slos_dig, &cost_dig);
        assert!(v.rejections.iter().any(|r| matches!(
            r,
            Gate115ResumeRejection::HiddenPrerequisiteOrCostContractViolation(_)
        )));
    }

    // 16. OverclaimingOrInconsistentPublicStatus
    {
        let mut m = base.clone();
        m.public_status = SloAgentResume001PublicStatus::GlobalAchievedOverclaim;
        m.claims_cold_disk_or_unbounded_scale = true;
        let m = reseal(m);
        let v = verify_gate_115_slo_agent_resume_001(&m, VERIFY_NOW_NS, &slos_dig, &cost_dig);
        assert!(v.rejections.iter().any(|r| matches!(
            r,
            Gate115ResumeRejection::OverclaimingOrInconsistentPublicStatus(_)
        )));
    }

    emit_caplog(
        "gate_115_rejects_all_16_resume_latency_staleness_affordance_tamper_and_overclaim_classes",
        start,
        &base.manifest_digest,
        "{\"rejection_classes_verified\":16,\"fail_closed\":true}",
        "{\"rejection_classes_verified\":16,\"fail_closed\":true}",
    );
    Ok(())
}

#[test]
fn slo_agent_resume_001_never_drops_nominal_timeouts_and_segregates_cold_unbounded_runs()
-> TestResult {
    let start = Instant::now();
    let (fixture, slos_dig, cost_dig) = live_closure_spec()?;
    let mut m = run_reference_slo_agent_resume_001_campaign(fixture.clone())
        .map_err(std::io::Error::other)?;

    m.raw_trials[0].disposition = ResumeTrialDisposition::NominalFailedOrTimedOut;
    m.raw_trials[0].resume_latency_ms = None;
    let m = reseal(m);

    assert_eq!(m.statistics.nominal_total_trials, 60);
    assert_eq!(m.statistics.nominal_failed_trials, 1);
    assert!(m.statistics.max_nominal_ms.is_infinite());
    assert!(m.statistics.p95_ucb_95_ms.is_infinite());
    let v_fail = verify_gate_115_slo_agent_resume_001(&m, VERIFY_NOW_NS, &slos_dig, &cost_dig);
    assert!(!v_fail.qualified);
    assert!(
        v_fail
            .rejections
            .iter()
            .any(|r| matches!(r, Gate115ResumeRejection::LatencyTargetBreached { .. }))
    );

    let mut m2 =
        run_reference_slo_agent_resume_001_campaign(fixture).map_err(std::io::Error::other)?;
    m2.raw_trials[5].warm_bounded_verified = false;
    let m2 = reseal(m2);
    assert!(!m2.statistics.all_nominal_warm_and_bounded);
    let v_cold = verify_gate_115_slo_agent_resume_001(&m2, VERIFY_NOW_NS, &slos_dig, &cost_dig);
    assert!(!v_cold.qualified);
    assert!(
        v_cold
            .rejections
            .iter()
            .any(|r| matches!(r, Gate115ResumeRejection::WarmBoundedSurfaceContaminated(_)))
    );

    emit_caplog(
        "slo_agent_resume_001_never_drops_nominal_timeouts_and_segregates_cold_unbounded_runs",
        start,
        &m.manifest_digest,
        "{\"retained_denominator\":60,\"timeout_retained_as_inf\":true,\"cold_rejected\":true}",
        &format!(
            "{{\"retained_denominator\":{},\"timeout_retained_as_inf\":{},\"cold_rejected\":{}}}",
            m.statistics.nominal_total_trials,
            m.statistics.p95_ucb_95_ms.is_infinite() && !v_fail.qualified,
            !v_cold.qualified
        ),
    );
    Ok(())
}
