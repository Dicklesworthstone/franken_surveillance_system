#![forbid(unsafe_code)]
//! Integration, legal-hold, cut-point crash-resume, statistical-integrity, and `GATE-120` verifier
//! contract tests for `SLO-DELETE-001` (`fss-x4a.30.72`).

use std::fs;
use std::path::Path;
use std::time::Instant;

use fss_reference::slo_delete_001::{
    BackendHoldClass, DEFAULT_LOCAL_POSIX_POLICY_DEADLINE_MS, DeletionGateFixtureSpec,
    DeletionTrialDisposition, DeletionTrialRegime, Gate120Delete001ExpectedScope,
    Gate120SloDelete001Rejection, MIN_NOMINAL_DELETION_TRIALS, REQUIRED_DELETION_FAULT_REGIMES,
    SLO_DELETE_001_BEAD_ID, SLO_DELETE_001_COST_ID, SLO_DELETE_001_GATE_ID, SLO_DELETE_001_ID,
    SLO_DELETE_001_LANE_ID, SLO_DELETE_001_MEASUREMENT_SURFACE, SLO_DELETE_001_SUPERSEDED_ID,
    SLO_DELETE_001_TARGET_STATEMENT, SloDelete001PublicStatus, SloDelete001QualificationManifest,
    binomial_p95_ucb_95, compute_slo_delete_001_statistics, nearest_rank_percentile,
    run_reference_slo_delete_001_campaign, sha256_prefixed_hex, verify_gate_120_slo_delete_001,
    wilson_lower_bound_95,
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

fn live_closure_spec() -> Result<DeletionGateFixtureSpec, Box<dyn std::error::Error>> {
    Ok(DeletionGateFixtureSpec::reference_default(
        ISSUED_AT_NS,
        hash_repo_file("crates/fss-reference/src/slo_delete_001.rs")?,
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

fn reseal(mut m: SloDelete001QualificationManifest) -> SloDelete001QualificationManifest {
    m.fixture_digest = m.fixture.digest();
    m.raw_trials_digest =
        SloDelete001QualificationManifest::compute_raw_trials_digest(&m.raw_trials);
    m.statistics = compute_slo_delete_001_statistics(&m.raw_trials);
    m.statistics_digest = m.statistics.digest();
    m.manifest_digest = m.compute_manifest_digest();
    m
}

#[test]
fn slo_delete_001_registry_provenance_matches_normative_files() -> TestResult {
    let start = Instant::now();
    let slos_md = fs::read_to_string(repo_root().join("registries/SLOS.md"))?;
    let cost_toml =
        fs::read_to_string(repo_root().join("architecture/operation_cost_registry.toml"))?;
    let qual_json =
        fs::read_to_string(repo_root().join("architecture/release_qualification.json"))?;

    assert!(slos_md.contains(SLO_DELETE_001_ID));
    assert!(slos_md.contains(SLO_DELETE_001_SUPERSEDED_ID));
    assert!(slos_md.contains(SLO_DELETE_001_TARGET_STATEMENT));
    assert!(slos_md.contains(SLO_DELETE_001_MEASUREMENT_SURFACE));
    assert!(cost_toml.contains(SLO_DELETE_001_COST_ID));
    assert!(cost_toml.contains(SLO_DELETE_001_ID));
    assert!(qual_json.contains(SLO_DELETE_001_LANE_ID));

    let slos_digest = hash_repo_file("registries/SLOS.md")?;
    emit_caplog(
        "slo_delete_001_registry_provenance_matches_normative_files",
        start,
        &slos_digest,
        "{\"slo_id\":\"SLO-DELETE-001\",\"superseded_id\":\"SLO-PRIVACY-001\",\"gate_id\":\"GATE-120\",\"lane_id\":\"QL-PRIVACY-001\",\"cost_id\":\"COST-DELETE-001\"}",
        "{\"slo_id\":\"SLO-DELETE-001\",\"superseded_id\":\"SLO-PRIVACY-001\",\"gate_id\":\"GATE-120\",\"lane_id\":\"QL-PRIVACY-001\",\"cost_id\":\"COST-DELETE-001\"}",
    );
    Ok(())
}

#[test]
fn slo_delete_001_reference_campaign_is_bit_identical_and_satisfies_gate_120() -> TestResult {
    let start = Instant::now();
    let spec = live_closure_spec()?;
    let expected_scope = Gate120Delete001ExpectedScope::from_fixture(&spec);
    let scratch1 = Path::new(env!("CARGO_TARGET_TMPDIR")).join("slo_delete_001_run1");
    let scratch2 = Path::new(env!("CARGO_TARGET_TMPDIR")).join("slo_delete_001_run2");

    let run1 = run_reference_slo_delete_001_campaign(spec.clone(), &scratch1)?;
    let run2 = run_reference_slo_delete_001_campaign(spec, &scratch2)?;

    // Exact bit-for-bit determinism across independent clean deployments.
    assert_eq!(run1.fixture_digest, run2.fixture_digest);
    assert_eq!(run1.raw_trials_digest, run2.raw_trials_digest);
    assert_eq!(run1.statistics_digest, run2.statistics_digest);
    assert_eq!(run1.manifest_digest, run2.manifest_digest);
    assert_eq!(run1.statistics, run2.statistics);
    assert_eq!(run1.bead_id, SLO_DELETE_001_BEAD_ID);

    assert_eq!(run1.raw_trials.len(), 70);
    assert_eq!(run1.statistics.nominal_total_trials, 60);
    assert_eq!(run1.statistics.nominal_by_hold_class, [20, 20, 20]);
    assert_eq!(run1.statistics.nominal_terminal_proof_trials, 40);
    assert_eq!(run1.statistics.nominal_explicit_blocker_trials, 20);
    assert_eq!(run1.statistics.nominal_failed_or_missed_trials, 0);
    assert_eq!(run1.statistics.fault_total_trials, 9);
    assert_eq!(run1.statistics.fault_contained_trials, 9);
    assert_eq!(run1.statistics.excluded_unsupported_backend_trials, 1);
    assert_eq!(run1.statistics.unclassified_failure_count, 0);
    assert!(run1.statistics.p95_closure_ms <= DEFAULT_LOCAL_POSIX_POLICY_DEADLINE_MS);
    assert!(run1.statistics.p95_closure_ucb_95_ms <= DEFAULT_LOCAL_POSIX_POLICY_DEADLINE_MS);
    assert!(run1.statistics.compliance_wilson_lcb_95 >= run1.fixture.min_compliance_wilson_lcb_95);
    assert!(run1.statistics.all_nominal_integrity_verified);
    assert!(run1.statistics.all_nominal_qualified_backend);

    for &regime in REQUIRED_DELETION_FAULT_REGIMES {
        assert!(
            run1.statistics.covered_fault_regimes.contains(&regime),
            "missing required fault/backend regime {regime:?}"
        );
    }

    let verdict = verify_gate_120_slo_delete_001(&run1, &expected_scope, VERIFY_NOW_NS)?;
    assert_eq!(verdict.gate_id, SLO_DELETE_001_GATE_ID);
    assert_eq!(verdict.lane_id, SLO_DELETE_001_LANE_ID);
    assert_eq!(verdict.slo_id, SLO_DELETE_001_ID);
    assert_eq!(verdict.verified_terminal_proofs, 40);
    assert_eq!(verdict.verified_explicit_blockers, 20);
    assert_eq!(
        verdict.certified_status,
        SloDelete001PublicStatus::QualifiedLocalPosixUnlinkAndHoldClasses
    );

    emit_caplog(
        "slo_delete_001_reference_campaign_is_bit_identical_and_satisfies_gate_120",
        start,
        &verdict.verdict_digest,
        "{\"terminal_proofs\":40,\"explicit_blockers\":20,\"hold_classes\":3,\"fault_and_backend_regimes\":10,\"deterministic\":true,\"gate_pass\":true}",
        "{\"terminal_proofs\":40,\"explicit_blockers\":20,\"hold_classes\":3,\"fault_and_backend_regimes\":10,\"deterministic\":true,\"gate_pass\":true}",
    );
    Ok(())
}

#[test]
fn gate_120_rejects_all_15_deletion_deadline_bypass_tamper_and_overclaim_classes() -> TestResult {
    let start = Instant::now();
    let spec = live_closure_spec()?;
    let expected_scope = Gate120Delete001ExpectedScope::from_fixture(&spec);
    let scratch = Path::new(env!("CARGO_TARGET_TMPDIR")).join("slo_delete_001_negatives");
    let base = run_reference_slo_delete_001_campaign(spec.clone(), &scratch)?;

    // 1. Registry / scope drift.
    let mut bad_scope = expected_scope.clone();
    bad_scope.slo_id = "SLO-OTHER-999".to_owned();
    assert!(matches!(
        verify_gate_120_slo_delete_001(&base, &bad_scope, VERIFY_NOW_NS),
        Err(Gate120SloDelete001Rejection::RegistryOrScopeDrift(_))
    ));

    // 2. Digest tamper mismatch.
    let mut m2 = base.clone();
    m2.manifest_digest = sha256_prefixed_hex(b"forged-delete-manifest");
    assert!(matches!(
        verify_gate_120_slo_delete_001(&m2, &expected_scope, VERIFY_NOW_NS),
        Err(Gate120SloDelete001Rejection::DigestTamperMismatch(
            "manifest_digest"
        ))
    ));

    // 3. Expired validity window.
    assert!(matches!(
        verify_gate_120_slo_delete_001(&base, &expected_scope, spec.expires_at_ns),
        Err(Gate120SloDelete001Rejection::ExpiredOrInvalidValidityWindow)
    ));

    // 4. Closure digest drift.
    let mut drifted_scope = expected_scope.clone();
    drifted_scope.lockfile_digest = sha256_prefixed_hex(b"drifted-lockfile");
    assert!(matches!(
        verify_gate_120_slo_delete_001(&base, &drifted_scope, VERIFY_NOW_NS),
        Err(Gate120SloDelete001Rejection::ClosureDigestDrift(
            "lockfile_digest"
        ))
    ));

    // 5. Insufficient nominal sample count (< 60).
    let mut m5 = base.clone();
    let mut kept = 0usize;
    m5.raw_trials.retain(|t| {
        if t.regime.is_nominal() {
            kept += 1;
            kept <= MIN_NOMINAL_DELETION_TRIALS - 5
        } else {
            true
        }
    });
    let m5 = reseal(m5);
    assert!(matches!(
        verify_gate_120_slo_delete_001(&m5, &expected_scope, VERIFY_NOW_NS),
        Err(Gate120SloDelete001Rejection::InsufficientOrUnboundedSamples)
    ));

    // 6. Missed policy deadline / failed nominal closure (zero tolerance!).
    let mut m6 = base.clone();
    m6.raw_trials[0].within_policy_deadline = false;
    let m6 = reseal(m6);
    assert!(matches!(
        verify_gate_120_slo_delete_001(&m6, &expected_scope, VERIFY_NOW_NS),
        Err(Gate120SloDelete001Rejection::PolicyDeadlineMissedOrClosureFailed)
    ));

    // 7. Nonparametric p95 / UCB latency bound breached (> 200 ms).
    let mut m7 = base.clone();
    for t in m7
        .raw_trials
        .iter_mut()
        .filter(|t| t.regime.is_nominal())
        .take(4)
    {
        t.closure_latency_ms = Some(260.0);
    }
    let m7 = reseal(m7);
    assert!(matches!(
        verify_gate_120_slo_delete_001(&m7, &expected_scope, VERIFY_NOW_NS),
        Err(Gate120SloDelete001Rejection::DeadlineLatencyBoundBreached)
    ));

    // 8. Compliance Wilson 95% LCB floor breached.
    let mut m8 = base.clone();
    m8.fixture.min_compliance_wilson_lcb_95 = 0.99;
    let m8 = reseal(m8);
    assert!(matches!(
        verify_gate_120_slo_delete_001(&m8, &expected_scope, VERIFY_NOW_NS),
        Err(Gate120SloDelete001Rejection::ComplianceConfidenceBelowFloor)
    ));

    // 9. Closure or legal-hold integrity broken.
    let mut m9 = base.clone();
    m9.raw_trials[0].closure_or_blocker_integrity_verified = false;
    let m9 = reseal(m9);
    assert!(matches!(
        verify_gate_120_slo_delete_001(&m9, &expected_scope, VERIFY_NOW_NS),
        Err(Gate120SloDelete001Rejection::ClosureOrBlockerIntegrityBroken)
    ));

    // 10. Forged statistics diverging from raw trials.
    let mut m10 = base.clone();
    m10.statistics.p95_closure_ms = 0.05;
    m10.statistics_digest = m10.statistics.digest();
    m10.manifest_digest = m10.compute_manifest_digest();
    assert!(matches!(
        verify_gate_120_slo_delete_001(&m10, &expected_scope, VERIFY_NOW_NS),
        Err(Gate120SloDelete001Rejection::StatisticsRecomputationDiverged)
    ));

    // 11. Missing mandatory fault/resume regime.
    let mut m11 = base.clone();
    m11.raw_trials
        .retain(|t| t.regime != DeletionTrialRegime::CrashCutPointResumesIdempotently);
    let m11 = reseal(m11);
    assert!(matches!(
        verify_gate_120_slo_delete_001(&m11, &expected_scope, VERIFY_NOW_NS),
        Err(Gate120SloDelete001Rejection::MissingOrFailedFaultRegime)
    ));

    // 12. Unsupported remote backend conflated into qualified local denominator.
    let mut m12 = base.clone();
    m12.raw_trials[0].backend_hold_class = BackendHoldClass::RemoteReplicaUnmanaged;
    let m12 = reseal(m12);
    assert!(matches!(
        verify_gate_120_slo_delete_001(&m12, &expected_scope, VERIFY_NOW_NS),
        Err(Gate120SloDelete001Rejection::UnsupportedBackendConflated)
    ));

    // 13. Overclaim: GlobalAchievedOverclaim OR cryptographic/remote erasure claim refused.
    let mut m13a = base.clone();
    m13a.public_status = SloDelete001PublicStatus::GlobalAchievedOverclaim;
    let m13a = reseal(m13a);
    assert!(matches!(
        verify_gate_120_slo_delete_001(&m13a, &expected_scope, VERIFY_NOW_NS),
        Err(Gate120SloDelete001Rejection::OverclaimRefused)
    ));
    let mut m13b = base.clone();
    m13b.claims_cryptographic_or_remote_erasure = true;
    let m13b = reseal(m13b);
    assert!(matches!(
        verify_gate_120_slo_delete_001(&m13b, &expected_scope, VERIFY_NOW_NS),
        Err(Gate120SloDelete001Rejection::OverclaimRefused)
    ));

    // 14. Invalid cost vector (zero processed bytes).
    let mut m14 = base.clone();
    for t in &mut m14.raw_trials {
        t.processed_bytes = 0;
    }
    let m14 = reseal(m14);
    assert!(matches!(
        verify_gate_120_slo_delete_001(&m14, &expected_scope, VERIFY_NOW_NS),
        Err(Gate120SloDelete001Rejection::InvalidCostVector)
    ));

    // 15. Unclassified failure present.
    let mut m15 = base.clone();
    m15.raw_trials[0].disposition = DeletionTrialDisposition::UnclassifiedFailure;
    let m15 = reseal(m15);
    assert!(matches!(
        verify_gate_120_slo_delete_001(&m15, &expected_scope, VERIFY_NOW_NS),
        Err(Gate120SloDelete001Rejection::UnclassifiedFailurePresent)
    ));

    emit_caplog(
        "gate_120_rejects_all_15_deletion_deadline_bypass_tamper_and_overclaim_classes",
        start,
        &base.manifest_digest,
        "{\"rejection_classes_verified\":15}",
        "{\"rejection_classes_verified\":15}",
    );
    Ok(())
}

#[test]
fn slo_delete_001_never_drops_deadline_breaches_and_segregates_remote_backends() -> TestResult {
    let start = Instant::now();
    assert!(binomial_p95_ucb_95(&[15.0; 59]).is_infinite());
    assert!((binomial_p95_ucb_95(&[15.0; 60]) - 15.0).abs() < 1e-12);
    assert!((nearest_rank_percentile(&[1.0, 2.0, 3.0, 4.0, 5.0], 0.95) - 5.0).abs() < 1e-12);
    assert!(wilson_lower_bound_95(60, 60) > 0.93);
    assert!(wilson_lower_bound_95(59, 60) < 0.93);

    let spec = live_closure_spec()?;
    let expected_scope = Gate120Delete001ExpectedScope::from_fixture(&spec);
    let scratch = Path::new(env!("CARGO_TARGET_TMPDIR")).join("slo_delete_001_degraded");
    let mut degraded = run_reference_slo_delete_001_campaign(spec, &scratch)?;
    for t in degraded
        .raw_trials
        .iter_mut()
        .filter(|t| t.regime.is_nominal())
        .take(4)
    {
        t.disposition = DeletionTrialDisposition::NominalClosureFailedOrMissedDeadline;
        t.within_policy_deadline = false;
        t.closure_latency_ms = None;
    }
    let degraded = reseal(degraded);

    assert_eq!(degraded.statistics.nominal_total_trials, 60);
    assert_eq!(degraded.statistics.nominal_failed_or_missed_trials, 4);
    assert_eq!(degraded.statistics.excluded_unsupported_backend_trials, 1);
    assert!(degraded.statistics.p95_closure_ms.is_infinite());
    assert!(verify_gate_120_slo_delete_001(&degraded, &expected_scope, VERIFY_NOW_NS).is_err());

    // Log-space binomial UCB must not underflow at n>=250 and preserves the n>=60 floor.
    assert_eq!(
        fss_reference::slo_delete_001::binomial_p95_ucb_95(&vec![1.0; 59]),
        f64::INFINITY
    );
    let s300: Vec<f64> = (1..=300).map(|i| i as f64).collect();
    assert_eq!(
        fss_reference::slo_delete_001::binomial_p95_ucb_95(&s300),
        292.0
    );
    let s15k: Vec<f64> = (1..=15_000).map(|i| i as f64).collect();
    assert_eq!(
        fss_reference::slo_delete_001::binomial_p95_ucb_95(&s15k),
        14_295.0
    );

    emit_caplog(
        "slo_delete_001_never_drops_deadline_breaches_and_segregates_remote_backends",
        start,
        &degraded.manifest_digest,
        "{\"nominal_total\":60,\"nominal_failed\":4,\"remote_excluded\":1,\"p95_infinite\":true,\"gate_rejected\":true}",
        "{\"nominal_total\":60,\"nominal_failed\":4,\"remote_excluded\":1,\"p95_infinite\":true,\"gate_rejected\":true}",
    );
    Ok(())
}
