#![forbid(unsafe_code)]
//! Integration, fault-conditioned regime, statistical-integrity, and `GATE-040` verifier contract
//! tests for `SLO-ARCHIVE-001` (`fss-x4a.30.65`).

use std::fs;
use std::path::Path;
use std::time::Instant;

use fss_publication::slo_archive_001::{
    ArchiveBackendAvailability, ArchiveRestoreGateFixtureSpec, ArchiveRestoreTrialDisposition,
    ArchiveRestoreTrialRegime, Gate040Archive001ExpectedScope, Gate040SloArchive001Rejection,
    MIN_NOMINAL_RESTORE_TRIALS, REQUIRED_ARCHIVE_RESTORE_FAULT_REGIMES, SLO_ARCHIVE_001_BEAD_ID,
    SLO_ARCHIVE_001_COST_ID, SLO_ARCHIVE_001_GATE_ID, SLO_ARCHIVE_001_ID, SLO_ARCHIVE_001_LANE_ID,
    SLO_ARCHIVE_001_MEASUREMENT_SURFACE, SLO_ARCHIVE_001_RETRIEVE_COST_ID,
    SLO_ARCHIVE_001_TARGET_STATEMENT, SloArchive001PublicStatus,
    SloArchive001QualificationManifest, binomial_p95_ucb_95, compute_slo_archive_001_statistics,
    nearest_rank_percentile, run_reference_slo_archive_001_campaign, sha256_prefixed_hex,
    verify_gate_040_slo_archive_001, wilson_lower_bound_95,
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

fn live_closure_spec() -> Result<ArchiveRestoreGateFixtureSpec, Box<dyn std::error::Error>> {
    Ok(ArchiveRestoreGateFixtureSpec::reference_default(
        ISSUED_AT_NS,
        hash_repo_file("crates/fss-publication/src/slo_archive_001.rs")?,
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

fn reseal(mut m: SloArchive001QualificationManifest) -> SloArchive001QualificationManifest {
    m.fixture_digest = m.fixture.digest();
    m.raw_trials_digest =
        SloArchive001QualificationManifest::compute_raw_trials_digest(&m.raw_trials);
    m.statistics = compute_slo_archive_001_statistics(&m.raw_trials);
    m.statistics_digest = m.statistics.digest();
    m.manifest_digest = m.compute_manifest_digest();
    m
}

#[test]
fn slo_archive_001_registry_provenance_matches_normative_files() -> TestResult {
    let start = Instant::now();
    let slos_md = fs::read_to_string(repo_root().join("registries/SLOS.md"))?;
    let cost_toml =
        fs::read_to_string(repo_root().join("architecture/operation_cost_registry.toml"))?;
    let qual_json =
        fs::read_to_string(repo_root().join("architecture/release_qualification.json"))?;

    assert!(slos_md.contains(SLO_ARCHIVE_001_ID));
    assert!(slos_md.contains(SLO_ARCHIVE_001_TARGET_STATEMENT));
    assert!(slos_md.contains(SLO_ARCHIVE_001_MEASUREMENT_SURFACE));
    assert!(cost_toml.contains(SLO_ARCHIVE_001_COST_ID));
    assert!(cost_toml.contains(SLO_ARCHIVE_001_RETRIEVE_COST_ID));
    assert!(cost_toml.contains(SLO_ARCHIVE_001_ID));
    assert!(qual_json.contains(SLO_ARCHIVE_001_LANE_ID));

    let slos_digest = hash_repo_file("registries/SLOS.md")?;
    emit_caplog(
        "slo_archive_001_registry_provenance_matches_normative_files",
        start,
        &slos_digest,
        "{\"slo_id\":\"SLO-ARCHIVE-001\",\"gate_id\":\"GATE-040\",\"lane_id\":\"QL-ARCHIVE-001\",\"cost_id\":\"COST-ARCHIVE-001\"}",
        "{\"slo_id\":\"SLO-ARCHIVE-001\",\"gate_id\":\"GATE-040\",\"lane_id\":\"QL-ARCHIVE-001\",\"cost_id\":\"COST-ARCHIVE-001\"}",
    );
    Ok(())
}

#[test]
fn slo_archive_001_reference_campaign_is_bit_identical_and_satisfies_gate_040() -> TestResult {
    let start = Instant::now();
    let spec = live_closure_spec()?;
    let expected_scope = Gate040Archive001ExpectedScope::from_fixture(&spec);
    let scratch1 = Path::new(env!("CARGO_TARGET_TMPDIR")).join("slo_archive_001_run1");
    let scratch2 = Path::new(env!("CARGO_TARGET_TMPDIR")).join("slo_archive_001_run2");

    let run1 = run_reference_slo_archive_001_campaign(spec.clone(), &scratch1)?;
    let run2 = run_reference_slo_archive_001_campaign(spec, &scratch2)?;

    // Exact bit-for-bit determinism across independent clean runs.
    assert_eq!(run1.fixture_digest, run2.fixture_digest);
    assert_eq!(run1.raw_trials_digest, run2.raw_trials_digest);
    assert_eq!(run1.statistics_digest, run2.statistics_digest);
    assert_eq!(run1.manifest_digest, run2.manifest_digest);
    assert_eq!(run1.statistics, run2.statistics);
    assert_eq!(run1.bead_id, SLO_ARCHIVE_001_BEAD_ID);

    assert_eq!(run1.raw_trials.len(), 70);
    assert_eq!(run1.statistics.nominal_total_trials, 60);
    assert_eq!(run1.statistics.nominal_by_cadence, [20, 20, 20]);
    assert_eq!(run1.statistics.nominal_verified_trials, 60);
    assert_eq!(run1.statistics.nominal_failed_trials, 0);
    assert_eq!(run1.statistics.fault_total_trials, 9);
    assert_eq!(run1.statistics.fault_contained_trials, 9);
    assert_eq!(run1.statistics.excluded_backend_unavailable_trials, 1);
    assert_eq!(run1.statistics.unclassified_failure_count, 0);
    assert!(run1.statistics.total_closure_objects_verified >= 180);
    assert!(run1.statistics.total_restored_verified_bytes > 0);
    assert!(run1.statistics.restore_wilson_lcb_95 >= run1.fixture.min_restore_wilson_lcb_95);
    assert!(run1.statistics.all_nominal_integrity_verified);
    assert!(run1.statistics.all_nominal_backend_available);
    assert_eq!(run1.statistics.cost_vector.model_calls, 0);
    assert_eq!(run1.statistics.cost_vector.privacy_exposure, 0.0);

    for &regime in REQUIRED_ARCHIVE_RESTORE_FAULT_REGIMES {
        assert!(
            run1.statistics.covered_fault_regimes.contains(&regime),
            "missing required fault/availability regime {regime:?}"
        );
    }

    let verdict = verify_gate_040_slo_archive_001(&run1, &expected_scope, VERIFY_NOW_NS)?;
    assert_eq!(verdict.gate_id, SLO_ARCHIVE_001_GATE_ID);
    assert_eq!(verdict.lane_id, SLO_ARCHIVE_001_LANE_ID);
    assert_eq!(verdict.slo_id, SLO_ARCHIVE_001_ID);
    assert_eq!(verdict.verified_nominal_roots, 60);
    assert_eq!(
        verdict.certified_status,
        SloArchive001PublicStatus::QualifiedLocalPosixRestoreProfile
    );

    emit_caplog(
        "slo_archive_001_reference_campaign_is_bit_identical_and_satisfies_gate_040",
        start,
        &verdict.verdict_digest,
        "{\"nominal_roots\":60,\"cadences\":3,\"fault_and_avail_regimes\":10,\"deterministic\":true,\"gate_pass\":true}",
        "{\"nominal_roots\":60,\"cadences\":3,\"fault_and_avail_regimes\":10,\"deterministic\":true,\"gate_pass\":true}",
    );
    Ok(())
}

#[test]
fn gate_040_rejects_all_15_restore_tamper_expiry_drift_and_overclaim_classes() -> TestResult {
    let start = Instant::now();
    let spec = live_closure_spec()?;
    let expected_scope = Gate040Archive001ExpectedScope::from_fixture(&spec);
    let scratch = Path::new(env!("CARGO_TARGET_TMPDIR")).join("slo_archive_001_negatives");
    let base = run_reference_slo_archive_001_campaign(spec.clone(), &scratch)?;

    // 1. Registry / scope drift.
    let mut bad_scope = expected_scope.clone();
    bad_scope.slo_id = "SLO-OTHER-999".to_owned();
    assert!(matches!(
        verify_gate_040_slo_archive_001(&base, &bad_scope, VERIFY_NOW_NS),
        Err(Gate040SloArchive001Rejection::RegistryOrScopeDrift(_))
    ));

    // 2. Tampered manifest digest.
    let mut m2 = base.clone();
    m2.manifest_digest = sha256_prefixed_hex(b"forged-archive-root");
    assert!(matches!(
        verify_gate_040_slo_archive_001(&m2, &expected_scope, VERIFY_NOW_NS),
        Err(Gate040SloArchive001Rejection::DigestTamperMismatch(
            "manifest_digest"
        ))
    ));

    // 3. Expired validity window.
    assert!(matches!(
        verify_gate_040_slo_archive_001(&base, &expected_scope, spec.expires_at_ns),
        Err(Gate040SloArchive001Rejection::ExpiredOrInvalidValidityWindow)
    ));

    // 4. Closure digest drift.
    let mut drifted_scope = expected_scope.clone();
    drifted_scope.lockfile_digest = sha256_prefixed_hex(b"drifted-lockfile");
    assert!(matches!(
        verify_gate_040_slo_archive_001(&base, &drifted_scope, VERIFY_NOW_NS),
        Err(Gate040SloArchive001Rejection::ClosureDigestDrift(
            "lockfile_digest"
        ))
    ));

    // 5. Insufficient nominal sample count (< 60).
    let mut m5 = base.clone();
    let mut kept = 0usize;
    m5.raw_trials.retain(|t| {
        if t.regime.is_nominal() {
            kept += 1;
            kept <= MIN_NOMINAL_RESTORE_TRIALS - 5
        } else {
            true
        }
    });
    let m5 = reseal(m5);
    assert!(matches!(
        verify_gate_040_slo_archive_001(&m5, &expected_scope, VERIFY_NOW_NS),
        Err(Gate040SloArchive001Rejection::InsufficientOrUnboundedSamples)
    ));

    // 6. Single published event root failing restore sample -> ZERO-TOLERANCE rejection!
    let mut m6 = base.clone();
    m6.raw_trials[0].disposition = ArchiveRestoreTrialDisposition::NominalRestoreSampleFailed;
    m6.raw_trials[0].byte_for_byte_restored = false;
    let m6 = reseal(m6);
    assert!(matches!(
        verify_gate_040_slo_archive_001(&m6, &expected_scope, VERIFY_NOW_NS),
        Err(Gate040SloArchive001Rejection::PublishedRootRestoreSampleFailed)
    ));

    // 7. Restore confidence floor breached.
    let mut m7 = base.clone();
    m7.fixture.min_restore_wilson_lcb_95 = 0.99;
    let m7 = reseal(m7);
    assert!(matches!(
        verify_gate_040_slo_archive_001(&m7, &expected_scope, VERIFY_NOW_NS),
        Err(Gate040SloArchive001Rejection::RestoreConfidenceBelowFloor)
    ));

    // 8. Restore integrity incomplete (byte_for_byte_restored false while claiming verified).
    let mut m8 = base.clone();
    m8.raw_trials[0].byte_for_byte_restored = false;
    let m8 = reseal(m8);
    assert!(matches!(
        verify_gate_040_slo_archive_001(&m8, &expected_scope, VERIFY_NOW_NS),
        Err(Gate040SloArchive001Rejection::RestoreIntegrityIncomplete)
    ));

    // 9. Forged statistics disagreeing with raw trials.
    let mut m9 = base.clone();
    m9.statistics.total_restored_verified_bytes += 999;
    m9.statistics_digest = m9.statistics.digest();
    m9.manifest_digest = m9.compute_manifest_digest();
    assert!(matches!(
        verify_gate_040_slo_archive_001(&m9, &expected_scope, VERIFY_NOW_NS),
        Err(Gate040SloArchive001Rejection::StatisticsRecomputationDiverged)
    ));

    // 10. Missing required fault regime (dropping CorruptLeafPayloadDetected).
    let mut m10 = base.clone();
    m10.raw_trials
        .retain(|t| t.regime != ArchiveRestoreTrialRegime::CorruptLeafPayloadDetected);
    let m10 = reseal(m10);
    assert!(matches!(
        verify_gate_040_slo_archive_001(&m10, &expected_scope, VERIFY_NOW_NS),
        Err(Gate040SloArchive001Rejection::MissingOrFailedFaultRegime)
    ));

    // 11. Backend unavailable conflated into nominal available scope.
    let mut m11 = base.clone();
    m11.raw_trials[0].backend_availability = ArchiveBackendAvailability::BackendUnavailable;
    let m11 = reseal(m11);
    assert!(matches!(
        verify_gate_040_slo_archive_001(&m11, &expected_scope, VERIFY_NOW_NS),
        Err(Gate040SloArchive001Rejection::BackendAvailabilityConflated)
    ));

    // 12. Overclaim: GlobalAchievedOverclaim OR remote cloud soak claim refused.
    let mut m12a = base.clone();
    m12a.public_status = SloArchive001PublicStatus::GlobalAchievedOverclaim;
    let m12a = reseal(m12a);
    assert!(matches!(
        verify_gate_040_slo_archive_001(&m12a, &expected_scope, VERIFY_NOW_NS),
        Err(Gate040SloArchive001Rejection::OverclaimRefused)
    ));
    let mut m12b = base.clone();
    m12b.claims_remote_cloud_object_store_soak = true;
    let m12b = reseal(m12b);
    assert!(matches!(
        verify_gate_040_slo_archive_001(&m12b, &expected_scope, VERIFY_NOW_NS),
        Err(Gate040SloArchive001Rejection::OverclaimRefused)
    ));

    // 13. Invalid cost vector (zero restored bytes).
    let mut m13 = base.clone();
    for t in &mut m13.raw_trials {
        t.restored_verified_bytes = 0;
    }
    let m13 = reseal(m13);
    assert!(matches!(
        verify_gate_040_slo_archive_001(&m13, &expected_scope, VERIFY_NOW_NS),
        Err(Gate040SloArchive001Rejection::InvalidCostVector)
    ));

    // 14. Unclassified failure present.
    let mut m14 = base.clone();
    if let Some(t) = m14
        .raw_trials
        .iter_mut()
        .find(|t| t.regime == ArchiveRestoreTrialRegime::MissingLeafObjectDetected)
    {
        t.disposition = ArchiveRestoreTrialDisposition::UnclassifiedFailure;
    }
    let m14 = reseal(m14);
    assert!(matches!(
        verify_gate_040_slo_archive_001(&m14, &expected_scope, VERIFY_NOW_NS),
        Err(Gate040SloArchive001Rejection::UnclassifiedFailurePresent)
    ));

    // 15. Non-finite restore latency on nominal trial.
    let mut m15 = base.clone();
    for t in m15
        .raw_trials
        .iter_mut()
        .filter(|t| t.regime.is_nominal())
        .take(4)
    {
        t.restore_latency_ms = None;
    }
    let m15 = reseal(m15);
    assert!(matches!(
        verify_gate_040_slo_archive_001(&m15, &expected_scope, VERIFY_NOW_NS),
        Err(Gate040SloArchive001Rejection::NonFiniteRestoreLatency)
    ));

    let neg_digest = sha256_prefixed_hex(b"gate-040-slo-archive-001-15-rejection-classes-verified");
    emit_caplog(
        "gate_040_rejects_all_15_restore_tamper_expiry_drift_and_overclaim_classes",
        start,
        &neg_digest,
        "{\"rejection_classes_verified\":15}",
        "{\"rejection_classes_verified\":15}",
    );
    Ok(())
}

#[test]
fn slo_archive_001_never_drops_nominal_restore_failures_and_segregates_unavailable_backend()
-> TestResult {
    let start = Instant::now();
    let spec = live_closure_spec()?;
    let expected_scope = Gate040Archive001ExpectedScope::from_fixture(&spec);
    let scratch = Path::new(env!("CARGO_TARGET_TMPDIR")).join("slo_archive_001_denominator");
    let base = run_reference_slo_archive_001_campaign(spec, &scratch)?;

    // Inject 4 nominal restore failures and prove they remain in denominator & trigger rejection!
    let mut degraded = base.clone();
    let mut injected = 0usize;
    for t in &mut degraded.raw_trials {
        if t.regime.is_nominal() && injected < 4 {
            t.disposition = ArchiveRestoreTrialDisposition::NominalRestoreSampleFailed;
            t.restore_latency_ms = None;
            t.byte_for_byte_restored = false;
            t.fault_or_exclusion_reason = Some("injected_nominal_restore_failure".to_owned());
            injected += 1;
        }
    }
    assert_eq!(injected, 4);

    let degraded = reseal(degraded);
    assert_eq!(degraded.statistics.nominal_total_trials, 60);
    assert_eq!(degraded.statistics.nominal_verified_trials, 56);
    assert_eq!(degraded.statistics.nominal_failed_trials, 4);
    assert_eq!(degraded.statistics.excluded_backend_unavailable_trials, 1);
    assert_eq!(degraded.statistics.p95_restore_ms, f64::INFINITY);
    assert_eq!(degraded.statistics.p95_restore_ucb_95_ms, f64::INFINITY);
    assert_eq!(
        degraded.statistics.restore_wilson_lcb_95,
        wilson_lower_bound_95(56, 60)
    );
    assert!(degraded.statistics.restore_wilson_lcb_95 < 0.93);

    assert_eq!(binomial_p95_ucb_95(&vec![5.0; 58]), f64::INFINITY);
    assert_eq!(binomial_p95_ucb_95(&vec![5.0; 60]), 5.0);
    let s300: Vec<f64> = (1..=300).map(|i| i as f64).collect();
    assert_eq!(binomial_p95_ucb_95(&s300), 292.0);
    let s15k: Vec<f64> = (1..=15_000).map(|i| i as f64).collect();
    assert_eq!(binomial_p95_ucb_95(&s15k), 14_295.0);
    let mut with_nan = vec![5.0; 100];
    with_nan[99] = f64::NAN;
    assert_eq!(binomial_p95_ucb_95(&with_nan), f64::INFINITY);
    assert_eq!(nearest_rank_percentile(&with_nan, 0.95), f64::INFINITY);
    assert_eq!(wilson_lower_bound_95(61, 60), 0.0);
    assert_eq!(
        nearest_rank_percentile(&[1.0, 2.0, f64::INFINITY], 0.95),
        f64::INFINITY
    );

    assert!(verify_gate_040_slo_archive_001(&degraded, &expected_scope, VERIFY_NOW_NS).is_err());

    emit_caplog(
        "slo_archive_001_never_drops_nominal_restore_failures_and_segregates_unavailable_backend",
        start,
        &degraded.manifest_digest,
        "{\"nominal_total\":60,\"nominal_failed\":4,\"backend_unavailable\":1,\"p95_infinite\":true,\"gate_rejected\":true}",
        "{\"nominal_total\":60,\"nominal_failed\":4,\"backend_unavailable\":1,\"p95_infinite\":true,\"gate_rejected\":true}",
    );
    Ok(())
}
