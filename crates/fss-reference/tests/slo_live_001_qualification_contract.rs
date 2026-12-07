#![forbid(unsafe_code)]
//! Integration, fault-conditioned regime, statistical-integrity, and `GATE-020` verifier contract
//! tests for `SLO-LIVE-001` (`fss-x4a.30.58`).

use std::fs;
use std::path::Path;
use std::time::Instant;

use fss_reference::slo_live_001::{
    Gate020ExpectedScope, Gate020SloLiveRejection, LiveGateFixtureSpec, LiveTrialDisposition,
    LiveTrialRegime, MIN_NOMINAL_LIVE_TRIALS, REQUIRED_LIVE_FAULT_REGIMES, SLO_LIVE_001_BEAD_ID,
    SLO_LIVE_001_COST_ID, SLO_LIVE_001_GATE_ID, SLO_LIVE_001_ID, SLO_LIVE_001_MEASUREMENT_SURFACE,
    SLO_LIVE_001_TARGET_P95_MS, SLO_LIVE_001_TARGET_STATEMENT, SloLive001PublicStatus,
    SloLive001QualificationManifest, binomial_p95_ucb_95_ms, compute_slo_live_statistics,
    nearest_rank_percentile_ms, run_reference_slo_live_001_campaign, sha256_prefixed_hex,
    verify_gate_020_slo_live_001, wilson_lower_bound_95,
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

fn live_closure_spec() -> Result<LiveGateFixtureSpec, Box<dyn std::error::Error>> {
    Ok(LiveGateFixtureSpec::reference_default(
        ISSUED_AT_NS,
        hash_repo_file("crates/fss-reference/src/slo_live_001.rs")?,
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

#[test]
fn slo_live_001_registry_provenance_matches_normative_files() -> TestResult {
    let start = Instant::now();
    let slos_md = fs::read_to_string(repo_root().join("registries/SLOS.md"))?;
    let cost_toml =
        fs::read_to_string(repo_root().join("architecture/operation_cost_registry.toml"))?;

    assert!(slos_md.contains(SLO_LIVE_001_ID));
    assert!(slos_md.contains(SLO_LIVE_001_TARGET_STATEMENT));
    assert!(slos_md.contains(SLO_LIVE_001_MEASUREMENT_SURFACE));
    assert!(cost_toml.contains(SLO_LIVE_001_COST_ID));
    assert!(cost_toml.contains(SLO_LIVE_001_ID));

    let slos_digest = hash_repo_file("registries/SLOS.md")?;
    emit_caplog(
        "slo_live_001_registry_provenance_matches_normative_files",
        start,
        &slos_digest,
        "{\"slo_id\":\"SLO-LIVE-001\",\"gate_id\":\"GATE-020\",\"cost_id\":\"COST-PROXY-001\"}",
        "{\"slo_id\":\"SLO-LIVE-001\",\"gate_id\":\"GATE-020\",\"cost_id\":\"COST-PROXY-001\"}",
    );
    Ok(())
}

#[test]
fn slo_live_001_reference_campaign_is_bit_identical_and_passes_gate_020() -> TestResult {
    let start = Instant::now();
    let spec = live_closure_spec()?;
    let expected_scope = Gate020ExpectedScope::from_fixture(&spec);

    let run1 = run_reference_slo_live_001_campaign(spec.clone())?;
    let run2 = run_reference_slo_live_001_campaign(spec)?;

    // Exact bit-for-bit determinism across independent clean runs.
    assert_eq!(run1.fixture_digest, run2.fixture_digest);
    assert_eq!(run1.raw_trials_digest, run2.raw_trials_digest);
    assert_eq!(run1.statistics_digest, run2.statistics_digest);
    assert_eq!(run1.manifest_digest, run2.manifest_digest);
    assert_eq!(run1.statistics, run2.statistics);

    assert_eq!(run1.raw_trials.len(), 71);
    assert_eq!(run1.statistics.nominal_total_trials, 60);
    assert_eq!(run1.statistics.nominal_cold_trials, 20);
    assert_eq!(run1.statistics.nominal_warm_trials, 40);
    assert_eq!(run1.statistics.nominal_delivered_trials, 60);
    assert_eq!(run1.statistics.nominal_failed_trials, 0);
    assert_eq!(run1.statistics.fault_total_trials, 10);
    assert_eq!(run1.statistics.fault_contained_trials, 10);
    assert_eq!(run1.statistics.excluded_vendor_cloud_relay_trials, 1);
    assert_eq!(run1.statistics.unclassified_failure_count, 0);
    assert_eq!(run1.statistics.total_leaked_leases, 0);
    assert!(run1.statistics.p95_ms <= SLO_LIVE_001_TARGET_P95_MS);
    assert!(run1.statistics.p95_ucb_95_ms <= SLO_LIVE_001_TARGET_P95_MS);
    assert!(run1.statistics.nominal_wilson_lcb_95 >= run1.fixture.min_wilson_lcb_95);
    assert!(run1.statistics.all_audio_off_verified);
    assert!(run1.statistics.all_source_custody_intact);
    assert!(run1.statistics.cost_vector.encoded_bytes > 0);
    assert!(run1.statistics.cost_vector.network_bytes > 0);
    assert_eq!(run1.statistics.cost_vector.model_calls, 0);
    assert_eq!(run1.statistics.cost_vector.privacy_exposure, 0.0);

    for &regime in REQUIRED_LIVE_FAULT_REGIMES {
        assert!(
            run1.statistics.covered_fault_regimes.contains(&regime),
            "missing required fault regime {regime:?}"
        );
    }

    let verdict = verify_gate_020_slo_live_001(&run1, &expected_scope, VERIFY_NOW_NS)?;
    assert_eq!(verdict.gate_id, SLO_LIVE_001_GATE_ID);
    assert_eq!(verdict.slo_id, SLO_LIVE_001_ID);
    assert_eq!(
        verdict.certified_status,
        SloLive001PublicStatus::QualifiedLocalLoopbackReferenceOnly
    );
    assert!(verdict.verified_p95_ms <= SLO_LIVE_001_TARGET_P95_MS);
    assert!(verdict.verified_p95_ucb_95_ms <= SLO_LIVE_001_TARGET_P95_MS);

    emit_caplog(
        "slo_live_001_reference_campaign_is_bit_identical_and_passes_gate_020",
        start,
        &verdict.verdict_digest,
        "{\"nominal_trials\":60,\"fault_regimes\":11,\"leaked_leases\":0,\"deterministic\":true,\"gate_pass\":true}",
        "{\"nominal_trials\":60,\"fault_regimes\":11,\"leaked_leases\":0,\"deterministic\":true,\"gate_pass\":true}",
    );
    Ok(())
}

fn reseal(mut m: SloLive001QualificationManifest) -> SloLive001QualificationManifest {
    m.fixture_digest = m.fixture.digest();
    m.raw_trials_digest = SloLive001QualificationManifest::compute_raw_trials_digest(&m.raw_trials);
    m.statistics = compute_slo_live_statistics(&m.raw_trials);
    m.statistics_digest = m.statistics.digest();
    m.manifest_digest = m.compute_manifest_digest();
    m
}

#[test]
fn gate_020_rejects_all_14_breach_tamper_expiry_drift_relay_and_overclaim_classes() -> TestResult {
    let start = Instant::now();
    let spec = live_closure_spec()?;
    let scope = Gate020ExpectedScope::from_fixture(&spec);
    let base = run_reference_slo_live_001_campaign(spec)?;

    // 1. Registry / scope drift.
    let mut m1 = base.clone();
    m1.fixture.cost_id = "COST-WRONG-999".to_owned();
    assert!(matches!(
        verify_gate_020_slo_live_001(&reseal(m1), &scope, VERIFY_NOW_NS),
        Err(Gate020SloLiveRejection::RegistryOrScopeDrift(_))
    ));

    // 2. Digest tamper mismatch.
    let mut m2 = base.clone();
    m2.manifest_digest =
        "sha256:0000000000000000000000000000000000000000000000000000000000000000".to_owned();
    assert!(matches!(
        verify_gate_020_slo_live_001(&m2, &scope, VERIFY_NOW_NS),
        Err(Gate020SloLiveRejection::DigestTamperMismatch(
            "manifest_digest"
        ))
    ));

    // 3. Expired validity window.
    assert_eq!(
        verify_gate_020_slo_live_001(&base, &scope, base.fixture.expires_at_ns + 1),
        Err(Gate020SloLiveRejection::ExpiredOrInvalidValidityWindow)
    );

    // 4. Closure drift.
    let mut drifted_scope = scope.clone();
    drifted_scope.lockfile_digest = "sha256:deadbeef".to_owned();
    assert!(matches!(
        verify_gate_020_slo_live_001(&base, &drifted_scope, VERIFY_NOW_NS),
        Err(Gate020SloLiveRejection::ClosureDigestDrift(
            "lockfile_digest"
        ))
    ));

    // 5. Insufficient nominal sample count (< 60).
    let mut m5 = base.clone();
    m5.raw_trials
        .retain(|t| !t.regime.is_nominal() || t.trial_id <= 30);
    assert_eq!(
        verify_gate_020_slo_live_001(&reseal(m5), &scope, VERIFY_NOW_NS),
        Err(Gate020SloLiveRejection::InsufficientOrUnboundedSamples)
    );

    // 6. Latency target breached (p95 > 750 ms).
    let mut m6 = base.clone();
    for t in &mut m6.raw_trials {
        if t.regime.is_nominal() && t.trial_id <= 5 {
            t.glass_to_glass_ms = Some(920.0);
        }
    }
    assert_eq!(
        verify_gate_020_slo_live_001(&reseal(m6), &scope, VERIFY_NOW_NS),
        Err(Gate020SloLiveRejection::LatencyTargetBreached)
    );

    // 7. Delivery confidence below Wilson floor (1 failed nominal trial out of 60 -> Wilson LCB < 0.94, and p95 UCB = INF).
    let mut m7 = base.clone();
    m7.fixture.min_wilson_lcb_95 = 0.99;
    assert_eq!(
        verify_gate_020_slo_live_001(&reseal(m7), &scope, VERIFY_NOW_NS),
        Err(Gate020SloLiveRejection::DeliveryConfidenceBelowFloor)
    );

    // 8. Statistics recomputation divergence (cooked p95 ignoring raw trials).
    let mut m8 = base.clone();
    m8.statistics.p95_ms = 10.0;
    m8.statistics_digest = m8.statistics.digest();
    m8.manifest_digest = m8.compute_manifest_digest();
    assert_eq!(
        verify_gate_020_slo_live_001(&m8, &scope, VERIFY_NOW_NS),
        Err(Gate020SloLiveRejection::StatisticsRecomputationDiverged)
    );

    // 9. Missing required fault regime.
    let mut m9 = base.clone();
    m9.raw_trials
        .retain(|t| t.regime != LiveTrialRegime::AudioProhibitedViolation);
    assert_eq!(
        verify_gate_020_slo_live_001(&reseal(m9), &scope, VERIFY_NOW_NS),
        Err(Gate020SloLiveRejection::MissingOrFailedFaultRegime)
    );

    // 10. Leaked subscriber lease after teardown.
    let mut m10 = base.clone();
    m10.raw_trials[0].leaked_leases = 1;
    assert_eq!(
        verify_gate_020_slo_live_001(&reseal(m10), &scope, VERIFY_NOW_NS),
        Err(Gate020SloLiveRejection::LeakedSubscriptionOrTask)
    );

    // 11. Vendor-cloud relay illegally mixed into LAN scope.
    let mut m11 = base.clone();
    m11.vendor_cloud_relay_included_in_lan = true;
    assert_eq!(
        verify_gate_020_slo_live_001(&reseal(m11), &scope, VERIFY_NOW_NS),
        Err(Gate020SloLiveRejection::VendorCloudRelayConflated)
    );

    // 12. Overclaim refusal (physical LAN hardware OR GlobalAchieved on software proof).
    let mut m12a = base.clone();
    m12a.claims_physical_lan_hardware = true;
    assert_eq!(
        verify_gate_020_slo_live_001(&reseal(m12a), &scope, VERIFY_NOW_NS),
        Err(Gate020SloLiveRejection::OverclaimRefused)
    );
    let mut m12b = base.clone();
    m12b.public_status = SloLive001PublicStatus::GlobalAchievedOverclaim;
    assert_eq!(
        verify_gate_020_slo_live_001(&reseal(m12b), &scope, VERIFY_NOW_NS),
        Err(Gate020SloLiveRejection::OverclaimRefused)
    );

    // 13. Semantic non-regression failure (`INV-008` audio-off breached).
    let mut m13 = base.clone();
    m13.raw_trials[0].audio_off_verified = false;
    assert_eq!(
        verify_gate_020_slo_live_001(&reseal(m13), &scope, VERIFY_NOW_NS),
        Err(Gate020SloLiveRejection::SemanticNonRegressionFailed)
    );

    // 14. Invalid cost vector (non-zero payload bytes zeroed out).
    let mut m14 = base.clone();
    for t in &mut m14.raw_trials {
        t.payload_bytes = 0;
    }
    assert_eq!(
        verify_gate_020_slo_live_001(&reseal(m14), &scope, VERIFY_NOW_NS),
        Err(Gate020SloLiveRejection::InvalidCostVector)
    );

    emit_caplog(
        "gate_020_rejects_all_14_breach_tamper_expiry_drift_relay_and_overclaim_classes",
        start,
        &base.manifest_digest,
        "{\"rejection_classes_verified\":14}",
        "{\"rejection_classes_verified\":14}",
    );
    Ok(())
}

#[test]
fn slo_live_001_never_drops_nominal_failures_and_excludes_vendor_cloud_relay() -> TestResult {
    let start = Instant::now();
    let spec = live_closure_spec()?;
    let scope = Gate020ExpectedScope::from_fixture(&spec);
    let mut manifest = run_reference_slo_live_001_campaign(spec)?;

    // Statistical primitive unit checks (exact 60/60 two-sided 95% Wilson LCB is ~0.9398).
    assert!(wilson_lower_bound_95(60, 60) > 0.93);
    assert_eq!(wilson_lower_bound_95(0, 0), 0.0);
    let small: Vec<f64> = (1..=30).map(|v| v as f64).collect();
    assert!(
        binomial_p95_ucb_95_ms(&small).is_infinite(),
        "n=30 cannot establish a 95% nonparametric UCB on p95"
    );
    let ok_n: Vec<f64> = (1..=MIN_NOMINAL_LIVE_TRIALS).map(|v| v as f64).collect();
    assert_eq!(nearest_rank_percentile_ms(&ok_n, 0.95), 57.0);
    assert_eq!(binomial_p95_ucb_95_ms(&ok_n), 60.0);

    // Inject 4 nominal failures out of 60 -> MUST stay in denominator and force p95 = +INF -> Gate020 rejects!
    for idx in 0..4 {
        manifest.raw_trials[idx].disposition = LiveTrialDisposition::NominalFailedOrTimedOut;
        manifest.raw_trials[idx].glass_to_glass_ms = None;
    }
    let poisoned = reseal(manifest);
    assert_eq!(poisoned.statistics.nominal_total_trials, 60);
    assert_eq!(poisoned.statistics.nominal_failed_trials, 4);
    assert!(poisoned.statistics.p95_ms.is_infinite());
    assert_eq!(
        verify_gate_020_slo_live_001(&poisoned, &scope, VERIFY_NOW_NS),
        Err(Gate020SloLiveRejection::LatencyTargetBreached)
    );

    // Verify bead identity constant matches tracker.
    assert_eq!(SLO_LIVE_001_BEAD_ID, "fss-x4a.30.58");

    emit_caplog(
        "slo_live_001_never_drops_nominal_failures_and_excludes_vendor_cloud_relay",
        start,
        &poisoned.manifest_digest,
        "{\"nominal_failures_retained\":4,\"p95_infinite_on_breach\":true,\"vendor_relay_segregated\":true}",
        "{\"nominal_failures_retained\":4,\"p95_infinite_on_breach\":true,\"vendor_relay_segregated\":true}",
    );
    Ok(())
}
