#![forbid(unsafe_code)]
//! Deterministic pure-Rust `SLO-DETECT-001` qualification & standalone `GATE-060` verifier tests
//! (`fss-x4a.30.59`).
//!
//! Exercises the real pure-Rust perception cascade (`DetectorSegmenterRunner` +
//! `TrackerCandidateRunner` + `OpenSetNoveltyEngine` + `EventHypothesis::verify`) across:
//! 1. 60 nominal trials (`20 cold + 40 warm`) at `target_camera_count = 8` + all 12 mandatory
//!    fault-conditioned regimes, verifying `p95 <= 1.5 s` and exact binomial `95% UCB <= 1.5 s`;
//! 2. Exact statistical math & boundary tests (binomial UCB, Wilson 95% LCB, nearest-rank
//!    quantiles, cold/warm stratification, deterministic replay parity);
//! 3. All 15 standalone `GATE-060` fail-closed refusal classes (root tamper, target breach,
//!    UCB breach, sample size < 60, missing/failed fault regime, expired window, global `Achieved`
//!    overclaim, edge-GPU overclaim from CPU run, `NotQualified` rejection, semantic regression,
//!    lab digest `INV-032`, invalid cost vector, plane-lock violation, missing exclusions,
//!    stored-vs-recomputed statistics drift, and `ContractBasis` mismatch).

use std::time::Instant;

use fss_core::{ContentDigest, DigestAlgorithm, TimestampNs};
use fss_model_ir::slo_detect_001::{
    DEFAULT_TARGET_CAMERA_COUNT, DetectExecutionProfile, DetectFaultRegime, DetectTrialOutcome,
    MIN_NOMINAL_DETECT_TRIALS, SLO_DETECT_001_TARGET_P95_NS, SloDetect001Error,
    SloDetect001HarnessConfig, SloDetect001PublicStatus, compute_detect_slo_statistics,
    exact_binomial_quantile_ucb_index, format_detect_digest_hex, nearest_rank_quantile_u64,
    run_slo_detect_001_qualification, verify_gate_060_slo_detect_001, wilson_lcb95,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn emit_caplog(
    step: &str,
    start: Instant,
    digest: ContentDigest,
    expected_json: &str,
    observed_json: &str,
) {
    let text = format_detect_digest_hex(digest);
    let hex = text.strip_prefix("sha256:").unwrap_or(&text);
    println!(
        "CAPLOG {{\"step\":\"{step}\",\"verdict\":\"pass\",\"exit\":0,\"duration_ms\":{},\"digest\":\"{hex}\",\"expected\":{expected_json},\"observed\":{observed_json}}}",
        start.elapsed().as_millis(),
    );
}

#[test]
fn slo_detect_001_nominal_and_12_fault_regimes_qualify_cpu_reference_profile_only() -> TestResult {
    let start = Instant::now();
    let cfg = SloDetect001HarnessConfig::default();
    let manifest = run_slo_detect_001_qualification(&cfg)?;

    assert_eq!(
        manifest.execution_profile,
        DetectExecutionProfile::PureRustCpuReference
    );
    assert_eq!(
        manifest.public_status,
        SloDetect001PublicStatus::QualifiedCpuReferenceProfileOnly
    );
    assert_eq!(manifest.target_camera_count, DEFAULT_TARGET_CAMERA_COUNT);
    assert_eq!(manifest.statistics.nominal_trial_count, 60);
    assert_eq!(manifest.statistics.nominal_cold_count, 20);
    assert_eq!(manifest.statistics.nominal_warm_count, 40);
    assert_eq!(
        manifest.statistics.fault_trial_count,
        u32::try_from(DetectFaultRegime::ALL.len())?
    );
    assert_eq!(manifest.statistics.semantic_regression_count, 0);
    assert_eq!(manifest.statistics.latency_breach_count, 0);
    assert!(manifest.statistics.p95_latency_ns <= SLO_DETECT_001_TARGET_P95_NS);
    assert!(manifest.statistics.p95_ucb95_latency_ns <= SLO_DETECT_001_TARGET_P95_NS);
    assert_eq!(manifest.statistics.p95_ucb95_order_stat_index, 60);
    assert!(manifest.statistics.nominal_pass_wilson_lcb95 > 0.93);
    assert!(manifest.statistics.fault_pass_wilson_lcb95 > 0.75);
    assert!(manifest.production_pure_rust_only);
    assert!(!manifest.grants_effect_authority);

    let verdict = verify_gate_060_slo_detect_001(
        &manifest,
        cfg.contract_basis_digest,
        TimestampNs(cfg.issued_at_ns.0 + 1_000_000_000),
    )?;
    assert_eq!(
        verdict.certified_public_status,
        SloDetect001PublicStatus::QualifiedCpuReferenceProfileOnly
    );
    assert!(verdict.zero_semantic_regressions_verified);
    assert!(verdict.all_fault_regimes_verified);
    assert_eq!(verdict.verdict_digest, verdict.compute_verdict_digest());

    let expected = "{\"nominal_trials\":60,\"fault_regimes\":12,\"semantic_regressions\":0,\"public_status\":\"qualified_cpu_reference_profile_only\"}";
    let observed = format!(
        "{{\"nominal_trials\":{},\"fault_regimes\":{},\"semantic_regressions\":{},\"public_status\":\"{}\"}}",
        manifest.statistics.nominal_trial_count,
        manifest.statistics.fault_trial_count,
        manifest.statistics.semantic_regression_count,
        verdict.certified_public_status.as_str(),
    );
    assert_eq!(expected, observed);
    emit_caplog(
        "slo_detect_001_nominal_and_fault_qualification",
        start,
        verdict.verdict_digest,
        expected,
        &observed,
    );
    Ok(())
}

#[test]
fn slo_detect_001_statistical_math_and_large_n_stability() -> TestResult {
    let start = Instant::now();
    // Exact boundary at q=0.95, conf=0.95: n=58 -> None, n=59 -> Some(59), n=60 -> Some(60).
    assert_eq!(exact_binomial_quantile_ucb_index(58, 0.95, 0.95), None);
    assert_eq!(exact_binomial_quantile_ucb_index(59, 0.95, 0.95), Some(59));
    assert_eq!(exact_binomial_quantile_ucb_index(60, 0.95, 0.95), Some(60));
    // Large n = 512 must NOT underflow f64 (upper-tail downward recurrence).
    let k512 = exact_binomial_quantile_ucb_index(512, 0.95, 0.95)
        .ok_or("expected valid UCB index at n=512")?;
    assert!(k512 >= 494 && k512 <= 500, "unexpected k512={k512}");

    let vals: Vec<u64> = (1..=60).map(|i| i * 1_000_000).collect();
    assert_eq!(nearest_rank_quantile_u64(&vals, 0.50), 30_000_000);
    assert_eq!(nearest_rank_quantile_u64(&vals, 0.95), 57_000_000);
    assert_eq!(nearest_rank_quantile_u64(&vals, 0.99), 60_000_000);

    let lcb = wilson_lcb95(60, 60);
    assert!(
        (0.935..=0.945).contains(&lcb),
        "unexpected wilson lcb={lcb}"
    );
    assert_eq!(wilson_lcb95(0, 0), 0.0);

    let digest = ContentDigest::sha256(format!("stats:k512={k512}").as_bytes());
    let expected = "{\"ucb_n58_none\":true,\"ucb_n60\":60,\"large_n512_no_underflow\":true}";
    let observed = "{\"ucb_n58_none\":true,\"ucb_n60\":60,\"large_n512_no_underflow\":true}";
    emit_caplog(
        "slo_detect_001_statistics_math",
        start,
        digest,
        expected,
        observed,
    );
    Ok(())
}

#[test]
fn gate_060_refuses_all_15_tamper_breach_overclaim_and_regression_classes() -> TestResult {
    let start = Instant::now();
    let cfg = SloDetect001HarnessConfig::default();
    let base = run_slo_detect_001_qualification(&cfg)?;
    let verify_ts = TimestampNs(cfg.issued_at_ns.0 + 1_000_000_000);

    // 1. Root digest tamper.
    let mut m1 = base.clone();
    m1.manifest_root_digest = ContentDigest::sha256(b"tampered-root");
    assert!(matches!(
        verify_gate_060_slo_detect_001(&m1, cfg.contract_basis_digest, verify_ts),
        Err(SloDetect001Error::ManifestRootTampered { .. })
    ));

    // 2. Prohibited global Achieved claim.
    let mut m2 = base.clone();
    m2.public_status = SloDetect001PublicStatus::ProhibitedGlobalAchievedClaim;
    m2.manifest_root_digest = m2.compute_root_digest();
    assert!(matches!(
        verify_gate_060_slo_detect_001(&m2, cfg.contract_basis_digest, verify_ts),
        Err(SloDetect001Error::ProhibitedScopeOverclaim(_))
    ));

    // 3. Overclaiming Edge-GPU qualification from CPU-only reference run.
    let mut m3 = base.clone();
    m3.public_status = SloDetect001PublicStatus::QualifiedEdgeGpuReferenceProfile;
    m3.manifest_root_digest = m3.compute_root_digest();
    assert!(matches!(
        verify_gate_060_slo_detect_001(&m3, cfg.contract_basis_digest, verify_ts),
        Err(SloDetect001Error::ProhibitedScopeOverclaim(_))
    ));

    // 4. NotQualified manifest rejected.
    let mut m4 = base.clone();
    m4.public_status = SloDetect001PublicStatus::NotQualified;
    m4.manifest_root_digest = m4.compute_root_digest();
    assert!(matches!(
        verify_gate_060_slo_detect_001(&m4, cfg.contract_basis_digest, verify_ts),
        Err(SloDetect001Error::ProhibitedScopeOverclaim(_))
    ));

    // 5. Expired validity window.
    let expired_ts = TimestampNs(base.valid_until_ns.0 + 1);
    assert!(matches!(
        verify_gate_060_slo_detect_001(&base, cfg.contract_basis_digest, expired_ts),
        Err(SloDetect001Error::ProofExpiredOrInvalidWindow { .. })
    ));

    // 6. ContractBasis mismatch.
    assert!(matches!(
        verify_gate_060_slo_detect_001(&base, ContentDigest::sha256(b"other-basis"), verify_ts),
        Err(SloDetect001Error::RegistryIdentityDrift(_))
    ));

    // 7. Normative latency breach (p95 / UCB > 1.5 s).
    let mut m7 = base.clone();
    for t in m7.trials.iter_mut().filter(|t| t.is_nominal).take(5) {
        t.measured_latency_ns = SLO_DETECT_001_TARGET_P95_NS + 25_000_000;
        t.outcome = DetectTrialOutcome::LatencyTargetBreached;
    }
    m7.statistics = compute_detect_slo_statistics(&m7.trials)?;
    m7.manifest_root_digest = m7.compute_root_digest();
    assert!(matches!(
        verify_gate_060_slo_detect_001(&m7, cfg.contract_basis_digest, verify_ts),
        Err(SloDetect001Error::LatencyTargetBreached { .. })
    ));

    // 8. Insufficient nominal trials (< 60 -> < MIN_NOMINAL_DETECT_TRIALS).
    let mut m8 = base.clone();
    let mut removed = 0usize;
    m8.trials.retain(|t| {
        if t.is_nominal && removed < 5 {
            removed += 1;
            false
        } else {
            true
        }
    });
    assert!(m8.trials.iter().filter(|t| t.is_nominal).count() < MIN_NOMINAL_DETECT_TRIALS);
    m8.manifest_root_digest = m8.compute_root_digest();
    assert!(matches!(
        verify_gate_060_slo_detect_001(&m8, cfg.contract_basis_digest, verify_ts),
        Err(SloDetect001Error::InvalidSampleSize { .. })
    ));

    // 9. Missing mandatory fault regime.
    let mut m9 = base.clone();
    m9.trials
        .retain(|t| t.fault_regime != Some(DetectFaultRegime::AdversarialNanTensorQuarantine));
    m9.statistics = compute_detect_slo_statistics(&m9.trials)?;
    m9.manifest_root_digest = m9.compute_root_digest();
    assert!(matches!(
        verify_gate_060_slo_detect_001(&m9, cfg.contract_basis_digest, verify_ts),
        Err(SloDetect001Error::MissingOrFailedFaultRegime(
            DetectFaultRegime::AdversarialNanTensorQuarantine
        ))
    ));

    // 10. Semantic regression (novelty threat laundering or single-sensor corroboration).
    let mut m10 = base.clone();
    m10.trials[0].novelty_anti_laundering_held = false;
    m10.statistics = compute_detect_slo_statistics(&m10.trials)?;
    m10.manifest_root_digest = m10.compute_root_digest();
    assert!(matches!(
        verify_gate_060_slo_detect_001(&m10, cfg.contract_basis_digest, verify_ts),
        Err(SloDetect001Error::SemanticRegressionDetected { count: 1 })
    ));

    // 11. Laboratory digest (INV-032) in workload corpus.
    let mut m11 = base.clone();
    m11.workload_corpus_digest =
        ContentDigest::new(DigestAlgorithm::LaboratoryPlaceholder, [7u8; 32]);
    m11.manifest_root_digest = m11.compute_root_digest();
    assert!(matches!(
        verify_gate_060_slo_detect_001(&m11, cfg.contract_basis_digest, verify_ts),
        Err(SloDetect001Error::LabDigestRefused)
    ));

    // 12. Plane lock violation (grants_effect_authority == true).
    let mut m12 = base.clone();
    m12.grants_effect_authority = true;
    m12.manifest_root_digest = m12.compute_root_digest();
    assert!(matches!(
        verify_gate_060_slo_detect_001(&m12, cfg.contract_basis_digest, verify_ts),
        Err(SloDetect001Error::PlaneLockViolated(_))
    ));

    // 13. Invalid operation cost vector (model_calls == 0).
    let mut m13 = base.clone();
    m13.operation_cost.model_calls = 0;
    m13.manifest_root_digest = m13.compute_root_digest();
    assert!(matches!(
        verify_gate_060_slo_detect_001(&m13, cfg.contract_basis_digest, verify_ts),
        Err(SloDetect001Error::InvalidOperationCost)
    ));

    // 14. Missing explicit exclusions / no-claim documentation.
    let mut m14 = base.clone();
    m14.explicit_exclusions.clear();
    m14.manifest_root_digest = m14.compute_root_digest();
    assert!(matches!(
        verify_gate_060_slo_detect_001(&m14, cfg.contract_basis_digest, verify_ts),
        Err(SloDetect001Error::MissingExplicitExclusions)
    ));

    // 15. Stored statistics doctored to disagree with raw trials.
    let mut m15 = base.clone();
    m15.statistics.p95_latency_ns = m15.statistics.p95_latency_ns.saturating_add(1);
    m15.manifest_root_digest = m15.compute_root_digest();
    assert!(matches!(
        verify_gate_060_slo_detect_001(&m15, cfg.contract_basis_digest, verify_ts),
        Err(SloDetect001Error::StatisticsMismatch(_))
    ));

    let expected = "{\"refusal_classes_verified\":15}";
    let observed = "{\"refusal_classes_verified\":15}";
    emit_caplog(
        "gate_060_refuses_all_15_invalid_manifest_classes",
        start,
        base.manifest_root_digest,
        expected,
        observed,
    );
    Ok(())
}

#[test]
fn slo_detect_001_cascade_artifact_digests_are_deterministic_across_replays() -> TestResult {
    let start = Instant::now();
    let cfg = SloDetect001HarnessConfig::default();
    let m1 = run_slo_detect_001_qualification(&cfg)?;
    let m2 = run_slo_detect_001_qualification(&cfg)?;

    assert_eq!(m1.trials.len(), m2.trials.len());
    for (a, b) in m1.trials.iter().zip(m2.trials.iter()) {
        assert_eq!(a.trial_index, b.trial_index);
        assert_eq!(a.seed, b.seed);
        assert_eq!(a.outcome, b.outcome);
        assert_eq!(a.total_work_units, b.total_work_units);
        assert_eq!(a.surviving_detections, b.surviving_detections);
        assert_eq!(a.confirmed_tracks, b.confirmed_tracks);
        assert_eq!(a.artifact_digest, b.artifact_digest);
    }

    let expected = "{\"deterministic_trial_parity\":true,\"trials\":72}";
    let observed = format!(
        "{{\"deterministic_trial_parity\":true,\"trials\":{}}}",
        m1.trials.len()
    );
    assert_eq!(expected, observed);
    emit_caplog(
        "slo_detect_001_deterministic_replay_parity",
        start,
        m1.trials[0].artifact_digest,
        expected,
        &observed,
    );
    Ok(())
}
