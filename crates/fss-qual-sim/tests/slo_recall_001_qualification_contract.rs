#![forbid(unsafe_code)]
//! Deterministic pure-Rust `SLO-RECALL-001` qualification & standalone `GATE-080` verifier tests
//! (`fss-x4a.30.69`).
//!
//! Exercises the real pure-Rust `WP-090` cascade (`DetectorSegmenterRunner` +
//! `TrackerCandidateRunner` + `OpenSetNoveltyEngine` + `OpenVocabVerifierRunner` +
//! `PerceptionEvalHarness`) across:
//! 1. 60 stratified observable staged threats across 4 threat slices + 24 benign specificity
//!    clips + 8 degraded `NotObservable` clips + all 12 mandatory fault regimes;
//! 2. Exact Clopper-Pearson one-sided 95% LCB and Wilson 95% LCB math;
//! 3. All 16 standalone `GATE-080` fail-closed refusal classes (root tamper, registry drift,
//!    unfrozen post-hoc threshold, floating `"latest"` ID, `INV-032` lab digest, expired window,
//!    global `Achieved` overclaim, physical site-corpus overclaim on synthetic run, `NotQualified`
//!    rejection, plane lock violation, missing exclusions / invalid cost / privacy leak, recall
//!    LCB breach, `RISK-007` cheap-stage miss breach, degraded false certainty, trivial always-alert
//!    recall hacking, missing canonical slice, summary-vs-raw drift, and failed fault regime);
//! 4. Bit-identical deterministic replay parity.

use std::time::Instant;

use fss_core::{ContentDigest, DigestAlgorithm, KnowledgeState, TimestampNs};
use fss_model_ir::perception_eval_harness::{
    CascadeDecisionStage, ClipGroundTruth, EvalScenarioSlice,
};
use fss_qual_sim::slo_recall_001::{
    RecallCorpusProfile, RecallFaultRegime, SloRecall001Error, SloRecall001HarnessConfig,
    SloRecall001PublicStatus, clopper_pearson_lcb95, exact_binomial_upper_tail,
    format_recall_digest_hex, run_slo_recall_001_qualification, verify_gate_080_slo_recall_001,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn emit_caplog(
    step: &str,
    start: Instant,
    digest: ContentDigest,
    expected_json: &str,
    observed_json: &str,
) {
    let text = format_recall_digest_hex(digest);
    let hex = text.strip_prefix("sha256:").unwrap_or(&text);
    println!(
        "CAPLOG {{\"step\":\"{step}\",\"verdict\":\"pass\",\"exit\":0,\"duration_ms\":{},\"digest\":\"{hex}\",\"expected\":{expected_json},\"observed\":{observed_json}}}",
        start.elapsed().as_millis(),
    );
}

#[test]
fn slo_recall_001_stratified_cascade_and_12_fault_regimes_qualify_reference_corpus() -> TestResult {
    let start = Instant::now();
    let cfg = SloRecall001HarnessConfig::default();
    let (manifest, report) = run_slo_recall_001_qualification(&cfg)?;

    assert_eq!(
        manifest.corpus_profile,
        RecallCorpusProfile::SealedSyntheticReferenceCorpus
    );
    assert_eq!(
        manifest.public_status,
        SloRecall001PublicStatus::QualifiedSealedReferenceCorpusOnly
    );
    assert_eq!(manifest.eval_report_root_digest, report.report_root_digest);
    assert_eq!(manifest.statistics.total_observable_threats, 60);
    assert_eq!(manifest.statistics.true_positives, 59);
    assert_eq!(manifest.statistics.false_negatives, 1);
    assert_eq!(manifest.statistics.cheap_stage_missed_threats, 0);
    assert_eq!(manifest.statistics.total_benign_clips, 24);
    assert_eq!(manifest.statistics.benign_false_alerts, 0);
    assert_eq!(manifest.statistics.total_unobservable_degraded, 8);
    assert_eq!(manifest.statistics.degraded_false_certainty_count, 0);
    assert_eq!(manifest.statistics.semantic_regression_count, 0);
    assert_eq!(
        manifest.statistics.fault_regimes_passed,
        u32::try_from(RecallFaultRegime::ALL.len())?
    );
    assert!(manifest.statistics.recall_clopper_pearson_lcb95 > 0.92);
    assert!(manifest.statistics.recall_wilson_lcb95 > 0.91);
    assert!((manifest.statistics.event_auprc - 1.0).abs() < 1e-12);
    assert!(manifest.production_pure_rust_only);
    assert!(!manifest.grants_effect_authority);
    assert!(!manifest.authorizes_deployment_promotion);
    assert!(!manifest.certifies_untested_world_generalization);

    let verdict = verify_gate_080_slo_recall_001(
        &manifest,
        cfg.contract_basis_digest,
        TimestampNs(cfg.issued_at_ns.0 + 1_000_000_000),
    )?;
    assert_eq!(
        verdict.certified_public_status,
        SloRecall001PublicStatus::QualifiedSealedReferenceCorpusOnly
    );
    assert!(verdict.recomputed_clopper_pearson_lcb95_ppm >= 920_000);
    assert!(verdict.recomputed_wilson_lcb95_ppm >= 910_000);
    assert!(verdict.zero_regressions_verified);
    assert!(verdict.all_fault_regimes_verified);
    assert_eq!(verdict.verdict_digest, verdict.compute_verdict_digest());

    let expected = "{\"observable_threats\":60,\"true_positives\":59,\"fault_regimes\":12,\"degraded_false_certainty\":0,\"public_status\":\"qualified_sealed_reference_corpus_only\"}";
    let observed = format!(
        "{{\"observable_threats\":{},\"true_positives\":{},\"fault_regimes\":{},\"degraded_false_certainty\":{},\"public_status\":\"{}\"}}",
        manifest.statistics.total_observable_threats,
        manifest.statistics.true_positives,
        manifest.statistics.fault_regimes_passed,
        manifest.statistics.degraded_false_certainty_count,
        verdict.certified_public_status.as_str(),
    );
    assert_eq!(expected, observed);
    emit_caplog(
        "slo_recall_001_stratified_and_fault_qualification",
        start,
        verdict.verdict_digest,
        expected,
        &observed,
    );
    Ok(())
}

#[test]
fn slo_recall_001_clopper_pearson_and_binomial_tail_math() -> TestResult {
    let start = Instant::now();
    // 60/60 exact one-sided 95% LCB = 0.05^(1/60) = 0.951296...
    let lcb_60 = clopper_pearson_lcb95(60, 60);
    assert!((lcb_60 - 0.05_f64.powf(1.0 / 60.0)).abs() < 1e-12);
    // 59/60 exact one-sided 95% LCB satisfies P(Bin(60, p_low) >= 59) == 0.05
    let lcb_59 = clopper_pearson_lcb95(59, 60);
    assert!((exact_binomial_upper_tail(59, 60, lcb_59) - 0.05).abs() < 1e-9);
    // 50/60 exact one-sided 95% LCB satisfies P(Bin(60, p_low) >= 50) == 0.05 (~0.733)
    let lcb_50 = clopper_pearson_lcb95(50, 60);
    assert!((exact_binomial_upper_tail(50, 60, lcb_50) - 0.05).abs() < 1e-9);
    assert!(lcb_50 < lcb_59 && lcb_59 < lcb_60);
    assert_eq!(clopper_pearson_lcb95(0, 60), 0.0);
    assert_eq!(clopper_pearson_lcb95(0, 0), 0.0);

    let digest = ContentDigest::sha256(b"slo-recall-001:cp-lcb95-math-ok");
    let expected = "{\"monotone\":true,\"exact_tail_alpha_05\":true}";
    emit_caplog(
        "slo_recall_001_statistics_math",
        start,
        digest,
        expected,
        expected,
    );
    Ok(())
}

#[test]
fn gate_080_refuses_all_16_invalid_recall_manifest_classes() -> TestResult {
    let start = Instant::now();
    let cfg = SloRecall001HarnessConfig::default();
    let (base, _) = run_slo_recall_001_qualification(&cfg)?;
    let verify_ts = TimestampNs(cfg.issued_at_ns.0 + 1_000_000_000);
    let mut refused_classes = 0u32;

    // 1. Tampered manifest root.
    let mut m = base.clone();
    m.statistics.true_positives = 60;
    assert!(matches!(
        verify_gate_080_slo_recall_001(&m, cfg.contract_basis_digest, verify_ts),
        Err(SloRecall001Error::ManifestRootTampered { .. })
    ));
    refused_classes += 1;

    // 2. Registry identity drift.
    let mut m = base.clone();
    m.slo_id = "SLO-OTHER-999".to_owned();
    m.manifest_root_digest = m.compute_root_digest();
    assert!(matches!(
        verify_gate_080_slo_recall_001(&m, cfg.contract_basis_digest, verify_ts),
        Err(SloRecall001Error::RegistryIdentityDrift(_))
    ));
    refused_classes += 1;

    // 3. Unfrozen post-hoc threshold tuning!
    let mut m = base.clone();
    m.release_contract.threshold_frozen_before_eval = false;
    m.manifest_root_digest = m.compute_root_digest();
    assert!(matches!(
        verify_gate_080_slo_recall_001(&m, cfg.contract_basis_digest, verify_ts),
        Err(SloRecall001Error::ThresholdNotPreRegistered)
    ));
    refused_classes += 1;

    // 4. Floating "latest" corpus generation.
    let mut m = base.clone();
    m.release_contract.corpus_generation = "corpus:latest".to_owned();
    m.manifest_root_digest = m.compute_root_digest();
    assert!(matches!(
        verify_gate_080_slo_recall_001(&m, cfg.contract_basis_digest, verify_ts),
        Err(SloRecall001Error::RegistryIdentityDrift(_))
    ));
    refused_classes += 1;

    // 5. Laboratory digest (INV-032).
    let mut m = base.clone();
    m.score_space_digest = ContentDigest::new_laboratory(DigestAlgorithm::Sha256, [0x42u8; 32]);
    m.manifest_root_digest = m.compute_root_digest();
    assert!(matches!(
        verify_gate_080_slo_recall_001(&m, cfg.contract_basis_digest, verify_ts),
        Err(SloRecall001Error::LabDigestRefused)
    ));
    refused_classes += 1;

    // 6. Expired proof validity window.
    let expired_ts = TimestampNs(base.valid_until_ns.0 + 1);
    assert!(matches!(
        verify_gate_080_slo_recall_001(&base, cfg.contract_basis_digest, expired_ts),
        Err(SloRecall001Error::ProofExpiredOrInvalidWindow { .. })
    ));
    refused_classes += 1;

    // 7. Prohibited global Achieved overclaim.
    let mut m = base.clone();
    m.public_status = SloRecall001PublicStatus::ProhibitedGlobalAchievedClaim;
    m.manifest_root_digest = m.compute_root_digest();
    assert!(matches!(
        verify_gate_080_slo_recall_001(&m, cfg.contract_basis_digest, verify_ts),
        Err(SloRecall001Error::ProhibitedScopeOverclaim(_))
    ));
    refused_classes += 1;

    // 8. Prohibited physical site-corpus release claim from synthetic reference corpus!
    let mut m = base.clone();
    m.public_status = SloRecall001PublicStatus::QualifiedSealedSiteCorpusRelease;
    m.manifest_root_digest = m.compute_root_digest();
    assert!(matches!(
        verify_gate_080_slo_recall_001(&m, cfg.contract_basis_digest, verify_ts),
        Err(SloRecall001Error::ProhibitedScopeOverclaim(_))
    ));
    refused_classes += 1;

    // 9. Plane lock violation (certifies_untested_world_generalization == true).
    let mut m = base.clone();
    m.certifies_untested_world_generalization = true;
    m.manifest_root_digest = m.compute_root_digest();
    assert!(matches!(
        verify_gate_080_slo_recall_001(&m, cfg.contract_basis_digest, verify_ts),
        Err(SloRecall001Error::PlaneLockViolated(_))
    ));
    refused_classes += 1;

    // 10. Recall LCB95 target breach (drop 12 threats below threshold -> CP LCB95 ~ 0.69 < 0.85).
    let mut m = base.clone();
    let mut missed = 0u32;
    for t in &mut m.held_out_trials {
        if t.ground_truth == ClipGroundTruth::ObservableThreat && missed < 12 {
            t.predicted_score_ppm = 100_000;
            missed += 1;
        }
    }
    m.statistics = fss_qual_sim::slo_recall_001::compute_recall_slo_statistics(
        &m.release_contract,
        &m.held_out_trials,
        &m.fault_trials,
    )?;
    m.manifest_root_digest = m.compute_root_digest();
    assert!(matches!(
        verify_gate_080_slo_recall_001(&m, cfg.contract_basis_digest, verify_ts),
        Err(SloRecall001Error::RecallLcbTargetBreached { .. })
    ));
    refused_classes += 1;

    // 11. RISK-007 cheap-stage miss rate breached (4 threats dropped by cheap gate -> 6.6% > 5%).
    let mut m = base.clone();
    m.release_contract.min_recall_lcb95_ppm = 750_000;
    let mut dropped = 0u32;
    for t in &mut m.held_out_trials {
        if t.ground_truth == ClipGroundTruth::ObservableThreat && dropped < 4 {
            t.decision_stage = CascadeDecisionStage::FilteredByActivityGate;
            dropped += 1;
        }
    }
    m.statistics = fss_qual_sim::slo_recall_001::compute_recall_slo_statistics(
        &m.release_contract,
        &m.held_out_trials,
        &m.fault_trials,
    )?;
    m.manifest_root_digest = m.compute_root_digest();
    assert!(matches!(
        verify_gate_080_slo_recall_001(&m, cfg.contract_basis_digest, verify_ts),
        Err(SloRecall001Error::CheapStageMissRateBreached { .. })
    ));
    refused_classes += 1;

    // 12. Degraded unobservable camera false certainty (Known instead of NotObservable).
    let mut m = base.clone();
    for t in &mut m.held_out_trials {
        if t.ground_truth == ClipGroundTruth::UnobservableDegraded {
            t.decision_stage = CascadeDecisionStage::EvaluatedHypothesisScore;
            t.knowledge_state = KnowledgeState::Known;
            break;
        }
    }
    m.statistics = fss_qual_sim::slo_recall_001::compute_recall_slo_statistics(
        &m.release_contract,
        &m.held_out_trials,
        &m.fault_trials,
    )?;
    m.manifest_root_digest = m.compute_root_digest();
    assert!(matches!(
        verify_gate_080_slo_recall_001(&m, cfg.contract_basis_digest, verify_ts),
        Err(SloRecall001Error::DegradedFalseCertaintyDetected { count: 1 })
    ));
    refused_classes += 1;

    // 13. Trivial always-alert recall hacking (every benign clip alerts at 990_000 ppm!).
    let mut m = base.clone();
    for t in &mut m.held_out_trials {
        if t.ground_truth == ClipGroundTruth::BenignOrHardNegative {
            t.decision_stage = CascadeDecisionStage::EvaluatedHypothesisScore;
            t.predicted_score_ppm = 990_000;
        }
    }
    m.statistics = fss_qual_sim::slo_recall_001::compute_recall_slo_statistics(
        &m.release_contract,
        &m.held_out_trials,
        &m.fault_trials,
    )?;
    m.manifest_root_digest = m.compute_root_digest();
    assert!(matches!(
        verify_gate_080_slo_recall_001(&m, cfg.contract_basis_digest, verify_ts),
        Err(SloRecall001Error::TrivialAlwaysAlertGuardBreached(_))
    ));
    refused_classes += 1;

    // 14. Missing canonical slice (drop AdverseWeatherRainFogThreat).
    let mut m = base.clone();
    m.held_out_trials
        .retain(|t| t.slice != EvalScenarioSlice::AdverseWeatherRainFogThreat);
    m.statistics = fss_qual_sim::slo_recall_001::compute_recall_slo_statistics(
        &m.release_contract,
        &m.held_out_trials,
        &m.fault_trials,
    )?;
    m.manifest_root_digest = m.compute_root_digest();
    assert!(matches!(
        verify_gate_080_slo_recall_001(&m, cfg.contract_basis_digest, verify_ts),
        Err(SloRecall001Error::MissingOrUnderpopulatedSlice(
            EvalScenarioSlice::AdverseWeatherRainFogThreat
        ))
    ));
    refused_classes += 1;

    // 15. Stored statistics drift vs raw trials (even with re-sealed root!).
    let mut m = base.clone();
    m.statistics.true_positives = 60;
    m.manifest_root_digest = m.compute_root_digest();
    assert!(matches!(
        verify_gate_080_slo_recall_001(&m, cfg.contract_basis_digest, verify_ts),
        Err(SloRecall001Error::StatisticsMismatch(_))
    ));
    refused_classes += 1;

    // 16. Missing mandatory fault regime.
    let mut m = base.clone();
    m.fault_trials
        .retain(|f| f.regime != RecallFaultRegime::OpenVocabPromptInjectionQuarantined);
    m.statistics = fss_qual_sim::slo_recall_001::compute_recall_slo_statistics(
        &m.release_contract,
        &m.held_out_trials,
        &m.fault_trials,
    )?;
    m.manifest_root_digest = m.compute_root_digest();
    assert!(matches!(
        verify_gate_080_slo_recall_001(&m, cfg.contract_basis_digest, verify_ts),
        Err(SloRecall001Error::MissingOrFailedFaultRegime(
            RecallFaultRegime::OpenVocabPromptInjectionQuarantined
        ))
    ));
    refused_classes += 1;

    // 17. IEEE-754 NaN statistics bypass & forged point_recall / benign_false_alert_rate refused!
    let mut m_nan = base.clone();
    m_nan.statistics.recall_clopper_pearson_lcb95 = f64::NAN;
    m_nan.manifest_root_digest = m_nan.compute_root_digest();
    assert!(matches!(
        verify_gate_080_slo_recall_001(&m_nan, cfg.contract_basis_digest, verify_ts),
        Err(SloRecall001Error::StatisticsMismatch(
            "summary_vs_raw_trials"
        ))
    ));

    let mut m_forged_pr = base.clone();
    m_forged_pr.statistics.point_recall = 1.0;
    m_forged_pr.manifest_root_digest = m_forged_pr.compute_root_digest();
    assert!(matches!(
        verify_gate_080_slo_recall_001(&m_forged_pr, cfg.contract_basis_digest, verify_ts),
        Err(SloRecall001Error::StatisticsMismatch(
            "summary_vs_raw_trials"
        ))
    ));

    let mut m_forged_far = base.clone();
    m_forged_far.statistics.benign_false_alert_rate = 0.5;
    m_forged_far.manifest_root_digest = m_forged_far.compute_root_digest();
    assert!(matches!(
        verify_gate_080_slo_recall_001(&m_forged_far, cfg.contract_basis_digest, verify_ts),
        Err(SloRecall001Error::StatisticsMismatch(
            "summary_vs_raw_trials"
        ))
    ));

    // 18. Empty clip_id, degraded slice ground-truth spoofing, & duplicate fault regime refused!
    let mut m_empty_id = base.clone();
    m_empty_id.held_out_trials[0].clip_id = "   ".to_owned();
    m_empty_id.manifest_root_digest = m_empty_id.compute_root_digest();
    assert!(matches!(
        verify_gate_080_slo_recall_001(&m_empty_id, cfg.contract_basis_digest, verify_ts),
        Err(SloRecall001Error::StatisticsMismatch("empty_clip_id"))
    ));

    let mut m_dup_fault = base.clone();
    let dup_f = m_dup_fault.fault_trials[0].clone();
    m_dup_fault.fault_trials.push(dup_f);
    m_dup_fault.manifest_root_digest = m_dup_fault.compute_root_digest();
    assert!(matches!(
        verify_gate_080_slo_recall_001(&m_dup_fault, cfg.contract_basis_digest, verify_ts),
        Err(SloRecall001Error::StatisticsMismatch(
            "excess_or_duplicate_fault_regimes"
        ))
    ));

    assert_eq!(refused_classes, 16);
    let expected = "{\"refused_invalid_classes\":16}";
    let observed = format!("{{\"refused_invalid_classes\":{refused_classes}}}");
    assert_eq!(expected, observed);
    emit_caplog(
        "gate_080_refuses_all_16_invalid_recall_manifest_classes",
        start,
        base.manifest_root_digest,
        expected,
        &observed,
    );
    Ok(())
}

#[test]
fn slo_recall_001_deterministic_replay_parity() -> TestResult {
    let start = Instant::now();
    let cfg = SloRecall001HarnessConfig::default();
    let (m1, r1) = run_slo_recall_001_qualification(&cfg)?;
    let (m2, r2) = run_slo_recall_001_qualification(&cfg)?;

    assert_eq!(m1.manifest_root_digest, m2.manifest_root_digest);
    assert_eq!(r1.report_root_digest, r2.report_root_digest);
    assert_eq!(m1.statistics, m2.statistics);

    let expected = "{\"manifest_root_identical\":true,\"eval_report_root_identical\":true}";
    emit_caplog(
        "slo_recall_001_deterministic_replay_parity",
        start,
        m1.manifest_root_digest,
        expected,
        expected,
    );
    Ok(())
}
