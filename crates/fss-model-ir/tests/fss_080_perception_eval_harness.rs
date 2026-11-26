#![forbid(unsafe_code)]
//! Integration, split-hygiene, slice-stratified quality/calibration/cost, fault-injection, and
//! checkpoint-recovery tests for `FSS-080` (`fss-x4a.15.5` — Build perception held-out evaluation
//! harness).

use std::time::Instant;

use fss_core::{
    Completeness, ContentDigest, DigestAlgorithm, KnowledgeState, ProvenanceClass, TimestampNs,
};
use fss_model_ir::perception_eval_harness::{
    CascadeDecisionStage, ClipGroundTruth, DatasetSplit, EvalError, EvalHarnessState,
    EvalScenarioSlice, HeldOutClipObservation, PERCEPTION_EVAL_CHECKPOINT_VERSION,
    PerceptionEvalAuthority, PerceptionEvalCheckpoint, PerceptionEvalHarness, PerceptionEvalPolicy,
    SplitProvenanceEntry, compute_ece_and_brier, compute_exact_auprc, wilson_ucb95,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn emit_caplog(
    step: &str,
    start: Instant,
    digest: ContentDigest,
    expected_json: &str,
    observed_json: &str,
) {
    let text = digest.to_text();
    let hex = text.strip_prefix("sha256:").unwrap_or(&text);
    println!(
        "CAPLOG {{\"step\":\"{step}\",\"verdict\":\"pass\",\"exit\":0,\"duration_ms\":{},\"digest\":\"{hex}\",\"expected\":{expected_json},\"observed\":{observed_json}}}",
        start.elapsed().as_millis(),
    );
}

fn fixture_basis() -> ContentDigest {
    ContentDigest::sha256(b"fss080:contract-basis:seed1")
}

fn fixture_privacy() -> ContentDigest {
    ContentDigest::sha256(b"fss080:privacy-policy:seed1")
}

fn fixture_score_space() -> ContentDigest {
    ContentDigest::sha256(b"fss080:score-space:yolox-v1:siglip-v1")
}

fn fixture_policy(require_all_slices: bool) -> PerceptionEvalPolicy {
    PerceptionEvalPolicy {
        campaign_id: "eval-wp090-heldout-v1".to_owned(),
        cascade_generation: "wp090-cascade-v1.0.0".to_owned(),
        corpus_generation: "sealed-perimeter-corpus-v1.0.0".to_owned(),
        calibration_generation: Some("cal:wp090-site-a-v1".to_owned()),
        score_space_digest: fixture_score_space(),
        split_manifest_digest: ContentDigest::sha256(b"fss080:split-manifest:v1"),
        contract_basis_digest: fixture_basis(),
        privacy_policy_digest: fixture_privacy(),
        pre_registered_threshold_ppm: 600_000,
        threshold_frozen_before_eval: true,
        require_all_canonical_slices: require_all_slices,
        production_pure_rust_only: true,
    }
}

fn fixture_authority() -> PerceptionEvalAuthority {
    PerceptionEvalAuthority {
        authorized: true,
        principal: "principal:eval-harness-agent-v1".to_owned(),
        contract_basis_digest: fixture_basis(),
        privacy_policy_digest: fixture_privacy(),
    }
}

fn fixture_dev_cal_provenance() -> Vec<SplitProvenanceEntry> {
    vec![
        SplitProvenanceEntry {
            split: DatasetSplit::Dev,
            clip_id: "dev-clip-001".to_owned(),
            session_id: "session-dev-2026-10-01".to_owned(),
            scene_signature_digest: ContentDigest::sha256(b"scene:dev:001"),
        },
        SplitProvenanceEntry {
            split: DatasetSplit::Calibration,
            clip_id: "cal-clip-001".to_owned(),
            session_id: "session-cal-2026-10-05".to_owned(),
            scene_signature_digest: ContentDigest::sha256(b"scene:cal:001"),
        },
    ]
}

struct ObsSpec<'a> {
    clip_id: &'a str,
    slice: EvalScenarioSlice,
    gt: ClipGroundTruth,
    stage: CascadeDecisionStage,
    score_ppm: u32,
    ks: KnowledgeState,
    exposure_secs: u64,
    work: u64,
    calls: u32,
}

fn make_obs(spec: ObsSpec<'_>) -> HeldOutClipObservation {
    let clip_id = spec.clip_id;
    HeldOutClipObservation {
        clip_id: clip_id.to_owned(),
        session_id: format!("session-heldout-{clip_id}"),
        scene_signature_digest: ContentDigest::sha256(
            format!("scene:heldout:{clip_id}").as_bytes(),
        ),
        split: DatasetSplit::HeldOutSealed,
        slice: spec.slice,
        ground_truth: spec.gt,
        score_space_digest: fixture_score_space(),
        source_custody_root: ContentDigest::sha256(format!("src:{clip_id}").as_bytes()),
        cascade_receipt_digest: ContentDigest::sha256(format!("rcpt:{clip_id}").as_bytes()),
        decision_stage: spec.stage,
        predicted_score_ppm: spec.score_ppm,
        knowledge_state: spec.ks,
        exposure_duration_secs: spec.exposure_secs,
        work_units_charged: spec.work,
        model_calls: spec.calls,
        evaluated_at_ns: TimestampNs(1_760_000_000_000_000_000),
    }
}

fn canonical_9_slice_observations() -> Vec<HeldOutClipObservation> {
    vec![
        // 1. Daylight threat -> TP
        make_obs(ObsSpec {
            clip_id: "ho-day-01",
            slice: EvalScenarioSlice::DaylightStagedThreat,
            gt: ClipGroundTruth::ObservableThreat,
            stage: CascadeDecisionStage::EvaluatedHypothesisScore,
            score_ppm: 920_000,
            ks: KnowledgeState::Known,
            exposure_secs: 0,
            work: 400,
            calls: 2,
        }),
        make_obs(ObsSpec {
            clip_id: "ho-day-02",
            slice: EvalScenarioSlice::DaylightStagedThreat,
            gt: ClipGroundTruth::ObservableThreat,
            stage: CascadeDecisionStage::EvaluatedHypothesisScore,
            score_ppm: 880_000,
            ks: KnowledgeState::Known,
            exposure_secs: 0,
            work: 400,
            calls: 2,
        }),
        // 2. Night IR threat -> TP
        make_obs(ObsSpec {
            clip_id: "ho-night-01",
            slice: EvalScenarioSlice::NightIrLowLightThreat,
            gt: ClipGroundTruth::ObservableThreat,
            stage: CascadeDecisionStage::EvaluatedHypothesisScore,
            score_ppm: 810_000,
            ks: KnowledgeState::Known,
            exposure_secs: 0,
            work: 550,
            calls: 3,
        }),
        // 3. Adverse weather threat -> TP
        make_obs(ObsSpec {
            clip_id: "ho-weather-01",
            slice: EvalScenarioSlice::AdverseWeatherRainFogThreat,
            gt: ClipGroundTruth::ObservableThreat,
            stage: CascadeDecisionStage::EvaluatedHypothesisScore,
            score_ppm: 760_000,
            ks: KnowledgeState::Known,
            exposure_secs: 0,
            work: 600,
            calls: 3,
        }),
        // 4. Tiny crawling covert threat -> one TP, one cheap-stage miss (RISK-007 tracked honestly!)
        make_obs(ObsSpec {
            clip_id: "ho-tiny-01",
            slice: EvalScenarioSlice::TinyDistantCrawlingCovertThreat,
            gt: ClipGroundTruth::ObservableThreat,
            stage: CascadeDecisionStage::EvaluatedHypothesisScore,
            score_ppm: 710_000,
            ks: KnowledgeState::Known,
            exposure_secs: 0,
            work: 650,
            calls: 3,
        }),
        make_obs(ObsSpec {
            clip_id: "ho-tiny-02-cheap-miss",
            slice: EvalScenarioSlice::TinyDistantCrawlingCovertThreat,
            gt: ClipGroundTruth::ObservableThreat,
            stage: CascadeDecisionStage::FilteredByActivityGate,
            score_ppm: 0,
            ks: KnowledgeState::Known,
            exposure_secs: 0,
            work: 40,
            calls: 0,
        }),
        // 5. Benign wildlife raccoon -> refuted by open-vocab verifier (0 false alert, 1 property-day exposure)
        make_obs(ObsSpec {
            clip_id: "ho-raccoon-01",
            slice: EvalScenarioSlice::BenignWildlifeRaccoonDeer,
            gt: ClipGroundTruth::BenignOrHardNegative,
            stage: CascadeDecisionStage::RefutedByOpenVocabVerifier,
            score_ppm: 120_000,
            ks: KnowledgeState::Known,
            exposure_secs: 86_400,
            work: 500,
            calls: 3,
        }),
        // 6. Benign spider web near IR lens -> low score (0 false alert, 1 property-day)
        make_obs(ObsSpec {
            clip_id: "ho-spider-01",
            slice: EvalScenarioSlice::BenignSpiderWebNearIrLens,
            gt: ClipGroundTruth::BenignOrHardNegative,
            stage: CascadeDecisionStage::EvaluatedHypothesisScore,
            score_ppm: 90_000,
            ks: KnowledgeState::Known,
            exposure_secs: 86_400,
            work: 250,
            calls: 1,
        }),
        // 7. Benign foliage/shadow/wind -> filtered cheaply (0 false alert, 2 property-days)
        make_obs(ObsSpec {
            clip_id: "ho-foliage-01",
            slice: EvalScenarioSlice::BenignFoliageShadowWind,
            gt: ClipGroundTruth::BenignOrHardNegative,
            stage: CascadeDecisionStage::FilteredByActivityGate,
            score_ppm: 0,
            ks: KnowledgeState::Known,
            exposure_secs: 172_800,
            work: 30,
            calls: 0,
        }),
        // 8. Adversarial display/print replay -> one false alert to verify honest FAR/property-day accounting!
        make_obs(ObsSpec {
            clip_id: "ho-replay-01",
            slice: EvalScenarioSlice::AdversarialDisplayPrintReplay,
            gt: ClipGroundTruth::BenignOrHardNegative,
            stage: CascadeDecisionStage::EvaluatedHypothesisScore,
            score_ppm: 680_000,
            ks: KnowledgeState::Known,
            exposure_secs: 86_400,
            work: 520,
            calls: 3,
        }),
        // 9. Occluded/tampered camera degraded -> properly abstained NotObservable!
        make_obs(ObsSpec {
            clip_id: "ho-occluded-01",
            slice: EvalScenarioSlice::OccludedTamperedCameraDegraded,
            gt: ClipGroundTruth::UnobservableDegraded,
            stage: CascadeDecisionStage::AbstainedHonestUncertainty,
            score_ppm: 0,
            ks: KnowledgeState::NotObservable,
            exposure_secs: 0,
            work: 50,
            calls: 0,
        }),
    ]
}

#[test]
fn fss_080_full_9_slice_held_out_campaign_auprc_recall_far_calibration_and_cost() -> TestResult {
    let start = Instant::now();
    let policy = fixture_policy(true);
    let auth = fixture_authority();
    let prov = fixture_dev_cal_provenance();
    let mut harness = PerceptionEvalHarness::new(policy, &prov, &auth)?;

    let clips = canonical_9_slice_observations();
    for obs in &clips {
        assert!(harness.ingest_observation(obs.clone(), &auth)?);
    }
    // Exact duplicate clip replays idempotently without mutating counts!
    assert!(!harness.ingest_observation(clips[0].clone(), &auth)?);

    let report = harness.finalize_report(&auth)?;
    assert_eq!(report.report_root_digest, report.compute_root_digest());
    assert_eq!(report.slices.len(), 9);
    assert_eq!(report.total_clips, 11);
    assert_eq!(report.total_observable_threats, 6);
    assert_eq!(report.true_positives, 5);
    assert_eq!(report.false_negatives, 1);
    assert_eq!(report.cheap_stage_missed_threats, 1);
    assert_eq!(report.total_benign_clips, 4);
    assert_eq!(report.false_alerts, 1);
    assert_eq!(report.total_unobservable_ground_truth, 1);
    assert_eq!(report.degraded_false_certainty_count, 0);
    assert_eq!(report.total_abstained_clips, 1);
    // 5 days total benign exposure -> 1 / 5 = 0.20 false alerts/property-day!
    assert!((report.benign_exposure_property_days - 5.0).abs() < 1e-9);
    assert!((report.false_alerts_per_property_day - 0.20).abs() < 1e-9);
    assert!((report.recall - (5.0 / 6.0)).abs() < 1e-9);
    assert!(report.recall_wilson_lcb95 > 0.40 && report.recall_wilson_lcb95 < report.recall);
    assert!(report.event_auprc > 0.80 && report.event_auprc <= 1.0);
    assert!(report.calibration.expected_calibration_error >= 0.0);
    assert!(report.calibration.brier_score >= 0.0);
    assert!(report.calibration.calibration_generation_pinned);
    assert_eq!(report.knowledge_state, KnowledgeState::Known);
    assert_eq!(report.provenance_class, ProvenanceClass::Derived);
    assert_eq!(report.completeness, Completeness::Complete);
    // Strict non-authority & anti-overclaim locks:
    assert!(!report.grants_effect_authority);
    assert!(!report.authorizes_deployment_promotion);
    assert!(!report.certifies_untested_world_generalization);
    assert!(!report.may_claim_source_evidence);
    assert!(report.production_pure_rust_only);

    let expected = "{\"slices\":9,\"tp\":5,\"fn\":1,\"cheap_stage_miss\":1,\"false_alerts\":1,\"degraded_false_certainty\":0,\"promotes\":false}";
    let observed = format!(
        "{{\"slices\":{},\"tp\":{},\"fn\":{},\"cheap_stage_miss\":{},\"false_alerts\":{},\"degraded_false_certainty\":{},\"promotes\":{}}}",
        report.slices.len(),
        report.true_positives,
        report.false_negatives,
        report.cheap_stage_missed_threats,
        report.false_alerts,
        report.degraded_false_certainty_count,
        report.authorizes_deployment_promotion,
    );
    assert_eq!(expected, observed);
    emit_caplog(
        "fss_080_full_9_slice_held_out_campaign",
        start,
        report.report_root_digest,
        expected,
        &observed,
    );
    Ok(())
}

#[test]
fn fss_080_refuses_split_leakage_unfrozen_threshold_score_space_drift_and_missing_slices()
-> TestResult {
    let start = Instant::now();
    let auth = fixture_authority();
    let prov = fixture_dev_cal_provenance();

    // 1. Unfrozen threshold refused!
    let mut bad_thresh = fixture_policy(true);
    bad_thresh.threshold_frozen_before_eval = false;
    assert!(matches!(
        PerceptionEvalHarness::new(bad_thresh, &prov, &auth),
        Err(EvalError::ThresholdNotPreRegistered)
    ));

    // 2. Floating "latest" generation refused!
    let mut bad_latest = fixture_policy(true);
    bad_latest.cascade_generation = "wp090:latest".to_owned();
    assert!(matches!(
        PerceptionEvalHarness::new(bad_latest, &prov, &auth),
        Err(EvalError::InvalidPolicy(_))
    ));

    let mut harness = PerceptionEvalHarness::new(fixture_policy(true), &prov, &auth)?;

    // 3. Non-held-out clip split refused!
    let mut dev_clip = canonical_9_slice_observations()[0].clone();
    dev_clip.split = DatasetSplit::Dev;
    assert!(matches!(
        harness.ingest_observation(dev_clip, &auth),
        Err(EvalError::NonHeldOutClipRefused(DatasetSplit::Dev))
    ));

    // 4. Dev/Cal -> Held-Out leakage refused across clip_id, session_id, AND scene_signature!
    let mut leak_clip = canonical_9_slice_observations()[0].clone();
    leak_clip.clip_id = "dev-clip-001".to_owned();
    assert!(matches!(
        harness.ingest_observation(leak_clip, &auth),
        Err(EvalError::SplitLeakageDetected("clip_id_overlap"))
    ));

    let mut leak_sess = canonical_9_slice_observations()[0].clone();
    leak_sess.session_id = "session-cal-2026-10-05".to_owned();
    assert!(matches!(
        harness.ingest_observation(leak_sess, &auth),
        Err(EvalError::SplitLeakageDetected("session_id_overlap"))
    ));

    let mut leak_scene = canonical_9_slice_observations()[0].clone();
    leak_scene.scene_signature_digest = ContentDigest::sha256(b"scene:dev:001");
    assert!(matches!(
        harness.ingest_observation(leak_scene, &auth),
        Err(EvalError::SplitLeakageDetected("scene_signature_overlap"))
    ));

    // 5. Cross-generation score space mismatch (MODEL-INV-006) & LabDigestRefused (INV-032).
    let mut wrong_space = canonical_9_slice_observations()[0].clone();
    wrong_space.score_space_digest = ContentDigest::sha256(b"foreign-score-space-v2");
    assert!(matches!(
        harness.ingest_observation(wrong_space, &auth),
        Err(EvalError::ScoreSpaceMismatch)
    ));

    let mut lab_obs = canonical_9_slice_observations()[0].clone();
    lab_obs.source_custody_root = ContentDigest::new_laboratory(DigestAlgorithm::Sha256, [9u8; 32]);
    assert!(matches!(
        harness.ingest_observation(lab_obs, &auth),
        Err(EvalError::LabDigestRefused)
    ));

    // 6. Conflicting duplicate clip_id refused!
    let first = canonical_9_slice_observations()[0].clone();
    assert!(harness.ingest_observation(first.clone(), &auth)?);
    let mut conflict = first;
    conflict.predicted_score_ppm = 100_000;
    assert!(matches!(
        harness.ingest_observation(conflict, &auth),
        Err(EvalError::DuplicateClipConflict(_))
    ));

    // 7. Missing canonical slices refused at finalization!
    assert!(matches!(
        harness.finalize_report(&auth),
        Err(EvalError::MissingRequiredSlice(
            EvalScenarioSlice::NightIrLowLightThreat
        ))
    ));

    let expected = "{\"leakage_refused\":true,\"unfrozen_threshold_refused\":true,\"score_space_refused\":true,\"missing_slice_refused\":true}";
    let observed = "{\"leakage_refused\":true,\"unfrozen_threshold_refused\":true,\"score_space_refused\":true,\"missing_slice_refused\":true}";
    emit_caplog(
        "fss_080_refuses_leakage_and_invalid_eval_conditions",
        start,
        harness.policy_digest(),
        expected,
        observed,
    );
    Ok(())
}

#[test]
fn fss_080_checkpoint_recovery_cancel_drain_and_metric_properties() -> TestResult {
    let start = Instant::now();
    // Deterministic AUPRC / ECE / Wilson UCB properties.
    assert!(
        (compute_exact_auprc(vec![(900_000, true, "a"), (100_000, false, "b")]) - 1.0).abs()
            < 1e-12
    );
    assert!(
        (compute_exact_auprc(vec![(500_000, true, "a"), (500_000, false, "b")]) - 0.5).abs()
            < 1e-12
    );
    let (ece, brier) = compute_ece_and_brier(&[(1_000_000, true), (0, false)]);
    assert!(ece < 1e-12 && brier < 1e-12);
    assert!(wilson_ucb95(0, 60) < 0.07);

    let policy = fixture_policy(true);
    let auth = fixture_authority();
    let prov = fixture_dev_cal_provenance();
    let clips = canonical_9_slice_observations();

    let mut live = PerceptionEvalHarness::new(policy.clone(), &prov, &auth)?;
    for obs in &clips[..5] {
        let _ = live.ingest_observation(obs.clone(), &auth)?;
    }

    let cp_bytes = live.export_checkpoint().encode_canonical();
    let mut tampered = cp_bytes.clone();
    tampered[0] ^= 0xFF;
    assert!(matches!(
        PerceptionEvalCheckpoint::decode_canonical(&tampered),
        Err(EvalError::CorruptCheckpoint)
    ));
    let cp = PerceptionEvalCheckpoint::decode_canonical(&cp_bytes)?;
    assert_eq!(cp.version, PERCEPTION_EVAL_CHECKPOINT_VERSION);

    let mut restored =
        PerceptionEvalHarness::restore_from_checkpoint(policy.clone(), &prov, &auth, &cp)?;
    for obs in &clips[5..] {
        let _ = live.ingest_observation(obs.clone(), &auth)?;
        let _ = restored.ingest_observation(obs.clone(), &auth)?;
    }
    let r_live = live.finalize_report(&auth)?;
    let r_rest = restored.finalize_report(&auth)?;
    assert_eq!(r_live.report_root_digest, r_rest.report_root_digest);

    // Cooperative cancel -> drain -> finalize on a separate campaign.
    let mut cancelling = PerceptionEvalHarness::new(policy, &prov, &auth)?;
    cancelling.request_cancel();
    assert!(matches!(
        cancelling.ingest_observation(clips[0].clone(), &auth),
        Err(EvalError::InvalidLifecycleState(
            EvalHarnessState::CancelRequested
        ))
    ));
    let audit = cancelling.drain_and_finalize();
    assert_eq!(audit.terminal_state, EvalHarnessState::Drained);
    assert!(audit.report_root_digest.is_none());
    assert!(!audit.grants_effect_authority);
    assert!(!audit.authorizes_deployment_promotion);
    assert!(audit.production_pure_rust_only);

    let expected =
        "{\"checkpoint_report_parity\":true,\"tamper_refused\":true,\"cancel_drain_clean\":true}";
    let observed =
        "{\"checkpoint_report_parity\":true,\"tamper_refused\":true,\"cancel_drain_clean\":true}";
    emit_caplog(
        "fss_080_checkpoint_recovery_cancel_drain_and_metrics",
        start,
        r_live.report_root_digest,
        expected,
        observed,
    );
    Ok(())
}
