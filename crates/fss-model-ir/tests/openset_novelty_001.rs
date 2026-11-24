#![forbid(unsafe_code)]
//! Integration, held-out scenario, anti-threat-laundering, drift/TTL invalidation, fault-injection,
//! and checkpoint recovery tests for `OPENSET-NOVELTY-001` (`fss-x4a.15.7`).

use std::time::Instant;

use fss_core::media_pressure::{MediaDegradationRung, MediaSchedulingLane};
use fss_core::{ContentDigest, Generation, KnowledgeState, ResourcePressure, TimestampNs};
use fss_model_ir::openset_novelty::{
    BaselineDriftStatus, BaselineExemplar, NOVELTY_CHECKPOINT_VERSION, NoveltyAuthority,
    NoveltyBaselineIdentity, NoveltyCandidateInput, NoveltyEngineState, NoveltyError,
    NoveltyEscalationAction, NoveltyEvalOutcome, NoveltySignalClass, OpenSetNoveltyCheckpoint,
    OpenSetNoveltyEngine, OpenSetNoveltyPolicy, UnknownDisposition, exact_cosine_distance_ppm,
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

fn fixture_contract_basis() -> ContentDigest {
    ContentDigest::sha256(b"fss.openset_novelty.contract_basis.v1")
}

fn fixture_privacy_policy() -> ContentDigest {
    ContentDigest::sha256(b"fss.openset_novelty.privacy_policy.v1")
}

fn fixture_deploy_cfg() -> ContentDigest {
    ContentDigest::sha256(b"fss.openset_novelty.deploy_cfg.v1")
}

fn fixture_policy() -> OpenSetNoveltyPolicy {
    OpenSetNoveltyPolicy {
        baseline: NoveltyBaselineIdentity {
            embedding_model_id: "MOD-EMBED-APPEARANCE-001".to_owned(),
            embedding_model_generation: "embed-app-v1.0.0".to_owned(),
            index_generation: "idx-property-a-v1".to_owned(),
            baseline_generation: "baseline-property-a-night-v1".to_owned(),
            property_id: "property:oak-ridge-01".to_owned(),
            privacy_domain: "privacy:owner-perimeter-only".to_owned(),
            deployment_mode: "armed_night".to_owned(),
            environment_bucket: "night_ir".to_owned(),
            embedding_dim: 4,
            calibration_generation: Some("cal:openset-oak-ridge-v1".to_owned()),
            deployment_config_digest: fixture_deploy_cfg(),
            privacy_ttl_expires_at_ns: TimestampNs(100_000_000_000),
        },
        object_novelty_threshold_ppm: 350_000,
        hard_negative_match_threshold_ppm: 180_000,
        behavior_novelty_threshold_ppm: 600_000,
        ood_input_threshold_ppm: 550_000,
        min_observability_quality_ppm: 300_000,
        model_disagreement_threshold_ppm: 500_000,
        drift_warning_ppm: 400_000,
        drift_invalidation_ppm: 750_000,
        max_nearest_handles: 4,
        per_candidate_work_budget: 10_000,
        scheduling_lane: MediaSchedulingLane::Interactive,
        contract_basis_digest: fixture_contract_basis(),
        privacy_policy_digest: fixture_privacy_policy(),
        max_clock_skew_ns: 5_000_000,
    }
}

fn fixture_exemplars() -> Vec<BaselineExemplar> {
    vec![
        BaselineExemplar {
            evidence_handle_digest: ContentDigest::sha256(b"handle:baseline:person-upright"),
            is_hard_negative: false,
            category_hint: "baseline:person_upright".to_owned(),
            embedding: vec![1000, 0, 0, 0],
        },
        BaselineExemplar {
            evidence_handle_digest: ContentDigest::sha256(b"handle:baseline:car-driveway"),
            is_hard_negative: false,
            category_hint: "baseline:vehicle_driveway".to_owned(),
            embedding: vec![0, 1000, 0, 0],
        },
        BaselineExemplar {
            evidence_handle_digest: ContentDigest::sha256(b"handle:hard_neg:raccoon-porch"),
            is_hard_negative: true,
            category_hint: "hard_negative:raccoon".to_owned(),
            embedding: vec![0, 0, 1000, 0],
        },
    ]
}

fn fixture_authority() -> NoveltyAuthority {
    NoveltyAuthority {
        authorized: true,
        principal: "principal:novelty-agent-v1".to_owned(),
        property_id: "property:oak-ridge-01".to_owned(),
        privacy_domain: "privacy:owner-perimeter-only".to_owned(),
        contract_basis_digest: fixture_contract_basis(),
        privacy_policy_digest: fixture_privacy_policy(),
    }
}

#[test]
fn openset_novelty_held_out_scenarios_preserve_all_six_distinctions_without_threat_laundering()
-> TestResult {
    let start = Instant::now();
    let policy = fixture_policy();
    let exemplars = fixture_exemplars();
    let auth = fixture_authority();
    let space = policy.baseline.embedding_space_digest();
    let deploy_cfg = fixture_deploy_cfg();

    let mut e1 =
        OpenSetNoveltyEngine::new(90, Generation(1), policy.clone(), exemplars.clone(), &auth)?;
    let mut e2 = OpenSetNoveltyEngine::new(90, Generation(1), policy, exemplars, &auth)?;

    // Scenario 1: Novel benign object (e.g., unusual delivery robot at [0, 0, 0, 1000]).
    let novel_benign_emb = [0, 0, 0, 1000];
    let s1 = NoveltyCandidateInput {
        sequence: 1,
        idempotency_key: 101,
        observed_at_ns: TimestampNs(1_000_000_000),
        source_custody_root: ContentDigest::sha256(b"src:novel-benign"),
        embedding_space_digest: space,
        current_deployment_config_digest: deploy_cfg,
        current_deployment_mode: "armed_night",
        current_environment_bucket: "night_ir",
        embedding: &novel_benign_emb,
        behavior_novelty_ppm: 100_000,
        ood_input_ppm: 100_000,
        observability_quality_ppm: 900_000,
        model_disagreement_ppm: 50_000,
        pressure_rung: MediaDegradationRung::Rung0Nominal,
        resource_pressure: ResourcePressure::Nominal,
        is_incident_critical: false,
    };
    let r1 = e1.evaluate_candidate(&s1, &auth)?;
    let r1_dup = e2.evaluate_candidate(&s1, &auth)?;
    assert_eq!(r1, r1_dup);
    assert_eq!(r1.signals, vec![NoveltySignalClass::UnusualObject]);
    assert!(
        r1.escalation_actions
            .contains(&NoveltyEscalationAction::CreateUnknownObjectHypothesis)
    );
    assert!(
        r1.escalation_actions
            .contains(&NoveltyEscalationAction::RequestVerifier)
    );
    assert_eq!(
        r1.unknown_disposition,
        UnknownDisposition::ExplicitUnknownObjectHypothesis
    );
    // Structured JSONL log MUST NOT contain raw identity-bearing embedding vectors!
    let log_line = r1.to_jsonl_line("novel_benign", "scripts/e2e/openset_novelty_001.sh");
    assert!(log_line.contains("\"raw_embedding_logged\":false"));
    assert!(log_line.contains("\"threat_classification_permitted\":false"));
    assert!(!log_line.contains("[0,0,0,1000]"));

    // Scenario 2: Familiar object embedding ([990, 50, 0, 0]), unusual crouching/crawling behavior -> UnusualBehavior!
    let familiar_emb = [990, 50, 0, 0];
    let s2 = NoveltyCandidateInput {
        sequence: 2,
        idempotency_key: 102,
        observed_at_ns: TimestampNs(2_000_000_000),
        source_custody_root: ContentDigest::sha256(b"src:familiar-unusual-behavior"),
        embedding_space_digest: space,
        current_deployment_config_digest: deploy_cfg,
        current_deployment_mode: "armed_night",
        current_environment_bucket: "night_ir",
        embedding: &familiar_emb,
        behavior_novelty_ppm: 850_000,
        ood_input_ppm: 120_000,
        observability_quality_ppm: 880_000,
        model_disagreement_ppm: 100_000,
        pressure_rung: MediaDegradationRung::Rung0Nominal,
        resource_pressure: ResourcePressure::Nominal,
        is_incident_critical: false,
    };
    let r2 = e1.evaluate_candidate(&s2, &auth)?;
    let r2_dup = e2.evaluate_candidate(&s2, &auth)?;
    assert_eq!(r2, r2_dup);
    assert_eq!(r2.signals, vec![NoveltySignalClass::UnusualBehavior]);
    assert!(
        r2.escalation_actions
            .contains(&NoveltyEscalationAction::RaiseInspectionPriority)
    );
    assert!(
        r2.escalation_actions
            .contains(&NoveltyEscalationAction::RequestVerifier)
    );

    // Scenario 3: Crawling subject / "usually a raccoon" ambiguity ([0, 0, 995, 50])!
    // Matches hard-negative raccoon handle, emits RareButBenign -> RetrieveHardNegatives + RequestVerifier,
    // NEVER suppresses verification and NEVER overrides current truth!
    let raccoon_like_emb = [0, 0, 995, 50];
    let s3 = NoveltyCandidateInput {
        sequence: 3,
        idempotency_key: 103,
        observed_at_ns: TimestampNs(3_000_000_000),
        source_custody_root: ContentDigest::sha256(b"src:crawling-raccoon-ambiguity"),
        embedding_space_digest: space,
        current_deployment_config_digest: deploy_cfg,
        current_deployment_mode: "armed_night",
        current_environment_bucket: "night_ir",
        embedding: &raccoon_like_emb,
        behavior_novelty_ppm: 200_000,
        ood_input_ppm: 150_000,
        observability_quality_ppm: 820_000,
        model_disagreement_ppm: 150_000,
        pressure_rung: MediaDegradationRung::Rung0Nominal,
        resource_pressure: ResourcePressure::Nominal,
        is_incident_critical: false,
    };
    let r3 = e1.evaluate_candidate(&s3, &auth)?;
    let r3_dup = e2.evaluate_candidate(&s3, &auth)?;
    assert_eq!(r3, r3_dup);
    assert_eq!(r3.signals, vec![NoveltySignalClass::RareButBenign]);
    assert!(
        r3.escalation_actions
            .contains(&NoveltyEscalationAction::RetrieveHardNegatives)
    );
    assert!(
        r3.escalation_actions
            .contains(&NoveltyEscalationAction::RequestVerifier)
    );
    assert_eq!(
        r3.unknown_disposition,
        UnknownDisposition::AmbiguousMemoryHintRequiresVerification
    );
    assert!(!r3.memory_overrides_current_truth);
    assert!(!r3.may_suppress_effect);

    // Scenario 4: OOD darkness / blur / spider-web -> LowObservability + OutOfDistributionInput -> NotObservable!
    let s4 = NoveltyCandidateInput {
        sequence: 4,
        idempotency_key: 104,
        observed_at_ns: TimestampNs(4_000_000_000),
        source_custody_root: ContentDigest::sha256(b"src:ood-darkness"),
        embedding_space_digest: space,
        current_deployment_config_digest: deploy_cfg,
        current_deployment_mode: "armed_night",
        current_environment_bucket: "night_ir",
        embedding: &novel_benign_emb,
        behavior_novelty_ppm: 100_000,
        ood_input_ppm: 820_000,
        observability_quality_ppm: 150_000,
        model_disagreement_ppm: 100_000,
        pressure_rung: MediaDegradationRung::Rung0Nominal,
        resource_pressure: ResourcePressure::Nominal,
        is_incident_critical: false,
    };
    let r4 = e1.evaluate_candidate(&s4, &auth)?;
    let r4_dup = e2.evaluate_candidate(&s4, &auth)?;
    assert_eq!(r4, r4_dup);
    assert!(r4.signals.contains(&NoveltySignalClass::LowObservability));
    assert!(
        r4.signals
            .contains(&NoveltySignalClass::OutOfDistributionInput)
    );
    assert_eq!(r4.knowledge_state, KnowledgeState::NotObservable);
    assert_eq!(
        r4.unknown_disposition,
        UnknownDisposition::NotObservableAbstained
    );

    // Scenario 5: Model disagreement -> ModelDisagreement + KnowledgeState::Conflicted -> RequestVerifier!
    let s5 = NoveltyCandidateInput {
        sequence: 5,
        idempotency_key: 105,
        observed_at_ns: TimestampNs(5_000_000_000),
        source_custody_root: ContentDigest::sha256(b"src:model-disagreement"),
        embedding_space_digest: space,
        current_deployment_config_digest: deploy_cfg,
        current_deployment_mode: "armed_night",
        current_environment_bucket: "night_ir",
        embedding: &familiar_emb,
        behavior_novelty_ppm: 100_000,
        ood_input_ppm: 100_000,
        observability_quality_ppm: 900_000,
        model_disagreement_ppm: 780_000,
        pressure_rung: MediaDegradationRung::Rung0Nominal,
        resource_pressure: ResourcePressure::Nominal,
        is_incident_critical: false,
    };
    let r5 = e1.evaluate_candidate(&s5, &auth)?;
    let r5_dup = e2.evaluate_candidate(&s5, &auth)?;
    assert_eq!(r5, r5_dup);
    assert_eq!(r5.signals, vec![NoveltySignalClass::ModelDisagreement]);
    assert_eq!(r5.knowledge_state, KnowledgeState::Conflicted);
    assert_eq!(
        r5.unknown_disposition,
        UnknownDisposition::ConflictedRequiresVerification
    );

    // Every receipt MUST uphold all anti-threat-laundering & non-authority locks!
    for r in [&r1, &r2, &r3, &r4, &r5] {
        assert!(!r.threat_classification_permitted);
        assert!(!r.grants_effect_authority);
        assert!(!r.may_suppress_effect);
        assert!(!r.can_mutate_canonical_evidence);
        assert!(!r.establishes_person_identity);
        assert!(!r.certifies_object_absence);
        assert!(!r.memory_overrides_current_truth);
        assert!(r.production_pure_rust_only);
    }

    let audit1 = e1.drain(&auth)?;
    let audit2 = e2.drain(&auth)?;
    assert_eq!(audit1, audit2);
    assert_eq!(audit1.audit_digest(), audit2.audit_digest());
    assert_eq!(audit1.candidates_evaluated, 5);
    assert_eq!(audit1.unknown_hypotheses_created, 1);
    assert_eq!(audit1.hard_negative_retrievals_emitted, 1);
    assert!(audit1.verifier_requests_emitted >= 4);

    emit_caplog(
        "openset_novelty_held_out_scenarios_preserve_all_six_distinctions_without_threat_laundering",
        start,
        audit1.audit_digest(),
        "{\"scenarios\":5,\"signal_classes_verified\":6,\"threat_laundering_blocked\":true,\"deterministic\":true}",
        "{\"scenarios\":5,\"signal_classes_verified\":6,\"threat_laundering_blocked\":true,\"deterministic\":true}",
    );
    Ok(())
}

#[test]
fn openset_novelty_refuses_generation_mixing_invalidation_ttl_expiry_privacy_leak_and_faults()
-> TestResult {
    let start = Instant::now();
    let policy = fixture_policy();
    let exemplars = fixture_exemplars();
    let auth = fixture_authority();
    let space = policy.baseline.embedding_space_digest();
    let deploy_cfg = fixture_deploy_cfg();

    // 1. Cross-property / cross-privacy-domain authority rejected fail-closed!
    let mut other_prop_auth = auth.clone();
    other_prop_auth.property_id = "property:neighbor-99".to_owned();
    assert_eq!(
        OpenSetNoveltyEngine::new(
            90,
            Generation(1),
            policy.clone(),
            exemplars.clone(),
            &other_prop_auth
        )
        .unwrap_err(),
        NoveltyError::PrivacyDomainMismatch
    );

    // 2. Floating 'latest' baseline generation rejected fail-closed!
    let mut bad_latest = policy.clone();
    bad_latest.baseline.embedding_model_generation = "embed:latest".to_owned();
    assert!(matches!(
        OpenSetNoveltyEngine::new(90, Generation(1), bad_latest, exemplars.clone(), &auth),
        Err(NoveltyError::InvalidPolicy(_))
    ));

    let mut engine =
        OpenSetNoveltyEngine::new(90, Generation(1), policy.clone(), exemplars.clone(), &auth)?;

    // 3. Cross-generation embedding space comparison refused (MODEL-INV-006)!
    let emb = [1000, 0, 0, 0];
    let wrong_gen_input = NoveltyCandidateInput {
        sequence: 1,
        idempotency_key: 201,
        observed_at_ns: TimestampNs(1_000_000_000),
        source_custody_root: ContentDigest::sha256(b"src:wrong-gen"),
        embedding_space_digest: ContentDigest::sha256(b"other-embedding-gen-v2"),
        current_deployment_config_digest: deploy_cfg,
        current_deployment_mode: "armed_night",
        current_environment_bucket: "night_ir",
        embedding: &emb,
        behavior_novelty_ppm: 0,
        ood_input_ppm: 0,
        observability_quality_ppm: 950_000,
        model_disagreement_ppm: 0,
        pressure_rung: MediaDegradationRung::Rung0Nominal,
        resource_pressure: ResourcePressure::Nominal,
        is_incident_critical: false,
    };
    assert_eq!(
        engine
            .evaluate_candidate(&wrong_gen_input, &auth)
            .unwrap_err(),
        NoveltyError::EmbeddingGenerationMismatch
    );

    // 4. Valid candidate + exact idempotent replay + conflicting idempotency key refusal!
    let valid_in = NoveltyCandidateInput {
        sequence: 1,
        idempotency_key: 202,
        observed_at_ns: TimestampNs(2_000_000_000),
        source_custody_root: ContentDigest::sha256(b"src:valid-1"),
        embedding_space_digest: space,
        current_deployment_config_digest: deploy_cfg,
        current_deployment_mode: "armed_night",
        current_environment_bucket: "night_ir",
        embedding: &emb,
        behavior_novelty_ppm: 0,
        ood_input_ppm: 0,
        observability_quality_ppm: 950_000,
        model_disagreement_ppm: 0,
        pressure_rung: MediaDegradationRung::Rung0Nominal,
        resource_pressure: ResourcePressure::Nominal,
        is_incident_critical: false,
    };
    let rc1 = engine.evaluate_candidate(&valid_in, &auth)?;
    assert_eq!(rc1.outcome, NoveltyEvalOutcome::Evaluated);
    let replay = engine.evaluate_candidate(&valid_in, &auth)?;
    assert_eq!(replay.outcome, NoveltyEvalOutcome::IdempotentReplay);

    let alt_emb = [0, 0, 0, 1000];
    let mut conflict_in = valid_in.clone();
    conflict_in.embedding = &alt_emb;
    assert!(matches!(
        engine.evaluate_candidate(&conflict_in, &auth),
        Err(NoveltyError::IdempotencyConflict { .. })
    ));

    // 5. FSS-121 Rung 5 sheds non-incident cleanly (`NotObservable`) while preserving incident-critical!
    let p_non_inc = NoveltyCandidateInput {
        sequence: 2,
        idempotency_key: 203,
        observed_at_ns: TimestampNs(3_000_000_000),
        pressure_rung: MediaDegradationRung::Rung5RejectNewOptionalWork,
        resource_pressure: ResourcePressure::Critical,
        is_incident_critical: false,
        ..valid_in.clone()
    };
    let rp_non_inc = engine.evaluate_candidate(&p_non_inc, &auth)?;
    assert_eq!(
        rp_non_inc.outcome,
        NoveltyEvalOutcome::PressureShedNotObservable {
            rung: MediaDegradationRung::Rung5RejectNewOptionalWork
        }
    );
    assert_eq!(rp_non_inc.knowledge_state, KnowledgeState::NotObservable);

    let p_inc = NoveltyCandidateInput {
        sequence: 3,
        idempotency_key: 204,
        observed_at_ns: TimestampNs(4_000_000_000),
        pressure_rung: MediaDegradationRung::Rung5RejectNewOptionalWork,
        resource_pressure: ResourcePressure::Critical,
        is_incident_critical: true,
        ..valid_in.clone()
    };
    let rp_inc = engine.evaluate_candidate(&p_inc, &auth)?;
    assert_eq!(rp_inc.outcome, NoveltyEvalOutcome::Evaluated);

    // 6. Privacy TTL expiry permanently invalidates baseline reuse!
    let expired_in = NoveltyCandidateInput {
        sequence: 4,
        idempotency_key: 205,
        observed_at_ns: TimestampNs(100_000_000_001),
        ..valid_in.clone()
    };
    assert_eq!(
        engine.evaluate_candidate(&expired_in, &auth).unwrap_err(),
        NoveltyError::BaselineExpired
    );
    assert_eq!(engine.state(), NoveltyEngineState::BaselineInvalidated);
    // Attempting reuse after invalidation MUST stay refused!
    assert_eq!(
        engine.evaluate_candidate(&valid_in, &auth).unwrap_err(),
        NoveltyError::BaselineInvalidated(BaselineDriftStatus::TtlExpired)
    );

    // 7. Rolling baseline drift invalidation on a fresh engine when all inputs are maximally shifted!
    let mut drift_engine =
        OpenSetNoveltyEngine::new(91, Generation(1), policy.clone(), exemplars.clone(), &auth)?;
    let drifted_emb = [0, 0, 0, 1000]; // distance 1_000_000 ppm > drift_invalidation_ppm (750_000)!
    for seq in 1..=4u64 {
        let inp = NoveltyCandidateInput {
            sequence: seq,
            idempotency_key: 300 + seq,
            observed_at_ns: TimestampNs(i128::from(seq) * 1_000_000_000),
            embedding: &drifted_emb,
            ..valid_in.clone()
        };
        let _ = drift_engine.evaluate_candidate(&inp, &auth)?;
    }
    let drift_5 = NoveltyCandidateInput {
        sequence: 5,
        idempotency_key: 305,
        observed_at_ns: TimestampNs(5_000_000_000),
        embedding: &drifted_emb,
        ..valid_in.clone()
    };
    assert_eq!(
        drift_engine
            .evaluate_candidate(&drift_5, &auth)
            .unwrap_err(),
        NoveltyError::BaselineInvalidated(BaselineDriftStatus::DriftInvalidated)
    );
    assert_eq!(
        drift_engine.drift_status(),
        BaselineDriftStatus::DriftInvalidated
    );

    // 8. Deployment config/mode change invalidates baseline immediately!
    let mut mode_engine = OpenSetNoveltyEngine::new(92, Generation(1), policy, exemplars, &auth)?;
    let changed_mode = NoveltyCandidateInput {
        sequence: 1,
        idempotency_key: 401,
        observed_at_ns: TimestampNs(1_000_000_000),
        current_deployment_mode: "home_day", // changed from armed_night!
        ..valid_in
    };
    assert_eq!(
        mode_engine
            .evaluate_candidate(&changed_mode, &auth)
            .unwrap_err(),
        NoveltyError::BaselineInvalidated(BaselineDriftStatus::DeploymentChanged)
    );

    let audit = engine.drain(&auth)?;
    assert_eq!(audit.terminal_state, NoveltyEngineState::Drained);
    assert_eq!(audit.candidates_replayed, 1);

    emit_caplog(
        "openset_novelty_refuses_generation_mixing_invalidation_ttl_expiry_privacy_leak_and_faults",
        start,
        audit.audit_digest(),
        "{\"fault_gates_verified\":8,\"ttl_enforced\":true,\"drift_invalidation_enforced\":true}",
        "{\"fault_gates_verified\":8,\"ttl_enforced\":true,\"drift_invalidation_enforced\":true}",
    );
    Ok(())
}

#[test]
fn openset_novelty_checkpoint_recovery_cancel_quarantine_and_distance_properties() -> TestResult {
    let start = Instant::now();
    let policy = fixture_policy();
    let exemplars = fixture_exemplars();
    let auth = fixture_authority();
    let space = policy.baseline.embedding_space_digest();
    let deploy_cfg = fixture_deploy_cfg();

    // Property checks on exact integer cosine distance.
    assert_eq!(exact_cosine_distance_ppm(&[500, 500], &[1000, 1000])?, 0);
    assert_eq!(
        exact_cosine_distance_ppm(&[300, 400], &[-400, 300])?,
        1_000_000
    );

    let mut engine =
        OpenSetNoveltyEngine::new(93, Generation(1), policy.clone(), exemplars.clone(), &auth)?;
    let emb = [1000, 0, 0, 0];
    let f1 = NoveltyCandidateInput {
        sequence: 1,
        idempotency_key: 501,
        observed_at_ns: TimestampNs(1_000_000_000),
        source_custody_root: ContentDigest::sha256(b"src:cp-1"),
        embedding_space_digest: space,
        current_deployment_config_digest: deploy_cfg,
        current_deployment_mode: "armed_night",
        current_environment_bucket: "night_ir",
        embedding: &emb,
        behavior_novelty_ppm: 50_000,
        ood_input_ppm: 50_000,
        observability_quality_ppm: 920_000,
        model_disagreement_ppm: 20_000,
        pressure_rung: MediaDegradationRung::Rung0Nominal,
        resource_pressure: ResourcePressure::Nominal,
        is_incident_critical: false,
    };
    let _ = engine.evaluate_candidate(&f1, &auth)?;

    let cp = engine.export_checkpoint();
    assert_eq!(cp.version, NOVELTY_CHECKPOINT_VERSION);
    let encoded = cp.encode_canonical();
    let decoded = OpenSetNoveltyCheckpoint::decode_canonical(&encoded)?;
    assert_eq!(decoded, cp);

    let mut tampered = encoded.clone();
    let last_idx = tampered.len() - 1;
    tampered[last_idx] ^= 0xAA;
    assert_eq!(
        OpenSetNoveltyCheckpoint::decode_canonical(&tampered).unwrap_err(),
        NoveltyError::CorruptCheckpoint
    );

    let mut restored = OpenSetNoveltyEngine::restore_from_checkpoint(
        93,
        Generation(1),
        policy,
        exemplars,
        &auth,
        &decoded,
    )?;

    let emb2 = [0, 0, 0, 1000];
    let f2 = NoveltyCandidateInput {
        sequence: 2,
        idempotency_key: 502,
        observed_at_ns: TimestampNs(2_000_000_000),
        embedding: &emb2,
        ..f1
    };
    let r2_orig = engine.evaluate_candidate(&f2, &auth)?;
    let r2_rest = restored.evaluate_candidate(&f2, &auth)?;
    assert_eq!(r2_orig, r2_rest);

    // Cooperative cancel + quarantine checks.
    engine.request_cancel(&auth)?;
    assert_eq!(engine.state(), NoveltyEngineState::Cancelled);
    let _ = engine.drain(&auth)?;
    let q_audit = restored.quarantine(&auth)?;
    assert_eq!(q_audit.terminal_state, NoveltyEngineState::Quarantined);
    assert_eq!(
        restored.drain(&auth).unwrap_err(),
        NoveltyError::InvalidLifecycleState(NoveltyEngineState::Quarantined)
    );

    emit_caplog(
        "openset_novelty_checkpoint_recovery_cancel_quarantine_and_distance_properties",
        start,
        r2_rest.receipt_digest(),
        "{\"checkpoint_parity\":true,\"tamper_rejected\":true,\"quarantine_closed\":true}",
        "{\"checkpoint_parity\":true,\"tamper_rejected\":true,\"quarantine_closed\":true}",
    );
    Ok(())
}
