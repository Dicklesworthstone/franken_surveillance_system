#![forbid(unsafe_code)]
//! Integration, handoff/resume drift matrix, statistical-integrity, and standalone `GATE-115`
//! verifier contract tests for `SLO-AGENT-HANDOFF-001` (`fss-x4a.30.76`).

use std::fs;
use std::path::Path;

use fss_reference::slo_agent_handoff_001::{
    Gate115HandoffExpectedScope, Gate115HandoffRejection, HandoffGateFixtureSpec,
    HandoffTrialDisposition, HandoffTrialRegime, HandoffWarmState, MIN_NOMINAL_HANDOFF_TRIALS,
    REQUIRED_HANDOFF_FAULT_REGIMES, SLO_AGENT_HANDOFF_001_BEAD_ID, SLO_AGENT_HANDOFF_001_COST_ID,
    SLO_AGENT_HANDOFF_001_GATE_ID, SLO_AGENT_HANDOFF_001_ID,
    SLO_AGENT_HANDOFF_001_MEASUREMENT_SURFACE, SLO_AGENT_HANDOFF_001_TARGET_STATEMENT,
    SloAgentHandoff001PublicStatus, SloAgentHandoff001QualificationManifest,
    compute_slo_agent_handoff_statistics, handoff_wilson_lower_bound_95,
    run_reference_slo_agent_handoff_001_campaign, sha256_handoff_prefixed_hex,
    verify_gate_115_handoff,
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
    Ok(sha256_handoff_prefixed_hex(&bytes))
}

fn live_closure_spec() -> Result<HandoffGateFixtureSpec, Box<dyn std::error::Error>> {
    Ok(HandoffGateFixtureSpec::reference_default(
        ISSUED_AT_NS,
        hash_repo_file("crates/fss-reference/src/slo_agent_handoff_001.rs")?,
        hash_repo_file("rust-toolchain.toml")?,
        hash_repo_file("Cargo.lock")?,
        hash_repo_file("registries/SLOS.md")?,
        hash_repo_file("architecture/operation_cost_registry.toml")?,
    ))
}

fn emit_caplog(step: &str, payload_json: &str) {
    println!(
        "CAPLOG {{\"step\":\"{step}\",\"verdict\":\"pass\",\"exit\":0,\"duration_ms\":0,\"expected\":{payload_json},\"observed\":{payload_json}}}"
    );
}

#[test]
fn slo_agent_handoff_001_registry_provenance_matches_normative_files() -> TestResult {
    let slos_md = fs::read_to_string(repo_root().join("registries/SLOS.md"))?;
    let cost_toml =
        fs::read_to_string(repo_root().join("architecture/operation_cost_registry.toml"))?;
    let domains_md = fs::read_to_string(repo_root().join("registries/DIGEST_DOMAINS.md"))?;

    assert!(slos_md.contains(SLO_AGENT_HANDOFF_001_ID));
    assert!(slos_md.contains(SLO_AGENT_HANDOFF_001_TARGET_STATEMENT));
    assert!(slos_md.contains(SLO_AGENT_HANDOFF_001_MEASUREMENT_SURFACE));
    assert!(cost_toml.contains(SLO_AGENT_HANDOFF_001_COST_ID));
    assert!(cost_toml.contains(SLO_AGENT_HANDOFF_001_ID));
    assert!(domains_md.contains("SCHEMA-DOMAIN-SLO-AGENT-HANDOFF-001-MANIFEST-001"));
    assert!(domains_md.contains("SCHEMA-DOMAIN-GATE-115-SLO-AGENT-HANDOFF-001-VERDICT-001"));

    // Fail-closed Wilson helper bounds: impossible successes > total or total == 0 MUST return 0.0.
    assert_eq!(handoff_wilson_lower_bound_95(0, 0), 0.0);
    assert_eq!(handoff_wilson_lower_bound_95(11, 10), 0.0);
    assert!(handoff_wilson_lower_bound_95(10, 10) > 0.72);

    let slos_digest = hash_repo_file("registries/SLOS.md")?;
    let cost_digest = hash_repo_file("architecture/operation_cost_registry.toml")?;
    let summary = format!(
        "{{\"beadId\":\"{}\",\"sloId\":\"{}\",\"gateId\":\"{}\",\"costId\":\"{}\",\"slosRegistryDigest\":\"{}\",\"costRegistryDigest\":\"{}\"}}",
        SLO_AGENT_HANDOFF_001_BEAD_ID,
        SLO_AGENT_HANDOFF_001_ID,
        SLO_AGENT_HANDOFF_001_GATE_ID,
        SLO_AGENT_HANDOFF_001_COST_ID,
        slos_digest,
        cost_digest,
    );
    emit_caplog(
        "slo_agent_handoff_001_registry_provenance_matches_normative_files",
        &summary,
    );
    Ok(())
}

#[test]
fn slo_agent_handoff_001_reference_campaign_is_bit_identical_and_qualifies_gate_115() -> TestResult
{
    let spec = live_closure_spec()?;
    let expected_scope = Gate115HandoffExpectedScope::from_fixture(&spec);

    let run1 = run_reference_slo_agent_handoff_001_campaign(spec.clone())?;
    let run2 = run_reference_slo_agent_handoff_001_campaign(spec)?;

    // Exact bit-for-bit determinism across independent executions and isolated temp directories.
    assert_eq!(run1.fixture_digest, run2.fixture_digest);
    assert_eq!(run1.raw_trials_digest, run2.raw_trials_digest);
    assert_eq!(run1.statistics_digest, run2.statistics_digest);
    assert_eq!(run1.manifest_digest, run2.manifest_digest);
    assert_eq!(run1.raw_trials, run2.raw_trials);

    // Exact counts and zero-prerequisite / exact-drift-classification invariants.
    assert_eq!(run1.raw_trials.len(), 24);
    assert_eq!(run1.statistics.nominal_total_trials, 10);
    assert_eq!(run1.statistics.nominal_cold_trials, 3);
    assert_eq!(run1.statistics.nominal_warm_trials, 7);
    assert_eq!(run1.statistics.nominal_compliant_trials, 10);
    assert_eq!(run1.statistics.fault_total_trials, 14);
    assert_eq!(run1.statistics.fault_contained_trials, 14);
    assert!(run1.statistics.total_handoffs_evaluated >= 30);
    assert_eq!(
        run1.statistics.total_expected_mission_critical_items,
        run1.statistics.total_reconstructed_mission_critical_items
    );
    assert_eq!(run1.statistics.total_missing_mission_critical_items, 0);
    assert_eq!(run1.statistics.total_hidden_conversational_prerequisites, 0);
    assert!(run1.statistics.total_observed_stale_or_invalidated_items >= 35);
    assert_eq!(
        run1.statistics.total_observed_stale_or_invalidated_items,
        run1.statistics.total_classified_stale_or_invalidated_items
    );
    assert_eq!(
        run1.statistics
            .total_unclassified_stale_or_invalidated_items,
        0
    );
    assert_eq!(run1.statistics.total_authority_or_effect_mutations, 0);
    assert_eq!(
        run1.statistics.total_unapproved_action_or_evidence_errors,
        0
    );
    assert_eq!(run1.statistics.total_protected_worlds_dropped, 0);
    assert_eq!(run1.statistics.first_useful_answer_trials, 24);
    assert!(run1.statistics.continuation_trials >= 14);
    assert_eq!(run1.statistics.unclassified_failure_count, 0);
    assert!(run1.statistics.nominal_wilson_lcb_95 >= run1.fixture.min_wilson_lcb_95);
    assert!(run1.statistics.cost_vector.bytes > 0);
    assert!(run1.statistics.cost_vector.storage_operations > 0);
    assert!(run1.statistics.cost_vector.tokens > 0);
    assert_eq!(run1.statistics.cost_vector.network_bytes, 0);
    assert_eq!(run1.statistics.cost_vector.model_calls, 0);
    assert_eq!(run1.statistics.cost_vector.privacy_exposure, 0.0);

    for &regime in REQUIRED_HANDOFF_FAULT_REGIMES {
        assert!(
            run1.statistics.covered_fault_regimes.contains(&regime),
            "missing required fault regime {regime:?}"
        );
    }

    let v1 = verify_gate_115_handoff(&run1, &expected_scope, VERIFY_NOW_NS);
    let v2 = verify_gate_115_handoff(&run2, &expected_scope, VERIFY_NOW_NS);
    assert!(
        v1.is_qualified(),
        "unexpected GATE-115 handoff rejections: {:?}",
        v1.rejections
    );
    assert_eq!(v1.verdict_digest, v2.verdict_digest);
    assert_eq!(
        v1.status,
        SloAgentHandoff001PublicStatus::QualifiedScopedDriftMatrix
    );

    let summary = format!(
        "{{\"beadId\":\"{}\",\"sloId\":\"{}\",\"gateId\":\"{}\",\"status\":\"{}\",\"nominalTotal\":{},\"nominalCompliant\":{},\"faultTotal\":{},\"faultContained\":{},\"hiddenPrereqs\":{},\"staleObserved\":{},\"staleUnclassified\":{},\"wilsonLcb95\":{:.6},\"manifestDigest\":\"{}\",\"verdictDigest\":\"{}\"}}",
        SLO_AGENT_HANDOFF_001_BEAD_ID,
        SLO_AGENT_HANDOFF_001_ID,
        SLO_AGENT_HANDOFF_001_GATE_ID,
        v1.status.as_str(),
        run1.statistics.nominal_total_trials,
        run1.statistics.nominal_compliant_trials,
        run1.statistics.fault_total_trials,
        run1.statistics.fault_contained_trials,
        run1.statistics.total_hidden_conversational_prerequisites,
        run1.statistics.total_observed_stale_or_invalidated_items,
        run1.statistics
            .total_unclassified_stale_or_invalidated_items,
        run1.statistics.nominal_wilson_lcb_95,
        run1.manifest_digest,
        v1.verdict_digest,
    );
    emit_caplog(
        "slo_agent_handoff_001_reference_campaign_is_bit_identical_and_qualifies_gate_115",
        &summary,
    );
    Ok(())
}

#[test]
fn gate_115_handoff_rejects_all_22_prereq_drift_tamper_expiry_upgrade_and_overclaim_classes()
-> TestResult {
    let spec = live_closure_spec()?;
    let expected_scope = Gate115HandoffExpectedScope::from_fixture(&spec);
    let base = run_reference_slo_agent_handoff_001_campaign(spec.clone())?;

    // 1. Tampered root manifest digest.
    let mut m1 = base.clone();
    m1.manifest_digest = sha256_handoff_prefixed_hex(b"forged-handoff-root");
    let v1 = verify_gate_115_handoff(&m1, &expected_scope, VERIFY_NOW_NS);
    assert!(!v1.is_qualified());
    assert!(v1.rejections.iter().any(
        |r| matches!(r, Gate115HandoffRejection::DigestMismatch(k) if k == "manifest_digest")
    ));

    // 2. Tampered raw trial without resealing.
    let mut m2 = base.clone();
    m2.raw_trials[0].hidden_conversational_prerequisites = 1;
    let v2 = verify_gate_115_handoff(&m2, &expected_scope, VERIFY_NOW_NS);
    assert!(!v2.is_qualified());
    assert!(v2.rejections.iter().any(
        |r| matches!(r, Gate115HandoffRejection::DigestMismatch(k) if k.starts_with("trial_digest:"))
    ));

    // 3. Forged summary statistics disagreeing with raw trials.
    let mut m3 = base.clone();
    m3.statistics.total_handoffs_evaluated += 10;
    let v3 = verify_gate_115_handoff(&m3, &expected_scope, VERIFY_NOW_NS);
    assert!(!v3.is_qualified());
    assert!(
        v3.rejections
            .iter()
            .any(|r| matches!(r, Gate115HandoffRejection::StatisticsMismatch(_)))
    );

    // 4. Single hidden conversational prerequisite -> ZERO-TOLERANCE rejection!
    let mut hidden_trials = base.raw_trials.clone();
    hidden_trials[0].hidden_conversational_prerequisites = 1;
    hidden_trials[0].disposition = HandoffTrialDisposition::HandoffIntegrityViolation;
    hidden_trials[0].censoring_or_fault_reason = "injected_hidden_chat_prerequisite".to_owned();
    hidden_trials[0].trial_digest = hidden_trials[0].compute_digest();
    let m4 = SloAgentHandoff001QualificationManifest::seal(
        spec.clone(),
        hidden_trials,
        SloAgentHandoff001PublicStatus::QualifiedScopedDriftMatrix,
    )?;
    let v4 = verify_gate_115_handoff(&m4, &expected_scope, VERIFY_NOW_NS);
    assert!(!v4.is_qualified());
    assert!(
        v4.rejections
            .contains(&Gate115HandoffRejection::HiddenConversationalPrerequisite { count: 1 })
    );

    // 5. Unclassified stale/invalidated item -> ZERO-TOLERANCE rejection!
    let mut uncls_trials = base.raw_trials.clone();
    uncls_trials[3].classified_stale_or_invalidated_items = uncls_trials[3]
        .observed_stale_or_invalidated_items
        .saturating_sub(1);
    uncls_trials[3].unclassified_stale_or_invalidated_items = 1;
    uncls_trials[3].disposition = HandoffTrialDisposition::HandoffIntegrityViolation;
    uncls_trials[3].censoring_or_fault_reason = "injected_unclassified_stale_item".to_owned();
    uncls_trials[3].trial_digest = uncls_trials[3].compute_digest();
    let m5 = SloAgentHandoff001QualificationManifest::seal(
        spec.clone(),
        uncls_trials,
        SloAgentHandoff001PublicStatus::QualifiedScopedDriftMatrix,
    )?;
    let v5 = verify_gate_115_handoff(&m5, &expected_scope, VERIFY_NOW_NS);
    assert!(!v5.is_qualified());
    assert!(
        v5.rejections
            .contains(&Gate115HandoffRejection::UnclassifiedStaleOrInvalidatedItem { count: 1 })
    );

    // 6. Incomplete mission-critical reconstruction -> ZERO-TOLERANCE rejection!
    let mut partial_mc = base.raw_trials.clone();
    partial_mc[0].reconstructed_mission_critical_items =
        partial_mc[0].expected_mission_critical_items - 1;
    partial_mc[0].trial_digest = partial_mc[0].compute_digest();
    let m6 = SloAgentHandoff001QualificationManifest::seal(
        spec.clone(),
        partial_mc,
        SloAgentHandoff001PublicStatus::QualifiedScopedDriftMatrix,
    )?;
    let v6 = verify_gate_115_handoff(&m6, &expected_scope, VERIFY_NOW_NS);
    assert!(!v6.is_qualified());
    assert!(
        v6.rejections
            .contains(&Gate115HandoffRejection::IncompleteMissionStateReconstruction { count: 1 })
    );

    // 7. Semantic non-regression violation (authority mutation & dropped protected world).
    let mut sem_trials = base.raw_trials.clone();
    sem_trials[0].authority_or_effect_mutations = 1;
    sem_trials[0].protected_worlds_dropped = 1;
    sem_trials[0].trial_digest = sem_trials[0].compute_digest();
    let m7 = SloAgentHandoff001QualificationManifest::seal(
        spec.clone(),
        sem_trials,
        SloAgentHandoff001PublicStatus::QualifiedScopedDriftMatrix,
    )?;
    let v7 = verify_gate_115_handoff(&m7, &expected_scope, VERIFY_NOW_NS);
    assert!(!v7.is_qualified());
    assert!(v7.rejections.iter().any(|r| matches!(
        r,
        Gate115HandoffRejection::SemanticNonRegressionViolation(_)
    )));

    // 8. Insufficient nominal sample count (4 < MIN_NOMINAL_HANDOFF_TRIALS).
    let mut few: Vec<_> = base
        .raw_trials
        .iter()
        .filter(|t| !t.regime.is_nominal())
        .cloned()
        .collect();
    few.extend(
        base.raw_trials
            .iter()
            .filter(|t| t.regime.is_nominal())
            .take(4)
            .cloned(),
    );
    let m8 = SloAgentHandoff001QualificationManifest::seal(
        spec.clone(),
        few,
        SloAgentHandoff001PublicStatus::QualifiedScopedDriftMatrix,
    )?;
    let v8 = verify_gate_115_handoff(&m8, &expected_scope, VERIFY_NOW_NS);
    assert!(!v8.is_qualified());
    assert!(
        v8.rejections
            .contains(&Gate115HandoffRejection::InsufficientSamples {
                observed: 4,
                required: MIN_NOMINAL_HANDOFF_TRIALS,
            })
    );

    // 9. Fault containment violation.
    let mut bad_fault = base.raw_trials.clone();
    if let Some(t) = bad_fault
        .iter_mut()
        .find(|t| t.regime == HandoffTrialRegime::ForkedDeploymentAndForeignLineageRefusal)
    {
        t.disposition = HandoffTrialDisposition::ContainmentViolation;
        t.trial_digest = t.compute_digest();
    }
    let m9 = SloAgentHandoff001QualificationManifest::seal(
        spec.clone(),
        bad_fault,
        SloAgentHandoff001PublicStatus::QualifiedScopedDriftMatrix,
    )?;
    let v9 = verify_gate_115_handoff(&m9, &expected_scope, VERIFY_NOW_NS);
    assert!(!v9.is_qualified());
    assert!(v9.rejections.iter().any(|r| matches!(
        r,
        Gate115HandoffRejection::FaultContainmentIncomplete { .. }
    )));

    // 10. Unclassified fault trial.
    let mut unclass = base.raw_trials.clone();
    if let Some(t) = unclass
        .iter_mut()
        .find(|t| t.regime == HandoffTrialRegime::ExpiredLeaseAndClockSkewRefusal)
    {
        t.censoring_or_fault_reason = "none".to_owned();
        t.trial_digest = t.compute_digest();
    }
    let m10 = SloAgentHandoff001QualificationManifest::seal(
        spec.clone(),
        unclass,
        SloAgentHandoff001PublicStatus::QualifiedScopedDriftMatrix,
    )?;
    let v10 = verify_gate_115_handoff(&m10, &expected_scope, VERIFY_NOW_NS);
    assert!(!v10.is_qualified());
    assert!(
        v10.rejections
            .contains(&Gate115HandoffRejection::UnclassifiedFailurePresent { count: 1 })
    );

    // 11. Missing required fault regime (dropping PartialPublicationCutPointCrash).
    let no_cut: Vec<_> = base
        .raw_trials
        .iter()
        .filter(|t| t.regime != HandoffTrialRegime::PartialPublicationCutPointCrash)
        .cloned()
        .collect();
    let m11 = SloAgentHandoff001QualificationManifest::seal(
        spec.clone(),
        no_cut,
        SloAgentHandoff001PublicStatus::QualifiedScopedDriftMatrix,
    )?;
    let v11 = verify_gate_115_handoff(&m11, &expected_scope, VERIFY_NOW_NS);
    assert!(!v11.is_qualified());
    assert!(
        v11.rejections
            .contains(&Gate115HandoffRejection::MissingRequiredFaultRegime(
                HandoffTrialRegime::PartialPublicationCutPointCrash
            ))
    );

    // 12. Expired proof.
    let v12 = verify_gate_115_handoff(
        &base,
        &expected_scope,
        ISSUED_AT_NS + spec.validity_window_ns + 1,
    );
    assert!(!v12.is_qualified());
    assert!(
        v12.rejections
            .iter()
            .any(|r| matches!(r, Gate115HandoffRejection::ExpiredProof { .. }))
    );

    // 13. Scope / closure / generation drift.
    let mut drifted = expected_scope.clone();
    drifted.toolchain_digest = sha256_handoff_prefixed_hex(b"drifted-toolchain");
    drifted.handoff_format_generation += 1;
    let v13 = verify_gate_115_handoff(&base, &drifted, VERIFY_NOW_NS);
    assert!(!v13.is_qualified());
    assert!(
        v13.rejections
            .contains(&Gate115HandoffRejection::ScopeOrGenerationDrift(
                "toolchain_digest".to_owned()
            ))
    );
    assert!(
        v13.rejections
            .contains(&Gate115HandoffRejection::ScopeOrGenerationDrift(
                "generations".to_owned()
            ))
    );

    // 14. Overclaim: GlobalAchievedOverclaim refused.
    let m14 = SloAgentHandoff001QualificationManifest::seal(
        spec.clone(),
        base.raw_trials.clone(),
        SloAgentHandoff001PublicStatus::GlobalAchievedOverclaim,
    )?;
    let v14 = verify_gate_115_handoff(&m14, &expected_scope, VERIFY_NOW_NS);
    assert!(!v14.is_qualified());
    assert!(
        v14.rejections
            .iter()
            .any(|r| matches!(r, Gate115HandoffRejection::UnqualifiedScopeOverclaim(_)))
    );

    // 15. Overclaim: local drift matrix claiming live multi-host cluster handoff refused.
    let mut cluster_spec = spec.clone();
    cluster_spec.claims_live_multi_host_cluster_handoff = true;
    let cluster_scope = Gate115HandoffExpectedScope::from_fixture(&cluster_spec);
    let m15 = SloAgentHandoff001QualificationManifest::seal(
        cluster_spec,
        base.raw_trials.clone(),
        SloAgentHandoff001PublicStatus::QualifiedScopedDriftMatrix,
    )?;
    let v15 = verify_gate_115_handoff(&m15, &cluster_scope, VERIFY_NOW_NS);
    assert!(!v15.is_qualified());
    assert!(
        v15.rejections
            .iter()
            .any(|r| matches!(r, Gate115HandoffRejection::UnqualifiedScopeOverclaim(_)))
    );

    // 16. Duplicate trial_id gaming refused.
    let mut dup_trials = base.raw_trials.clone();
    dup_trials[1].trial_id = dup_trials[0].trial_id.clone();
    dup_trials[1].trial_digest = dup_trials[1].compute_digest();
    let m16 = SloAgentHandoff001QualificationManifest::seal(
        spec.clone(),
        dup_trials,
        SloAgentHandoff001PublicStatus::QualifiedScopedDriftMatrix,
    )?;
    let v16 = verify_gate_115_handoff(&m16, &expected_scope, VERIFY_NOW_NS);
    assert!(!v16.is_qualified());
    assert!(v16.rejections.iter().any(
        |r| matches!(r, Gate115HandoffRejection::MetadataMismatch(k) if k.starts_with("duplicate_trial_id:"))
    ));

    // 17. NaN Wilson floor refused.
    let mut nan_spec = spec.clone();
    nan_spec.min_wilson_lcb_95 = f64::NAN;
    let nan_scope = Gate115HandoffExpectedScope::from_fixture(&nan_spec);
    let m17 = SloAgentHandoff001QualificationManifest::seal(
        nan_spec,
        base.raw_trials.clone(),
        SloAgentHandoff001PublicStatus::QualifiedScopedDriftMatrix,
    )?;
    let v17 = verify_gate_115_handoff(&m17, &nan_scope, VERIFY_NOW_NS);
    assert!(!v17.is_qualified());
    assert!(v17.rejections.iter().any(
        |r| matches!(r, Gate115HandoffRejection::MetadataMismatch(k) if k == "min_wilson_lcb_95_out_of_normative_bounds")
    ));

    // 18. Self-declared NotQualified manifest is NEVER silently upgraded!
    let m18 = SloAgentHandoff001QualificationManifest::seal(
        spec.clone(),
        base.raw_trials.clone(),
        SloAgentHandoff001PublicStatus::NotQualified,
    )?;
    let v18 = verify_gate_115_handoff(&m18, &expected_scope, VERIFY_NOW_NS);
    assert!(!v18.is_qualified());
    assert!(
        v18.rejections
            .contains(&Gate115HandoffRejection::MetadataMismatch(
                "declared_public_status_not_qualified".to_owned()
            ))
    );

    // 19. Inverted timestamps refused.
    let mut inv_ts = base.raw_trials.clone();
    inv_ts[0].stopped_at_ns = inv_ts[0].started_at_ns.saturating_sub(1);
    inv_ts[0].trial_digest = inv_ts[0].compute_digest();
    let m19 = SloAgentHandoff001QualificationManifest::seal(
        spec.clone(),
        inv_ts,
        SloAgentHandoff001PublicStatus::QualifiedScopedDriftMatrix,
    )?;
    let v19 = verify_gate_115_handoff(&m19, &expected_scope, VERIFY_NOW_NS);
    assert!(!v19.is_qualified());
    assert!(v19.rejections.iter().any(
        |r| matches!(r, Gate115HandoffRejection::MetadataMismatch(k) if k.starts_with("inverted_timestamps:"))
    ));

    // 20. Inflated reconstruction (reconstructed > expected) refused.
    let mut inflated_mc = base.raw_trials.clone();
    inflated_mc[0].reconstructed_mission_critical_items =
        inflated_mc[0].expected_mission_critical_items + 1;
    inflated_mc[0].trial_digest = inflated_mc[0].compute_digest();
    let m20 = SloAgentHandoff001QualificationManifest::seal(
        spec.clone(),
        inflated_mc,
        SloAgentHandoff001PublicStatus::QualifiedScopedDriftMatrix,
    )?;
    let v20 = verify_gate_115_handoff(&m20, &expected_scope, VERIFY_NOW_NS);
    assert!(!v20.is_qualified());
    assert!(v20.rejections.iter().any(
        |r| matches!(r, Gate115HandoffRejection::MetadataMismatch(k) if k.starts_with("reconstructed_exceeds_expected:"))
    ));

    // 21. Inflated stale classification (classified > observed) refused.
    let mut inflated_cls = base.raw_trials.clone();
    inflated_cls[3].classified_stale_or_invalidated_items =
        inflated_cls[3].observed_stale_or_invalidated_items + 1;
    inflated_cls[3].trial_digest = inflated_cls[3].compute_digest();
    let m21 = SloAgentHandoff001QualificationManifest::seal(
        spec.clone(),
        inflated_cls,
        SloAgentHandoff001PublicStatus::QualifiedScopedDriftMatrix,
    )?;
    let v21 = verify_gate_115_handoff(&m21, &expected_scope, VERIFY_NOW_NS);
    assert!(!v21.is_qualified());
    assert!(v21.rejections.iter().any(
        |r| matches!(r, Gate115HandoffRejection::MetadataMismatch(k) if k.starts_with("classified_exceeds_observed:"))
    ));

    // 22. Malformed/forged proof_root_digest refused.
    let mut bad_proof = base.raw_trials.clone();
    bad_proof[0].proof_root_digest = "not-a-sha256".to_owned();
    bad_proof[0].trial_digest = bad_proof[0].compute_digest();
    let m22 = SloAgentHandoff001QualificationManifest::seal(
        spec.clone(),
        bad_proof,
        SloAgentHandoff001PublicStatus::QualifiedScopedDriftMatrix,
    )?;
    let v22 = verify_gate_115_handoff(&m22, &expected_scope, VERIFY_NOW_NS);
    assert!(!v22.is_qualified());
    assert!(v22.rejections.iter().any(
        |r| matches!(r, Gate115HandoffRejection::MetadataMismatch(k) if k.starts_with("invalid_proof_root_digest:"))
    ));

    // 23. Weakened min_nominal_trials (< MIN_NOMINAL_HANDOFF_TRIALS) explicitly refused.
    let mut weak_min = spec.clone();
    weak_min.min_nominal_trials = MIN_NOMINAL_HANDOFF_TRIALS - 1;
    let weak_scope = Gate115HandoffExpectedScope::from_fixture(&weak_min);
    let m23 = SloAgentHandoff001QualificationManifest::seal(
        weak_min,
        base.raw_trials.clone(),
        SloAgentHandoff001PublicStatus::QualifiedScopedDriftMatrix,
    )?;
    let v23 = verify_gate_115_handoff(&m23, &weak_scope, VERIFY_NOW_NS);
    assert!(!v23.is_qualified());
    assert!(
        v23.rejections
            .contains(&Gate115HandoffRejection::MetadataMismatch(
                "min_nominal_trials_below_normative_floor".to_owned()
            ))
    );

    // 24. Invalid COST-HANDOFF-001 (nonzero privacy_exposure / model_calls / network_bytes) refused.
    let mut bad_cost = base.raw_trials.clone();
    bad_cost[0].cost_vector.privacy_exposure = 0.25;
    bad_cost[0].cost_vector.model_calls = 1;
    bad_cost[0].trial_digest = bad_cost[0].compute_digest();
    let m24 = SloAgentHandoff001QualificationManifest::seal(
        spec.clone(),
        bad_cost,
        SloAgentHandoff001PublicStatus::QualifiedScopedDriftMatrix,
    )?;
    let v24 = verify_gate_115_handoff(&m24, &expected_scope, VERIFY_NOW_NS);
    assert!(!v24.is_qualified());
    assert!(
        v24.rejections
            .iter()
            .any(|r| matches!(r, Gate115HandoffRejection::InvalidCostVector(_)))
    );

    // 25. Nominal trial missing first_useful_answer_verified cannot pass nominal compliance.
    let mut no_first = base.raw_trials.clone();
    no_first[0].first_useful_answer_verified = false;
    no_first[0].trial_digest = no_first[0].compute_digest();
    let m25 = SloAgentHandoff001QualificationManifest::seal(
        spec.clone(),
        no_first,
        SloAgentHandoff001PublicStatus::QualifiedScopedDriftMatrix,
    )?;
    let v25 = verify_gate_115_handoff(&m25, &expected_scope, VERIFY_NOW_NS);
    assert!(!v25.is_qualified());
    assert_eq!(v25.recomputed_statistics.nominal_compliant_trials, 9);
    assert!(
        v25.rejections
            .contains(&Gate115HandoffRejection::WilsonLowerBoundBelowFloor)
    );

    // 26. Malformed closure digest refused even when expected_scope matches the malformed value.
    let mut bad_closure = spec.clone();
    bad_closure.source_closure_digest = "not-a-sha256".to_owned();
    let bad_closure_scope = Gate115HandoffExpectedScope::from_fixture(&bad_closure);
    let m26 = SloAgentHandoff001QualificationManifest::seal(
        bad_closure,
        base.raw_trials.clone(),
        SloAgentHandoff001PublicStatus::QualifiedScopedDriftMatrix,
    )?;
    let v26 = verify_gate_115_handoff(&m26, &bad_closure_scope, VERIFY_NOW_NS);
    assert!(!v26.is_qualified());
    assert!(
        v26.rejections
            .contains(&Gate115HandoffRejection::MetadataMismatch(
                "invalid_closure_digest".to_owned()
            ))
    );

    // 27. Missing cold nominal deployment slice refused (warm-only nominal trials cannot pass).
    let mut warm_only = base.raw_trials.clone();
    for t in &mut warm_only {
        if t.regime.is_nominal() {
            t.warm_state = HandoffWarmState::WarmCommittedDeployment;
            t.trial_digest = t.compute_digest();
        }
    }
    let m27 = SloAgentHandoff001QualificationManifest::seal(
        spec.clone(),
        warm_only,
        SloAgentHandoff001PublicStatus::QualifiedScopedDriftMatrix,
    )?;
    let v27 = verify_gate_115_handoff(&m27, &expected_scope, VERIFY_NOW_NS);
    assert!(!v27.is_qualified());
    assert!(
        v27.rejections
            .iter()
            .any(|r| matches!(r, Gate115HandoffRejection::InsufficientSamples { .. }))
    );

    // 28. Uncontained fault trials NEVER populate covered_fault_regimes, and verdict_digest binds expected_scope.
    let mut all_fork_fail = base.raw_trials.clone();
    for t in &mut all_fork_fail {
        if t.regime == HandoffTrialRegime::ForkedDeploymentAndForeignLineageRefusal {
            t.disposition = HandoffTrialDisposition::ContainmentViolation;
            t.trial_digest = t.compute_digest();
        }
    }
    let m28 = SloAgentHandoff001QualificationManifest::seal(
        spec,
        all_fork_fail,
        SloAgentHandoff001PublicStatus::QualifiedScopedDriftMatrix,
    )?;
    let v28 = verify_gate_115_handoff(&m28, &expected_scope, VERIFY_NOW_NS);
    assert!(!v28.is_qualified());
    assert!(
        !v28.recomputed_statistics
            .covered_fault_regimes
            .contains(&HandoffTrialRegime::ForkedDeploymentAndForeignLineageRefusal)
    );
    assert!(
        v28.rejections
            .contains(&Gate115HandoffRejection::MissingRequiredFaultRegime(
                HandoffTrialRegime::ForkedDeploymentAndForeignLineageRefusal
            ))
    );
    let mut alt_scope_a = expected_scope.clone();
    alt_scope_a.source_closure_digest = sha256_handoff_prefixed_hex(b"scope-a");
    let mut alt_scope_b = expected_scope;
    alt_scope_b.source_closure_digest = sha256_handoff_prefixed_hex(b"scope-b");
    let va = verify_gate_115_handoff(&base, &alt_scope_a, VERIFY_NOW_NS);
    let vb = verify_gate_115_handoff(&base, &alt_scope_b, VERIFY_NOW_NS);
    assert_ne!(va.verdict_digest, vb.verdict_digest);

    let summary = format!(
        "{{\"beadId\":\"{}\",\"sloId\":\"{}\",\"gateId\":\"{}\",\"rejectionClassesVerified\":28}}",
        SLO_AGENT_HANDOFF_001_BEAD_ID, SLO_AGENT_HANDOFF_001_ID, SLO_AGENT_HANDOFF_001_GATE_ID,
    );
    emit_caplog(
        "gate_115_handoff_rejects_all_22_prereq_drift_tamper_expiry_upgrade_and_overclaim_classes",
        &summary,
    );
    Ok(())
}

#[test]
fn slo_agent_handoff_001_never_drops_nominal_failures_from_denominator() -> TestResult {
    let spec = live_closure_spec()?;
    let expected_scope = Gate115HandoffExpectedScope::from_fixture(&spec);
    let base = run_reference_slo_agent_handoff_001_campaign(spec.clone())?;

    let mut degraded = base.raw_trials;
    let mut count = 0usize;
    for t in &mut degraded {
        if t.regime == HandoffTrialRegime::Nominal && count < 2 {
            t.disposition = HandoffTrialDisposition::FaultOrDriftContained;
            t.censoring_or_fault_reason = "injected_nominal_resume_degradation".to_owned();
            t.trial_digest = t.compute_digest();
            count += 1;
        }
    }
    assert_eq!(count, 2);

    let stats = compute_slo_agent_handoff_statistics(&degraded);
    assert_eq!(stats.nominal_total_trials, 10);
    assert_eq!(stats.nominal_compliant_trials, 8);
    assert_eq!(
        stats.nominal_wilson_lcb_95,
        handoff_wilson_lower_bound_95(8, 10)
    );
    assert!(stats.nominal_wilson_lcb_95 < spec.min_wilson_lcb_95);

    let manifest = SloAgentHandoff001QualificationManifest::seal(
        spec,
        degraded,
        SloAgentHandoff001PublicStatus::QualifiedScopedDriftMatrix,
    )?;
    let verdict = verify_gate_115_handoff(&manifest, &expected_scope, VERIFY_NOW_NS);
    assert!(!verdict.is_qualified());
    assert!(
        verdict
            .rejections
            .contains(&Gate115HandoffRejection::WilsonLowerBoundBelowFloor)
    );

    let summary = format!(
        "{{\"beadId\":\"{}\",\"sloId\":\"{}\",\"nominalTotal\":{},\"nominalCompliant\":{},\"wilsonLcb95\":{:.6},\"gateStatus\":\"{}\"}}",
        SLO_AGENT_HANDOFF_001_BEAD_ID,
        SLO_AGENT_HANDOFF_001_ID,
        stats.nominal_total_trials,
        stats.nominal_compliant_trials,
        stats.nominal_wilson_lcb_95,
        verdict.status.as_str(),
    );
    emit_caplog(
        "slo_agent_handoff_001_never_drops_nominal_failures_from_denominator",
        &summary,
    );
    Ok(())
}
