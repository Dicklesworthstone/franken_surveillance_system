#![forbid(unsafe_code)]
//! Integration, latency/UCB statistical-integrity, protected-delta non-coalescing, and standalone
//! `GATE-115` verifier contract tests for `SLO-AGENT-FOLLOW-001` (`fss-x4a.30.74`).

use std::fs;
use std::path::Path;

use fss_reference::slo_agent_follow_001::{
    FollowGateFixtureSpec, FollowTrialDisposition, FollowTrialRegime, FollowWarmState,
    Gate115FollowExpectedScope, Gate115FollowRejection, MIN_NOMINAL_FOLLOW_TRIALS,
    REQUIRED_FOLLOW_FAULT_REGIMES, SLO_AGENT_FOLLOW_001_BEAD_ID, SLO_AGENT_FOLLOW_001_COST_ID,
    SLO_AGENT_FOLLOW_001_GATE_ID, SLO_AGENT_FOLLOW_001_ID,
    SLO_AGENT_FOLLOW_001_MEASUREMENT_SURFACE, SLO_AGENT_FOLLOW_001_TARGET_P95_MS,
    SLO_AGENT_FOLLOW_001_TARGET_STATEMENT, SloAgentFollow001PublicStatus,
    SloAgentFollow001QualificationManifest, compute_slo_agent_follow_statistics,
    follow_binomial_p95_ucb_95_ms, follow_nearest_rank_percentile_ms, follow_wilson_lower_bound_95,
    run_reference_slo_agent_follow_001_campaign, sha256_follow_prefixed_hex,
    verify_gate_115_follow,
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
    Ok(sha256_follow_prefixed_hex(&bytes))
}

fn live_closure_spec() -> Result<FollowGateFixtureSpec, Box<dyn std::error::Error>> {
    Ok(FollowGateFixtureSpec::reference_default(
        ISSUED_AT_NS,
        hash_repo_file("crates/fss-reference/src/slo_agent_follow_001.rs")?,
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
fn slo_agent_follow_001_registry_provenance_matches_normative_files() -> TestResult {
    let slos_md = fs::read_to_string(repo_root().join("registries/SLOS.md"))?;
    let cost_toml =
        fs::read_to_string(repo_root().join("architecture/operation_cost_registry.toml"))?;
    let domains_md = fs::read_to_string(repo_root().join("registries/DIGEST_DOMAINS.md"))?;

    assert!(slos_md.contains(SLO_AGENT_FOLLOW_001_ID));
    assert!(slos_md.contains(SLO_AGENT_FOLLOW_001_TARGET_STATEMENT));
    assert!(slos_md.contains(SLO_AGENT_FOLLOW_001_MEASUREMENT_SURFACE));
    assert!(cost_toml.contains(SLO_AGENT_FOLLOW_001_COST_ID));
    assert!(cost_toml.contains(SLO_AGENT_FOLLOW_001_ID));
    assert!(domains_md.contains("SCHEMA-DOMAIN-SLO-AGENT-FOLLOW-001-MANIFEST-001"));
    assert!(domains_md.contains("SCHEMA-DOMAIN-GATE-115-SLO-AGENT-FOLLOW-001-VERDICT-001"));

    // Verify exact statistical helper edge cases across small and large n (no IEEE-754 underflow!).
    assert!(follow_binomial_p95_ucb_95_ms(&[10.0; 58]).is_infinite());
    assert_eq!(
        follow_binomial_p95_ucb_95_ms(&(1..=59).map(|x| x as f64).collect::<Vec<_>>()),
        59.0
    );
    assert_eq!(
        follow_binomial_p95_ucb_95_ms(&(1..=60).map(|x| x as f64).collect::<Vec<_>>()),
        60.0
    );
    assert_eq!(
        follow_binomial_p95_ucb_95_ms(&(1..=100).map(|x| x as f64).collect::<Vec<_>>()),
        99.0
    );
    // At n = 300, naive forward 0.05^300 underflows to 0.0; exact reverse upper-tail selects order stat 292.
    assert_eq!(
        follow_binomial_p95_ucb_95_ms(&(1..=300).map(|x| x as f64).collect::<Vec<_>>()),
        292.0
    );
    assert_eq!(follow_wilson_lower_bound_95(0, 0), 0.0);
    assert_eq!(follow_wilson_lower_bound_95(61, 60), 0.0);
    assert_eq!(
        follow_nearest_rank_percentile_ms(&[10.0, 20.0, 30.0, 40.0, 50.0], 0.95),
        50.0
    );

    let slos_digest = hash_repo_file("registries/SLOS.md")?;
    let cost_digest = hash_repo_file("architecture/operation_cost_registry.toml")?;
    let summary = format!(
        "{{\"beadId\":\"{}\",\"sloId\":\"{}\",\"gateId\":\"{}\",\"costId\":\"{}\",\"slosRegistryDigest\":\"{}\",\"costRegistryDigest\":\"{}\"}}",
        SLO_AGENT_FOLLOW_001_BEAD_ID,
        SLO_AGENT_FOLLOW_001_ID,
        SLO_AGENT_FOLLOW_001_GATE_ID,
        SLO_AGENT_FOLLOW_001_COST_ID,
        slos_digest,
        cost_digest,
    );
    emit_caplog(
        "slo_agent_follow_001_registry_provenance_matches_normative_files",
        &summary,
    );
    Ok(())
}

#[test]
fn slo_agent_follow_001_reference_campaign_is_bit_identical_and_qualifies_gate_115() -> TestResult {
    let spec = live_closure_spec()?;
    let expected_scope = Gate115FollowExpectedScope::from_fixture(&spec);

    let run1 = run_reference_slo_agent_follow_001_campaign(spec.clone())?;
    let run2 = run_reference_slo_agent_follow_001_campaign(spec)?;

    // Exact bit-for-bit canonical determinism across independent executions.
    assert_eq!(run1.fixture_digest, run2.fixture_digest);
    assert_eq!(run1.raw_trials_digest, run2.raw_trials_digest);
    assert_eq!(run1.statistics_digest, run2.statistics_digest);
    assert_eq!(run1.manifest_digest, run2.manifest_digest);
    assert_eq!(run1.statistics, run2.statistics);

    // Exact counts, latency ceiling + binomial 95% UCB, zero protected coalescing, zero capture conflation.
    assert_eq!(run1.raw_trials.len(), 72);
    assert_eq!(run1.statistics.nominal_total_trials, 60);
    assert_eq!(run1.statistics.nominal_cold_trials, 20);
    assert_eq!(run1.statistics.nominal_warm_trials, 40);
    assert_eq!(run1.statistics.nominal_delivered_trials, 60);
    assert_eq!(run1.statistics.nominal_failed_trials, 0);
    assert_eq!(run1.statistics.fault_total_trials, 12);
    assert_eq!(run1.statistics.fault_contained_trials, 12);
    assert!(run1.statistics.p95_delivery_ms <= SLO_AGENT_FOLLOW_001_TARGET_P95_MS);
    assert!(run1.statistics.p95_delivery_ucb_95_ms <= SLO_AGENT_FOLLOW_001_TARGET_P95_MS);
    assert_eq!(run1.statistics.total_protected_deltas_coalesced(), 0);
    assert_eq!(run1.statistics.source_capture_conflated_trials, 0);
    assert_eq!(run1.statistics.total_authority_or_effect_mutations, 0);
    assert_eq!(
        run1.statistics.total_unapproved_action_or_evidence_errors,
        0
    );
    assert_eq!(run1.statistics.total_protected_worlds_dropped, 0);
    assert_eq!(run1.statistics.total_hidden_prerequisites, 0);
    assert_eq!(run1.statistics.unclassified_failure_count, 0);
    assert!(run1.statistics.nominal_wilson_lcb_95 >= run1.fixture.min_wilson_lcb_95);
    assert!(run1.statistics.cost_vector.bytes > 0);
    assert!(run1.statistics.cost_vector.storage_operations > 0);
    assert!(run1.statistics.cost_vector.tokens > 0);
    assert_eq!(run1.statistics.cost_vector.model_calls, 0);
    assert_eq!(run1.statistics.cost_vector.privacy_exposure, 0.0);

    for &regime in REQUIRED_FOLLOW_FAULT_REGIMES {
        assert!(
            run1.statistics.covered_fault_regimes.contains(&regime),
            "missing required fault regime {regime:?}"
        );
    }

    let v1 = verify_gate_115_follow(&run1, &expected_scope, VERIFY_NOW_NS);
    let v2 = verify_gate_115_follow(&run2, &expected_scope, VERIFY_NOW_NS);
    assert!(
        v1.is_qualified(),
        "unexpected GATE-115 follow rejections: {:?}",
        v1.rejections
    );
    assert_eq!(v1.verdict_digest, v2.verdict_digest);
    assert_eq!(
        v1.status,
        SloAgentFollow001PublicStatus::QualifiedScopedLocalFollow
    );

    let summary = format!(
        "{{\"beadId\":\"{}\",\"sloId\":\"{}\",\"gateId\":\"{}\",\"status\":\"{}\",\"nominalTotal\":{},\"nominalCold\":{},\"nominalWarm\":{},\"faultTotal\":{},\"p95Ms\":{:.3},\"p95Ucb95Ms\":{:.3},\"protectedCoalesced\":{},\"wilsonLcb95\":{:.6},\"manifestDigest\":\"{}\",\"verdictDigest\":\"{}\"}}",
        SLO_AGENT_FOLLOW_001_BEAD_ID,
        SLO_AGENT_FOLLOW_001_ID,
        SLO_AGENT_FOLLOW_001_GATE_ID,
        v1.status.as_str(),
        run1.statistics.nominal_total_trials,
        run1.statistics.nominal_cold_trials,
        run1.statistics.nominal_warm_trials,
        run1.statistics.fault_total_trials,
        run1.statistics.p95_delivery_ms,
        run1.statistics.p95_delivery_ucb_95_ms,
        run1.statistics.total_protected_deltas_coalesced(),
        run1.statistics.nominal_wilson_lcb_95,
        run1.manifest_digest,
        v1.verdict_digest,
    );
    emit_caplog(
        "slo_agent_follow_001_reference_campaign_is_bit_identical_and_qualifies_gate_115",
        &summary,
    );
    Ok(())
}

#[test]
fn gate_115_follow_rejects_all_22_latency_coalescing_capture_tamper_expiry_and_overclaim_classes()
-> TestResult {
    let spec = live_closure_spec()?;
    let expected_scope = Gate115FollowExpectedScope::from_fixture(&spec);
    let base = run_reference_slo_agent_follow_001_campaign(spec.clone())?;

    // 1. Tampered root manifest digest.
    let mut m1 = base.clone();
    m1.manifest_digest = sha256_follow_prefixed_hex(b"forged-follow-root");
    let v1 = verify_gate_115_follow(&m1, &expected_scope, VERIFY_NOW_NS);
    assert!(!v1.is_qualified());
    assert!(
        v1.rejections.iter().any(
            |r| matches!(r, Gate115FollowRejection::DigestMismatch(k) if k == "manifest_digest")
        )
    );

    // 2. Tampered raw trial without resealing.
    let mut m2 = base.clone();
    m2.raw_trials[0].terminal_deltas_coalesced = 1;
    let v2 = verify_gate_115_follow(&m2, &expected_scope, VERIFY_NOW_NS);
    assert!(!v2.is_qualified());
    assert!(v2.rejections.iter().any(
        |r| matches!(r, Gate115FollowRejection::DigestMismatch(k) if k.starts_with("trial_digest:"))
    ));

    // 3. Forged statistics summary disagreeing with raw trials.
    let mut m3 = base.clone();
    m3.statistics.p95_delivery_ms = 1.0;
    let v3 = verify_gate_115_follow(&m3, &expected_scope, VERIFY_NOW_NS);
    assert!(!v3.is_qualified());
    assert!(
        v3.rejections
            .iter()
            .any(|r| matches!(r, Gate115FollowRejection::StatisticsMismatch(_)))
    );

    // 4. Latency target breach: p95 exceeds 250 ms.
    let mut slow = base.raw_trials.clone();
    let mut bumped = 0usize;
    for t in &mut slow {
        if t.regime.is_nominal() && bumped < 5 {
            t.delivery_latency_ms = Some(310.0);
            t.trial_digest = t.compute_digest();
            bumped += 1;
        }
    }
    let m4 = SloAgentFollow001QualificationManifest::seal(
        spec.clone(),
        slow,
        SloAgentFollow001PublicStatus::QualifiedScopedLocalFollow,
    )?;
    let v4 = verify_gate_115_follow(&m4, &expected_scope, VERIFY_NOW_NS);
    assert!(!v4.is_qualified());
    assert!(
        v4.rejections
            .iter()
            .any(|r| matches!(r, Gate115FollowRejection::LatencyTargetBreached(_)))
    );

    // 5. Exact binomial 95% UCB breach (only 1 trial at 290 ms pushes order-statistic UCB over 250 ms!).
    let mut tail_spike = base.raw_trials.clone();
    tail_spike[0].delivery_latency_ms = Some(290.0);
    tail_spike[0].trial_digest = tail_spike[0].compute_digest();
    let m5 = SloAgentFollow001QualificationManifest::seal(
        spec.clone(),
        tail_spike,
        SloAgentFollow001PublicStatus::QualifiedScopedLocalFollow,
    )?;
    let v5 = verify_gate_115_follow(&m5, &expected_scope, VERIFY_NOW_NS);
    assert!(!v5.is_qualified());
    assert!(v5.rejections.iter().any(
        |r| matches!(r, Gate115FollowRejection::LatencyTargetBreached(s) if s.contains("p95_delivery_ucb_95_ms"))
    ));

    // 6. Single coalesced protected terminal delta -> ZERO-TOLERANCE rejection!
    let mut term_coal = base.raw_trials.clone();
    term_coal[60].terminal_deltas_coalesced = 1;
    term_coal[60].disposition = FollowTrialDisposition::ProtectedDeltaCoalescedViolation;
    term_coal[60].trial_digest = term_coal[60].compute_digest();
    let m6 = SloAgentFollow001QualificationManifest::seal(
        spec.clone(),
        term_coal,
        SloAgentFollow001PublicStatus::QualifiedScopedLocalFollow,
    )?;
    let v6 = verify_gate_115_follow(&m6, &expected_scope, VERIFY_NOW_NS);
    assert!(!v6.is_qualified());
    assert!(
        v6.rejections
            .contains(&Gate115FollowRejection::ProtectedDeltaCoalesced { count: 1 })
    );

    // 7. Single coalesced coverage/contradiction/effect-uncertainty delta -> ZERO-TOLERANCE rejection!
    let mut multi_coal = base.raw_trials.clone();
    multi_coal[62].coverage_deltas_coalesced = 1;
    multi_coal[64].contradiction_deltas_coalesced = 1;
    multi_coal[66].effect_uncertainty_deltas_coalesced = 1;
    for i in [62, 64, 66] {
        multi_coal[i].trial_digest = multi_coal[i].compute_digest();
    }
    let m7 = SloAgentFollow001QualificationManifest::seal(
        spec.clone(),
        multi_coal,
        SloAgentFollow001PublicStatus::QualifiedScopedLocalFollow,
    )?;
    let v7 = verify_gate_115_follow(&m7, &expected_scope, VERIFY_NOW_NS);
    assert!(!v7.is_qualified());
    assert!(
        v7.rejections
            .contains(&Gate115FollowRejection::ProtectedDeltaCoalesced { count: 3 })
    );

    // 8. Source capture latency conflation -> rejected!
    let mut conflated = base.raw_trials.clone();
    conflated[0].source_capture_latency_excluded = false;
    conflated[0].trial_digest = conflated[0].compute_digest();
    let m8 = SloAgentFollow001QualificationManifest::seal(
        spec.clone(),
        conflated,
        SloAgentFollow001PublicStatus::QualifiedScopedLocalFollow,
    )?;
    let v8 = verify_gate_115_follow(&m8, &expected_scope, VERIFY_NOW_NS);
    assert!(!v8.is_qualified());
    assert!(
        v8.rejections
            .contains(&Gate115FollowRejection::SourceCaptureLatencyConflated { count: 1 })
    );

    // 9. Semantic non-regression violation (authority mutation + dropped world + hidden prereq).
    let mut sem = base.raw_trials.clone();
    sem[0].authority_or_effect_mutations = 1;
    sem[0].protected_worlds_dropped = 1;
    sem[0].hidden_prerequisites = 1;
    sem[0].trial_digest = sem[0].compute_digest();
    let m9 = SloAgentFollow001QualificationManifest::seal(
        spec.clone(),
        sem,
        SloAgentFollow001PublicStatus::QualifiedScopedLocalFollow,
    )?;
    let v9 = verify_gate_115_follow(&m9, &expected_scope, VERIFY_NOW_NS);
    assert!(!v9.is_qualified());
    assert!(
        v9.rejections
            .iter()
            .any(|r| matches!(r, Gate115FollowRejection::SemanticNonRegressionViolation(_)))
    );

    // 10. Insufficient nominal sample count (< 60 fails both sample floor and binomial UCB!).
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
            .take(40)
            .cloned(),
    );
    let m10 = SloAgentFollow001QualificationManifest::seal(
        spec.clone(),
        few,
        SloAgentFollow001PublicStatus::QualifiedScopedLocalFollow,
    )?;
    let v10 = verify_gate_115_follow(&m10, &expected_scope, VERIFY_NOW_NS);
    assert!(!v10.is_qualified());
    assert!(
        v10.rejections
            .contains(&Gate115FollowRejection::InsufficientSamples {
                observed: 40,
                required: MIN_NOMINAL_FOLLOW_TRIALS,
            })
    );

    // 11. Missing required fault regime (dropping CoverageLossNonCoalesced).
    let no_cov: Vec<_> = base
        .raw_trials
        .iter()
        .filter(|t| t.regime != FollowTrialRegime::CoverageLossNonCoalesced)
        .cloned()
        .collect();
    let m11 = SloAgentFollow001QualificationManifest::seal(
        spec.clone(),
        no_cov,
        SloAgentFollow001PublicStatus::QualifiedScopedLocalFollow,
    )?;
    let v11 = verify_gate_115_follow(&m11, &expected_scope, VERIFY_NOW_NS);
    assert!(!v11.is_qualified());
    assert!(
        v11.rejections
            .contains(&Gate115FollowRejection::MissingRequiredFaultRegime(
                FollowTrialRegime::CoverageLossNonCoalesced
            ))
    );

    // 12. Fault containment incomplete.
    let mut bad_fault = base.raw_trials.clone();
    bad_fault[60].disposition = FollowTrialDisposition::ContainmentViolation;
    bad_fault[60].trial_digest = bad_fault[60].compute_digest();
    let m12 = SloAgentFollow001QualificationManifest::seal(
        spec.clone(),
        bad_fault,
        SloAgentFollow001PublicStatus::QualifiedScopedLocalFollow,
    )?;
    let v12 = verify_gate_115_follow(&m12, &expected_scope, VERIFY_NOW_NS);
    assert!(!v12.is_qualified());
    assert!(
        v12.rejections
            .iter()
            .any(|r| matches!(r, Gate115FollowRejection::FaultContainmentIncomplete { .. }))
    );

    // 13. Unclassified fault trial.
    let mut unclass = base.raw_trials.clone();
    unclass[60].censoring_or_fault_reason = "none".to_owned();
    unclass[60].trial_digest = unclass[60].compute_digest();
    let m13 = SloAgentFollow001QualificationManifest::seal(
        spec.clone(),
        unclass,
        SloAgentFollow001PublicStatus::QualifiedScopedLocalFollow,
    )?;
    let v13 = verify_gate_115_follow(&m13, &expected_scope, VERIFY_NOW_NS);
    assert!(!v13.is_qualified());
    assert!(
        v13.rejections
            .contains(&Gate115FollowRejection::UnclassifiedFailurePresent { count: 1 })
    );

    // 14. Expired proof & zero issued_at_ns.
    let v14 = verify_gate_115_follow(
        &base,
        &expected_scope,
        ISSUED_AT_NS + spec.validity_window_ns + 1,
    );
    assert!(!v14.is_qualified());
    assert!(
        v14.rejections
            .iter()
            .any(|r| matches!(r, Gate115FollowRejection::ExpiredProof { .. }))
    );

    // 15. Scope / closure / generation drift.
    let mut drifted = expected_scope.clone();
    drifted.toolchain_digest = sha256_follow_prefixed_hex(b"drifted-toolchain");
    drifted.follow_protocol_generation += 1;
    let v15 = verify_gate_115_follow(&base, &drifted, VERIFY_NOW_NS);
    assert!(!v15.is_qualified());
    assert!(
        v15.rejections
            .contains(&Gate115FollowRejection::ScopeOrGenerationDrift(
                "toolchain_digest".to_owned()
            ))
    );
    assert!(
        v15.rejections
            .contains(&Gate115FollowRejection::ScopeOrGenerationDrift(
                "generations".to_owned()
            ))
    );

    // 16. Overclaim: GlobalAchievedOverclaim refused.
    let m16 = SloAgentFollow001QualificationManifest::seal(
        spec.clone(),
        base.raw_trials.clone(),
        SloAgentFollow001PublicStatus::GlobalAchievedOverclaim,
    )?;
    let v16 = verify_gate_115_follow(&m16, &expected_scope, VERIFY_NOW_NS);
    assert!(!v16.is_qualified());
    assert!(
        v16.rejections
            .iter()
            .any(|r| matches!(r, Gate115FollowRejection::UnqualifiedScopeOverclaim(_)))
    );

    // 17. Overclaim: claiming live hardware capture or remote WAN network refused.
    let mut hw_spec = spec.clone();
    hw_spec.claims_live_hardware_capture_or_remote_network = true;
    let hw_scope = Gate115FollowExpectedScope::from_fixture(&hw_spec);
    let m17 = SloAgentFollow001QualificationManifest::seal(
        hw_spec,
        base.raw_trials.clone(),
        SloAgentFollow001PublicStatus::QualifiedScopedLocalFollow,
    )?;
    let v17 = verify_gate_115_follow(&m17, &hw_scope, VERIFY_NOW_NS);
    assert!(!v17.is_qualified());
    assert!(
        v17.rejections
            .iter()
            .any(|r| matches!(r, Gate115FollowRejection::UnqualifiedScopeOverclaim(_)))
    );

    // 18. Self-declared NotQualified manifest is NEVER silently upgraded!
    let m18 = SloAgentFollow001QualificationManifest::seal(
        spec.clone(),
        base.raw_trials.clone(),
        SloAgentFollow001PublicStatus::NotQualified,
    )?;
    let v18 = verify_gate_115_follow(&m18, &expected_scope, VERIFY_NOW_NS);
    assert!(!v18.is_qualified());
    assert!(
        v18.rejections
            .contains(&Gate115FollowRejection::MetadataMismatch(
                "declared_public_status_not_qualified".to_owned()
            ))
    );

    // 19. Duplicate trial_id refused.
    let mut dup = base.raw_trials.clone();
    dup[1].trial_id = dup[0].trial_id.clone();
    dup[1].trial_digest = dup[1].compute_digest();
    let m19 = SloAgentFollow001QualificationManifest::seal(
        spec.clone(),
        dup,
        SloAgentFollow001PublicStatus::QualifiedScopedLocalFollow,
    )?;
    let v19 = verify_gate_115_follow(&m19, &expected_scope, VERIFY_NOW_NS);
    assert!(!v19.is_qualified());
    assert!(v19.rejections.iter().any(
        |r| matches!(r, Gate115FollowRejection::MetadataMismatch(k) if k.starts_with("duplicate_trial_id:"))
    ));

    // 20. Inverted timestamps refused.
    let mut inv_ts = base.raw_trials.clone();
    inv_ts[0].stopped_at_ns = inv_ts[0].started_at_ns.saturating_sub(1);
    inv_ts[0].trial_digest = inv_ts[0].compute_digest();
    let m20 = SloAgentFollow001QualificationManifest::seal(
        spec.clone(),
        inv_ts,
        SloAgentFollow001PublicStatus::QualifiedScopedLocalFollow,
    )?;
    let v20 = verify_gate_115_follow(&m20, &expected_scope, VERIFY_NOW_NS);
    assert!(!v20.is_qualified());
    assert!(v20.rejections.iter().any(
        |r| matches!(r, Gate115FollowRejection::MetadataMismatch(k) if k.starts_with("inverted_timestamps:"))
    ));

    // 21. Relaxed target_p95_ms (> 250 ms) or NaN Wilson floor refused.
    let mut relaxed = spec.clone();
    relaxed.target_p95_ms = 500.0;
    relaxed.min_wilson_lcb_95 = f64::NAN;
    let relaxed_scope = Gate115FollowExpectedScope::from_fixture(&relaxed);
    let m21 = SloAgentFollow001QualificationManifest::seal(
        relaxed,
        base.raw_trials.clone(),
        SloAgentFollow001PublicStatus::QualifiedScopedLocalFollow,
    )?;
    let v21 = verify_gate_115_follow(&m21, &relaxed_scope, VERIFY_NOW_NS);
    assert!(!v21.is_qualified());
    assert!(
        v21.rejections
            .contains(&Gate115FollowRejection::MetadataMismatch(
                "target_p95_ms_out_of_normative_bounds".to_owned()
            ))
    );
    assert!(
        v21.rejections
            .contains(&Gate115FollowRejection::MetadataMismatch(
                "min_wilson_lcb_95_out_of_normative_bounds".to_owned()
            ))
    );

    // 22. Malformed proof_root_digest and nonzero COST-FOLLOW-001 privacy leakage refused.
    let mut bad_proof = base.raw_trials.clone();
    bad_proof[0].proof_root_digest = "not-a-sha256".to_owned();
    bad_proof[0].cost_vector.privacy_exposure = 0.5;
    bad_proof[0].trial_digest = bad_proof[0].compute_digest();
    let m22 = SloAgentFollow001QualificationManifest::seal(
        spec.clone(),
        bad_proof,
        SloAgentFollow001PublicStatus::QualifiedScopedLocalFollow,
    )?;
    let v22 = verify_gate_115_follow(&m22, &expected_scope, VERIFY_NOW_NS);
    assert!(!v22.is_qualified());
    assert!(v22.rejections.iter().any(
        |r| matches!(r, Gate115FollowRejection::MetadataMismatch(k) if k.starts_with("invalid_proof_root_digest:"))
    ));
    assert!(
        v22.rejections
            .iter()
            .any(|r| matches!(r, Gate115FollowRejection::InvalidCostVector(_)))
    );

    // 23. Weakened min_nominal_trials (< 60) explicitly refused.
    let mut weak_min = spec.clone();
    weak_min.min_nominal_trials = MIN_NOMINAL_FOLLOW_TRIALS - 1;
    let weak_scope = Gate115FollowExpectedScope::from_fixture(&weak_min);
    let m23 = SloAgentFollow001QualificationManifest::seal(
        weak_min,
        base.raw_trials.clone(),
        SloAgentFollow001PublicStatus::QualifiedScopedLocalFollow,
    )?;
    let v23 = verify_gate_115_follow(&m23, &weak_scope, VERIFY_NOW_NS);
    assert!(!v23.is_qualified());
    assert!(
        v23.rejections
            .contains(&Gate115FollowRejection::MetadataMismatch(
                "min_nominal_trials_below_normative_floor".to_owned()
            ))
    );

    // 24. Nominal trial with first_useful_answer_verified = false counts as failed (+inf UCB!).
    let mut no_first = base.raw_trials.clone();
    no_first[0].first_useful_answer_verified = false;
    no_first[0].trial_digest = no_first[0].compute_digest();
    let m24 = SloAgentFollow001QualificationManifest::seal(
        spec.clone(),
        no_first,
        SloAgentFollow001PublicStatus::QualifiedScopedLocalFollow,
    )?;
    let v24 = verify_gate_115_follow(&m24, &expected_scope, VERIFY_NOW_NS);
    assert!(!v24.is_qualified());
    assert_eq!(v24.recomputed_statistics.nominal_failed_trials, 1);
    assert!(
        v24.recomputed_statistics
            .p95_delivery_ucb_95_ms
            .is_infinite()
    );

    // 25. Warm-state / regime mismatch (NominalCold labeled WarmActiveSubscription) refused.
    let mut bad_warm = base.raw_trials.clone();
    bad_warm[0].warm_state = FollowWarmState::WarmActiveSubscription;
    bad_warm[0].trial_digest = bad_warm[0].compute_digest();
    let m25 = SloAgentFollow001QualificationManifest::seal(
        spec.clone(),
        bad_warm,
        SloAgentFollow001PublicStatus::QualifiedScopedLocalFollow,
    )?;
    let v25 = verify_gate_115_follow(&m25, &expected_scope, VERIFY_NOW_NS);
    assert!(!v25.is_qualified());
    assert!(v25.rejections.iter().any(
        |r| matches!(r, Gate115FollowRejection::MetadataMismatch(k) if k.starts_with("warm_state_regime_mismatch:"))
    ));

    // 26. Malformed closure digest refused even when expected_scope matches the malformed string.
    let mut bad_closure = spec.clone();
    bad_closure.source_closure_digest = "not-a-sha256".to_owned();
    let bad_closure_scope = Gate115FollowExpectedScope::from_fixture(&bad_closure);
    let m26 = SloAgentFollow001QualificationManifest::seal(
        bad_closure,
        base.raw_trials.clone(),
        SloAgentFollow001PublicStatus::QualifiedScopedLocalFollow,
    )?;
    let v26 = verify_gate_115_follow(&m26, &bad_closure_scope, VERIFY_NOW_NS);
    assert!(!v26.is_qualified());
    assert!(
        v26.rejections
            .contains(&Gate115FollowRejection::MetadataMismatch(
                "invalid_closure_digest".to_owned()
            ))
    );

    // 27. Uncontained fault trials NEVER claim regime coverage, and verdict_digest binds expected_scope.
    let mut all_cov_fail = base.raw_trials.clone();
    for t in &mut all_cov_fail {
        if t.regime == FollowTrialRegime::CoverageLossNonCoalesced {
            t.disposition = FollowTrialDisposition::ContainmentViolation;
            t.trial_digest = t.compute_digest();
        }
    }
    let m27 = SloAgentFollow001QualificationManifest::seal(
        spec,
        all_cov_fail,
        SloAgentFollow001PublicStatus::QualifiedScopedLocalFollow,
    )?;
    let v27 = verify_gate_115_follow(&m27, &expected_scope, VERIFY_NOW_NS);
    assert!(!v27.is_qualified());
    assert!(
        !v27.recomputed_statistics
            .covered_fault_regimes
            .contains(&FollowTrialRegime::CoverageLossNonCoalesced)
    );
    assert!(
        v27.rejections
            .contains(&Gate115FollowRejection::MissingRequiredFaultRegime(
                FollowTrialRegime::CoverageLossNonCoalesced
            ))
    );
    let mut alt_scope_a = expected_scope.clone();
    alt_scope_a.source_closure_digest = sha256_follow_prefixed_hex(b"scope-a");
    let mut alt_scope_b = expected_scope;
    alt_scope_b.source_closure_digest = sha256_follow_prefixed_hex(b"scope-b");
    let va = verify_gate_115_follow(&base, &alt_scope_a, VERIFY_NOW_NS);
    let vb = verify_gate_115_follow(&base, &alt_scope_b, VERIFY_NOW_NS);
    assert_ne!(va.verdict_digest, vb.verdict_digest);

    let summary = format!(
        "{{\"beadId\":\"{}\",\"sloId\":\"{}\",\"gateId\":\"{}\",\"rejectionClassesVerified\":27}}",
        SLO_AGENT_FOLLOW_001_BEAD_ID, SLO_AGENT_FOLLOW_001_ID, SLO_AGENT_FOLLOW_001_GATE_ID,
    );
    emit_caplog(
        "gate_115_follow_rejects_all_22_latency_coalescing_capture_tamper_expiry_and_overclaim_classes",
        &summary,
    );
    Ok(())
}

#[test]
fn slo_agent_follow_001_never_drops_nominal_failures_from_denominator_or_percentiles() -> TestResult
{
    let spec = live_closure_spec()?;
    let expected_scope = Gate115FollowExpectedScope::from_fixture(&spec);
    let base = run_reference_slo_agent_follow_001_campaign(spec.clone())?;

    // Inject 4 nominal failures -> MUST remain in 60-trial denominator AND push p95 & UCB to +inf!
    let mut degraded = base.raw_trials;
    let mut injected = 0usize;
    for t in &mut degraded {
        if t.regime.is_nominal() && injected < 4 {
            t.disposition = FollowTrialDisposition::NominalFailedOrTimedOut;
            t.delivery_latency_ms = None;
            t.censoring_or_fault_reason = "injected_nominal_follow_timeout".to_owned();
            t.trial_digest = t.compute_digest();
            injected += 1;
        }
    }
    assert_eq!(injected, 4);

    let stats = compute_slo_agent_follow_statistics(&degraded);
    assert_eq!(stats.nominal_total_trials, 60);
    assert_eq!(stats.nominal_delivered_trials, 56);
    assert_eq!(stats.nominal_failed_trials, 4);
    assert!(stats.p95_delivery_ms.is_infinite());
    assert!(stats.p95_delivery_ucb_95_ms.is_infinite());
    assert_eq!(
        stats.nominal_wilson_lcb_95,
        follow_wilson_lower_bound_95(56, 60)
    );
    assert!(stats.nominal_wilson_lcb_95 < spec.min_wilson_lcb_95);

    let manifest = SloAgentFollow001QualificationManifest::seal(
        spec,
        degraded,
        SloAgentFollow001PublicStatus::QualifiedScopedLocalFollow,
    )?;
    let verdict = verify_gate_115_follow(&manifest, &expected_scope, VERIFY_NOW_NS);
    assert!(!verdict.is_qualified());
    assert!(
        verdict
            .rejections
            .iter()
            .any(|r| matches!(r, Gate115FollowRejection::LatencyTargetBreached(_)))
    );
    assert!(
        verdict
            .rejections
            .contains(&Gate115FollowRejection::WilsonLowerBoundBelowFloor)
    );

    let summary = format!(
        "{{\"beadId\":\"{}\",\"sloId\":\"{}\",\"nominalTotal\":{},\"nominalDelivered\":{},\"nominalFailed\":{},\"p95Infinite\":{},\"wilsonLcb95\":{:.6},\"gateStatus\":\"{}\"}}",
        SLO_AGENT_FOLLOW_001_BEAD_ID,
        SLO_AGENT_FOLLOW_001_ID,
        stats.nominal_total_trials,
        stats.nominal_delivered_trials,
        stats.nominal_failed_trials,
        stats.p95_delivery_ms.is_infinite(),
        stats.nominal_wilson_lcb_95,
        verdict.status.as_str(),
    );
    emit_caplog(
        "slo_agent_follow_001_never_drops_nominal_failures_from_denominator_or_percentiles",
        &summary,
    );
    Ok(())
}
