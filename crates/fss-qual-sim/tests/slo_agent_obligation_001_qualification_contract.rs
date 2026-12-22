#![forbid(unsafe_code)]
//! Integration, cancellation/crash/lost-ACK fault matrix, statistical-integrity, and
//! standalone `GATE-115` verifier contract tests for `SLO-AGENT-OBLIGATION-001` (`fss-x4a.30.77`).

use std::fs;
use std::path::Path;

use fss_qual_sim::slo_agent_obligation_001::{
    Gate115ExpectedScope, Gate115Rejection, MIN_NOMINAL_OBLIGATION_TRIALS,
    ObligationGateFixtureSpec, ObligationTrialDisposition, ObligationTrialRegime,
    REQUIRED_OBLIGATION_FAULT_REGIMES, SLO_AGENT_OBLIGATION_001_BEAD_ID,
    SLO_AGENT_OBLIGATION_001_COST_ID, SLO_AGENT_OBLIGATION_001_GATE_ID,
    SLO_AGENT_OBLIGATION_001_ID, SLO_AGENT_OBLIGATION_001_MEASUREMENT_SURFACE,
    SLO_AGENT_OBLIGATION_001_TARGET_STATEMENT, SloAgentObligation001PublicStatus,
    SloAgentObligation001QualificationManifest, compute_slo_agent_obligation_statistics,
    run_reference_slo_agent_obligation_001_campaign, sha256_prefixed_hex, verify_gate_115,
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

fn live_closure_spec() -> Result<ObligationGateFixtureSpec, Box<dyn std::error::Error>> {
    Ok(ObligationGateFixtureSpec::reference_default(
        ISSUED_AT_NS,
        hash_repo_file("crates/fss-qual-sim/src/slo_agent_obligation_001.rs")?,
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
fn slo_agent_obligation_001_registry_provenance_matches_normative_files() -> TestResult {
    let slos_md = fs::read_to_string(repo_root().join("registries/SLOS.md"))?;
    let cost_toml =
        fs::read_to_string(repo_root().join("architecture/operation_cost_registry.toml"))?;
    let domains_md = fs::read_to_string(repo_root().join("registries/DIGEST_DOMAINS.md"))?;

    assert!(slos_md.contains(SLO_AGENT_OBLIGATION_001_ID));
    assert!(slos_md.contains(SLO_AGENT_OBLIGATION_001_TARGET_STATEMENT));
    assert!(slos_md.contains(SLO_AGENT_OBLIGATION_001_MEASUREMENT_SURFACE));
    assert!(cost_toml.contains(SLO_AGENT_OBLIGATION_001_COST_ID));
    assert!(cost_toml.contains(SLO_AGENT_OBLIGATION_001_ID));
    assert!(domains_md.contains("SCHEMA-DOMAIN-SLO-AGENT-OBLIGATION-001-MANIFEST-001"));
    assert!(domains_md.contains("SCHEMA-DOMAIN-GATE-115-SLO-AGENT-OBLIGATION-001-VERDICT-001"));

    let slos_digest = hash_repo_file("registries/SLOS.md")?;
    let cost_digest = hash_repo_file("architecture/operation_cost_registry.toml")?;
    let summary = format!(
        "{{\"beadId\":\"{}\",\"sloId\":\"{}\",\"gateId\":\"{}\",\"costId\":\"{}\",\"slosRegistryDigest\":\"{}\",\"costRegistryDigest\":\"{}\"}}",
        SLO_AGENT_OBLIGATION_001_BEAD_ID,
        SLO_AGENT_OBLIGATION_001_ID,
        SLO_AGENT_OBLIGATION_001_GATE_ID,
        SLO_AGENT_OBLIGATION_001_COST_ID,
        slos_digest,
        cost_digest,
    );
    emit_caplog(
        "slo_agent_obligation_001_registry_provenance_matches_normative_files",
        &summary,
    );
    Ok(())
}

#[test]
fn slo_agent_obligation_001_reference_campaign_is_bit_identical_and_qualifies_gate_115()
-> TestResult {
    let spec = live_closure_spec()?;
    let expected_scope = Gate115ExpectedScope::from_fixture(&spec);

    let run1 = run_reference_slo_agent_obligation_001_campaign(spec.clone())?;
    let run2 = run_reference_slo_agent_obligation_001_campaign(spec)?;

    // Exact bit-for-bit determinism across independent executions.
    assert_eq!(run1.fixture_digest, run2.fixture_digest);
    assert_eq!(run1.raw_trials_digest, run2.raw_trials_digest);
    assert_eq!(run1.statistics_digest, run2.statistics_digest);
    assert_eq!(run1.manifest_digest, run2.manifest_digest);
    assert_eq!(run1.raw_trials, run2.raw_trials);

    // Exact counts and zero-leak / zero-unowned / INV-006 / protected-world invariants.
    assert_eq!(run1.raw_trials.len(), 22);
    assert_eq!(run1.statistics.nominal_total_trials, 10);
    assert_eq!(run1.statistics.nominal_compliant_trials, 10);
    assert_eq!(run1.statistics.fault_total_trials, 12);
    assert_eq!(run1.statistics.fault_contained_trials, 12);
    assert_eq!(
        run1.statistics.total_started_tasks_and_effects,
        run1.statistics.total_owned_tasks_and_effects
    );
    assert!(run1.statistics.total_started_tasks_and_effects >= 22);
    assert_eq!(run1.statistics.total_delegated_obligations, 3);
    assert_eq!(run1.statistics.total_explicit_indeterminate_with_note, 3);
    // Exact non-double-counted obligation conservation across all 22 trials.
    assert_eq!(
        run1.statistics.total_terminal_or_reconciled_obligations
            + run1.statistics.total_delegated_obligations
            + run1.statistics.total_explicit_indeterminate_with_note,
        22
    );
    assert_eq!(run1.statistics.total_leaked_or_orphaned_obligations, 0);
    assert_eq!(run1.statistics.total_unowned_tasks_or_effects, 0);
    assert_eq!(
        run1.statistics
            .total_indeterminate_without_reconciliation_note,
        0
    );
    assert_eq!(
        run1.statistics.total_unapproved_action_or_evidence_errors,
        0
    );
    assert_eq!(run1.statistics.total_hidden_prerequisites, 0);
    assert_eq!(run1.statistics.total_protected_worlds_dropped, 0);
    assert_eq!(run1.statistics.total_protected_worlds_preserved, 44);
    assert_eq!(run1.statistics.first_useful_answer_trials, 22);
    assert!(run1.statistics.continuation_trials >= 8);
    assert_eq!(run1.statistics.unclassified_failure_count, 0);
    assert!(run1.statistics.nominal_wilson_lcb_95 >= run1.fixture.min_wilson_lcb_95);
    assert!(run1.statistics.cost_vector.bytes > 0);
    assert!(run1.statistics.cost_vector.storage_operations > 0);
    assert!(run1.statistics.cost_vector.tokens > 0);
    assert_eq!(run1.statistics.cost_vector.network_bytes, 0);
    assert_eq!(run1.statistics.cost_vector.model_calls, 0);
    assert_eq!(run1.statistics.cost_vector.privacy_exposure, 0.0);

    for &regime in REQUIRED_OBLIGATION_FAULT_REGIMES {
        assert!(
            run1.statistics.covered_fault_regimes.contains(&regime),
            "missing required fault regime {regime:?}"
        );
    }

    let v1 = verify_gate_115(&run1, &expected_scope, VERIFY_NOW_NS);
    let v2 = verify_gate_115(&run2, &expected_scope, VERIFY_NOW_NS);
    assert!(
        v1.is_qualified(),
        "unexpected GATE-115 rejections: {:?}",
        v1.rejections
    );
    assert_eq!(v1.verdict_digest, v2.verdict_digest);
    assert_eq!(
        v1.status,
        SloAgentObligation001PublicStatus::QualifiedScopedRuntimeSchedules
    );

    let summary = format!(
        "{{\"beadId\":\"{}\",\"sloId\":\"{}\",\"gateId\":\"{}\",\"status\":\"{}\",\"nominalTotal\":{},\"nominalCompliant\":{},\"faultTotal\":{},\"faultContained\":{},\"startedOwned\":{},\"leaked\":{},\"unowned\":{},\"indetNoNote\":{},\"wilsonLcb95\":{:.6},\"manifestDigest\":\"{}\",\"verdictDigest\":\"{}\"}}",
        SLO_AGENT_OBLIGATION_001_BEAD_ID,
        SLO_AGENT_OBLIGATION_001_ID,
        SLO_AGENT_OBLIGATION_001_GATE_ID,
        v1.status.as_str(),
        run1.statistics.nominal_total_trials,
        run1.statistics.nominal_compliant_trials,
        run1.statistics.fault_total_trials,
        run1.statistics.fault_contained_trials,
        run1.statistics.total_owned_tasks_and_effects,
        run1.statistics.total_leaked_or_orphaned_obligations,
        run1.statistics.total_unowned_tasks_or_effects,
        run1.statistics
            .total_indeterminate_without_reconciliation_note,
        run1.statistics.nominal_wilson_lcb_95,
        run1.manifest_digest,
        v1.verdict_digest,
    );
    emit_caplog(
        "slo_agent_obligation_001_reference_campaign_is_bit_identical_and_qualifies_gate_115",
        &summary,
    );
    Ok(())
}

#[test]
fn gate_115_rejects_all_15_leak_unowned_inv006_tamper_expiry_drift_and_overclaim_classes()
-> TestResult {
    let spec = live_closure_spec()?;
    let expected_scope = Gate115ExpectedScope::from_fixture(&spec);
    let base = run_reference_slo_agent_obligation_001_campaign(spec.clone())?;

    // 1. Tampered root manifest digest.
    let mut m1 = base.clone();
    m1.manifest_digest = sha256_prefixed_hex(b"forged-gate-115-root");
    let v1 = verify_gate_115(&m1, &expected_scope, VERIFY_NOW_NS);
    assert!(!v1.is_qualified());
    assert!(
        v1.rejections
            .iter()
            .any(|r| matches!(r, Gate115Rejection::DigestMismatch(k) if k == "manifest_digest"))
    );

    // 2. Tampered raw trial without resealing.
    let mut m2 = base.clone();
    m2.raw_trials[0].leaked_or_orphaned_obligations = 1;
    let v2 = verify_gate_115(&m2, &expected_scope, VERIFY_NOW_NS);
    assert!(!v2.is_qualified());
    assert!(v2.rejections.iter().any(
        |r| matches!(r, Gate115Rejection::DigestMismatch(k) if k.starts_with("trial_digest:"))
    ));

    // 3. Forged summary statistics disagreeing with raw trials.
    let mut m3 = base.clone();
    m3.statistics.total_owned_tasks_and_effects += 50;
    let v3 = verify_gate_115(&m3, &expected_scope, VERIFY_NOW_NS);
    assert!(!v3.is_qualified());
    assert!(
        v3.rejections
            .iter()
            .any(|r| matches!(r, Gate115Rejection::StatisticsMismatch(_)))
    );

    // 4. Single leaked obligation -> ZERO-TOLERANCE rejection!
    let mut leak_trials = base.raw_trials.clone();
    leak_trials[0].leaked_or_orphaned_obligations = 1;
    leak_trials[0].disposition = ObligationTrialDisposition::ObligationLeakOrUnownedViolation;
    leak_trials[0].censoring_or_fault_reason = "injected_leaked_obligation".to_owned();
    leak_trials[0].trial_digest = leak_trials[0].compute_digest();
    let m4 = SloAgentObligation001QualificationManifest::seal(
        spec.clone(),
        leak_trials,
        SloAgentObligation001PublicStatus::QualifiedScopedRuntimeSchedules,
    )?;
    let v4 = verify_gate_115(&m4, &expected_scope, VERIFY_NOW_NS);
    assert!(!v4.is_qualified());
    assert!(
        v4.rejections
            .contains(&Gate115Rejection::LeakedOrOrphanedObligation { count: 1 })
    );

    // 5. Unowned agent-started task/effect -> ZERO-TOLERANCE rejection!
    let mut unowned_trials = base.raw_trials.clone();
    unowned_trials[0].owned_tasks_and_effects = 0;
    unowned_trials[0].unowned_tasks_or_effects = 1;
    unowned_trials[0].disposition = ObligationTrialDisposition::ObligationLeakOrUnownedViolation;
    unowned_trials[0].censoring_or_fault_reason = "injected_unowned_task".to_owned();
    unowned_trials[0].trial_digest = unowned_trials[0].compute_digest();
    let m5 = SloAgentObligation001QualificationManifest::seal(
        spec.clone(),
        unowned_trials,
        SloAgentObligation001PublicStatus::QualifiedScopedRuntimeSchedules,
    )?;
    let v5 = verify_gate_115(&m5, &expected_scope, VERIFY_NOW_NS);
    assert!(!v5.is_qualified());
    assert!(
        v5.rejections
            .contains(&Gate115Rejection::UnownedTaskOrEffect { count: 1 })
    );

    // 6. INV-006 breach: indeterminate obligation missing reconciliation note -> ZERO-TOLERANCE!
    let mut no_note_trials = base.raw_trials.clone();
    if let Some(t) = no_note_trials
        .iter_mut()
        .find(|t| t.regime == ObligationTrialRegime::NonCooperativeDrainIndeterminate)
    {
        t.indeterminate_without_reconciliation_note = 1;
        t.trial_digest = t.compute_digest();
    }
    let m6 = SloAgentObligation001QualificationManifest::seal(
        spec.clone(),
        no_note_trials,
        SloAgentObligation001PublicStatus::QualifiedScopedRuntimeSchedules,
    )?;
    let v6 = verify_gate_115(&m6, &expected_scope, VERIFY_NOW_NS);
    assert!(!v6.is_qualified());
    assert!(
        v6.rejections
            .contains(&Gate115Rejection::IndeterminateWithoutReconciliationNote { count: 1 })
    );

    // 7. Semantic non-regression violation (dropped protected world & hidden prerequisite).
    let mut sem_trials = base.raw_trials.clone();
    sem_trials[0].protected_worlds_dropped = 1;
    sem_trials[0].hidden_prerequisites = 1;
    sem_trials[0].trial_digest = sem_trials[0].compute_digest();
    let m7 = SloAgentObligation001QualificationManifest::seal(
        spec.clone(),
        sem_trials,
        SloAgentObligation001PublicStatus::QualifiedScopedRuntimeSchedules,
    )?;
    let v7 = verify_gate_115(&m7, &expected_scope, VERIFY_NOW_NS);
    assert!(!v7.is_qualified());
    assert!(
        v7.rejections
            .iter()
            .any(|r| matches!(r, Gate115Rejection::SemanticNonRegressionViolation(_)))
    );

    // 8. Insufficient nominal sample count (4 < MIN_NOMINAL_OBLIGATION_TRIALS).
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
    let m8 = SloAgentObligation001QualificationManifest::seal(
        spec.clone(),
        few,
        SloAgentObligation001PublicStatus::QualifiedScopedRuntimeSchedules,
    )?;
    let v8 = verify_gate_115(&m8, &expected_scope, VERIFY_NOW_NS);
    assert!(!v8.is_qualified());
    assert!(
        v8.rejections
            .contains(&Gate115Rejection::InsufficientSamples {
                observed: 4,
                required: MIN_NOMINAL_OBLIGATION_TRIALS,
            })
    );

    // 9. Fault containment violation.
    let mut bad_fault = base.raw_trials.clone();
    if let Some(t) = bad_fault
        .iter_mut()
        .find(|t| t.regime == ObligationTrialRegime::LostAckAndAmbiguousWritePoison)
    {
        t.disposition = ObligationTrialDisposition::ContainmentViolation;
        t.trial_digest = t.compute_digest();
    }
    let m9 = SloAgentObligation001QualificationManifest::seal(
        spec.clone(),
        bad_fault,
        SloAgentObligation001PublicStatus::QualifiedScopedRuntimeSchedules,
    )?;
    let v9 = verify_gate_115(&m9, &expected_scope, VERIFY_NOW_NS);
    assert!(!v9.is_qualified());
    assert!(
        v9.rejections
            .iter()
            .any(|r| matches!(r, Gate115Rejection::FaultContainmentIncomplete { .. }))
    );

    // 10. Unclassified fault trial.
    let mut unclass = base.raw_trials.clone();
    if let Some(t) = unclass
        .iter_mut()
        .find(|t| t.regime == ObligationTrialRegime::CrashRestartRecovery)
    {
        t.censoring_or_fault_reason = "none".to_owned();
        t.trial_digest = t.compute_digest();
    }
    let m10 = SloAgentObligation001QualificationManifest::seal(
        spec.clone(),
        unclass,
        SloAgentObligation001PublicStatus::QualifiedScopedRuntimeSchedules,
    )?;
    let v10 = verify_gate_115(&m10, &expected_scope, VERIFY_NOW_NS);
    assert!(!v10.is_qualified());
    assert!(
        v10.rejections
            .contains(&Gate115Rejection::UnclassifiedFailurePresent { count: 1 })
    );

    // 11. Missing required fault regime (dropping PanicQuarantineAndContainment).
    let no_panic: Vec<_> = base
        .raw_trials
        .iter()
        .filter(|t| t.regime != ObligationTrialRegime::PanicQuarantineAndContainment)
        .cloned()
        .collect();
    let m11 = SloAgentObligation001QualificationManifest::seal(
        spec.clone(),
        no_panic,
        SloAgentObligation001PublicStatus::QualifiedScopedRuntimeSchedules,
    )?;
    let v11 = verify_gate_115(&m11, &expected_scope, VERIFY_NOW_NS);
    assert!(!v11.is_qualified());
    assert!(
        v11.rejections
            .contains(&Gate115Rejection::MissingRequiredFaultRegime(
                ObligationTrialRegime::PanicQuarantineAndContainment
            ))
    );

    // 12. Expired proof.
    let v12 = verify_gate_115(
        &base,
        &expected_scope,
        ISSUED_AT_NS + spec.validity_window_ns + 1,
    );
    assert!(!v12.is_qualified());
    assert!(
        v12.rejections
            .iter()
            .any(|r| matches!(r, Gate115Rejection::ExpiredProof { .. }))
    );

    // 13. Scope / closure / generation drift.
    let mut drifted = expected_scope.clone();
    drifted.toolchain_digest = sha256_prefixed_hex(b"drifted-toolchain");
    drifted.runtime_format_generation += 1;
    let v13 = verify_gate_115(&base, &drifted, VERIFY_NOW_NS);
    assert!(!v13.is_qualified());
    assert!(
        v13.rejections
            .contains(&Gate115Rejection::ScopeOrGenerationDrift(
                "toolchain_digest".to_owned()
            ))
    );
    assert!(
        v13.rejections
            .contains(&Gate115Rejection::ScopeOrGenerationDrift(
                "generations".to_owned()
            ))
    );

    // 14. Overclaim: GlobalAchievedOverclaim status refused.
    let m14 = SloAgentObligation001QualificationManifest::seal(
        spec.clone(),
        base.raw_trials.clone(),
        SloAgentObligation001PublicStatus::GlobalAchievedOverclaim,
    )?;
    let v14 = verify_gate_115(&m14, &expected_scope, VERIFY_NOW_NS);
    assert!(!v14.is_qualified());
    assert!(
        v14.rejections
            .iter()
            .any(|r| matches!(r, Gate115Rejection::UnqualifiedScopeOverclaim(_)))
    );

    // 15. Overclaim: offline schedules claiming live external provider delivery refused.
    let mut live_spec = spec.clone();
    live_spec.claims_live_external_provider_delivery = true;
    let live_scope = Gate115ExpectedScope::from_fixture(&live_spec);
    let m15 = SloAgentObligation001QualificationManifest::seal(
        live_spec,
        base.raw_trials.clone(),
        SloAgentObligation001PublicStatus::QualifiedScopedRuntimeSchedules,
    )?;
    let v15 = verify_gate_115(&m15, &live_scope, VERIFY_NOW_NS);
    assert!(!v15.is_qualified());
    assert!(
        v15.rejections
            .iter()
            .any(|r| matches!(r, Gate115Rejection::UnqualifiedScopeOverclaim(_)))
    );

    // 16. Duplicate trial_id gaming & lowered/NaN Wilson floor both fail closed.
    let mut dup_trials = base.raw_trials.clone();
    dup_trials[1].trial_id = dup_trials[0].trial_id.clone();
    dup_trials[1].trial_digest = dup_trials[1].compute_digest();
    let m16 = SloAgentObligation001QualificationManifest::seal(
        spec.clone(),
        dup_trials,
        SloAgentObligation001PublicStatus::QualifiedScopedRuntimeSchedules,
    )?;
    let v16 = verify_gate_115(&m16, &expected_scope, VERIFY_NOW_NS);
    assert!(!v16.is_qualified());
    assert!(
        v16.rejections
            .iter()
            .any(|r| matches!(r, Gate115Rejection::MetadataMismatch(k) if k.starts_with("duplicate_trial_id:")))
    );

    let mut nan_spec = spec.clone();
    nan_spec.min_wilson_lcb_95 = f64::NAN;
    let nan_scope = Gate115ExpectedScope::from_fixture(&nan_spec);
    let m17 = SloAgentObligation001QualificationManifest::seal(
        nan_spec,
        base.raw_trials.clone(),
        SloAgentObligation001PublicStatus::QualifiedScopedRuntimeSchedules,
    )?;
    let v17 = verify_gate_115(&m17, &nan_scope, VERIFY_NOW_NS);
    assert!(!v17.is_qualified());
    assert!(
        v17.rejections
            .iter()
            .any(|r| matches!(r, Gate115Rejection::MetadataMismatch(k) if k == "min_wilson_lcb_95_out_of_normative_bounds"))
    );

    // 18. Self-declared NotQualified manifest is NEVER silently upgraded to Qualified!
    let m18 = SloAgentObligation001QualificationManifest::seal(
        spec.clone(),
        base.raw_trials.clone(),
        SloAgentObligation001PublicStatus::NotQualified,
    )?;
    let v18 = verify_gate_115(&m18, &expected_scope, VERIFY_NOW_NS);
    assert!(!v18.is_qualified());
    assert!(v18.rejections.contains(&Gate115Rejection::MetadataMismatch(
        "declared_public_status_not_qualified".to_owned()
    )));

    // 19. Inverted trial timestamps (stopped_at_ns < started_at_ns) fail closed.
    let mut inv_ts_trials = base.raw_trials.clone();
    inv_ts_trials[0].stopped_at_ns = inv_ts_trials[0].started_at_ns.saturating_sub(1);
    inv_ts_trials[0].trial_digest = inv_ts_trials[0].compute_digest();
    let m19 = SloAgentObligation001QualificationManifest::seal(
        spec.clone(),
        inv_ts_trials,
        SloAgentObligation001PublicStatus::QualifiedScopedRuntimeSchedules,
    )?;
    let v19 = verify_gate_115(&m19, &expected_scope, VERIFY_NOW_NS);
    assert!(!v19.is_qualified());
    assert!(v19.rejections.iter().any(
        |r| matches!(r, Gate115Rejection::MetadataMismatch(k) if k.starts_with("inverted_timestamps:"))
    ));

    // 20. Vanished obligations (0 terminal + 0 delegated + 0 indet + 0 leaked) fail closed.
    let mut vanished_trials = base.raw_trials.clone();
    vanished_trials[0].terminal_or_reconciled_obligations = 0;
    vanished_trials[0].delegated_obligations = 0;
    vanished_trials[0].explicit_indeterminate_with_note = 0;
    vanished_trials[0].leaked_or_orphaned_obligations = 0;
    vanished_trials[0].trial_digest = vanished_trials[0].compute_digest();
    let m20 = SloAgentObligation001QualificationManifest::seal(
        spec.clone(),
        vanished_trials,
        SloAgentObligation001PublicStatus::QualifiedScopedRuntimeSchedules,
    )?;
    let v20 = verify_gate_115(&m20, &expected_scope, VERIFY_NOW_NS);
    assert!(!v20.is_qualified());
    assert!(v20.rejections.iter().any(
        |r| matches!(r, Gate115Rejection::MetadataMismatch(k) if k.starts_with("unaccounted_obligations:"))
    ));

    // 21. Inflated ownership (owned > started) fails closed.
    let mut inflated_trials = base.raw_trials.clone();
    inflated_trials[0].owned_tasks_and_effects = inflated_trials[0].started_tasks_and_effects + 5;
    inflated_trials[0].trial_digest = inflated_trials[0].compute_digest();
    let m21 = SloAgentObligation001QualificationManifest::seal(
        spec.clone(),
        inflated_trials,
        SloAgentObligation001PublicStatus::QualifiedScopedRuntimeSchedules,
    )?;
    let v21 = verify_gate_115(&m21, &expected_scope, VERIFY_NOW_NS);
    assert!(!v21.is_qualified());
    assert!(v21.rejections.iter().any(
        |r| matches!(r, Gate115Rejection::MetadataMismatch(k) if k.starts_with("owned_exceeds_started:"))
    ));

    // 22. Malformed/forged proof_root_digest fails closed.
    let mut bad_proof_trials = base.raw_trials.clone();
    bad_proof_trials[0].proof_root_digest = "not-a-sha256-digest".to_owned();
    bad_proof_trials[0].trial_digest = bad_proof_trials[0].compute_digest();
    let m22 = SloAgentObligation001QualificationManifest::seal(
        spec.clone(),
        bad_proof_trials,
        SloAgentObligation001PublicStatus::QualifiedScopedRuntimeSchedules,
    )?;
    let v22 = verify_gate_115(&m22, &expected_scope, VERIFY_NOW_NS);
    assert!(!v22.is_qualified());
    assert!(v22.rejections.iter().any(
        |r| matches!(r, Gate115Rejection::MetadataMismatch(k) if k.starts_with("invalid_proof_root_digest:"))
    ));

    // 23. Weakened min_nominal_trials (< MIN_NOMINAL_OBLIGATION_TRIALS) fails closed even if matched by expected_scope.
    let mut weak_min_spec = spec.clone();
    weak_min_spec.min_nominal_trials = MIN_NOMINAL_OBLIGATION_TRIALS - 1;
    let weak_min_scope = Gate115ExpectedScope::from_fixture(&weak_min_spec);
    let m23 = SloAgentObligation001QualificationManifest::seal(
        weak_min_spec,
        base.raw_trials.clone(),
        SloAgentObligation001PublicStatus::QualifiedScopedRuntimeSchedules,
    )?;
    let v23 = verify_gate_115(&m23, &weak_min_scope, VERIFY_NOW_NS);
    assert!(!v23.is_qualified());
    assert!(v23.rejections.contains(&Gate115Rejection::MetadataMismatch(
        "min_nominal_trials_below_normative_floor".to_owned()
    )));

    // 24. Nominal trial with first_useful_answer_verified = false fails closed (drops nominal_compliant).
    let mut unverified_first = base.raw_trials.clone();
    unverified_first[0].first_useful_answer_verified = false;
    unverified_first[0].trial_digest = unverified_first[0].compute_digest();
    let m24 = SloAgentObligation001QualificationManifest::seal(
        spec.clone(),
        unverified_first,
        SloAgentObligation001PublicStatus::QualifiedScopedRuntimeSchedules,
    )?;
    let v24 = verify_gate_115(&m24, &expected_scope, VERIFY_NOW_NS);
    assert!(!v24.is_qualified());
    assert_eq!(v24.recomputed_statistics.nominal_compliant_trials, 9);
    assert!(
        v24.rejections
            .contains(&Gate115Rejection::WilsonLowerBoundBelowFloor)
    );

    // 25. Malformed closure digest refused even when expected_scope echoes the malformed string.
    let mut bad_closure = spec.clone();
    bad_closure.source_closure_digest = "not-a-sha256".to_owned();
    let bad_closure_scope = Gate115ExpectedScope::from_fixture(&bad_closure);
    let m25 = SloAgentObligation001QualificationManifest::seal(
        bad_closure,
        base.raw_trials.clone(),
        SloAgentObligation001PublicStatus::QualifiedScopedRuntimeSchedules,
    )?;
    let v25 = verify_gate_115(&m25, &bad_closure_scope, VERIFY_NOW_NS);
    assert!(!v25.is_qualified());
    assert!(v25.rejections.contains(&Gate115Rejection::MetadataMismatch(
        "invalid_closure_digest".to_owned()
    )));

    // 26. Nonzero privacy_exposure violates aggregate COST-AGENT-PLAN-001 bounds and fails closed.
    let mut leaky_cost = base.raw_trials.clone();
    leaky_cost[0].cost_vector.privacy_exposure = 0.25;
    leaky_cost[0].trial_digest = leaky_cost[0].compute_digest();
    let m26 = SloAgentObligation001QualificationManifest::seal(
        spec.clone(),
        leaky_cost,
        SloAgentObligation001PublicStatus::QualifiedScopedRuntimeSchedules,
    )?;
    let v26 = verify_gate_115(&m26, &expected_scope, VERIFY_NOW_NS);
    assert!(!v26.is_qualified());
    assert!(v26.rejections.contains(&Gate115Rejection::MetadataMismatch(
        "aggregate_cost_vector_violates_cost_agent_plan_001_bounds".to_owned()
    )));

    // 27. Uncontained fault trials NEVER populate covered_fault_regimes, and verdict_digest binds expected_scope.
    let mut all_crash_fail = base.raw_trials.clone();
    for t in &mut all_crash_fail {
        if t.regime == ObligationTrialRegime::CrashRestartRecovery {
            t.disposition = ObligationTrialDisposition::ContainmentViolation;
            t.trial_digest = t.compute_digest();
        }
    }
    let m27 = SloAgentObligation001QualificationManifest::seal(
        spec,
        all_crash_fail,
        SloAgentObligation001PublicStatus::QualifiedScopedRuntimeSchedules,
    )?;
    let v27 = verify_gate_115(&m27, &expected_scope, VERIFY_NOW_NS);
    assert!(!v27.is_qualified());
    assert!(
        !v27.recomputed_statistics
            .covered_fault_regimes
            .contains(&ObligationTrialRegime::CrashRestartRecovery)
    );
    assert!(
        v27.rejections
            .contains(&Gate115Rejection::MissingRequiredFaultRegime(
                ObligationTrialRegime::CrashRestartRecovery
            ))
    );
    let mut alt_scope_a = expected_scope.clone();
    alt_scope_a.source_closure_digest = sha256_prefixed_hex(b"scope-a");
    let mut alt_scope_b = expected_scope;
    alt_scope_b.source_closure_digest = sha256_prefixed_hex(b"scope-b");
    let va = verify_gate_115(&base, &alt_scope_a, VERIFY_NOW_NS);
    let vb = verify_gate_115(&base, &alt_scope_b, VERIFY_NOW_NS);
    assert_ne!(va.verdict_digest, vb.verdict_digest);

    let summary = format!(
        "{{\"beadId\":\"{}\",\"sloId\":\"{}\",\"gateId\":\"{}\",\"rejectionClassesVerified\":27}}",
        SLO_AGENT_OBLIGATION_001_BEAD_ID,
        SLO_AGENT_OBLIGATION_001_ID,
        SLO_AGENT_OBLIGATION_001_GATE_ID,
    );
    emit_caplog(
        "gate_115_rejects_all_15_leak_unowned_inv006_tamper_expiry_drift_and_overclaim_classes",
        &summary,
    );
    Ok(())
}

#[test]
fn slo_agent_obligation_001_never_drops_nominal_failures_from_denominator() -> TestResult {
    let spec = live_closure_spec()?;
    let expected_scope = Gate115ExpectedScope::from_fixture(&spec);
    let base = run_reference_slo_agent_obligation_001_campaign(spec.clone())?;

    let mut degraded = base.raw_trials;
    let mut count = 0usize;
    for t in &mut degraded {
        if t.regime == ObligationTrialRegime::Nominal && count < 2 {
            t.disposition = ObligationTrialDisposition::CancelledDrainedZeroLeak;
            t.censoring_or_fault_reason = "injected_nominal_cancellation".to_owned();
            t.trial_digest = t.compute_digest();
            count += 1;
        }
    }
    assert_eq!(count, 2);

    let stats = compute_slo_agent_obligation_statistics(&degraded);
    assert_eq!(stats.nominal_total_trials, 10);
    assert_eq!(stats.nominal_compliant_trials, 8);
    assert_eq!(stats.nominal_wilson_lcb_95, wilson_lower_bound_95(8, 10));
    assert!(stats.nominal_wilson_lcb_95 < spec.min_wilson_lcb_95);

    let manifest = SloAgentObligation001QualificationManifest::seal(
        spec,
        degraded,
        SloAgentObligation001PublicStatus::QualifiedScopedRuntimeSchedules,
    )?;
    let verdict = verify_gate_115(&manifest, &expected_scope, VERIFY_NOW_NS);
    assert!(!verdict.is_qualified());
    assert!(
        verdict
            .rejections
            .contains(&Gate115Rejection::WilsonLowerBoundBelowFloor)
    );

    let summary = format!(
        "{{\"beadId\":\"{}\",\"sloId\":\"{}\",\"nominalTotal\":{},\"nominalCompliant\":{},\"wilsonLcb95\":{:.6},\"gateStatus\":\"{}\"}}",
        SLO_AGENT_OBLIGATION_001_BEAD_ID,
        SLO_AGENT_OBLIGATION_001_ID,
        stats.nominal_total_trials,
        stats.nominal_compliant_trials,
        stats.nominal_wilson_lcb_95,
        verdict.status.as_str(),
    );
    emit_caplog(
        "slo_agent_obligation_001_never_drops_nominal_failures_from_denominator",
        &summary,
    );
    Ok(())
}
