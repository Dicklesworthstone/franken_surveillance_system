#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]
//! Integration, crash-fence, backlog-boundary, versioned-receipt, and `GATE-040` verifier
//! contract tests for `SLO-RECOVERY-001` (`RC-42` / `RC-T35`).

use std::error::Error;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;

use fss_core::ContentDigest;
use fss_qual_sim::slo_ingest_001::sha256_prefixed_hex;
use fss_qual_sim::slo_recovery_001::{
    DEFAULT_DECLARED_BACKLOG_LIMIT, DerivedIndexDisposition, Gate040RecoveryExpectedScope,
    Gate040RecoveryRejection, RECOVERY_RECEIPT_FORMAT_V1, RECOVERY_RECEIPT_FORMAT_V2,
    REQUIRED_RECOVERY_REGIMES, RecoveryProfileBounds, RecoveryQualificationError,
    RecoveryReceiptRecord, RecoveryTrialDisposition, RecoveryTrialRegime, SLO_RECOVERY_001_BEAD_ID,
    SLO_RECOVERY_001_CHECKPOINT_COST_ID, SLO_RECOVERY_001_GATE_ID, SLO_RECOVERY_001_ID,
    SLO_RECOVERY_001_MEASUREMENT_SURFACE, SLO_RECOVERY_001_REPLAY_COST_ID,
    SLO_RECOVERY_001_TARGET_STATEMENT, SloRecovery001FixtureSpec, SloRecovery001PublicStatus,
    SloRecovery001QualificationManifest, run_reference_slo_recovery_001_campaign,
    verify_slo_recovery_001_gate_040,
};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

const ISSUED_AT_NS: u64 = 1_795_500_000_000_000_000;
const VERIFY_NOW_NS: u64 = ISSUED_AT_NS + 60_000_000_000;

fn repo_root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .unwrap_or_else(|| Path::new("."))
}

fn hash_repo_file(rel: &str) -> TestResult<String> {
    let bytes = fs::read(repo_root().join(rel))?;
    Ok(sha256_prefixed_hex(&bytes))
}

fn live_closure_spec() -> TestResult<SloRecovery001FixtureSpec> {
    let cost_toml =
        fs::read_to_string(repo_root().join("architecture/operation_cost_registry.toml"))?;
    Ok(SloRecovery001FixtureSpec::from_registry_files(
        ISSUED_AT_NS,
        &cost_toml,
        hash_repo_file("crates/fss-qual-sim/src/slo_recovery_001.rs")?,
        hash_repo_file("rust-toolchain.toml")?,
        hash_repo_file("Cargo.lock")?,
        hash_repo_file("registries/SLOS.md")?,
        hash_repo_file("architecture/operation_cost_registry.toml")?,
    )?)
}

fn escape_json(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

fn emit_stage_jsonl(manifest: &SloRecovery001QualificationManifest) -> TestResult {
    let Ok(path) = std::env::var("FSS_RC_T35_JSONL") else {
        return Ok(());
    };
    if path.is_empty() {
        return Ok(());
    }
    if let Some(parent) = Path::new(&path).parent() {
        fs::create_dir_all(parent)?;
    }
    let replay_cmd = "bash scripts/e2e/rc_t35_contract.sh --working-tree";
    let mut file = OpenOptions::new().create(true).append(true).open(&path)?;
    for trial in &manifest.trials {
        let expected_disp = if trial.regime.expects_refusal() {
            RecoveryTrialDisposition::RefusedFailClosed.as_str()
        } else {
            RecoveryTrialDisposition::RecoveredVerifiedWithinBudget.as_str()
        };
        let line = format!(
            "{{\"case\":\"{}\",\"seed\":{},\"source_digest\":\"{}\",\"fixture_digest\":\"{}\",\"generations\":{{\"commit_fence_ordinal\":{},\"checkpoint_ordinal\":{},\"verified_ordinal\":{}}},\"expected_disposition\":\"{}\",\"observed_disposition\":\"{}\",\"wall_time_ms\":{},\"peak_bytes\":{},\"leaked_obligations\":0,\"exit_identity\":\"OK\",\"replayed_tail_batches\":{},\"replayed_bytes\":{},\"excluded_uncommitted_tail_bytes\":{},\"duplicate_attempts\":{},\"cold_first_query_us\":{},\"warm_query_us\":{},\"replay_command\":\"{}\"}}\n",
            escape_json(trial.regime.as_str()),
            manifest.fixture.seed,
            escape_json(&manifest.fixture.source_digest),
            escape_json(&manifest.fixture_digest),
            trial.pre_cut_fence.committed_ordinal,
            trial.loaded_checkpoint_ordinal,
            trial.verified_ordinal,
            escape_json(expected_disp),
            escape_json(trial.disposition.as_str()),
            trial.recovery_elapsed_ms,
            trial.cold_bytes_read.max(trial.replayed_bytes),
            trial.replayed_tail_batches,
            trial.replayed_bytes,
            trial.excluded_uncommitted_tail_bytes,
            trial.duplicate_attempt_count,
            trial.cold_first_query_us,
            trial.warm_query_us,
            escape_json(replay_cmd),
        );
        file.write_all(line.as_bytes())?;
    }
    Ok(())
}

#[test]
fn slo_recovery_001_registry_provenance_and_cost_bounds_match_normative_files() -> TestResult {
    let slos_md = fs::read_to_string(repo_root().join("registries/SLOS.md"))?;
    let cost_toml =
        fs::read_to_string(repo_root().join("architecture/operation_cost_registry.toml"))?;

    assert!(slos_md.contains(SLO_RECOVERY_001_ID));
    assert!(slos_md.contains(SLO_RECOVERY_001_TARGET_STATEMENT));
    assert!(slos_md.contains(SLO_RECOVERY_001_MEASUREMENT_SURFACE));
    assert!(cost_toml.contains(SLO_RECOVERY_001_CHECKPOINT_COST_ID));
    assert!(cost_toml.contains(SLO_RECOVERY_001_REPLAY_COST_ID));

    let bounds = RecoveryProfileBounds::from_registry_toml(
        &cost_toml,
        DEFAULT_DECLARED_BACKLOG_LIMIT,
        5_000,
    )?;
    assert_eq!(bounds.checkpoint_max_bytes, 4_194_304);
    assert_eq!(bounds.checkpoint_storage_ops, 8);
    assert_eq!(bounds.replay_max_bytes, 1_048_576);
    assert_eq!(bounds.replay_storage_ops, 16);
    assert_eq!(
        bounds.max_replay_tail_batches,
        DEFAULT_DECLARED_BACKLOG_LIMIT
    );

    // Refusal before positive path: absent cost row or zero limits fail closed.
    assert!(matches!(
        RecoveryProfileBounds::from_registry_toml(&cost_toml, 0, 5_000),
        Err(RecoveryQualificationError::MissingOrInvalidProfileBound { .. })
    ));
    assert!(matches!(
        RecoveryProfileBounds::from_registry_toml("[[operation]]\nid = \"NONE\"\n", 16, 5_000),
        Err(RecoveryQualificationError::MissingOrInvalidProfileBound { .. })
    ));

    println!(
        "CAPLOG {{\"step\":\"slo_recovery_001_registry_provenance\",\"beadId\":\"{}\",\"sloId\":\"{}\",\"gateId\":\"{}\",\"checkpointCostId\":\"{}\",\"replayCostId\":\"{}\",\"boundsDigest\":\"{}\",\"outcome\":\"pass\"}}",
        SLO_RECOVERY_001_BEAD_ID,
        SLO_RECOVERY_001_ID,
        SLO_RECOVERY_001_GATE_ID,
        SLO_RECOVERY_001_CHECKPOINT_COST_ID,
        SLO_RECOVERY_001_REPLAY_COST_ID,
        bounds.bounds_digest(),
    );
    Ok(())
}

#[test]
fn slo_recovery_001_reference_campaign_is_deterministic_and_passes_gate_040() -> TestResult {
    let spec = live_closure_spec()?;
    let expected_scope = Gate040RecoveryExpectedScope::from_fixture(&spec);
    let scratch = Path::new(env!("CARGO_TARGET_TMPDIR")).join("slo_recovery_001_contract_run");
    let _ = fs::remove_dir_all(&scratch);

    let run1 = run_reference_slo_recovery_001_campaign(spec.clone(), &scratch)?;
    let run2 = run_reference_slo_recovery_001_campaign(spec, &scratch)?;

    // Confirm zero leftover epoch/checkpoint files after cleanup.
    let leftover = fs::read_dir(&scratch)?.count();
    assert_eq!(leftover, 0, "expected clean scratch dir, found {leftover}");
    let _ = fs::remove_dir_all(&scratch);

    // Exact bit-for-bit structural determinism across independent runs.
    assert_eq!(run1.fixture_digest, run2.fixture_digest);
    assert_eq!(run1.trials_digest, run2.trials_digest);
    assert_eq!(run1.statistics_digest, run2.statistics_digest);
    assert_eq!(run1.manifest_digest, run2.manifest_digest);
    assert_eq!(run1.trials.len(), REQUIRED_RECOVERY_REGIMES.len());
    assert_eq!(run1.statistics.violation_count, 0);
    assert_eq!(run1.statistics.refused_fail_closed_trials, 3);
    assert_eq!(run1.statistics.verified_recovery_trials, 10);
    assert_eq!(run1.statistics.total_duplicate_attempts, 1);
    assert!(run1.statistics.total_excluded_uncommitted_tail_bytes > 0);

    // Check explicit backlog boundaries: 0, limit-1, limit, and limit+1 refused!
    let t_zero = run1
        .trials
        .iter()
        .find(|t| t.regime == RecoveryTrialRegime::BacklogZeroCleanCheckpoint)
        .ok_or("missing backlog-zero trial")?;
    assert_eq!(t_zero.replayed_tail_batches, 0);
    assert_eq!(
        t_zero.disposition,
        RecoveryTrialDisposition::RecoveredVerifiedWithinBudget
    );

    let t_m1 = run1
        .trials
        .iter()
        .find(|t| t.regime == RecoveryTrialRegime::BacklogLimitMinusOne)
        .ok_or("missing limit-1 trial")?;
    assert_eq!(
        t_m1.replayed_tail_batches,
        DEFAULT_DECLARED_BACKLOG_LIMIT - 1
    );
    assert_eq!(
        t_m1.disposition,
        RecoveryTrialDisposition::RecoveredVerifiedWithinBudget
    );

    let t_lim = run1
        .trials
        .iter()
        .find(|t| t.regime == RecoveryTrialRegime::BacklogExactLimit)
        .ok_or("missing exact-limit trial")?;
    assert_eq!(t_lim.replayed_tail_batches, DEFAULT_DECLARED_BACKLOG_LIMIT);
    assert_eq!(
        t_lim.disposition,
        RecoveryTrialDisposition::RecoveredVerifiedWithinBudget
    );

    let t_p1 = run1
        .trials
        .iter()
        .find(|t| t.regime == RecoveryTrialRegime::BacklogLimitPlusOneRefused)
        .ok_or("missing limit+1 trial")?;
    assert_eq!(
        t_p1.replayed_tail_batches,
        DEFAULT_DECLARED_BACKLOG_LIMIT + 1
    );
    assert_eq!(
        t_p1.disposition,
        RecoveryTrialDisposition::RefusedFailClosed
    );

    // Check versioned FSRC v2 receipt persistence + rollback on recovered trial state.
    let receipt = RecoveryReceiptRecord {
        site_lineage: "site:rc42-backlog_exact_limit".to_owned(),
        committed_authority_ordinal: t_lim.verified_ordinal,
        checkpoint_verified_ordinal: t_lim.loaded_checkpoint_ordinal,
        replayed_tail_batches: t_lim.replayed_tail_batches,
        replayed_bytes: t_lim.replayed_bytes,
        excluded_uncommitted_tail_bytes: t_lim.excluded_uncommitted_tail_bytes,
        authority_state_root: t_lim.pre_cut_fence.state_root,
        authority_history_root: t_lim.pre_cut_fence.history_root,
        retrievable_children_verified: t_lim.retrievable_children_verified,
        duplicate_attempt_count: t_lim.duplicate_attempt_count,
        cold_first_query_us: t_lim.cold_first_query_us,
        warm_query_us: t_lim.warm_query_us,
        first_serviceable_query_ordinal: t_lim.first_serviceable_query_ordinal,
        first_serviceable_query_digest: t_lim.first_serviceable_query_digest,
        authorized_principal: Some("principal:recovery-verifier".to_owned()),
    };
    let encoded_v2 = receipt.encode_v2_framed()?;
    let (v2_ver, decoded_v2) = RecoveryReceiptRecord::decode_framed(&encoded_v2)?;
    assert_eq!(v2_ver, RECOVERY_RECEIPT_FORMAT_V2);
    assert_eq!(decoded_v2, receipt);
    assert!(matches!(
        receipt.rollback_to_v1_checked(),
        Err(RecoveryQualificationError::LossyRollbackRefused(_))
    ));
    let (v1_bytes, omitted) = receipt.rollback_to_v1_with_omission_report()?;
    assert_eq!(omitted, 3);
    let (v1_ver, _) = RecoveryReceiptRecord::decode_framed(&v1_bytes)?;
    assert_eq!(v1_ver, RECOVERY_RECEIPT_FORMAT_V1);

    let v1 = verify_slo_recovery_001_gate_040(&run1, &expected_scope, VERIFY_NOW_NS);
    let v2 = verify_slo_recovery_001_gate_040(&run2, &expected_scope, VERIFY_NOW_NS);
    assert!(
        v1.is_qualified(),
        "unexpected GATE-040 rejections: {:?}",
        v1.rejections
    );
    assert_eq!(v1.verdict_digest, v2.verdict_digest);
    assert_eq!(
        v1.status,
        SloRecovery001PublicStatus::QualifiedScopedLocalProfile
    );

    emit_stage_jsonl(&run1)?;
    Ok(())
}

#[test]
fn gate_040_rejects_stale_authority_fabricated_receipt_overclaim_and_mutation_classes() -> TestResult
{
    let spec = live_closure_spec()?;
    let expected_scope = Gate040RecoveryExpectedScope::from_fixture(&spec);
    let scratch = Path::new(env!("CARGO_TARGET_TMPDIR")).join("slo_recovery_001_mut_run");
    let _ = fs::remove_dir_all(&scratch);
    let base = run_reference_slo_recovery_001_campaign(spec, &scratch)?;
    let _ = fs::remove_dir_all(&scratch);

    // 1. Global `achieved` overclaim refused.
    let mut overclaim = base.clone();
    overclaim.claimed_status = SloRecovery001PublicStatus::GlobalAchievedOverclaim;
    let v = verify_slo_recovery_001_gate_040(&overclaim, &expected_scope, VERIFY_NOW_NS);
    assert!(!v.is_qualified());
    assert!(
        v.rejections
            .contains(&Gate040RecoveryRejection::GlobalOverclaimForbidden)
    );

    // 2. Wrong SLO identity refused.
    let mut bad_id = base.clone();
    bad_id.slo_id = "SLO-INGEST-001".to_owned();
    let v = verify_slo_recovery_001_gate_040(&bad_id, &expected_scope, VERIFY_NOW_NS);
    assert!(
        v.rejections
            .contains(&Gate040RecoveryRejection::IdentityMismatch)
    );

    // 3. Stale/expired receipt refused.
    let expired_now = base
        .fixture
        .issued_at_ns
        .saturating_add(base.fixture.validity_window_ns)
        .saturating_add(1);
    let v = verify_slo_recovery_001_gate_040(&base, &expected_scope, expired_now);
    assert!(
        v.rejections
            .contains(&Gate040RecoveryRejection::StaleOrExpiredManifest)
    );

    // 4. Stale source provenance refused.
    let mut stale_scope = expected_scope.clone();
    stale_scope.source_digest = ContentDigest::sha256(b"different-source-tree").to_text();
    let v = verify_slo_recovery_001_gate_040(&base, &stale_scope, VERIFY_NOW_NS);
    assert!(
        v.rejections
            .contains(&Gate040RecoveryRejection::ProvenanceDrift("source_digest"))
    );

    // 5. Fabricated manifest digest refused.
    let mut fabricated = base.clone();
    fabricated.manifest_digest = ContentDigest::sha256(b"fabricated-receipt").to_text();
    let v = verify_slo_recovery_001_gate_040(&fabricated, &expected_scope, VERIFY_NOW_NS);
    assert!(
        v.rejections
            .contains(&Gate040RecoveryRejection::FabricatedOrTamperedDigest(
                "manifest_digest"
            ))
    );

    // 6. Missing profile bound refused (even with recomputed digests!).
    let mut zero_bound = base.clone();
    zero_bound.fixture.bounds.max_replay_tail_batches = 0;
    zero_bound.fixture_digest = zero_bound.fixture.fixture_digest();
    zero_bound.manifest_digest = SloRecovery001QualificationManifest::compute_manifest_digest(
        &zero_bound.slo_id,
        &zero_bound.gate_id,
        zero_bound.claimed_status,
        &zero_bound.fixture_digest,
        &zero_bound.trials_digest,
        &zero_bound.statistics_digest,
    );
    let v = verify_slo_recovery_001_gate_040(&zero_bound, &expected_scope, VERIFY_NOW_NS);
    assert!(v.rejections.iter().any(|r| matches!(
        r,
        Gate040RecoveryRejection::MissingOrInvalidProfileBounds("profile.max_replay_tail_batches")
    )));

    // 7. Missing required crash regime refused (even with recomputed digests!).
    let mut missing_regime = base.clone();
    missing_regime
        .trials
        .retain(|t| t.regime != RecoveryTrialRegime::CrashAfterCheckpointTornTail);
    missing_regime.trials_digest =
        SloRecovery001QualificationManifest::compute_trials_digest(&missing_regime.trials);
    missing_regime.statistics =
        fss_qual_sim::slo_recovery_001::SloRecovery001Statistics::compute(&missing_regime.trials);
    missing_regime.statistics_digest = missing_regime.statistics.statistics_digest();
    missing_regime.manifest_digest = SloRecovery001QualificationManifest::compute_manifest_digest(
        &missing_regime.slo_id,
        &missing_regime.gate_id,
        missing_regime.claimed_status,
        &missing_regime.fixture_digest,
        &missing_regime.trials_digest,
        &missing_regime.statistics_digest,
    );
    let v = verify_slo_recovery_001_gate_040(&missing_regime, &expected_scope, VERIFY_NOW_NS);
    assert!(
        v.rejections
            .contains(&Gate040RecoveryRejection::MissingRequiredRegime(
                RecoveryTrialRegime::CrashAfterCheckpointTornTail
            ))
    );

    // 8. Substituted newer derived index NOT rejected -> refused by GATE-040!
    let mut bad_derived = base.clone();
    for t in &mut bad_derived.trials {
        if t.regime == RecoveryTrialRegime::NewerDerivedIndexSubstitutionRejected {
            t.derived_index_disposition = DerivedIndexDisposition::Aligned;
        }
    }
    bad_derived.trials_digest =
        SloRecovery001QualificationManifest::compute_trials_digest(&bad_derived.trials);
    bad_derived.manifest_digest = SloRecovery001QualificationManifest::compute_manifest_digest(
        &bad_derived.slo_id,
        &bad_derived.gate_id,
        bad_derived.claimed_status,
        &bad_derived.fixture_digest,
        &bad_derived.trials_digest,
        &bad_derived.statistics_digest,
    );
    let v = verify_slo_recovery_001_gate_040(&bad_derived, &expected_scope, VERIFY_NOW_NS);
    assert!(
        v.rejections
            .contains(&Gate040RecoveryRejection::NewerDerivedIndexNotRejected)
    );

    // 9. Missing serviceable-query proof -> refused by GATE-040!
    let mut no_query_proof = base;
    for t in &mut no_query_proof.trials {
        if t.regime == RecoveryTrialRegime::BacklogZeroCleanCheckpoint {
            t.first_serviceable_query_digest = None;
        }
    }
    no_query_proof.trials_digest =
        SloRecovery001QualificationManifest::compute_trials_digest(&no_query_proof.trials);
    no_query_proof.manifest_digest = SloRecovery001QualificationManifest::compute_manifest_digest(
        &no_query_proof.slo_id,
        &no_query_proof.gate_id,
        no_query_proof.claimed_status,
        &no_query_proof.fixture_digest,
        &no_query_proof.trials_digest,
        &no_query_proof.statistics_digest,
    );
    let v = verify_slo_recovery_001_gate_040(&no_query_proof, &expected_scope, VERIFY_NOW_NS);
    assert!(v.rejections.iter().any(|r| matches!(
        r,
        Gate040RecoveryRejection::MissingOracleOrServiceableQueryProof { .. }
    )));

    Ok(())
}
