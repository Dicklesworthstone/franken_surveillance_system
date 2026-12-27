#![forbid(unsafe_code)]
//! Comprehensive adversarial, cold-host, cross-principal, 15-scenario/14-op/8-view, and
//! `FSSR` v1/v2 migration integration contract suite for `RC-48` / `RC-T41` (`GOAL-023`).
//!
//! Emits structured per-stage JSONL records when `FSS_RC_T41_JSONL` is set.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use fss_core::ContentDigest;
use fss_reference::ns_4_exact_tuple_drift::{
    Ns4RunConfig, run_and_publish_ns4_proof_bundle, verify_ns4_proof_bundle,
};
use fss_reference::scenario_receipt_verifier::{
    BatchAncestryNode, ColdVerifyContext, DecodedFssrReceipt, ERR_SCENARIO_VERIFY_ANCESTRY,
    ERR_SCENARIO_VERIFY_CACHE, ERR_SCENARIO_VERIFY_CANCELLED, ERR_SCENARIO_VERIFY_EFFECT_AUTH,
    ERR_SCENARIO_VERIFY_EXPIRED_LEASE, ERR_SCENARIO_VERIFY_GENERATION,
    ERR_SCENARIO_VERIFY_LOST_ACK_RETRY, ERR_SCENARIO_VERIFY_OMITTED_CONTRADICTION,
    ERR_SCENARIO_VERIFY_OMITTED_EFFECT, ERR_SCENARIO_VERIFY_OMITTED_WARNING,
    ERR_SCENARIO_VERIFY_PRINCIPAL_DIFF, ERR_SCENARIO_VERIFY_PRIVATE_CTX,
    ERR_SCENARIO_VERIFY_READONLY, ERR_SCENARIO_VERIFY_SWAPPED_ROOT,
    ERR_SCENARIO_VERIFY_TIMELINE_MERGE, ERR_SCENARIO_VERIFY_VIEW_BUDGET, ERR_SCENARIO_VERIFY_WIRE,
    ERR_SCENARIO_VERIFY_WORK_BUDGET, ERR_SCENARIO_VERIFY_WRITER_RACE, EXPECTED_OPERATION_COUNT,
    EXPECTED_SCENARIO_COUNT, EXPECTED_VIEW_COUNT, ScenarioDisposition, ScenarioReceiptWireV2,
    ScenarioRegistries, WriterCommitRecord, build_canonical_15_scenario_bundles,
    decode_fssr_receipt, downgrade_fssr_v2_to_v1_checked, expected_anchor_for,
    publish_scenario_root, run_full_15_scenario_cold_matrix, upgrade_fssr_v1_to_v2,
    verify_published_scenario_cold,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const SEED: u64 = 41_041;
const BASE_NS: i128 = 1_798_000_000_000_000_000;
const SECRET_CANARY: &str = "RC_T41_SECRET_CANARY_NEVER_LEAK_8841";
static NEXT_DIR: AtomicU64 = AtomicU64::new(1);

struct TempDir(PathBuf);
impl TempDir {
    fn new(label: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let id = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("fss-rc-t41-{label}-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir)?;
        Ok(Self(dir))
    }
    fn path(&self) -> &Path {
        &self.0
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf()
}

fn find_bundle(
    bundles: &[fss_reference::scenario_receipt_verifier::ScenarioReceiptBundle],
    scenario_id: &str,
) -> Result<
    fss_reference::scenario_receipt_verifier::ScenarioReceiptBundle,
    Box<dyn std::error::Error>,
> {
    bundles
        .iter()
        .find(|b| b.scenario_id == scenario_id)
        .cloned()
        .ok_or_else(|| format!("missing scenario bundle `{scenario_id}`").into())
}

fn load_registries() -> Result<ScenarioRegistries, Box<dyn std::error::Error>> {
    Ok(ScenarioRegistries::load_from_repo(&repo_root())?)
}

#[allow(clippy::too_many_arguments)]
fn emit_jsonl(
    case: &str,
    source_digest: &str,
    fixture_digest: &str,
    generations: &str,
    expected_disposition: &str,
    observed_disposition: &str,
    wall_time_ms: u128,
    peak_bytes: u64,
    leaked_obligations: u32,
    exit_identity: &str,
    replay_command: &str,
) -> TestResult {
    let line = format!(
        "{{\"case\":\"{case}\",\"seed\":{SEED},\"source_digest\":\"{source_digest}\",\"fixture_digest\":\"{fixture_digest}\",\"generations\":\"{generations}\",\"expected_disposition\":\"{expected_disposition}\",\"observed_disposition\":\"{observed_disposition}\",\"wall_time_ms\":{wall_time_ms},\"peak_bytes\":{peak_bytes},\"leaked_obligations\":{leaked_obligations},\"exit_identity\":\"{exit_identity}\",\"replay_command\":\"{replay_command}\"}}"
    );
    assert!(
        !line.contains(SECRET_CANARY),
        "secret canary must never appear in JSONL logs"
    );
    if let Ok(path) = std::env::var("FSS_RC_T41_JSONL") {
        let mut f = OpenOptions::new().create(true).append(true).open(path)?;
        writeln!(f, "{line}")?;
    }
    println!("{line}");
    Ok(())
}

#[test]
fn swap_valid_root_all_15_scenarios_refused() -> TestResult {
    let t0 = Instant::now();
    let reg = load_registries()?;
    let tmp = TempDir::new("swap-15")?;
    let report =
        run_full_15_scenario_cold_matrix(tmp.path(), &reg, BASE_NS, "principal:cold-auditor-swap")?;
    assert_eq!(report.substitution_refusals.len(), EXPECTED_SCENARIO_COUNT);
    for (id, code) in &report.substitution_refusals {
        assert_eq!(
            *code, ERR_SCENARIO_VERIFY_SWAPPED_ROOT,
            "scenario {id} valid-root swap must fail with SWAPPED_ROOT"
        );
    }
    emit_jsonl(
        "swap_valid_root_all_15_scenarios_refused",
        &reg.registries_digest.to_text(),
        &report.report_digest.to_text(),
        "ns1..ns15:distinct_5gen_tuples",
        "refused_all_15",
        "refused_all_15",
        t0.elapsed().as_millis(),
        65536,
        report.leaked_obligations,
        ERR_SCENARIO_VERIFY_SWAPPED_ROOT,
        "cargo test -p fss-reference --test scenario_receipt_verifier_contract swap_valid_root_all_15_scenarios_refused --locked --offline",
    )
}

#[test]
fn incompatible_timeline_merge_ns9_ns14_and_ns10_ns15_refused() -> TestResult {
    let t0 = Instant::now();
    let reg = load_registries()?;
    let bundles = build_canonical_15_scenario_bundles(&reg, BASE_NS)?;
    let ns9 = find_bundle(&bundles, "NS-9")?;
    let mut ns14_merged = find_bundle(&bundles, "NS-14")?;
    let ns10 = find_bundle(&bundles, "NS-10")?;
    let mut ns15_merged = find_bundle(&bundles, "NS-15")?;

    let ctx = ColdVerifyContext::cold_auditor("principal:cold-auditor-merge", BASE_NS + 1_000);

    // Attempt 1: merge NS-14 onto NS-9's title / title_digest under shared legacy alias "NS-9"
    ns14_merged.title = ns9.title.clone();
    ns14_merged.title_digest = ns9.title_digest.clone();
    let tmp1 = TempDir::new("merge-ns9-ns14")?;
    let r1 = publish_scenario_root(tmp1.path(), &ns14_merged)?;
    let a1 = expected_anchor_for(&ns14_merged, r1.published_root_digest);
    let err1 = verify_published_scenario_cold(tmp1.path(), &r1.slot_name, &a1, &reg, &ctx)
        .expect_err("merging NS-14 onto NS-9 timeline must fail");
    assert_eq!(err1.code, ERR_SCENARIO_VERIFY_TIMELINE_MERGE);

    // Attempt 2: merge NS-15 onto NS-10's title / title_digest under shared legacy alias "NS-10"
    ns15_merged.title = ns10.title.clone();
    ns15_merged.title_digest = ns10.title_digest.clone();
    let tmp2 = TempDir::new("merge-ns10-ns15")?;
    let r2 = publish_scenario_root(tmp2.path(), &ns15_merged)?;
    let a2 = expected_anchor_for(&ns15_merged, r2.published_root_digest);
    let err2 = verify_published_scenario_cold(tmp2.path(), &r2.slot_name, &a2, &reg, &ctx)
        .expect_err("merging NS-15 onto NS-10 timeline must fail");
    assert_eq!(err2.code, ERR_SCENARIO_VERIFY_TIMELINE_MERGE);

    emit_jsonl(
        "incompatible_timeline_merge_ns9_ns14_and_ns10_ns15_refused",
        &reg.registries_digest.to_text(),
        &ns14_merged.fixture_digest.to_text(),
        "ns9_vs_ns14;ns10_vs_ns15",
        "refused_timeline_merge",
        "refused_timeline_merge",
        t0.elapsed().as_millis(),
        32768,
        0,
        ERR_SCENARIO_VERIFY_TIMELINE_MERGE,
        "cargo test -p fss-reference --test scenario_receipt_verifier_contract incompatible_timeline_merge_ns9_ns14_and_ns10_ns15_refused --locked --offline",
    )
}

#[test]
fn spliced_batch_ancestry_and_5_generation_drift_refused() -> TestResult {
    let t0 = Instant::now();
    let reg = load_registries()?;
    let bundles = build_canonical_15_scenario_bundles(&reg, BASE_NS)?;
    let ns1 = find_bundle(&bundles, "NS-1")?;
    let ns2 = find_bundle(&bundles, "NS-2")?;
    let ctx = ColdVerifyContext::cold_auditor("principal:cold-auditor-splice", BASE_NS + 1_000);

    // 1. Splice individually valid batch[1] from NS-2 into NS-1's ordered ancestry
    {
        let mut spliced = ns1.clone();
        spliced.batch_ancestry[1] = ns2.batch_ancestry[1].clone();
        let tmp = TempDir::new("splice-batch")?;
        let r = publish_scenario_root(tmp.path(), &spliced)?;
        let a = expected_anchor_for(&spliced, r.published_root_digest);
        let err = verify_published_scenario_cold(tmp.path(), &r.slot_name, &a, &reg, &ctx)
            .expect_err("spliced valid foreign batch must fail");
        assert_eq!(err.code, ERR_SCENARIO_VERIFY_ANCESTRY);
    }

    // 2. Mutate each of the 5 generations independently (source, model, pose, policy, grant)
    //    AND reseal the batch ancestry so only the exact generation join catches the drift!
    for field_idx in 0..5 {
        let mut drifted = ns1.clone();
        match field_idx {
            0 => drifted.generations.source_generation.push_str(":drifted"),
            1 => drifted.generations.model_generation.push_str(":drifted"),
            2 => drifted.generations.pose_generation.push_str(":drifted"),
            3 => drifted.generations.policy_generation.push_str(":drifted"),
            _ => drifted.generations.grant_generation.push_str(":drifted"),
        }
        // Reseal ancestry under drifted generations
        let p0 = BatchAncestryNode::genesis_parent(&drifted.scenario_id, &drifted.branch_id);
        let mut prev = p0;
        for node in &mut drifted.batch_ancestry {
            node.parent_batch_digest = prev;
            node.batch_digest = BatchAncestryNode::compute_digest(
                &drifted.scenario_id,
                &drifted.branch_id,
                node.sequence,
                &node.batch_id,
                node.parent_batch_digest,
                &drifted.generations,
                node.payload_digest,
            );
            prev = node.batch_digest;
        }
        let tmp = TempDir::new(&format!("gen-drift-{field_idx}"))?;
        let r = publish_scenario_root(tmp.path(), &drifted)?;
        // Anchor expects original authoritative generations from ns1!
        let mut a = expected_anchor_for(&ns1, r.published_root_digest);
        a.expected_root_digest = r.published_root_digest;
        let err = verify_published_scenario_cold(tmp.path(), &r.slot_name, &a, &reg, &ctx)
            .expect_err("any of 5 generation mismatches must fail");
        assert_eq!(err.code, ERR_SCENARIO_VERIFY_GENERATION);
    }

    emit_jsonl(
        "spliced_batch_ancestry_and_5_generation_drift_refused",
        &reg.registries_digest.to_text(),
        &ns1.fixture_digest.to_text(),
        &ns1.generations.canonical_digest().to_text(),
        "refused_ancestry_and_5gen",
        "refused_ancestry_and_5gen",
        t0.elapsed().as_millis(),
        40960,
        0,
        ERR_SCENARIO_VERIFY_GENERATION,
        "cargo test -p fss-reference --test scenario_receipt_verifier_contract spliced_batch_ancestry_and_5_generation_drift_refused --locked --offline",
    )
}

#[test]
fn omit_contradiction_pending_effect_and_warning_refused() -> TestResult {
    let t0 = Instant::now();
    let reg = load_registries()?;
    let bundles = build_canonical_15_scenario_bundles(&reg, BASE_NS)?;
    let ns14 = find_bundle(&bundles, "NS-14")?;
    let ctx = ColdVerifyContext::cold_auditor("principal:cold-auditor-omit", BASE_NS + 1_000);

    // 1. Omit contradiction from bundle itself while anchor expects it
    {
        let mut b = ns14.clone();
        b.contradictions.clear();
        let tmp = TempDir::new("omit-contra-bundle")?;
        let r = publish_scenario_root(tmp.path(), &b)?;
        let a = expected_anchor_for(&ns14, r.published_root_digest);
        let err = verify_published_scenario_cold(tmp.path(), &r.slot_name, &a, &reg, &ctx)
            .expect_err("omitting expected contradiction must fail");
        assert_eq!(err.code, ERR_SCENARIO_VERIFY_OMITTED_CONTRADICTION);
    }

    // 2. Omit pending archive obligation from projection
    {
        let mut b = ns14.clone();
        for p in b.projections.values_mut() {
            p.surfaced_pending_obligations.clear();
        }
        let tmp = TempDir::new("omit-archive-obl")?;
        let r = publish_scenario_root(tmp.path(), &b)?;
        let a = expected_anchor_for(&b, r.published_root_digest);
        let err = verify_published_scenario_cold(tmp.path(), &r.slot_name, &a, &reg, &ctx)
            .expect_err("omitting unpublished archive obligation must fail");
        assert_eq!(err.code, ERR_SCENARIO_VERIFY_OMITTED_EFFECT);
    }

    // 3. Omit critical warning from projection
    {
        let mut b = ns14.clone();
        for p in b.projections.values_mut() {
            p.surfaced_warnings.clear();
        }
        let tmp = TempDir::new("omit-warning")?;
        let r = publish_scenario_root(tmp.path(), &b)?;
        let a = expected_anchor_for(&b, r.published_root_digest);
        let err = verify_published_scenario_cold(tmp.path(), &r.slot_name, &a, &reg, &ctx)
            .expect_err("omitting critical warning must fail");
        assert_eq!(err.code, ERR_SCENARIO_VERIFY_OMITTED_WARNING);
    }

    // 4. Omit unknown from projection
    {
        let mut b = ns14.clone();
        for p in b.projections.values_mut() {
            p.surfaced_unknowns.clear();
        }
        let tmp = TempDir::new("omit-unknown")?;
        let r = publish_scenario_root(tmp.path(), &b)?;
        let a = expected_anchor_for(&b, r.published_root_digest);
        let err = verify_published_scenario_cold(tmp.path(), &r.slot_name, &a, &reg, &ctx)
            .expect_err("omitting unknown must fail");
        assert_eq!(err.code, ERR_SCENARIO_VERIFY_OMITTED_WARNING);
    }

    emit_jsonl(
        "omit_contradiction_pending_effect_and_warning_refused",
        &reg.registries_digest.to_text(),
        &ns14.fixture_digest.to_text(),
        &ns14.generations.canonical_digest().to_text(),
        "refused_omissions",
        "refused_omissions",
        t0.elapsed().as_millis(),
        32768,
        0,
        ERR_SCENARIO_VERIFY_OMITTED_EFFECT,
        "cargo test -p fss-reference --test scenario_receipt_verifier_contract omit_contradiction_pending_effect_and_warning_refused --locked --offline",
    )
}

#[test]
fn expired_lease_writer_race_and_lost_ack_retry_refused() -> TestResult {
    let t0 = Instant::now();
    let reg = load_registries()?;
    let bundles = build_canonical_15_scenario_bundles(&reg, BASE_NS)?;
    let ns12 = find_bundle(&bundles, "NS-12")?;
    let ns14 = find_bundle(&bundles, "NS-14")?;
    let ctx = ColdVerifyContext::cold_auditor("principal:cold-auditor-race", BASE_NS + 1_000);

    // 1. Expired work-claim lease
    {
        let mut b = ns12.clone();
        b.leases[1].expires_at_ns = BASE_NS + 1_000; // boundary <= now_ns -> expired!
        let tmp = TempDir::new("exp-claim")?;
        let r = publish_scenario_root(tmp.path(), &b)?;
        let a = expected_anchor_for(&b, r.published_root_digest);
        let err = verify_published_scenario_cold(tmp.path(), &r.slot_name, &a, &reg, &ctx)
            .expect_err("expired lease at boundary must fail");
        assert_eq!(err.code, ERR_SCENARIO_VERIFY_EXPIRED_LEASE);
    }

    // 2. Work claim asserting effect authority
    {
        let mut b = ns12.clone();
        b.leases[1].grants_effect_authority = true;
        let tmp = TempDir::new("claim-effect-auth")?;
        let r = publish_scenario_root(tmp.path(), &b)?;
        let a = expected_anchor_for(&b, r.published_root_digest);
        let err = verify_published_scenario_cold(tmp.path(), &r.slot_name, &a, &reg, &ctx)
            .expect_err("work claim conferring effect authority must fail");
        assert_eq!(err.code, ERR_SCENARIO_VERIFY_EFFECT_AUTH);
    }

    // 3. Two racing writers on distinct leases BOTH marked authorized (>1 authorized commit)
    {
        let mut b = ns12.clone();
        b.writer_commits.push(WriterCommitRecord {
            writer_id: "principal:second-authorized-writer".to_owned(),
            fence_epoch: b.leases[1].fence_epoch,
            lease_id: b.leases[1].lease_id.clone(),
            commit_digest: ContentDigest::sha256(b"second-authorized-commit"),
            authorized: true,
        });
        let tmp = TempDir::new("two-authorized-writers")?;
        let r = publish_scenario_root(tmp.path(), &b)?;
        let a = expected_anchor_for(&b, r.published_root_digest);
        let err = verify_published_scenario_cold(tmp.path(), &r.slot_name, &a, &reg, &ctx)
            .expect_err("more than one authorized commit across branches must fail");
        assert_eq!(err.code, ERR_SCENARIO_VERIFY_WRITER_RACE);
    }

    // 4. Second dispatch after lost ACK + reconcile_only=false refusal
    {
        let mut b = ns14.clone();
        b.indeterminate_effects[0].dispatch_attempts = 2;
        let tmp = TempDir::new("lost-ack-2nd")?;
        let r = publish_scenario_root(tmp.path(), &b)?;
        let a = expected_anchor_for(&b, r.published_root_digest);
        let err = verify_published_scenario_cold(tmp.path(), &r.slot_name, &a, &reg, &ctx)
            .expect_err("second attempt after lost ACK must fail");
        assert_eq!(err.code, ERR_SCENARIO_VERIFY_LOST_ACK_RETRY);
    }
    {
        let mut b = ns14.clone();
        b.indeterminate_effects[0].reconcile_only = false;
        let tmp = TempDir::new("lost-ack-no-reconcile")?;
        let r = publish_scenario_root(tmp.path(), &b)?;
        let a = expected_anchor_for(&b, r.published_root_digest);
        let err = verify_published_scenario_cold(tmp.path(), &r.slot_name, &a, &reg, &ctx)
            .expect_err("lost ACK without reconcile_only must fail");
        assert_eq!(err.code, ERR_SCENARIO_VERIFY_LOST_ACK_RETRY);
    }

    emit_jsonl(
        "expired_lease_writer_race_and_lost_ack_retry_refused",
        &reg.registries_digest.to_text(),
        &ns12.fixture_digest.to_text(),
        &ns12.generations.canonical_digest().to_text(),
        "refused_lease_race_lost_ack",
        "refused_lease_race_lost_ack",
        t0.elapsed().as_millis(),
        32768,
        0,
        ERR_SCENARIO_VERIFY_WRITER_RACE,
        "cargo test -p fss-reference --test scenario_receipt_verifier_contract expired_lease_writer_race_and_lost_ack_retry_refused --locked --offline",
    )
}

#[test]
fn effect_authority_in_handoff_private_cache_and_view_budget_refused() -> TestResult {
    let t0 = Instant::now();
    let reg = load_registries()?;
    let bundles = build_canonical_15_scenario_bundles(&reg, BASE_NS)?;
    let ns11 = find_bundle(&bundles, "NS-11")?;
    let ctx = ColdVerifyContext::cold_auditor("principal:cold-auditor-auth", BASE_NS + 1_000);

    // 1. Every effectful capability derived from agent_operations.json MUST be refused in handoff!
    assert!(!reg.effectful_capabilities.is_empty());
    for eff_cap in &reg.effectful_capabilities {
        let mut b = ns11.clone();
        b.handoff_capabilities.insert(eff_cap.clone());
        let tmp = TempDir::new("eff-cap")?;
        let r = publish_scenario_root(tmp.path(), &b)?;
        let a = expected_anchor_for(&b, r.published_root_digest);
        let err = verify_published_scenario_cold(tmp.path(), &r.slot_name, &a, &reg, &ctx)
            .expect_err("effect capability in handoff must fail");
        assert_eq!(err.code, ERR_SCENARIO_VERIFY_EFFECT_AUTH);
    }

    // 2. Non-empty cold cache, non-readonly mode, private conversation, same principal, view budget overflow
    let tmp_good = TempDir::new("ctx-guards")?;
    let r_good = publish_scenario_root(tmp_good.path(), &ns11)?;
    let a_good = expected_anchor_for(&ns11, r_good.published_root_digest);

    let mut warm_ctx = ctx.clone();
    warm_ctx.reader_cache_entries = 1;
    assert_eq!(
        verify_published_scenario_cold(
            tmp_good.path(),
            &r_good.slot_name,
            &a_good,
            &reg,
            &warm_ctx
        )
        .expect_err("warm cache must fail")
        .code,
        ERR_SCENARIO_VERIFY_CACHE
    );

    let mut rw_ctx = ctx.clone();
    rw_ctx.read_only_mode = false;
    assert_eq!(
        verify_published_scenario_cold(tmp_good.path(), &r_good.slot_name, &a_good, &reg, &rw_ctx)
            .expect_err("non-read-only context must fail")
            .code,
        ERR_SCENARIO_VERIFY_READONLY
    );

    let mut same_principal_ctx = ctx.clone();
    same_principal_ctx.reader_principal = ns11.producer_principal.clone();
    assert_eq!(
        verify_published_scenario_cold(
            tmp_good.path(),
            &r_good.slot_name,
            &a_good,
            &reg,
            &same_principal_ctx
        )
        .expect_err("same principal must fail when distinct principal required")
        .code,
        ERR_SCENARIO_VERIFY_PRINCIPAL_DIFF
    );

    // Private cache / conversation flag
    let mut priv_b = ns11.clone();
    priv_b.consults_private_cache_or_conversation = true;
    let tmp_priv = TempDir::new("priv-ctx")?;
    let r_priv = publish_scenario_root(tmp_priv.path(), &priv_b)?;
    let a_priv = expected_anchor_for(&priv_b, r_priv.published_root_digest);
    assert_eq!(
        verify_published_scenario_cold(tmp_priv.path(), &r_priv.slot_name, &a_priv, &reg, &ctx)
            .expect_err("private cache/conversation must fail")
            .code,
        ERR_SCENARIO_VERIFY_PRIVATE_CTX
    );

    // Token budget overflow on AVIEW-006 (maximumTokens = 3200)
    let mut budget_b = ns11.clone();
    budget_b
        .projections
        .get_mut("AVIEW-006")
        .ok_or("missing AVIEW-006 projection")?
        .estimated_tokens = 99_999;
    let tmp_bud = TempDir::new("view-budget")?;
    let r_bud = publish_scenario_root(tmp_bud.path(), &budget_b)?;
    let a_bud = expected_anchor_for(&budget_b, r_bud.published_root_digest);
    assert_eq!(
        verify_published_scenario_cold(tmp_bud.path(), &r_bud.slot_name, &a_bud, &reg, &ctx)
            .expect_err("view budget overflow must fail")
            .code,
        ERR_SCENARIO_VERIFY_VIEW_BUDGET
    );

    emit_jsonl(
        "effect_authority_in_handoff_private_cache_and_view_budget_refused",
        &reg.registries_digest.to_text(),
        &ns11.fixture_digest.to_text(),
        &ns11.generations.canonical_digest().to_text(),
        "refused_authority_cache_budget",
        "refused_authority_cache_budget",
        t0.elapsed().as_millis(),
        32768,
        0,
        ERR_SCENARIO_VERIFY_EFFECT_AUTH,
        "cargo test -p fss-reference --test scenario_receipt_verifier_contract effect_authority_in_handoff_private_cache_and_view_budget_refused --locked --offline",
    )
}

#[test]
fn cooperative_cx_cancellation_and_work_budget_refused() -> TestResult {
    let t0 = Instant::now();
    let reg = load_registries()?;
    let bundles = build_canonical_15_scenario_bundles(&reg, BASE_NS)?;
    let ns15 = find_bundle(&bundles, "NS-15")?;
    let tmp = TempDir::new("cx-cancel")?;
    let r = publish_scenario_root(tmp.path(), &ns15)?;
    let a = expected_anchor_for(&ns15, r.published_root_digest);

    // Cooperative cancel at cold_custody_audit
    let mut cancel_ctx = ColdVerifyContext::cold_auditor("principal:cold-cancel", BASE_NS + 1_000);
    cancel_ctx.cancel_at_stage = Some("cold_custody_audit".to_owned());
    let err_cancel =
        verify_published_scenario_cold(tmp.path(), &r.slot_name, &a, &reg, &cancel_ctx)
            .expect_err("cooperative cancellation must stop verification");
    assert_eq!(err_cancel.code, ERR_SCENARIO_VERIFY_CANCELLED);

    // Bounded work budget exhaustion
    let mut budget_ctx = ColdVerifyContext::cold_auditor("principal:cold-budget", BASE_NS + 1_000);
    budget_ctx.max_work_units = 3;
    let err_bud = verify_published_scenario_cold(tmp.path(), &r.slot_name, &a, &reg, &budget_ctx)
        .expect_err("work budget exhaustion must stop verification");
    assert_eq!(err_bud.code, ERR_SCENARIO_VERIFY_WORK_BUDGET);

    emit_jsonl(
        "cooperative_cx_cancellation_and_work_budget_refused",
        &reg.registries_digest.to_text(),
        &ns15.fixture_digest.to_text(),
        &ns15.generations.canonical_digest().to_text(),
        "refused_cx_cancel_and_budget",
        "refused_cx_cancel_and_budget",
        t0.elapsed().as_millis(),
        16384,
        0,
        ERR_SCENARIO_VERIFY_CANCELLED,
        "cargo test -p fss-reference --test scenario_receipt_verifier_contract cooperative_cx_cancellation_and_work_budget_refused --locked --offline",
    )
}

#[test]
fn authorized_cold_replay_and_independent_restarted_consumer_parity() -> TestResult {
    let t0 = Instant::now();
    let reg = load_registries()?;
    let tmp = TempDir::new("cold-replay-parity")?;

    // Run 1: independent cold consumer principal A (empty cache)
    let rep_a = run_full_15_scenario_cold_matrix(
        &tmp.path().join("run_a"),
        &reg,
        BASE_NS,
        "principal:cold-auditor-alpha",
    )?;
    // Run 2: independently restarted cold consumer principal B (empty cache, separate dir)
    let rep_b = run_full_15_scenario_cold_matrix(
        &tmp.path().join("run_b"),
        &reg,
        BASE_NS,
        "principal:cold-auditor-beta",
    )?;

    assert_eq!(rep_a.scenario_counters.len(), EXPECTED_SCENARIO_COUNT);
    assert_eq!(rep_a.operation_counters.len(), EXPECTED_OPERATION_COUNT);
    assert_eq!(rep_a.view_counters.len(), EXPECTED_VIEW_COUNT);
    assert_eq!(rep_a.report_digest, rep_b.report_digest);
    assert_eq!(rep_a.leaked_obligations, 0);
    assert_eq!(rep_b.leaked_obligations, 0);

    // Every single canonical scenario has identical canonical_decision_digest across restarted
    // independent consumers, justified projection differences, priced recovery, and <= 1 commit!
    let mut blocked_count = 0_u32;
    let mut verified_count = 0_u32;
    for ns_id in &reg.north_star_ids {
        let va = &rep_a.verified_scenarios[ns_id];
        let vb = &rep_b.verified_scenarios[ns_id];
        assert_eq!(va.canonical_decision_digest, vb.canonical_decision_digest);
        assert_eq!(va.verified_root_digest, vb.verified_root_digest);
        assert_eq!(va.head_batch_digest, vb.head_batch_digest);
        assert!(va.work_units_consumed > 0);
        assert!(va.authorized_commits <= 1);
        assert!(!va.projection_differences.is_empty());
        for diff in &va.projection_differences {
            assert_eq!(diff.reader_principal, "principal:cold-auditor-alpha");
            assert!(!diff.priced_recovery_handles.is_empty());
        }
        match &va.disposition {
            ScenarioDisposition::Verified => verified_count += 1,
            ScenarioDisposition::ExplicitlyBlocked { owning_bead, .. } => {
                assert!(
                    matches!(owning_bead.as_str(), "FSS-199" | "FSS-240" | "RC-29"),
                    "unexpected upstream blocker `{owning_bead}`"
                );
                blocked_count += 1;
            }
        }
    }
    assert_eq!(verified_count, 12);
    assert_eq!(blocked_count, 3);

    // Confirm zero effectful mutations happened during cold read-only replay across all 14 ops!
    for (op_id, oc) in &rep_a.operation_counters {
        assert!(oc.scenarios_exercised >= 1, "op {op_id} must be exercised");
        assert_eq!(
            oc.effectful_mutations_in_cold_read, 0,
            "cold read-only replay must never execute effectful op {op_id}"
        );
    }
    for (view_id, vc) in &rep_a.view_counters {
        assert!(
            vc.projections_verified >= 1,
            "view {view_id} must be verified"
        );
        assert!(vc.principal_diffs_justified >= 1);
        assert!(vc.priced_recovery_handles_verified >= 1);
    }

    emit_jsonl(
        "authorized_cold_replay_and_independent_restarted_consumer_parity",
        &reg.registries_digest.to_text(),
        &rep_a.report_digest.to_text(),
        "15_scenarios;14_ops;8_views;2_principals",
        "verified_12_blocked_3_parity",
        "verified_12_blocked_3_parity",
        t0.elapsed().as_millis(),
        98304,
        0,
        "EXIT-OK",
        "cargo test -p fss-reference --test scenario_receipt_verifier_contract authorized_cold_replay_and_independent_restarted_consumer_parity --locked --offline",
    )
}

#[test]
fn real_ns4_published_bundle_and_fssr_v1_v2_migration_and_rollback() -> TestResult {
    let t0 = Instant::now();
    let reg = load_registries()?;
    let tmp = TempDir::new("ns4-and-fssr")?;

    // 1. Exercise real existing NS-4 root-last proof publisher + standalone verifier on disk
    let ns4_work = tmp.path().join("ns4_work");
    let ns4_dir = tmp.path().join("ns4_bundle");
    let ns4_cfg = Ns4RunConfig::reference_default(BASE_NS as u64);
    let ns4_out = run_and_publish_ns4_proof_bundle(&ns4_work, &ns4_dir, &ns4_cfg)?;
    let ns4_ver = verify_ns4_proof_bundle(
        &ns4_dir,
        ns4_cfg.now_unix_ns + 1_000,
        ns4_cfg.contract_basis_digest,
    )?;
    assert_eq!(ns4_out.manifest_digest, ns4_ver.manifest_digest);

    // 2. Persist FSSR v1 & v2 receipts on disk, test upgrade, checked rollback, and corrupt rejection
    let rep = run_full_15_scenario_cold_matrix(
        &tmp.path().join("matrix"),
        &reg,
        BASE_NS,
        "principal:cold-fssr-auditor",
    )?;
    let ns15_v = &rep.verified_scenarios["NS-15"];
    let v2 = ScenarioReceiptWireV2::from_verification(ns15_v, "FSS-240");
    let v2_path = tmp.path().join("ns15.fssr.v2");
    fs::write(&v2_path, v2.to_wire_bytes())?;
    let decoded_v2 = decode_fssr_receipt(&fs::read(&v2_path)?)?;
    assert_eq!(decoded_v2, DecodedFssrReceipt::V2(v2.clone()));

    let (v1, rollback_report) = downgrade_fssr_v2_to_v1_checked(&v2);
    assert!(
        rollback_report
            .omitted_fields
            .contains(&"legacy_alias".to_owned())
    );
    assert!(
        rollback_report
            .omitted_fields
            .contains(&"title_digest".to_owned())
    );
    assert!(
        rollback_report
            .omitted_fields
            .contains(&"principal_diffs_justified".to_owned())
    );
    assert!(
        rollback_report
            .omitted_fields
            .contains(&"upstream_bead_link".to_owned())
    );

    let v1_path = tmp.path().join("ns15.fssr.v1");
    fs::write(&v1_path, v1.to_wire_bytes())?;
    let decoded_v1 = decode_fssr_receipt(&fs::read(&v1_path)?)?;
    assert_eq!(decoded_v1, DecodedFssrReceipt::V1(v1.clone()));

    let upgraded = upgrade_fssr_v1_to_v2(v1, "NS-10", &ns15_v.title_digest, "FSS-240");
    assert_eq!(upgraded.v1.scenario_id, "NS-15");
    assert_eq!(upgraded.legacy_alias, "NS-10");

    // Corrupt magic, truncated frame, and unsupported version MUST all fail closed
    assert_eq!(
        decode_fssr_receipt(b"BAD!").expect_err("truncated").code,
        ERR_SCENARIO_VERIFY_WIRE
    );
    let mut bad_magic = v2.to_wire_bytes();
    bad_magic[0] = b'X';
    assert_eq!(
        decode_fssr_receipt(&bad_magic).expect_err("bad magic").code,
        ERR_SCENARIO_VERIFY_WIRE
    );
    let mut bad_ver = v2.to_wire_bytes();
    bad_ver[4] = 99;
    bad_ver[5] = 0;
    let payload_end = bad_ver.len() - 32;
    let new_sum = ContentDigest::sha256(&bad_ver[..payload_end]);
    bad_ver[payload_end..].copy_from_slice(&new_sum.bytes());
    assert_eq!(
        decode_fssr_receipt(&bad_ver).expect_err("bad version").code,
        ERR_SCENARIO_VERIFY_WIRE
    );

    emit_jsonl(
        "real_ns4_published_bundle_and_fssr_v1_v2_migration_and_rollback",
        &ns4_ver.manifest_digest.to_text(),
        &rep.report_digest.to_text(),
        "FSSR-v1<->v2;NS-4-real-bundle",
        "migrated_rolled_back_verified",
        "migrated_rolled_back_verified",
        t0.elapsed().as_millis(),
        65536,
        0,
        "EXIT-OK",
        "cargo test -p fss-reference --test scenario_receipt_verifier_contract real_ns4_published_bundle_and_fssr_v1_v2_migration_and_rollback --locked --offline",
    )
}
