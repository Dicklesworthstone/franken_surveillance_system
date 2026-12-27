#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unreachable))]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]
//! `FSS-199` (`fss-x4a.26.19`) Contract, Deterministic Replay, Fault, Cancellation,
//! Swapped-Root (`RC-T41`), Privacy-Mask, Durable Codec & Cold-Host Verification Test Suite
//! for the Integrated One-Version `media -> model -> graph -> event -> ATP` Replay Scenario.

use std::error::Error;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use fss_core::durable::DurableError;
use fss_core::{ContentDigest, Generation, ModelGeneration, TimestampNs};
use fss_reference::one_version_replay::{
    ExpectedOneVersionAnchor, ONE_VERSION_REPLAY_MAGIC, OneVersionReplayBundle,
    OneVersionReplayError, OneVersionReplayScenario, PrivacyMaskRect, ReplayRecoveryGuidance,
    ReplayStageBoundary, build_deterministic_rgb_fixture, execute_and_publish_one_version_replay,
    verify_published_one_version_replay,
};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;
const BEAD_ID: &str = "FSS-199";

struct JsonlRecord<'a> {
    test_name: &'a str,
    step_id: &'a str,
    plane: &'a str,
    latency_ms: u64,
    input_digest: &'a str,
    output_digest: &'a str,
    outcome: &'a str,
    error_code: &'a str,
    detail: &'a str,
}

fn emit_jsonl(rec: &JsonlRecord<'_>) -> TestResult {
    let Ok(dir) = std::env::var("FSS_TEST_LOG_DIR") else {
        return Ok(());
    };
    if dir.trim().is_empty() {
        return Ok(());
    }
    let run_id = std::env::var("FSS_TEST_RUN_ID").unwrap_or_else(|_| "local".to_owned());
    fs::create_dir_all(&dir)?;
    let path = Path::new(&dir).join(format!("fss_199_{run_id}.jsonl"));
    let ts_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0);
    let line = format!(
        "{{\"ts_ms\":{ts_ms},\"bead_id\":\"{}\",\"test_name\":\"{}\",\"step_id\":\"{}\",\
         \"correlation_id\":\"corr-{}-{}\",\"plane\":\"{}\",\"seed\":199,\
         \"latency_ms\":{},\"obligations_open\":0,\"input_digest\":\"{}\",\
         \"output_digest\":\"{}\",\"outcome\":\"{}\",\"error_code\":\"{}\",\"detail\":\"{}\"}}\n",
        BEAD_ID,
        rec.test_name,
        rec.step_id,
        rec.test_name,
        rec.step_id,
        rec.plane,
        rec.latency_ms,
        rec.input_digest,
        rec.output_digest,
        rec.outcome,
        rec.error_code,
        rec.detail,
    );
    let mut f = OpenOptions::new().create(true).append(true).open(path)?;
    f.write_all(line.as_bytes())?;
    Ok(())
}

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(tag: &str) -> TestResult<Self> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let path =
            std::env::temp_dir().join(format!("fss_199_{tag}_{}_{}", std::process::id(), nanos));
        fs::create_dir_all(&path)?;
        Ok(Self { path })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn base_scenario(
    id: &str,
    seed: u8,
    include_contradiction: bool,
) -> TestResult<OneVersionReplayScenario> {
    let mask = PrivacyMaskRect {
        x: 8,
        y: 8,
        width: 16,
        height: 16,
    };
    let raw_rgb = build_deterministic_rgb_fixture(32, 32, mask, seed);
    Ok(OneVersionReplayScenario {
        scenario_id: id.to_owned(),
        site_lineage: "site:home-north".to_owned(),
        camera_id: "cam:west-gate".to_owned(),
        batch_id: format!("batch-{id}"),
        width: 32,
        height: 32,
        raw_rgb_pixels: raw_rgb,
        privacy_mask: mask,
        apply_privacy_mask: true,
        jpeg_quality: 85,
        model_generation: ModelGeneration::parse("model:fss199-det-v1")?,
        ir_generation: Generation::from_u64(1),
        include_contradicting_observation: include_contradiction,
        authority_active: true,
        privacy_active: true,
        cancel_at: None,
        simulate_indeterminate_publish: false,
        capture_start_ns: TimestampNs(1_765_600_000_000_000_000),
        capture_end_ns: TimestampNs(1_765_600_000_033_333_333),
        max_graph_ops: 256,
        atp_source_node: "node:edge-west-gate".to_owned(),
        atp_destination_node: "node:local-vault".to_owned(),
    })
}

#[test]
fn fss_199_end_to_end_deterministic_replay_cold_verification_and_contradiction_preservation()
-> TestResult {
    let t0 = Instant::now();
    let dir_a = TempDirGuard::new("replay_a")?;
    let dir_b = TempDirGuard::new("replay_b")?;

    // 1. Run the exact same one-version scenario twice into two isolated publication roots and
    //    prove BIT-IDENTICAL digests across ALL 5 stages (Media, Model, Graph, Ledger, ATP)!
    let scen = base_scenario("west-gate-v1", 42, true)?;
    let pub_a = execute_and_publish_one_version_replay(dir_a.path(), &scen)?;
    let pub_b = execute_and_publish_one_version_replay(dir_b.path(), &scen)?;

    assert_eq!(pub_a.bundle, pub_b.bundle);
    assert_eq!(
        pub_a.atp.published_root_digest,
        pub_b.atp.published_root_digest
    );
    assert_eq!(
        pub_a.atp.transfer_receipt_digest,
        pub_b.atp.transfer_receipt_digest
    );
    assert_eq!(
        pub_a.committed_batch.batch_digest,
        pub_b.committed_batch.batch_digest
    );

    // 2. Verify constitutional invariants across every single stage!
    assert!(pub_a.bundle.media.max_masked_decoded_luma <= 16);
    assert!(!pub_a.bundle.model.grants_effect_authority);
    assert!(!pub_a.bundle.graph.grants_effect_authority);
    assert!(!pub_a.atp.grants_effect_authority);
    assert!(!pub_a.transfer_receipt.grants_effect_authority());
    assert!(!pub_a.bundle.ledger.certifies_physical_absence);
    assert_eq!(pub_a.bundle.ledger.delta_count, 3);
    assert!(pub_a.committed_batch.is_canonically_ordered());
    assert_eq!(pub_a.bundle.ledger.new_anchor.commit_sequence, 1);
    // Contradicting geometry observation MUST be preserved and prevent silent supported status!
    assert!(!pub_a.bundle.graph.decision_currently_supported);
    assert_eq!(
        pub_a.bundle.graph.active_contradictions,
        vec!["contra:west-gate-v1"]
    );
    assert_eq!(
        pub_a.bundle.graph.minimal_source_roots,
        vec!["src:west-gate-v1:cam:west-gate"]
    );

    // 3. Independent cold-host verification from ONLY `dir_a` + `ExpectedOneVersionAnchor`!
    let expected = ExpectedOneVersionAnchor {
        scenario_id: scen.scenario_id.clone(),
        site_lineage: scen.site_lineage.clone(),
        expected_media_digest: pub_a.bundle.media.encoded_jpeg_digest,
        expected_model_generation: scen.model_generation.clone(),
        expected_ir_digest: pub_a.bundle.model.ir_digest,
        expected_policy_epoch: pub_a.bundle.ledger.new_anchor.policy_epoch,
        expected_privacy_epoch: pub_a.bundle.ledger.new_anchor.privacy_epoch,
        expected_published_root: pub_a.atp.published_root_digest,
        authority_active: true,
        cancelled: false,
    };
    let verified = verify_published_one_version_replay(
        dir_a.path(),
        &pub_a.atp.slot_name,
        &pub_a.transfer_receipt,
        &expected,
    )?;
    assert!(verified.media_bytes_reverified);
    assert!(!verified.grants_effect_authority);
    assert_eq!(
        verified.published_root_digest,
        pub_a.atp.published_root_digest
    );
    assert_eq!(verified.bundle_digest, pub_a.bundle.bundle_digest);
    assert_eq!(verified.batch_digest, pub_a.committed_batch.batch_digest);
    assert_eq!(
        verified.preserved_contradictions,
        vec!["contra:west-gate-v1"]
    );

    emit_jsonl(&JsonlRecord {
        test_name: "fss_199_end_to_end_deterministic_replay_cold_verification_and_contradiction_preservation",
        step_id: "five_stage_replay_and_cold_verify",
        plane: "support",
        latency_ms: u64::try_from(t0.elapsed().as_millis()).unwrap_or(0),
        input_digest: &pub_a.bundle.media.encoded_jpeg_digest.to_text(),
        output_digest: &verified.published_root_digest.to_text(),
        outcome: "pass",
        error_code: "",
        detail: "verified bit-identical 5-stage Media->Model->Graph->Ledger->ATP replay, privacy-mask zeroing, contradiction preservation, TransferReceiptV1 non-authority, and independent cold verification",
    })?;
    Ok(())
}

#[test]
fn fss_199_swapped_root_generation_drift_and_durable_codec_tamper_refusals() -> TestResult {
    let t0 = Instant::now();
    let dir = TempDirGuard::new("swap_test")?;

    // Publish TWO distinct valid scenarios into the SAME root-last store!
    let scen_1 = base_scenario("west-gate-a", 11, false)?;
    let scen_2 = base_scenario("east-gate-b", 99, false)?;
    let pub_1 = execute_and_publish_one_version_replay(dir.path(), &scen_1)?;
    let pub_2 = execute_and_publish_one_version_replay(dir.path(), &scen_2)?;
    assert_ne!(
        pub_1.atp.published_root_digest,
        pub_2.atp.published_root_digest
    );
    assert!(pub_1.bundle.graph.decision_currently_supported);

    let expected_1 = ExpectedOneVersionAnchor {
        scenario_id: scen_1.scenario_id.clone(),
        site_lineage: scen_1.site_lineage.clone(),
        expected_media_digest: pub_1.bundle.media.encoded_jpeg_digest,
        expected_model_generation: scen_1.model_generation.clone(),
        expected_ir_digest: pub_1.bundle.model.ir_digest,
        expected_policy_epoch: pub_1.bundle.ledger.new_anchor.policy_epoch,
        expected_privacy_epoch: pub_1.bundle.ledger.new_anchor.privacy_epoch,
        expected_published_root: pub_1.atp.published_root_digest,
        authority_active: true,
        cancelled: false,
    };

    // 1. Swapping valid scenario 2's slot/receipt into scenario 1's anchor MUST fail closed (`RC-T41`)!
    let swap_err = verify_published_one_version_replay(
        dir.path(),
        &pub_2.atp.slot_name,
        &pub_2.transfer_receipt,
        &expected_1,
    )
    .err()
    .ok_or("expected swapped root refusal")?;
    assert!(matches!(
        swap_err,
        OneVersionReplayError::SwappedOrBrokenAncestry(_)
    ));
    assert_eq!(
        swap_err.guidance(),
        ReplayRecoveryGuidance::RejectSwappedOrTamperedRoot
    );

    // 2. Stale / drifted IR digest or policy epoch MUST fail closed with GenerationMismatch!
    let mut drifted_ir = expected_1.clone();
    drifted_ir.expected_ir_digest = ContentDigest::sha256(b"other-ir-gen-2");
    let drift_err = verify_published_one_version_replay(
        dir.path(),
        &pub_1.atp.slot_name,
        &pub_1.transfer_receipt,
        &drifted_ir,
    )
    .err()
    .ok_or("expected IR generation drift refusal")?;
    assert!(matches!(
        drift_err,
        OneVersionReplayError::GenerationMismatch(_)
    ));
    assert_eq!(
        drift_err.guidance(),
        ReplayRecoveryGuidance::RebaseGenerationMismatch
    );

    let mut drifted_epoch = expected_1.clone();
    drifted_epoch.expected_policy_epoch = 99;
    assert!(matches!(
        verify_published_one_version_replay(
            dir.path(),
            &pub_1.atp.slot_name,
            &pub_1.transfer_receipt,
            &drifted_epoch,
        ),
        Err(OneVersionReplayError::GenerationMismatch(_))
    ));

    // 3. Revoked cold verifier authority & cancellation fail closed!
    let mut rev_exp = expected_1.clone();
    rev_exp.authority_active = false;
    assert!(matches!(
        verify_published_one_version_replay(
            dir.path(),
            &pub_1.atp.slot_name,
            &pub_1.transfer_receipt,
            &rev_exp,
        ),
        Err(OneVersionReplayError::AuthorityOrPrivacyRefused(_))
    ));
    let mut cancel_exp = expected_1;
    cancel_exp.cancelled = true;
    assert!(matches!(
        verify_published_one_version_replay(
            dir.path(),
            &pub_1.atp.slot_name,
            &pub_1.transfer_receipt,
            &cancel_exp,
        ),
        Err(OneVersionReplayError::Cancelled { .. })
    ));

    // 4. Durable FSS-109 FSS199R1 v1 wire codec roundtrip + 5 fault injections!
    let wire = pub_1.bundle.to_wire_bytes()?;
    assert_eq!(&wire[..8], &ONE_VERSION_REPLAY_MAGIC);
    assert_eq!(
        OneVersionReplayBundle::from_wire_bytes(&wire)?,
        pub_1.bundle
    );

    let mut bad_magic = wire.clone();
    bad_magic[0] = b'X';
    assert!(matches!(
        OneVersionReplayBundle::from_wire_bytes(&bad_magic),
        Err(OneVersionReplayError::Durable(
            DurableError::BadMagic { .. }
        ))
    ));
    let mut bad_ver = wire.clone();
    bad_ver[11] = 42;
    assert!(matches!(
        OneVersionReplayBundle::from_wire_bytes(&bad_ver),
        Err(OneVersionReplayError::Durable(
            DurableError::UnknownVersion { actual: 42, .. }
        ))
    ));
    let mut flipped = wire.clone();
    let mid = flipped.len() / 2;
    flipped[mid] ^= 0x01;
    assert!(matches!(
        OneVersionReplayBundle::from_wire_bytes(&flipped),
        Err(OneVersionReplayError::Durable(
            DurableError::ChecksumMismatch { .. }
        ))
    ));
    assert!(matches!(
        OneVersionReplayBundle::from_wire_bytes(&wire[..20]),
        Err(OneVersionReplayError::Durable(
            DurableError::Truncated { .. }
        ))
    ));
    let mut trailing = wire;
    trailing.push(0xFF);
    assert!(matches!(
        OneVersionReplayBundle::from_wire_bytes(&trailing),
        Err(OneVersionReplayError::Durable(
            DurableError::TrailingBytes { .. }
        ))
    ));

    emit_jsonl(&JsonlRecord {
        test_name: "fss_199_swapped_root_generation_drift_and_durable_codec_tamper_refusals",
        step_id: "swapped_root_drift_and_wire_faults",
        plane: "support",
        latency_ms: u64::try_from(t0.elapsed().as_millis()).unwrap_or(0),
        input_digest: &pub_1.atp.published_root_digest.to_text(),
        output_digest: &pub_2.atp.published_root_digest.to_text(),
        outcome: "pass",
        error_code: "",
        detail: "verified valid-but-swapped root refusal, IR & epoch generation drift refusal, revoked/cancel cold checks, and FSS199R1 v1 bad-magic/version/tamper/truncation/trailing refusals",
    })?;
    Ok(())
}

#[test]
fn fss_199_cancellation_privacy_mask_authority_budget_and_indeterminate_refusals() -> TestResult {
    let t0 = Instant::now();
    let dir = TempDirGuard::new("faults")?;

    // 1. Revoked authority, revoked privacy, and unmasked raw pixels MUST fail closed before coding!
    let mut rev_auth = base_scenario("rev-auth", 1, false)?;
    rev_auth.authority_active = false;
    assert!(matches!(
        execute_and_publish_one_version_replay(dir.path(), &rev_auth),
        Err(OneVersionReplayError::AuthorityOrPrivacyRefused(_))
    ));

    let mut rev_priv = base_scenario("rev-priv", 1, false)?;
    rev_priv.privacy_active = false;
    assert!(matches!(
        execute_and_publish_one_version_replay(dir.path(), &rev_priv),
        Err(OneVersionReplayError::AuthorityOrPrivacyRefused(_))
    ));

    let mut unmasked = base_scenario("unmasked", 1, false)?;
    unmasked.apply_privacy_mask = false;
    let mask_err = execute_and_publish_one_version_replay(dir.path(), &unmasked)
        .err()
        .ok_or("expected unmasked refusal")?;
    assert!(matches!(
        mask_err,
        OneVersionReplayError::AuthorityOrPrivacyRefused(_)
    ));
    assert_eq!(
        mask_err.guidance(),
        ReplayRecoveryGuidance::ReauthorizeOrMask
    );

    // 2. Cooperative cancellation at EVERY single stage boundary leaves ZERO published root!
    for boundary in [
        ReplayStageBoundary::Media,
        ReplayStageBoundary::Model,
        ReplayStageBoundary::Graph,
        ReplayStageBoundary::Ledger,
        ReplayStageBoundary::AtpPublish,
    ] {
        let mut scen = base_scenario("cancel-boundary", 5, false)?;
        scen.cancel_at = Some(boundary);
        let err = execute_and_publish_one_version_replay(dir.path(), &scen)
            .err()
            .ok_or("expected cancellation")?;
        assert_eq!(err, OneVersionReplayError::Cancelled { boundary });
        assert_eq!(err.guidance(), ReplayRecoveryGuidance::RetryCleanly);
    }

    // 3. Simulated indeterminate publication fails closed with reconciliation guidance!
    let mut indet = base_scenario("indet-pub", 7, false)?;
    indet.simulate_indeterminate_publish = true;
    let indet_err = execute_and_publish_one_version_replay(dir.path(), &indet)
        .err()
        .ok_or("expected indeterminate refusal")?;
    assert!(matches!(
        indet_err,
        OneVersionReplayError::IndeterminatePublication(_)
    ));
    assert_eq!(
        indet_err.guidance(),
        ReplayRecoveryGuidance::ReconcileIndeterminatePublication
    );

    // 4. Exhausted graph work budget fails closed!
    let mut tiny_ops = base_scenario("tiny-budget", 9, false)?;
    tiny_ops.max_graph_ops = 1;
    let bud_err = execute_and_publish_one_version_replay(dir.path(), &tiny_ops)
        .err()
        .ok_or("expected budget refusal")?;
    assert!(matches!(bud_err, OneVersionReplayError::BudgetExceeded(_)));

    // Confirm ZERO roots were published into `dir` across all 10 refused runs!
    assert!(!dir.path().join("roots").exists());

    emit_jsonl(&JsonlRecord {
        test_name: "fss_199_cancellation_privacy_mask_authority_budget_and_indeterminate_refusals",
        step_id: "cancel_privacy_budget_indeterminate_matrix",
        plane: "support",
        latency_ms: u64::try_from(t0.elapsed().as_millis()).unwrap_or(0),
        input_digest: &ContentDigest::sha256(b"10-refusal-cases").to_text(),
        output_digest: &ContentDigest::sha256(b"zero-partial-roots").to_text(),
        outcome: "pass",
        error_code: "",
        detail: "verified revoked authority/privacy, unmasked refusal, all 5 stage-boundary cancellations, indeterminate publication refusal, graph budget refusal, and zero partial root publication",
    })?;
    Ok(())
}
