#![forbid(unsafe_code)]
//! Registered proof family suite `TEST-MODEL-HOST-001` (`fss-x4a.28.10`, mandatory before
//! `GATE-050`): **OOM, hang, crash, malformed output, cleanup, privacy**.
//!
//! Emits secret-free `CAPLOG` JSONL lines matching `scripts/e2e/test_model_host_001.sh` and
//! verifies both the complete 8-case proof manifest and `GATE-050`'s fail-closed rejection of
//! missing, expired, partial, silently skipped, degraded, tampered, laboratory-digested,
//! tuple-mismatched, non-reproducible, and secret-leaking proofs.

use std::error::Error;
use std::fs;
use std::path::PathBuf;

use fss_core::{ContentDigest, DigestAlgorithm, Generation};
use fss_tensor::model_host_proof::{
    GATE_050_ID, Gate050ProofVerifier, Gate050Rejection, ModelHostProofConfig, ProofCaseOutcome,
    REQUIRED_MODEL_HOST_CASE_IDS, TEST_MODEL_HOST_001_ID, run_test_model_host_001_suite,
    verify_secret_and_media_free_logs,
};

fn emit_caplog(step: &str, details_json: &str) {
    println!(
        "CAPLOG {{\"schema\":\"fss.caplog.v1\",\"bead\":\"fss-x4a.28.10\",\"req\":\"{TEST_MODEL_HOST_001_ID}\",\"gate\":\"{GATE_050_ID}\",\"step\":\"{step}\",\"details\":{details_json}}}"
    );
}

fn repo_file_digest(rel: &str) -> Result<ContentDigest, Box<dyn Error>> {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let path = manifest_dir.join("../..").join(rel);
    let bytes = fs::read(&path)?;
    Ok(ContentDigest::sha256(&bytes))
}

fn pinned_repo_config(seed: u64) -> Result<ModelHostProofConfig, Box<dyn Error>> {
    Ok(ModelHostProofConfig {
        seed,
        toolchain: "nightly-2026-08-31".to_owned(),
        platform: format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH),
        source_revision: "local-clean-snapshot".to_owned(),
        cargo_lock_digest: repo_file_digest("Cargo.lock")?,
        tests_registry_digest: repo_file_digest("registries/TESTS.md")?,
        contract_basis_digest: ContentDigest::sha256(b"contract-basis:test-model-host-001:v1"),
        evidence_root: ContentDigest::sha256(b"evidence-root:test-model-host-001:v1"),
        coverage_root: ContentDigest::sha256(b"coverage-root:test-model-host-001:v1"),
        capability_digest: ContentDigest::sha256(b"capability:model-host-proof:v1"),
        privacy_policy_digest: ContentDigest::sha256(b"privacy-policy:priv003-sec004:v1"),
        source_generation: Generation::from_u64(10),
        model_generation: Generation::from_u64(20),
        device_generation: Generation::from_u64(30),
        config_generation: Generation::from_u64(40),
        created_epoch_ms: 1_760_000_000_000,
        expires_epoch_ms: 1_760_086_400_000,
        repro_command: "bash scripts/e2e/test_model_host_001.sh".to_owned(),
    })
}

#[test]
fn test_model_host_001_full_family_and_deterministic_rerun() -> Result<(), Box<dyn Error>> {
    let cfg = pinned_repo_config(0x5EED_0501)?;
    let run_1 = run_test_model_host_001_suite(cfg.clone())?;
    let run_2 = run_test_model_host_001_suite(cfg.clone())?;

    // Exact deterministic reproducibility across independent runs!
    Gate050ProofVerifier::verify_deterministic_reproducibility(&run_1, &run_2)?;
    assert_eq!(run_1.manifest_digest, run_2.manifest_digest);
    assert_eq!(run_1.cases.len(), REQUIRED_MODEL_HOST_CASE_IDS.len());

    // Verify GATE-050 accepts the complete, fresh, secret-free manifest!
    let verdict = Gate050ProofVerifier::verify(
        &run_1,
        cfg.created_epoch_ms + 5_000,
        &cfg.toolchain,
        cfg.tests_registry_digest,
    )?;
    assert_eq!(verdict.verified_cases, REQUIRED_MODEL_HOST_CASE_IDS.len());
    assert_eq!(verdict.manifest_digest, run_1.manifest_digest);

    // Emit every individual proof case as a secret-free CAPLOG line for E2E roster verification!
    let logs = run_1.to_jsonl();
    verify_secret_and_media_free_logs(&logs)?;
    for case in &run_1.cases {
        emit_caplog(
            &case.case_id,
            &format!(
                "{{\"phase\":\"{}\",\"scheduleFaultId\":\"{}\",\"outcome\":\"{}\",\"zeroOrphanWork\":{},\"artifactHash\":\"{}\",\"caseDigest\":\"{}\"}}",
                case.phase.as_str(),
                case.schedule_fault_id,
                case.actual_outcome.as_str(),
                case.zero_orphan_work,
                case.semantic_artifact_hash,
                case.deterministic_case_digest
            ),
        );
    }

    emit_caplog(
        "gate050_manifest_verified_and_reproducible",
        &format!(
            "{{\"manifestDigest\":\"{}\",\"verdictDigest\":\"{}\",\"verifiedCases\":{},\"auditedLogLines\":{},\"cargoLockDigest\":\"{}\",\"testsRegistryDigest\":\"{}\"}}",
            verdict.manifest_digest,
            verdict.verdict_digest,
            verdict.verified_cases,
            verdict.audited_log_lines,
            cfg.cargo_lock_digest,
            cfg.tests_registry_digest
        ),
    );
    Ok(())
}

#[test]
fn gate050_rejects_missing_expired_skipped_tampered_lab_nonrepro_and_leaky_proofs()
-> Result<(), Box<dyn Error>> {
    let cfg = pinned_repo_config(0x5EED_0502)?;
    let valid = run_test_model_host_001_suite(cfg.clone())?;
    let now = cfg.created_epoch_ms + 1_000;

    // 1. Expired manifest rejected!
    assert!(matches!(
        Gate050ProofVerifier::verify(
            &valid,
            cfg.expires_epoch_ms + 1,
            &cfg.toolchain,
            cfg.tests_registry_digest
        ),
        Err(Gate050Rejection::Expired { .. })
    ));

    // 2. Partial / missing required case rejected!
    let mut partial = valid.clone();
    partial.cases.pop();
    partial.manifest_digest = partial.compute_digest();
    assert!(matches!(
        Gate050ProofVerifier::verify(&partial, now, &cfg.toolchain, cfg.tests_registry_digest),
        Err(Gate050Rejection::MissingRequiredCase { .. })
    ));

    // 3. Silently skipped, degraded, unknown, not_observable, or indeterminate case rejected!
    for bad_outcome in [
        ProofCaseOutcome::Skipped,
        ProofCaseOutcome::Degraded,
        ProofCaseOutcome::Unknown,
        ProofCaseOutcome::NotObservable,
        ProofCaseOutcome::Indeterminate,
        ProofCaseOutcome::Fail,
    ] {
        let mut skipped = valid.clone();
        skipped.cases[0].actual_outcome = bad_outcome;
        skipped.cases[0].failure_id = Some("ERR-INJECTED-NONPASS".to_owned());
        skipped.cases[0].remediation_guidance = Some("repair_host".to_owned());
        skipped.cases[0].deterministic_case_digest =
            skipped.cases[0].compute_deterministic_digest();
        skipped.overall_outcome = bad_outcome;
        skipped.manifest_digest = skipped.compute_digest();
        assert!(matches!(
            Gate050ProofVerifier::verify(&skipped, now, &cfg.toolchain, cfg.tests_registry_digest),
            Err(Gate050Rejection::NonPassCase { outcome, .. }) if outcome == bad_outcome
        ));
    }

    // 4. Tampered manifest digest rejected!
    let mut tampered = valid.clone();
    tampered.cases[2].bytes_processed = tampered.cases[2].bytes_processed.saturating_add(1);
    assert!(matches!(
        Gate050ProofVerifier::verify(&tampered, now, &cfg.toolchain, cfg.tests_registry_digest),
        Err(Gate050Rejection::DigestTampered)
    ));

    // 5. Orphan work detected rejected!
    let mut orphan = valid.clone();
    orphan.cases[5].zero_orphan_work = false;
    orphan.cases[5].deterministic_case_digest = orphan.cases[5].compute_deterministic_digest();
    orphan.manifest_digest = orphan.compute_digest();
    assert!(matches!(
        Gate050ProofVerifier::verify(&orphan, now, &cfg.toolchain, cfg.tests_registry_digest),
        Err(Gate050Rejection::OrphanWorkDetected { .. })
    ));

    // 6. Laboratory digest rejected!
    let mut lab = valid.clone();
    lab.cases[0].semantic_artifact_hash =
        ContentDigest::new_laboratory(DigestAlgorithm::Sha256, [0xCD; 32]);
    lab.cases[0].deterministic_case_digest = lab.cases[0].compute_deterministic_digest();
    lab.manifest_digest = lab.compute_digest();
    assert!(matches!(
        Gate050ProofVerifier::verify(&lab, now, &cfg.toolchain, cfg.tests_registry_digest),
        Err(Gate050Rejection::LaboratoryDigestPresent)
    ));

    // 7. Toolchain / registry tuple mismatch rejected!
    assert!(matches!(
        Gate050ProofVerifier::verify(&valid, now, "nightly-1999-01-01", cfg.tests_registry_digest),
        Err(Gate050Rejection::ToolchainOrRegistryMismatch)
    ));

    // 8. Non-reproducible semantic divergence rejected!
    let mut diverged = valid.clone();
    diverged.cases[1].semantic_artifact_hash = ContentDigest::sha256(b"diverged-rerun");
    diverged.cases[1].deterministic_case_digest = diverged.cases[1].compute_deterministic_digest();
    diverged.manifest_digest = diverged.compute_digest();
    assert!(matches!(
        Gate050ProofVerifier::verify_deterministic_reproducibility(&valid, &diverged),
        Err(Gate050Rejection::NonReproducible { ref case_id })
            if case_id == REQUIRED_MODEL_HOST_CASE_IDS[1]
    ));

    // 9. Secret or raw-private-media leak in manifest logs rejected!
    let mut leaky = valid;
    leaky.claim_boundary = "leaked RAW_PRIVATE_MEDIA_BYTES:deadbeef".to_owned();
    leaky.manifest_digest = leaky.compute_digest();
    assert!(matches!(
        Gate050ProofVerifier::verify(&leaky, now, &cfg.toolchain, cfg.tests_registry_digest),
        Err(Gate050Rejection::SecretOrMediaLeakDetected { .. })
    ));

    emit_caplog(
        "gate050_rejects_invalid_proofs",
        "{\"rejectedClasses\":[\"expired\",\"partial\",\"skipped\",\"degraded\",\"unknown\",\"not_observable\",\"indeterminate\",\"fail\",\"tampered\",\"orphan_work\",\"lab_digest\",\"tuple_mismatch\",\"non_reproducible\",\"secret_or_media_leak\"]}",
    );
    Ok(())
}
