#![forbid(unsafe_code)]
//! Contract, determinism, differential-parity, and standalone proof-verification suite
//! for `FSS-069` (`fss-x4a.13.9`): remote archive restore & fault matrix.

use fss_core::ContentDigest;
use fss_object::incident_retrieval::ERR_TAMPER;
use fss_object::restore_fault_matrix::proof_suite::{
    EXCLUDED_DIMENSIONS, RestoreMatrixScenario, run_restore_fault_matrix,
    verify_restore_matrix_proof,
};

type Test = Result<(), Box<dyn std::error::Error>>;

fn emit_caplog(step: &str, seed: u64, proof_digest: ContentDigest, passed_cases: usize) {
    let summary = format!(
        "{{\"seed\":{seed},\"passed_cases\":{passed_cases},\"proof_digest\":\"{proof_digest}\"}}"
    );
    println!(
        "CAPLOG {{\"step\":\"{step}\",\"verdict\":\"pass\",\"exit\":0,\"duration_ms\":0,\"expected\":{summary},\"observed\":{summary}}}"
    );
}

#[test]
fn fss069_full_14_scenario_matrix_passes_and_verifies_standalone() -> Test {
    let seed = 2026112201u64;
    let basis = ContentDigest::sha256(b"contract-basis:fss-069-v1");
    let proof = run_restore_fault_matrix(seed, basis)?;
    assert_eq!(proof.total_cases, 14);
    assert_eq!(proof.passed_cases, 14, "failing cases: {:#?}", proof.cases);
    assert_eq!(proof.failed_cases, 0);
    assert!(!proof.grants_effect_authority);
    assert!(!proof.certifies_live_network_durability);
    for excl in EXCLUDED_DIMENSIONS {
        assert!(proof.excluded_dimensions.iter().any(|d| d == excl));
    }
    verify_restore_matrix_proof(&proof)?;

    let repro = "cargo test --locked --offline -p fss-object --test restore_fault_matrix_contract fss069_full_14_scenario_matrix_passes_and_verifies_standalone";
    let line = proof.to_jsonl_line(repro);
    assert!(line.contains("\"schema\":\"fss.restore_fault_matrix_proof.v1\""));
    assert!(line.contains("\"passed_cases\":14"));
    assert!(line.contains("\"grants_effect_authority\":false"));
    println!("{line}");

    emit_caplog(
        "fss069_full_14_scenario_matrix_passes_and_verifies_standalone",
        seed,
        proof.proof_digest,
        proof.passed_cases,
    );
    Ok(())
}

#[test]
fn fss069_cross_run_bit_identical_replay_and_multi_seed_stability() -> Test {
    let basis = ContentDigest::sha256(b"contract-basis:fss-069-replay");
    let seed_a = 2026112202u64;
    let p1 = run_restore_fault_matrix(seed_a, basis)?;
    let p2 = run_restore_fault_matrix(seed_a, basis)?;
    assert_eq!(p1.proof_digest, p2.proof_digest);
    assert_eq!(p1.oracle_closure_digest, p2.oracle_closure_digest);
    assert_eq!(p1.cases.len(), RestoreMatrixScenario::ALL.len());
    for (c1, c2) in p1.cases.iter().zip(p2.cases.iter()) {
        assert_eq!(c1.case_digest, c2.case_digest);
    }

    // Distinct seed produces distinct oracle closure & proof digests while still passing 14/14.
    let seed_b = 9988776655u64;
    let pb = run_restore_fault_matrix(seed_b, basis)?;
    assert_eq!(pb.passed_cases, 14);
    assert_ne!(p1.proof_digest, pb.proof_digest);
    assert_ne!(p1.oracle_closure_digest, pb.oracle_closure_digest);
    verify_restore_matrix_proof(&pb)?;

    emit_caplog(
        "fss069_cross_run_bit_identical_replay_and_multi_seed_stability",
        seed_a,
        p1.proof_digest,
        p1.passed_cases,
    );
    Ok(())
}

#[test]
fn fss069_standalone_verifier_rejects_tampered_proof_hidden_exclusions_and_elevated_claims() -> Test
{
    let seed = 2026112203u64;
    let basis = ContentDigest::sha256(b"contract-basis:fss-069-tamper");
    let proof = run_restore_fault_matrix(seed, basis)?;
    verify_restore_matrix_proof(&proof)?;

    // 1. Mutating a case detail without resealing fails digest check.
    let mut bad_case = proof.clone();
    bad_case.cases[0].detail.push_str(" edited");
    assert_eq!(
        verify_restore_matrix_proof(&bad_case)
            .expect_err("tampered case must fail")
            .code,
        ERR_TAMPER
    );

    // 2. Omitting an excluded dimension fails even if proof_digest is recomputed!
    let mut hidden_excl = proof.clone();
    hidden_excl.excluded_dimensions.pop();
    hidden_excl.proof_digest = hidden_excl.compute_digest();
    assert_eq!(
        verify_restore_matrix_proof(&hidden_excl)
            .expect_err("hidden exclusion must fail")
            .code,
        ERR_TAMPER
    );

    // 3. Elevating certifies_live_network_durability fails even if resealed!
    let mut overclaim = proof.clone();
    overclaim.certifies_live_network_durability = true;
    overclaim.proof_digest = overclaim.compute_digest();
    assert_eq!(
        verify_restore_matrix_proof(&overclaim)
            .expect_err("live durability overclaim must fail")
            .code,
        ERR_TAMPER
    );

    // 4. Marking a case failed causes verifier rejection even if resealed.
    let mut partial_fail = proof.clone();
    partial_fail.cases[3].passed = false;
    partial_fail.cases[3].case_digest = partial_fail.cases[3].compute_digest();
    partial_fail.passed_cases = 13;
    partial_fail.failed_cases = 1;
    partial_fail.proof_digest = partial_fail.compute_digest();
    assert_eq!(
        verify_restore_matrix_proof(&partial_fail)
            .expect_err("failing case must fail proof verification")
            .code,
        ERR_TAMPER
    );

    // 5. Duplicating one passing scenario 14 times to omit fault scenarios fails closed even if resealed.
    let mut dup_scenarios = proof.clone();
    let nominal = dup_scenarios.cases[0].clone();
    dup_scenarios.cases = vec![nominal; RestoreMatrixScenario::ALL.len()];
    dup_scenarios.proof_digest = dup_scenarios.compute_digest();
    assert_eq!(
        verify_restore_matrix_proof(&dup_scenarios)
            .expect_err("duplicate scenarios omitting fault coverage must fail verification")
            .code,
        ERR_TAMPER
    );

    // 6. Empty claim_limits fails closed even if resealed.
    let mut empty_limits = proof.clone();
    empty_limits.claim_limits = "   ".to_owned();
    empty_limits.proof_digest = empty_limits.compute_digest();
    assert_eq!(
        verify_restore_matrix_proof(&empty_limits)
            .expect_err("blank claim_limits must fail verification")
            .code,
        ERR_TAMPER
    );

    emit_caplog(
        "fss069_standalone_verifier_rejects_tampered_proof_hidden_exclusions_and_elevated_claims",
        seed,
        proof.proof_digest,
        proof.passed_cases,
    );
    Ok(())
}
