#![forbid(unsafe_code)]
//! Cold-process canonical CLI contract tests for `fss-archive restore-matrix` (`FSS-068`/`FSS-069`).

use std::error::Error;
use std::process::Command;

use fss_cli::json_input;
use fss_core::ContentDigest;

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

fn run_archive(args: &[&str]) -> TestResult<(Option<i32>, String, String)> {
    let output = Command::new(fss_cli::multicall::test_shim_path(
        env!("CARGO_BIN_EXE_fss"),
        "fss-archive",
    ))
    .args(args)
    .output()?;
    Ok((
        output.status.code(),
        String::from_utf8(output.stdout)?,
        String::from_utf8(output.stderr)?,
    ))
}

#[test]
fn fss_archive_help_documents_restore_matrix_subcommand() -> TestResult {
    let (code, stdout, stderr) = run_archive(&["help"])?;
    assert_eq!(code, Some(0), "stderr={stderr}");
    assert!(
        stdout.contains("fss-archive restore-matrix"),
        "help missing restore-matrix: {stdout}"
    );
    assert!(stdout.contains("FSS-068/FSS-069"));
    assert!(stdout.contains("Never grants effect authority"));

    for flag in ["--help", "-h", "help"] {
        let (sub_code, sub_out, sub_err) = run_archive(&["restore-matrix", flag])?;
        assert_eq!(sub_code, Some(0), "flag={flag} stderr={sub_err}");
        assert!(sub_err.is_empty(), "flag={flag} stderr={sub_err}");
        assert!(sub_out.contains("fss-archive restore-matrix"));
    }
    Ok(())
}

#[test]
fn fss_archive_restore_matrix_runs_14_scenarios_deterministically_with_honest_bounds() -> TestResult
{
    let basis = ContentDigest::sha256(b"contract-basis:cli-restore-matrix-v1").to_text();
    let args = [
        "restore-matrix",
        "--seed",
        "2026112401",
        "--contract-basis",
        &basis,
        "--json",
    ];
    let (code1, out1, err1) = run_archive(&args)?;
    let (code2, out2, err2) = run_archive(&args)?;
    assert_eq!(code1, Some(0), "stderr={err1}");
    assert_eq!(code2, Some(0), "stderr={err2}");
    assert!(err1.is_empty());
    assert_eq!(out1, out2, "cross-run output must be byte-identical");
    assert_eq!(out1.lines().count(), 1, "single JSONL proof record");

    let parsed = json_input::parse(out1.trim_end())?;
    let obj = parsed.object().ok_or("expected JSON object")?;
    assert_eq!(
        obj.get("schema").and_then(json_input::Value::text),
        Some("fss.restore_fault_matrix_proof.v1")
    );
    assert_eq!(
        obj.get("total_cases").and_then(json_input::Value::integer),
        Some(14)
    );
    assert_eq!(
        obj.get("passed_cases").and_then(json_input::Value::integer),
        Some(14)
    );
    assert_eq!(
        obj.get("failed_cases").and_then(json_input::Value::integer),
        Some(0)
    );
    assert_eq!(
        obj.get("grants_effect_authority"),
        Some(&json_input::Value::Bool(false))
    );
    assert_eq!(
        obj.get("certifies_live_network_durability"),
        Some(&json_input::Value::Bool(false))
    );
    let excluded = obj
        .get("excluded_dimensions")
        .and_then(json_input::Value::array)
        .ok_or("excluded_dimensions array")?;
    assert_eq!(excluded.len(), 3);
    assert!(out1.contains("live_network_s3_endpoint_io"));
    assert!(out1.contains("physical_raptorq_erasure_coding"));
    assert!(out1.contains("live_kms_hsm_key_unwrap"));

    // Distinct seed yields distinct proof_digest while remaining 14/14 green.
    let (code_alt, out_alt, err_alt) =
        run_archive(&["restore-matrix", "--seed=2026112402", "--json"])?;
    assert_eq!(code_alt, Some(0), "stderr={err_alt}");
    assert_ne!(out1, out_alt);
    assert!(out_alt.contains("\"passed_cases\":14"));
    Ok(())
}

#[test]
fn fss_archive_restore_matrix_refuses_bad_flags_and_secrets_without_echo() -> TestResult {
    let secret = "password=CANARY_ARCHIVE_SECRET_991";
    let (code_s, out_s, err_s) = run_archive(&["restore-matrix", "--basis-label", secret])?;
    assert_eq!(code_s, Some(2));
    assert!(out_s.is_empty());
    assert!(
        err_s.contains("ERR-INCIDENT-RETRIEVAL-SECRET-001"),
        "err={err_s}"
    );
    assert!(
        !err_s.contains("CANARY_ARCHIVE_SECRET_991"),
        "secret leaked in stderr: {err_s}"
    );

    for bad_args in [
        &["restore-matrix", "--unknown-flag"][..],
        &["restore-matrix", "--seed", "not-a-number"][..],
        &["restore-matrix", "--seed", "1", "--seed", "2"][..],
        &["restore-matrix", "--contract-basis", "not-a-sha256"][..],
        &[
            "restore-matrix",
            "--contract-basis",
            "sha256:0000000000000000000000000000000000000000000000000000000000000000",
        ][..],
        &[
            "restore-matrix",
            "--contract-basis",
            "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "--basis-label",
            "conflict",
        ][..],
    ] {
        let (code, stdout, stderr) = run_archive(bad_args)?;
        assert_eq!(code, Some(2), "args={bad_args:?} stderr={stderr}");
        assert!(stdout.is_empty(), "args={bad_args:?} stdout={stdout}");
        assert!(
            stderr.contains("ERR-CLI-"),
            "args={bad_args:?} stderr={stderr}"
        );
    }
    Ok(())
}
