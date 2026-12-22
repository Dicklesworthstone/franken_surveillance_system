#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]
//! Live end-to-end producer/consumer bridge contract connecting:
//!   REAL `python3 scripts/qualification_receipt.py finalize` (the repository's live qualification
//!   receipt emitter used by `scripts/qualify.sh` and `scripts/lanes/*.sh`)
//!     -> `fss-core::ReleaseQualificationReceiptV1::from_json` (`SCHEMA-RELEASE-RECEIPT-001`,
//!        `FSSRQR01` wire + Draft 2020-12 oracle)
//!     -> `fss-core::aggregate_release_qualification_receipts` (exact source/sibling/toolchain basis)
//!     -> `ReleaseQualificationAggregateV1::to_claim_evidence_records`
//!     -> LIVE `fss-core::claim_evaluator::evaluate_public_claim` (`INV-021`, `FSS-195`).

use std::error::Error;
use std::path::{Path, PathBuf};
use std::process::Command;

use fss_core::claim_evaluator::{
    ClaimEvaluationLimits, ClaimEvaluationVerdict, ClaimReadinessLevel, ClaimScopeTuple,
    PublicClaimEvaluationRequest, evaluate_public_claim,
};
use fss_core::{
    ContentDigest, ReleaseCommandStatusV1, ReleaseQualificationReceiptError,
    ReleaseQualificationReceiptV1, ReleaseQualificationStatusV1, TimestampNs,
    aggregate_release_qualification_receipts,
};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

fn workspace_root() -> TestResult<PathBuf> {
    Ok(Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .ok_or("workspace root")?
        .to_path_buf())
}

fn d_str(label: &str) -> String {
    ContentDigest::sha256(label.as_bytes()).to_text()
}

struct EmitReceiptArgs<'a> {
    lane: &'a str,
    records_jsonl: &'a str,
    source_commit: &'a str,
    source_tree: &'a str,
    sibling_digest: &'a str,
    host_digest: &'a str,
    toolchain: &'a str,
    target: &'a str,
    started_ns: i128,
    finished_ns: i128,
    status: &'a str,
    manifest_root: &'a str,
}

fn run_qualification_receipt_py(
    root: &Path,
    work_dir: &Path,
    tag: &str,
    args: &EmitReceiptArgs<'_>,
) -> TestResult<(String, String)> {
    let records_path = work_dir.join(format!("{tag}-commands.jsonl"));
    let output_path = work_dir.join(format!("{tag}-receipt.json"));
    std::fs::write(&records_path, args.records_jsonl)?;

    let script = root.join("scripts/qualification_receipt.py");
    let cargo_lock = root.join("Cargo.lock");
    // The security profile defaults to QL-PRIVACY-001. This claim requires
    // the dedicated security sublane for both passing and corrupt receipts.
    let sublane = (args.lane == "security").then_some(["--lane-id", "QL-SECURITY-001"]);
    let out = Command::new("python3")
        .arg(&script)
        .arg("finalize")
        .arg("--output")
        .arg(&output_path)
        .arg("--records")
        .arg(&records_path)
        .arg("--lane")
        .arg(args.lane)
        .args(sublane.into_iter().flatten())
        .arg("--source-commit")
        .arg(args.source_commit)
        .arg("--source-tree")
        .arg(args.source_tree)
        .arg("--sibling-digest")
        .arg(args.sibling_digest)
        .arg("--host-digest")
        .arg(args.host_digest)
        .arg("--toolchain")
        .arg(args.toolchain)
        .arg("--target")
        .arg(args.target)
        .arg("--started-ns")
        .arg(args.started_ns.to_string())
        .arg("--finished-ns")
        .arg(args.finished_ns.to_string())
        .arg("--status")
        .arg(args.status)
        .arg("--manifest-root")
        .arg(args.manifest_root)
        .arg("--cargo-lock")
        .arg(&cargo_lock)
        .output()?;
    assert!(
        out.status.success(),
        "qualification_receipt.py failed ({tag}):\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let printed_status = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    let json_text = std::fs::read_to_string(&output_path)?;
    Ok((printed_status, json_text))
}

fn validate_against_schema(
    root: &Path,
    work_dir: &Path,
    name: &str,
    json_text: &str,
) -> TestResult {
    let validator = root.join("scripts/json_instance_validate.py");
    let schema = root.join("schemas/release_qualification_receipt.v1.json");
    let out_file = work_dir.join(format!("{name}-oracle.json"));
    std::fs::write(&out_file, json_text)?;
    let output = Command::new("python3")
        .arg(&validator)
        .arg(&schema)
        .arg(&out_file)
        .output()?;
    assert!(
        output.status.success(),
        "json_instance_validate.py failed ({name}):\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(())
}

#[test]
fn real_qualification_receipt_py_outputs_bridge_to_aggregator_and_live_claim_evaluator()
-> TestResult {
    let root = workspace_root()?;
    let work_dir =
        std::env::temp_dir().join(format!("fss-release-receipt-bridge-{}", std::process::id()));
    std::fs::create_dir_all(&work_dir)?;

    let source_commit = "git:8b6bb819e00112233445566778899aabbccddeef";
    let source_tree = "git-tree:11223344556677889900aabbccddeeff00112233";
    let sibling_digest = d_str("bridge:sibling:closure:v1");
    let host_digest = d_str("bridge:host:darwin-arm64");
    let toolchain = "nightly-2026-08-31";
    let target = "aarch64-apple-darwin";
    let manifest_root = d_str("bridge:manifest:root");
    let started_ns = 1_700_000_000_000_000_000_i128;
    let finished_ns = 1_700_000_010_000_000_000_i128;
    let evaluated_at = TimestampNs(finished_ns + 5_000_000_000);
    let expires_at = TimestampNs(finished_ns + 86_400_000_000_000);
    let contract_basis_digest = ContentDigest::sha256(b"bridge:contract_basis:v1");
    let pinned_gens = vec!["gen:fss1:adapters-v1".to_owned()];

    let pass_line_pol = format!(
        "{{\"argv\":[\"python3\",\"scripts/check-policy.py\"],\"status\":\"passed\",\"outputDigest\":\"{}\"}}\n",
        d_str("pol:out:1")
    );
    let pass_line_sec = format!(
        "{{\"argv\":[\"python3\",\"scripts/semantic_plane_checker.py\"],\"status\":\"passed\",\"outputDigest\":\"{}\"}}\n",
        d_str("sec:out:1")
    );
    let pass_line_rust = format!(
        "{{\"argv\":[\"cargo\",\"test\",\"--locked\",\"-p\",\"fss-core\"],\"status\":\"passed\",\"outputDigest\":\"{}\"}}\n",
        d_str("rust:out:1")
    );

    // 1. Emit THREE REAL lane receipts using scripts/qualification_receipt.py!
    let mut lane_receipts = Vec::new();
    for (lane, records) in [
        ("policy", pass_line_pol.as_str()),
        ("security", pass_line_sec.as_str()),
        ("rust", pass_line_rust.as_str()),
    ] {
        let (status_out, raw_json) = run_qualification_receipt_py(
            &root,
            &work_dir,
            lane,
            &EmitReceiptArgs {
                lane,
                records_jsonl: records,
                source_commit,
                source_tree,
                sibling_digest: &sibling_digest,
                host_digest: &host_digest,
                toolchain,
                target,
                started_ns,
                finished_ns,
                status: "passed",
                manifest_root: &manifest_root,
            },
        )?;
        assert_eq!(status_out, "passed");

        // Parse real script output with pure-Rust owner + verify wire + Draft 2020-12 oracle!
        let parsed = ReleaseQualificationReceiptV1::from_json(&raw_json)?;
        if lane == "security" {
            assert_eq!(parsed.lane_id, "QL-SECURITY-001");
        }
        assert!(!parsed.grants_effect_authority());
        assert_eq!(parsed.status, ReleaseQualificationStatusV1::Passed);
        let wire = parsed.to_canonical_bytes()?;
        assert_eq!(
            ReleaseQualificationReceiptV1::from_canonical_bytes(&wire)?,
            parsed
        );
        let canonical_json = parsed.to_canonical_json()?;
        validate_against_schema(&root, &work_dir, lane, &canonical_json)?;
        lane_receipts.push(parsed);
    }

    // 2. Aggregate same-basis receipts and feed straight into live `evaluate_public_claim`!
    let aggregate = aggregate_release_qualification_receipts(&lane_receipts)?;
    assert_eq!(
        aggregate.overall_status,
        ReleaseQualificationStatusV1::Passed
    );
    assert_eq!(aggregate.covered_lanes.len(), 3);

    let evidence = aggregate.to_claim_evidence_records(
        ClaimReadinessLevel::LocallyQualified,
        contract_basis_digest,
        &pinned_gens,
        expires_at,
    )?;

    let scope = ClaimScopeTuple {
        target_triple: target.to_owned(),
        source_commit: source_commit.to_owned(),
        sibling_closure_digest: ContentDigest::parse(&sibling_digest)?,
        toolchain: toolchain.to_owned(),
        contract_basis_digest,
        pinned_generations: pinned_gens.clone(),
    };
    let req = PublicClaimEvaluationRequest {
        claim_id: "CLAIM-CORE-LOCAL-001".to_owned(),
        requested_level: ClaimReadinessLevel::LocallyQualified,
        scope: scope.clone(),
        required_lanes: vec![
            "QL-POLICY-001".to_owned(),
            "QL-SECURITY-001".to_owned(),
            "QL-RUST-001".to_owned(),
        ],
        evidence,
        exclusions: vec![],
        tombstoned_generations: vec![],
        evaluated_at_ns: evaluated_at,
    };
    let eval_receipt = evaluate_public_claim(&req, ClaimEvaluationLimits::default(), || false)?;
    assert_eq!(eval_receipt.verdict, ClaimEvaluationVerdict::Certified);
    assert_eq!(
        eval_receipt.effective_level,
        ClaimReadinessLevel::LocallyQualified
    );

    // 3. Emit a REAL corrupt commands.jsonl receipt via qualification_receipt.py:
    //    script converts malformed line into failed `corrupt_record` -> our owner parses as Failed
    //    -> live `evaluate_public_claim` WITHHOLDS certification (`InsufficientEvidence`)!
    let corrupt_jsonl = format!("{pass_line_sec}{{not-valid-json\n");
    let (corrupt_status, corrupt_json) = run_qualification_receipt_py(
        &root,
        &work_dir,
        "security-corrupt",
        &EmitReceiptArgs {
            lane: "security",
            records_jsonl: &corrupt_jsonl,
            source_commit,
            source_tree,
            sibling_digest: &sibling_digest,
            host_digest: &host_digest,
            toolchain,
            target,
            started_ns,
            finished_ns,
            status: "passed",
            manifest_root: &manifest_root,
        },
    )?;
    assert_eq!(corrupt_status, "failed");
    let corrupt_parsed = ReleaseQualificationReceiptV1::from_json(&corrupt_json)?;
    assert_eq!(corrupt_parsed.lane_id, "QL-SECURITY-001");
    assert_eq!(corrupt_parsed.status, ReleaseQualificationStatusV1::Failed);
    assert_eq!(corrupt_parsed.commands.len(), 2);
    assert_eq!(corrupt_parsed.commands[1].argv, vec!["corrupt_record"]);
    assert_eq!(
        corrupt_parsed.commands[1].status,
        ReleaseCommandStatusV1::Failed
    );
    validate_against_schema(
        &root,
        &work_dir,
        "corrupt",
        &corrupt_parsed.to_canonical_json()?,
    )?;

    let failing_agg = aggregate_release_qualification_receipts(&[
        lane_receipts[0].clone(),
        corrupt_parsed,
        lane_receipts[2].clone(),
    ])?;
    assert_eq!(
        failing_agg.overall_status,
        ReleaseQualificationStatusV1::Failed
    );
    let failing_evidence = failing_agg.to_claim_evidence_records(
        ClaimReadinessLevel::LocallyQualified,
        contract_basis_digest,
        &pinned_gens,
        expires_at,
    )?;
    let failing_req = PublicClaimEvaluationRequest {
        evidence: failing_evidence,
        ..req.clone()
    };
    let failing_eval =
        evaluate_public_claim(&failing_req, ClaimEvaluationLimits::default(), || false)?;
    assert_eq!(
        failing_eval.verdict,
        ClaimEvaluationVerdict::InsufficientEvidence
    );
    assert_eq!(failing_eval.effective_level, ClaimReadinessLevel::Declared);

    // 4. Emit a receipt from a DIFFERENT source commit via qualification_receipt.py:
    //    aggregation MUST fail closed with AggregationBasisMismatch!
    let (_, drifted_json) = run_qualification_receipt_py(
        &root,
        &work_dir,
        "rust-drifted",
        &EmitReceiptArgs {
            lane: "rust",
            records_jsonl: &pass_line_rust,
            source_commit: "git:ffffffffffffffffffffffffffffffffffffffff",
            source_tree,
            sibling_digest: &sibling_digest,
            host_digest: &host_digest,
            toolchain,
            target,
            started_ns,
            finished_ns,
            status: "passed",
            manifest_root: &manifest_root,
        },
    )?;
    let drifted_parsed = ReleaseQualificationReceiptV1::from_json(&drifted_json)?;
    assert!(matches!(
        aggregate_release_qualification_receipts(&[lane_receipts[0].clone(), drifted_parsed]),
        Err(ReleaseQualificationReceiptError::AggregationBasisMismatch {
            field: "sourceCommit",
            ..
        })
    ));

    // Clean up temporary directory cleanly.
    let _ = std::fs::remove_dir_all(&work_dir);
    Ok(())
}
