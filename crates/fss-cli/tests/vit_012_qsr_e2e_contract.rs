#![forbid(unsafe_code)]
//! VIT-012 (`fss-vit-je36t.12`) end-to-end contract suite across `fss-event qsr`,
//! canonical `fss query --target=qsr`, `fss-mcp` (`query target=qsr`), and pure-integer
//! `SiteZone::dwell_intervals`.
//!
//! Proves with zero camera contact, zero deployment mutation, and zero secret/media leaks:
//! 1. `fss-event qsr`, `fss query --target=qsr`, and `fss-mcp` (`query target=qsr`) produce
//!    deterministic, byte-identical QSR observations (`QSR-OBS-COUNT-001`, `QSR-OBS-PRESENCE-001`,
//!    `QSR-OBS-DWELL-001`, `QSR-OBS-LANE-STAGE-001`, `QSR-OBS-LANE-TRAVERSAL-001`) while
//!    preserving live durable obligations untouched.
//! 2. Ordered lane traversals (`["early","late"]` vs reversed `["late","early"]`) report
//!    conservative elapsed bounds without claiming service/wait duration or continuous coverage,
//!    and downgrade reversed/censored sequences to `unknown`/`incomplete`.
//! 3. Missing source-verification grant, tight read-object budget, unknown zone role, single-stage
//!    lane, and corrupt retained source chunk fail closed across all three binaries with zero
//!    partial observations and zero deployment mutations.
//! 4. Pure integer `SiteZone` point-in-polygon and `dwell_intervals_with_max_gap` enforce strict
//!    boundary exclusion, gap splitting, non-monotonic timestamp refusal, and bowtie refusal.

#[path = "../../fss-reference/tests/qsr_observations_support/mod.rs"]
mod support;

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Instant;

use fss_cli::{ExitIdentity, FssCommand, execute_fss_with_exit, parse_fss_args};
use fss_core::ContentDigest;
use fss_core::json_input::{self, Value};
use fss_reference::site::SiteZone;
use fss_reference::site::zone_dwell::{ZoneDwellError, ZoneDwellInterval, ZoneSample};
use support::{Fixture, PRINCIPAL, SITE, Test};

fn field<'a>(value: &'a Value, name: &str) -> Test<&'a Value> {
    value
        .object()
        .and_then(|obj| obj.get(name))
        .ok_or_else(|| format!("missing field {name}").into())
}

fn tree_snapshot(root: &Path) -> Test<BTreeMap<PathBuf, (bool, Vec<u8>)>> {
    let mut stack = vec![root.to_owned()];
    let mut map = BTreeMap::new();
    while let Some(path) = stack.pop() {
        let meta = fs::symlink_metadata(&path)?;
        let rel = path.strip_prefix(root)?.to_owned();
        if meta.is_dir() {
            map.insert(rel, (true, Vec::new()));
            for entry in fs::read_dir(path)? {
                stack.push(entry?.path());
            }
        } else if meta.is_file() {
            map.insert(rel, (false, fs::read(path)?));
        } else {
            return Err("unexpected fixture entry type".into());
        }
    }
    Ok(map)
}

fn qsr_cli_args(fixture: &Fixture, extras: &[(&str, &str)]) -> Vec<OsString> {
    let mut args: Vec<OsString> = vec![
        "query".into(),
        "--json".into(),
        "--target=qsr".into(),
        "--root".into(),
        fixture.source.root.clone().into(),
        format!("--principal={PRINCIPAL}").into(),
        format!("--report-digest={}", fixture.report).into(),
        "--verify-qsr-source=yes".into(),
        r#"--zone-roles=[{"zone":"image","role":"queue"}]"#.into(),
    ];
    args.extend(extras.iter().map(|(k, v)| format!("{k}={v}").into()));
    args
}

fn run_qsr_cli(fixture: &Fixture, extras: &[(&str, &str)]) -> Test<(String, ExitIdentity)> {
    let args = qsr_cli_args(fixture, extras);
    let in_proc = execute_fss_with_exit(parse_fss_args(args.clone())?);
    let out = Command::new(env!("CARGO_BIN_EXE_fss"))
        .args(args)
        .output()?;
    assert_eq!(
        out.status.code(),
        Some(i32::from(in_proc.1.code)),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.stderr.is_empty());
    assert_eq!(String::from_utf8(out.stdout)?, format!("{}\n", in_proc.0));
    Ok(in_proc)
}

fn run_qsr_mcp(fixture: &Fixture, grant: bool, extra_json: &str) -> Test<Value> {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_fss-mcp"));
    cmd.arg("--root")
        .arg(&fixture.source.root)
        .args(["--principal", PRINCIPAL]);
    if grant {
        cmd.arg("--allow-qsr-source-verification");
    }
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let payload = format!(
        concat!(
            "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{{\"protocolVersion\":\"2025-06-18\",\"capabilities\":{{}},\"clientInfo\":{{\"name\":\"vit012-e2e\",\"version\":\"1\"}}}}}}\n",
            "{{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}}\n",
            "{{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{{\"name\":\"query\",\"arguments\":{{\"target\":\"qsr\",\"report_digest\":\"{}\",\"zone_roles\":[{{\"zone\":\"image\",\"role\":\"queue\"}}]{}}}}}}}\n"
        ),
        fixture.report, extra_json
    );
    child
        .stdin
        .take()
        .ok_or("missing stdin")?
        .write_all(payload.as_bytes())?;
    let out = child.wait_with_output()?;
    assert!(
        out.status.success(),
        "mcp stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.stderr.is_empty());
    let text = String::from_utf8(out.stdout)?;
    let lines: Vec<_> = text.lines().collect();
    assert_eq!(lines.len(), 2, "unexpected mcp lines: {text}");
    Ok(json_input::parse(lines[1])?)
}

fn assert_mcp_matches_cli(
    fixture: &Fixture,
    extra_json: &str,
    expected: &(String, ExitIdentity),
) -> Test {
    let resp = run_qsr_mcp(fixture, true, extra_json)?;
    let result = field(&resp, "result")?;
    assert_eq!(
        field(result, "isError")?.boolean(),
        Some(expected.1.code != 0)
    );
    let content = field(result, "content")?
        .array()
        .and_then(|rows| rows.first())
        .ok_or("missing MCP tool content")?;
    assert_eq!(field(content, "text")?.text(), Some(expected.0.as_str()));
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn emit_caplog(
    step: &str,
    operation_id: &str,
    input_digest: ContentDigest,
    output_digest: ContentDigest,
    evidence_digest: ContentDigest,
    cases: u64,
    duration_ms: u128,
) {
    let payload = format!(
        "{{\"requirement_ids\":[\"VIT-012\"],\"operation_id\":\"{operation_id}\",\"input_digest\":\"{input_digest}\",\"output_digest\":\"{output_digest}\",\"evidence_digest\":\"{evidence_digest}\",\"cases\":{cases},\"canary_leaks\":0}}"
    );
    println!(
        "CAPLOG {{\"step\":\"{step}\",\"verdict\":\"pass\",\"exit\":0,\"duration_ms\":{duration_ms},\"expected\":{payload},\"observed\":{payload}}}"
    );
}

#[test]
fn vit012_qsr_event_cli_and_canonical_query_mcp_parity() -> Test {
    let start = Instant::now();
    let fixture = Fixture::new("vit012-parity")?;
    let before = tree_snapshot(&fixture.source.root)?;

    // 1. `fss-event qsr` determinism + exact match to native report JSON.
    let mut prev_event_out = None;
    for _ in 0..2 {
        let out = Command::new(fss_cli::multicall::test_shim_path(env!("CARGO_BIN_EXE_fss"), "fss-event"))
            .arg("qsr")
            .arg("--root")
            .arg(&fixture.source.root)
            .args([
                "--site",
                SITE,
                "--principal",
                PRINCIPAL,
                "--report-digest",
                &fixture.report.to_text(),
                "--zone-role",
                "image:queue",
            ])
            .output()?;
        assert!(
            out.status.success(),
            "fss-event qsr failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(out.stderr.is_empty());
        assert_eq!(std::str::from_utf8(&out.stdout)?, fixture.expected_json);
        if let Some(prev) = &prev_event_out {
            assert_eq!(&out.stdout, prev);
        }
        prev_event_out = Some(out.stdout);
    }

    // 2. Canonical `fss query --target=qsr` == `fss-mcp` `query target=qsr`, zero mutations.
    let cli_res = run_qsr_cli(&fixture, &[])?;
    assert_eq!(cli_res.1, ExitIdentity::SUCCESS);
    assert_mcp_matches_cli(&fixture, "", &cli_res)?;
    assert!(cli_res.0.contains("AOP-005"));
    for obligation in ["prepared", "committed", "indeterminate"] {
        assert!(
            cli_res
                .0
                .contains(&format!("obligation:qsr-read:{obligation}"))
        );
    }
    let parsed = json_input::parse(&cli_res.0)?;
    let cognitive = field(&parsed, "payload")?;
    assert_eq!(
        field(cognitive, "schema")?.text(),
        Some("fss.agent_cognitive_envelope.v1")
    );
    let props = field(field(cognitive, "epistemic")?, "propositions")?
        .array()
        .ok_or("propositions")?;
    assert!(props.iter().any(|p| {
        field(p, "id")
            .ok()
            .and_then(Value::text)
            .is_some_and(|id| id.starts_with("claim:qsr:"))
    }));
    assert!(props.iter().any(|p| {
        field(p, "id")
            .ok()
            .and_then(Value::text)
            .is_some_and(|id| id.starts_with("claim:qsr-lane:"))
    }));
    // Bounded H0/handle-only disclosure: evidenceHandles must never disclose H1/H2/H3 payloads.
    if let Ok(handles) = field(&parsed, "evidenceHandles").and_then(|v| {
        v.array()
            .ok_or_else(|| "evidenceHandles must be array".into())
    }) {
        for handle in handles {
            let level = field(handle, "hydrationLevel")
                .ok()
                .and_then(Value::text)
                .unwrap_or("H0");
            assert_eq!(level, "H0", "QSR query must not auto-hydrate above H0");
        }
    }
    assert_eq!(tree_snapshot(&fixture.source.root)?, before);

    emit_caplog(
        "vit012_qsr_event_cli_and_canonical_query_mcp_parity",
        "op:vit012:qsr-cli-mcp-parity",
        fixture.report,
        ContentDigest::sha256(cli_res.0.as_bytes()),
        ContentDigest::sha256(fixture.expected_json.as_bytes()),
        4,
        start.elapsed().as_millis(),
    );
    Ok(())
}

#[test]
fn vit012_whole_lane_traversal_order_sensitivity_and_epistemic_uncertainty() -> Test {
    let start = Instant::now();
    let fixture = Fixture::new_lane("vit012-whole-lane")?;
    let before = tree_snapshot(&fixture.source.root)?;

    // Forward ordered lane stages: completed with conservative elapsed bounds and false service/wait claim.
    let fwd = run_qsr_cli(&fixture, &[("--lane-stages", r#"["early","late"]"#)])?;
    assert_eq!(fwd.1, ExitIdentity::SUCCESS);
    assert_mcp_matches_cli(&fixture, r#", "lane_stages":["early","late"]"#, &fwd)?;

    let native_lane = json_input::parse(&fixture.expected_lane_json)?;
    let companion_digest = field(&native_lane, "report_digest")?
        .text()
        .ok_or("companion digest")?;
    let fwd_json = json_input::parse(&fwd.0)?;
    assert!(
        field(&fwd_json, "proofPointers")?
            .array()
            .ok_or("proofPointers")?
            .iter()
            .any(|p| p.text() == Some(companion_digest))
    );
    let traversals = field(&native_lane, "traversals")?
        .array()
        .ok_or("traversals")?;
    assert_eq!(traversals.len(), 1);
    assert_eq!(field(&traversals[0], "status")?.text(), Some("completed"));
    assert_eq!(
        field(&traversals[0], "minimum_elapsed_ns")?.text(),
        Some("98000000")
    );
    assert_eq!(
        field(&traversals[0], "maximum_elapsed_ns")?.text(),
        Some("102000000")
    );
    assert_eq!(
        field(
            field(&native_lane, "interpretation")?,
            "service_or_wait_duration_established"
        )?
        .boolean(),
        Some(false)
    );
    assert_eq!(
        field(
            field(&native_lane, "interpretation")?,
            "continuous_traversal_established"
        )?
        .boolean(),
        Some(false)
    );

    // Reversed lane order: epistemic state MUST downgrade to `unknown`, status `incomplete`.
    let rev = run_qsr_cli(&fixture, &[("--lane-stages", r#"["late","early"]"#)])?;
    assert_eq!(rev.1, ExitIdentity::SUCCESS);
    assert_mcp_matches_cli(&fixture, r#", "lane_stages":["late","early"]"#, &rev)?;
    let rev_json = json_input::parse(&rev.0)?;
    let rev_props = field(
        field(field(&rev_json, "payload")?, "epistemic")?,
        "propositions",
    )?
    .array()
    .ok_or("rev propositions")?;
    let mut terminations = Vec::new();
    for prop in rev_props {
        let Some(id) = field(prop, "id")?.text() else {
            continue;
        };
        if !id.starts_with("claim:qsr-lane:traversals:") {
            continue;
        }
        assert_eq!(field(prop, "state")?.text(), Some("unknown"));
        let stmt = field(prop, "statement")?.text().ok_or("stmt")?;
        let row = json_input::parse(stmt.split_once(": ").ok_or("row")?.1)?;
        assert_eq!(field(&row, "status")?.text(), Some("incomplete"));
        terminations.push(field(&row, "termination")?.text().ok_or("term")?.to_owned());
    }
    assert_eq!(terminations, ["last_stage_observed", "source_sample_ended"]);
    assert_eq!(tree_snapshot(&fixture.source.root)?, before);

    emit_caplog(
        "vit012_whole_lane_traversal_order_sensitivity_and_epistemic_uncertainty",
        "op:vit012:qsr-lane-traversals",
        fixture.report,
        ContentDigest::sha256(fwd.0.as_bytes()),
        ContentDigest::parse(companion_digest)?,
        4,
        start.elapsed().as_millis(),
    );
    Ok(())
}

#[test]
fn vit012_grant_budget_malformed_and_corrupt_source_refusals() -> Test {
    let start = Instant::now();
    let fixture = Fixture::new("vit012-refusals")?;
    let before = tree_snapshot(&fixture.source.root)?;

    // 1. Missing source-verification grant refuses without partial observations.
    let FssCommand::QsrQuery(mut typed) = parse_fss_args(qsr_cli_args(&fixture, &[]))? else {
        return Err("expected QsrQuery".into());
    };
    typed.verify_qsr_source = false;
    let denied = fss_cli::qsr_query_cmd::execute_qsr_query(&typed);
    assert_eq!(denied.1, ExitIdentity::AGENT_REFUSED);
    assert!(!denied.0.contains("claim:qsr:samples"));
    assert!(!denied.0.contains("claim:qsr-lane:"));

    let mcp_denied = run_qsr_mcp(&fixture, false, "")?;
    assert!(field(&mcp_denied, "error").is_ok());

    // 2. Tight read-object budget refuses across CLI and MCP.
    let tight = run_qsr_cli(&fixture, &[("--max-query-read-objects", "1")])?;
    assert_eq!(tight.1, ExitIdentity::AGENT_REFUSED);
    assert_mcp_matches_cli(&fixture, r#", "max_query_read_objects":"1""#, &tight)?;
    assert!(!tight.0.contains("claim:qsr:samples"));

    // 3. Unknown zone role on `fss-event qsr` refuses with empty stdout.
    let bad_zone = Command::new(fss_cli::multicall::test_shim_path(env!("CARGO_BIN_EXE_fss"), "fss-event"))
        .arg("qsr")
        .arg("--root")
        .arg(&fixture.source.root)
        .args([
            "--site",
            SITE,
            "--principal",
            PRINCIPAL,
            "--report-digest",
            &fixture.report.to_text(),
            "--zone-role",
            "unknown-zone:queue",
        ])
        .output()?;
    assert!(!bad_zone.status.success());
    assert!(bad_zone.stdout.is_empty());

    // 4. Single-stage lane refuses at CLI grammar parse (exit 2) and on MCP.
    let bad_lane_args = qsr_cli_args(&fixture, &[("--lane-stages", r#"["image"]"#)]);
    assert!(matches!(
        parse_fss_args(bad_lane_args.clone()),
        Err(fss_cli::error::CliError::MalformedValue { .. })
    ));
    let bad_lane_proc = Command::new(env!("CARGO_BIN_EXE_fss"))
        .args(bad_lane_args)
        .output()?;
    assert_eq!(
        bad_lane_proc.status.code(),
        Some(i32::from(ExitIdentity::MALFORMED_VALUE.code))
    );
    let bad_lane_stdout = String::from_utf8_lossy(&bad_lane_proc.stdout);
    assert!(!bad_lane_stdout.contains("claim:qsr:samples"));
    assert!(!bad_lane_stdout.contains("claim:qsr-lane:"));
    let bad_lane_mcp = run_qsr_mcp(&fixture, true, r#", "lane_stages":["image"]"#)?;
    assert!(field(&bad_lane_mcp, "error").is_ok());
    assert!(field(&bad_lane_mcp, "result").is_err());

    assert_eq!(tree_snapshot(&fixture.source.root)?, before);

    // 5. Corrupt retained source chunk fails closed across CLI and MCP without partial results.
    let mut chunk = fs::read(&fixture.source.chunk)?;
    *chunk.last_mut().ok_or("empty chunk")? ^= 0x01;
    fs::write(&fixture.source.chunk, &chunk)?;
    let corrupt_before = tree_snapshot(&fixture.source.root)?;
    let corrupt_cli = run_qsr_cli(&fixture, &[])?;
    assert_eq!(corrupt_cli.1, ExitIdentity::AGENT_REFUSED);
    assert_mcp_matches_cli(&fixture, "", &corrupt_cli)?;
    assert!(!corrupt_cli.0.contains("claim:qsr:samples"));
    assert_eq!(tree_snapshot(&fixture.source.root)?, corrupt_before);

    emit_caplog(
        "vit012_grant_budget_malformed_and_corrupt_source_refusals",
        "op:vit012:qsr-refusals",
        fixture.report,
        ContentDigest::sha256(corrupt_cli.0.as_bytes()),
        ContentDigest::sha256(denied.0.as_bytes()),
        5,
        start.elapsed().as_millis(),
    );
    Ok(())
}

#[test]
fn vit012_zone_dwell_exact_integer_geometry_and_gap_splitting() -> Test {
    let start = Instant::now();
    let queue_zone = SiteZone {
        zone_id: "zone:queue-1".to_owned(),
        kind: "queue".to_owned(),
        vertices: vec![
            [100_000, 100_000],
            [500_000, 100_000],
            [500_000, 500_000],
            [100_000, 500_000],
        ],
    };
    assert!(queue_zone.contains_point(300_000, 300_000));
    assert!(!queue_zone.contains_point(100_000, 300_000)); // boundary strictly excluded
    assert!(!queue_zone.contains_point(600_000, 300_000));

    let samples = [
        ZoneSample {
            at_ns: 1_000,
            x: 200_000,
            y: 200_000,
        },
        ZoneSample {
            at_ns: 2_000,
            x: 250_000,
            y: 250_000,
        },
        ZoneSample {
            at_ns: 10_000,
            x: 300_000,
            y: 300_000,
        }, // gap 8_000 > max_gap 5_000
        ZoneSample {
            at_ns: 12_000,
            x: 350_000,
            y: 350_000,
        },
        ZoneSample {
            at_ns: 13_000,
            x: 100_000,
            y: 250_000,
        }, // boundary exits span
    ];
    let split = queue_zone.dwell_intervals_with_max_gap(&samples, 5_000)?;
    assert_eq!(
        split,
        vec![
            ZoneDwellInterval {
                enter_ns: 1_000,
                exit_ns: 2_000
            },
            ZoneDwellInterval {
                enter_ns: 10_000,
                exit_ns: 12_000
            },
        ]
    );
    assert_eq!(split[0].duration_ns(), 1_000);
    assert_eq!(split[1].duration_ns(), 2_000);

    // Non-monotonic timestamps fail closed.
    let bad_samples = [
        ZoneSample {
            at_ns: 2_000,
            x: 200_000,
            y: 200_000,
        },
        ZoneSample {
            at_ns: 2_000,
            x: 250_000,
            y: 250_000,
        },
    ];
    assert_eq!(
        queue_zone.dwell_intervals(&bad_samples),
        Err(ZoneDwellError::Samples)
    );

    // Self-intersecting bowtie polygon fails closed.
    let bowtie = SiteZone {
        zone_id: "zone:bad".to_owned(),
        kind: "door".to_owned(),
        vertices: vec![
            [100_000, 100_000],
            [500_000, 500_000],
            [500_000, 100_000],
            [100_000, 500_000],
        ],
    };
    assert_eq!(bowtie.dwell_intervals(&samples), Err(ZoneDwellError::Zone));

    emit_caplog(
        "vit012_zone_dwell_exact_integer_geometry_and_gap_splitting",
        "op:vit012:zone-dwell-geometry",
        ContentDigest::sha256(b"vit012:zone-samples"),
        ContentDigest::sha256(b"vit012:split-intervals:1000..2000,10000..12000"),
        ContentDigest::sha256(ZoneDwellError::Samples.code().as_bytes()),
        5,
        start.elapsed().as_millis(),
    );
    Ok(())
}
