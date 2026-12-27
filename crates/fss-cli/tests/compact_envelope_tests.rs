#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unreachable))]
//! Compact envelope (`<= 4,096 B` / `pulse <= 1,536 B`), `SemanticCompressionReceipt`,
//! H3 privacy-masked visual hydration (`--allow-visual-hydration`, `INV-017`),
//! `fss doctor --envelope`, uniform `--site`, CLI UX, and 15/15 MCP parity tests (`RC-10`/`RC-T15`).

use std::collections::BTreeSet;
use std::error::Error;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use fss_cli::compact_envelope::{COMPACT_ENVELOPE_MAX_BYTES, COMPACT_PULSE_MAX_BYTES};
use fss_cli::escape_json_str;
use fss_cli::query_cmd::hydration::{CAP_AGENT_HYDRATE_H3, ERR_CAPABILITY_DENIED, decode_base64};
use fss_codec_jpeg_encode::{EncodeBudget, EncodeConfig, EncodeLimits, PixelFormat, encode_jpeg};
use fss_codec_mjpeg::{ComponentInterpretation, DecodeBudget, DecodeLimits, decode_luma_v1};
use fss_core::json_input::{Value, parse_mcp_reply};
use fss_core::{
    AgentResponseEnvelope, BudgetVector, ContentDigest, ContextAuthority, OperationId,
    RootAuthoritySpec, SensorId, StreamId, TimestampNs,
};
use fss_reference::ExecError;
use fss_reference::ingest::file_adapter::{FileIngestAdapter, FileIngestLimits, FileIngestRequest};
use fss_reference::ingest::privacy_mask::{
    MASK_FILL_LUMA, PrivacyMaskPolicy, declare_mask, preview_mask,
};
use fss_reference::ingest::recorded_watch::{
    WatchDetectorConfig, WatchLimits, WatchPlan, WatchReport, WatchTrackerConfig, WatchZone,
};
use fss_reference::ingest::rgb_inference::RgbInferenceError;
use fss_reference::{ADP_REPLAY_ROW_ID, ReferenceDeployment, ReplayCx, ReplayIoAuthority};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

const BEAD_ID: &str = "RC-T15";
const SITE_ID: &str = "site:rc-t15-porch";
const PRINCIPAL: &str = "principal:rc-t15-owner";
const SITE_REFUSAL: &str = "ERR-OP-REQUEST-REFUSED-001";
const MCP_INIT: &str = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"rc-t15","version":"1"}}}"#;
const MCP_READY: &str = r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;

static SEQ: AtomicU64 = AtomicU64::new(0);

fn repo_root() -> TestResult<PathBuf> {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let root = manifest_dir
        .parent()
        .and_then(Path::parent)
        .ok_or("failed to resolve workspace root")?;
    Ok(root.to_path_buf())
}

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
    let path = Path::new(&dir).join(format!("rc_t15_{run_id}.jsonl"));
    let ts_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0);
    let line = format!(
        "{{\"ts_ms\":{ts_ms},\"bead_id\":\"{}\",\"test_name\":\"{}\",\"step_id\":\"{}\",\
         \"correlation_id\":\"corr-{}-{}\",\"plane\":\"{}\",\"seed\":15,\
         \"latency_ms\":{},\"obligations_open\":0,\"input_digest\":\"{}\",\
         \"output_digest\":\"{}\",\"outcome\":\"{}\",\"error_code\":\"{}\",\"detail\":\"{}\"}}\n",
        escape_json_str(BEAD_ID),
        escape_json_str(rec.test_name),
        escape_json_str(rec.step_id),
        escape_json_str(rec.test_name),
        escape_json_str(rec.step_id),
        escape_json_str(rec.plane),
        rec.latency_ms,
        escape_json_str(rec.input_digest),
        escape_json_str(rec.output_digest),
        escape_json_str(rec.outcome),
        escape_json_str(rec.error_code),
        escape_json_str(rec.detail),
    );
    let mut file = OpenOptions::new().create(true).append(true).open(path)?;
    file.write_all(line.as_bytes())?;
    Ok(())
}

fn field<'a>(v: &'a Value, name: &str) -> TestResult<&'a Value> {
    v.object()
        .and_then(|o| o.get(name))
        .ok_or_else(|| format!("missing field `{name}`").into())
}

fn text<'a>(v: &'a Value, name: &str) -> TestResult<&'a str> {
    field(v, name)?
        .text()
        .ok_or_else(|| format!("field `{name}` is not a string").into())
}

fn array<'a>(v: &'a Value, name: &str) -> TestResult<&'a [Value]> {
    field(v, name)?
        .array()
        .ok_or_else(|| format!("field `{name}` is not an array").into())
}

fn quote(s: &str) -> String {
    format!("\"{}\"", escape_json_str(s))
}

/// Encodes a 128x96 RGB frame with a bright magenta `(255, 0, 255)` canary pattern inside the
/// neighbor privacy mask `(0..64, 0..48)` and a moving foreground box inside the unmasked
/// `entry_zone` `(70..122, 50..92)`.
fn encode_canary_scene_frame(frame_idx: u32) -> TestResult<Vec<u8>> {
    let (w, h) = (128_u32, 96_u32);
    let mut rgb = vec![0_u8; (w as usize) * (h as usize) * 3];
    for y in 0..h {
        for x in 0..w {
            let idx = ((y as usize) * (w as usize) + (x as usize)) * 3;
            if x < 64 && y < 48 {
                // Bright magenta canary (luma ~105) + bright white stripes (luma 255) inside mask.
                if (x + y) % 2 == 0 {
                    rgb[idx..idx + 3].copy_from_slice(&[255, 0, 255]);
                } else {
                    rgb[idx..idx + 3].copy_from_slice(&[255, 255, 255]);
                }
            } else if frame_idx >= 3 {
                let bx = 76 + (frame_idx - 3);
                if x >= bx && x < bx + 24 && (56..80).contains(&y) {
                    rgb[idx..idx + 3].copy_from_slice(&[245, 240, 235]);
                } else {
                    rgb[idx..idx + 3].copy_from_slice(&[100, 120, 85]);
                }
            } else {
                rgb[idx..idx + 3].copy_from_slice(&[100, 120, 85]);
            }
        }
    }
    let limits = EncodeLimits::default();
    let mut budget = EncodeBudget::new(limits.work_bound(PixelFormat::Rgb));
    let digest = ContentDigest::sha256(&rgb).bytes();
    Ok(encode_jpeg(
        w,
        h,
        &rgb,
        digest,
        EncodeConfig {
            quality: 90,
            format: PixelFormat::Rgb,
        },
        &limits,
        &mut budget,
    )?
    .into_bytes())
}

struct RcT15Fixture {
    dir: PathBuf,
    root: PathBuf,
    import_id: ContentDigest,
}

impl Drop for RcT15Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

impl RcT15Fixture {
    fn context(root: &Path) -> TestResult<ReplayCx> {
        let authority = ContextAuthority::new_root(RootAuthoritySpec {
            trace_id: "trace:rc-t15".into(),
            operation_id: OperationId::parse("operation:rc-t15")?,
            principal: PRINCIPAL.into(),
            capabilities: vec![ADP_REPLAY_ROW_ID.into()],
            deadline: None,
            priority: 10,
            budgets: BudgetVector::builder()
                .bytes(64 * 1024 * 1024)
                .storage_operations(100_000)
                .build()?,
            privacy_scope: "private:property".into(),
            retention_scope: "retention:current-deletion-restrictions".into(),
            anchor_universe: ContentDigest::sha256(b"rc-t15-fixture"),
            generation: 1,
        })?;
        Ok(ReplayCx::new(ReplayIoAuthority::from_context_authority(
            &authority,
            root.to_path_buf(),
        )?))
    }

    fn build(tag: &str) -> TestResult<Self> {
        Self::build_at(tag, SITE_ID)
    }

    fn build_at(tag: &str, site: &str) -> TestResult<Self> {
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("fss-rc-t15-{tag}-{}-{seq}", std::process::id()));
        fs::create_dir(&dir)?;
        let root = dir.join("deployment");
        let cx = Self::context(&root)?;
        let mut deployment = ReferenceDeployment::open(&root, site, &cx)?;

        let mut mjpeg = Vec::new();
        for i in 0..8_u32 {
            mjpeg.extend_from_slice(&encode_canary_scene_frame(i)?);
        }
        let mjpeg_path = dir.join("canary_scene.mjpeg");
        fs::write(&mjpeg_path, &mjpeg)?;
        let sensor = SensorId::parse("sensor:porch-cam")?;
        let stream = StreamId::parse("stream:main")?;
        let ingest_req = FileIngestRequest::new(&mjpeg_path, sensor.clone(), stream)
            .with_receive_time(TimestampNs(1_700_000_000_000_000_000))
            .with_limits(FileIngestLimits {
                max_batch_deltas: 2,
                ..FileIngestLimits::default()
            });
        let receipt = FileIngestAdapter::ingest(ingest_req, &cx, &mut deployment)?;

        let policy = PrivacyMaskPolicy::new(sensor, [128, 96], &[[0, 0, 64, 48]])?;
        let preview = preview_mask(&deployment, &policy)?;
        let _declared = declare_mask(&mut deployment, &policy, preview.approval, &cx)?;

        let plan = WatchPlan {
            import_identity: receipt.import_identity,
            interpretation: ComponentInterpretation::YCbCr,
            first_segment: 0,
            segment_count: 8,
            zones: vec![WatchZone {
                zone_id: "entry_zone".to_owned(),
                x: 70,
                y: 50,
                width: 52,
                height: 42,
            }],
            detector: WatchDetectorConfig::default(),
            tracker: WatchTrackerConfig {
                confirmation_hits: 2,
                maximum_missed_frames: 2,
                minimum_iou_ppm: 100_000,
            },
        };
        let mut report = WatchReport::analyze(&deployment, &plan, &WatchLimits::default(), &cx)?;
        let approvals: BTreeSet<ContentDigest> = report
            .candidates()
            .iter()
            .map(|c| c.proposal_digest())
            .collect();
        let published = report.publish(&mut deployment, &approvals, &cx)?;
        assert!(
            published >= 1,
            "fixture must publish at least one watch event"
        );
        drop(deployment);

        Ok(Self {
            dir,
            root,
            import_id: receipt.import_identity,
        })
    }

    fn root_str(&self) -> TestResult<&str> {
        self.root
            .to_str()
            .ok_or_else(|| "non-UTF-8 fixture root".into())
    }

    fn call_mcp(&self, extra_flags: &[&str], request_line: &str) -> TestResult<Value> {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_fss-mcp"));
        cmd.args(["--root", self.root_str()?, "--principal", PRINCIPAL]);
        for flag in extra_flags {
            cmd.arg(flag);
        }
        let mut child = cmd
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        {
            let mut stdin = child.stdin.take().ok_or("mcp stdin")?;
            writeln!(stdin, "{MCP_INIT}")?;
            writeln!(stdin, "{MCP_READY}")?;
            writeln!(stdin, "{request_line}")?;
        }
        let output = child.wait_with_output()?;
        assert!(
            output.status.success(),
            "fss-mcp exited {:?}: {}",
            output.status.code(),
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8(output.stdout)?;
        let last_line = stdout.lines().last().ok_or("missing mcp reply line")?;
        Ok(parse_mcp_reply(last_line)?)
    }
}

// Include directory timestamps to catch transient lock files, and hash journal
// contents so replacing a record with another of equal size cannot pass.
fn inventory(root: &Path) -> TestResult<Vec<(PathBuf, SystemTime, Option<ContentDigest>)>> {
    let mut paths = vec![root.to_path_buf()];
    let mut entries = Vec::new();
    while let Some(path) = paths.pop() {
        let metadata = fs::symlink_metadata(&path)?;
        let digest = if metadata.is_dir() {
            for child in fs::read_dir(&path)? {
                paths.push(child?.path());
            }
            None
        } else {
            assert!(metadata.is_file());
            Some(ContentDigest::sha256(&fs::read(&path)?))
        };
        entries.push((path, metadata.modified()?, digest));
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(entries)
}

fn assert_site_refusal(
    output: &std::process::Output,
    root: &str,
    requested: &str,
    operation: Option<&str>,
) -> TestResult<Value> {
    assert_eq!(output.status.code(), Some(5));
    assert!(output.stderr.is_empty());
    let wire = std::str::from_utf8(&output.stdout)?;
    assert!(!wire.contains(root));
    assert!(!wire.contains(requested));
    assert!(!wire.contains("sensor:porch-cam"));
    let value = parse_mcp_reply(wire)?;
    if let Some(operation) = operation {
        assert_eq!(text(&value, "schema")?, AgentResponseEnvelope::SCHEMA);
        assert_eq!(text(&value, "operationId")?, operation);
        assert_eq!(text(&value, "errorId")?, SITE_REFUSAL);
        assert_eq!(text(&value, "outcome")?, "refused");
        assert_eq!(text(&value, "recoveryClass")?, "never_unchanged");
        assert_eq!(text(&value, "safeRetry")?, "no");
        assert_eq!(field(&value, "resnapshotRequired")?, &Value::Bool(false));
        for key in [
            "payload",
            "outputAnchor",
            "sessionId",
            "missionId",
            "workspaceRevision",
        ] {
            assert_eq!(field(&value, key)?, &Value::Null);
        }
        // Only the registered input anchor identifies the observed deployment.
        assert_eq!(
            text(field(&value, "inputAnchor")?, "deploymentId")?,
            SITE_ID
        );
        assert_eq!(wire.matches(SITE_ID).count(), 1);
        assert!(array(&value, "degradation")?.iter().any(|entry| {
            entry
                .text()
                .is_some_and(|message| message.contains("omit --site"))
        }));
    } else {
        assert_eq!(text(&value, "schema")?, "fss.cli_diagnostic.v1");
        assert_eq!(text(&value, "error_id")?, SITE_REFUSAL);
        assert_eq!(
            text(&value, "correlation_id")?,
            format!("corr-fss-{SITE_REFUSAL}")
        );
        assert_eq!(text(&value, "exit_id")?, "EXIT-AGENT-REFUSED-005");
        assert_eq!(field(&value, "exit_code")?.integer(), Some(5));
        assert_eq!(field(&value, "effect_started")?, &Value::Bool(false));
        assert_eq!(field(&value, "retryable")?, &Value::Bool(false));
        assert_eq!(text(&value, "recovery_class")?, "never_unchanged");
        assert!(!wire.contains(SITE_ID));
        assert!(text(&value, "detail")?.contains("--site"));
        assert!(field(&value, "reason").is_err());
    }
    Ok(value)
}

fn check_bound_site_refusal(f: &RcT15Fixture, session_id: &str) -> TestResult {
    use fss_reference::agent_session::checkpoint::journal::{
        DurableSessionLimits, SessionRecoveryState, inspect_session_bytes,
    };
    use fss_reference::agent_session::work_claims::WorkClaimLimits;

    let sessions = f.root.join("agent/sessions");
    let journal = sessions.join("journal.fssj");
    let pin = sessions.join("ROOT");
    let inspect = || -> TestResult<SessionRecoveryState> {
        let state = inspect_session_bytes(
            &fs::read(&journal)?,
            DurableSessionLimits::default(),
            WorkClaimLimits::default(),
        )?;
        assert_eq!(state.inspection.incomplete_tail, None);
        assert_eq!(
            fs::read_to_string(&pin)?.trim_end(),
            state.inspection.root.to_text()
        );
        Ok(state)
    };
    // Atomic clock pin replacement also changes the containing directory's mtime.
    let unchanged_files = || -> TestResult<_> {
        let mut files = inventory(&f.root)?;
        files.retain(|(path, _, _)| path != &sessions && path != &journal && path != &pin);
        Ok(files)
    };
    let files = unchanged_files()?;
    let before = inspect()?;
    let wrong_site = "site:wrong-bound";
    let output = Command::new(env!("CARGO_BIN_EXE_fss"))
        .args([
            "session",
            "orient",
            "--json",
            "--root",
            f.root_str()?,
            "--principal",
            PRINCIPAL,
            "--session",
            session_id,
            "--site",
            wrong_site,
        ])
        .output()?;
    let refusal = assert_site_refusal(&output, f.root_str()?, wrong_site, Some("AOP-003"))?;
    assert!(!std::str::from_utf8(&output.stdout)?.contains(session_id));
    assert!(
        array(field(&refusal, "executionBoundary")?, "preservedTruth")?
            .iter()
            .any(|entry| entry
                .text()
                .is_some_and(|message| message.contains("clock")))
    );
    assert_eq!(unchanged_files()?, files);
    let after = inspect()?;
    assert_eq!(before.sessions.len(), after.sessions.len());
    let mut clock_records = None;
    for (previous, current) in before.sessions.iter().zip(&after.sessions) {
        if previous.session.session_id.as_str() != session_id {
            assert_eq!(previous, current);
            continue;
        }
        assert_eq!(previous.session, current.session);
        assert_eq!(previous.opening_digest, current.opening_digest);
        assert_eq!(previous.basis, current.basis);
        assert_eq!(previous.spent_tokens, current.spent_tokens);
        assert_eq!(previous.closed, current.closed);
        assert!(previous.last_observed_at <= current.last_observed_at);
        clock_records = Some(usize::from(
            previous.last_observed_at != current.last_observed_at,
        ));
    }
    assert_eq!(
        after.inspection.records,
        before.inspection.records
            + clock_records.ok_or("requested session missing from journal")?
    );
    assert_eq!(before.workspace_revisions, after.workspace_revisions);
    assert_eq!(
        before.workspace_checkpoint_digest,
        after.workspace_checkpoint_digest
    );
    assert_eq!(before.missions, after.missions);
    assert_eq!(before.claims, after.claims);
    assert_eq!(before.cases, after.cases);
    assert_eq!(before.follows, after.follows);
    assert_eq!(before.supervisions, after.supervisions);
    Ok(())
}

#[test]
fn compact_orientation_replays_exactly_across_fresh_processes() -> TestResult {
    let f = RcT15Fixture::build("compact-replay")?;
    let root = f.root_str()?;
    let before = inventory(&f.root)?;
    for view in ["pulse", "brief", "epistemic_map"] {
        let orient = |principal: &str, options: &[&str]| {
            Command::new(env!("CARGO_BIN_EXE_fss"))
                .current_dir(&f.dir)
                .env("FSS_COMPACT_ENVELOPE", "1")
                .args(["orient", "--json", "--root", root, "--principal", principal])
                .args(options)
                .output()
        };
        let full = orient(PRINCIPAL, &["--full", "--view", view])?;
        assert!(full.status.success());
        let original = parse_mcp_reply(std::str::from_utf8(&full.stdout)?)?;
        assert!(field(&original, "contractBasis")?.object().is_some());
        let compact = orient(PRINCIPAL, &["--compact", "--view", view])?;
        assert!(compact.status.success());
        let wire = String::from_utf8(compact.stdout)?;
        assert!(!wire.contains(root));
        let value = parse_mcp_reply(&wire)?;
        let request = format!(
            r#"{{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{{"name":"session_orient","arguments":{{"compact":true,"view":{}}}}}}}"#,
            quote(view)
        );
        let issued = f.call_mcp(&[], &request)?;
        let issued_content = array(field(&issued, "result")?, "content")?;
        assert_eq!(
            parse_mcp_reply(text(
                issued_content.first().ok_or("compact content")?,
                "text"
            )?)?,
            value
        );
        let offer = if view == "pulse" {
            assert!(
                wire.len() <= COMPACT_PULSE_MAX_BYTES,
                "deployment pulse measured {} bytes",
                wire.len()
            );
            field(&value, "hydration")?
        } else {
            assert!(wire.len() <= COMPACT_ENVELOPE_MAX_BYTES);
            field(field(&value, "hydrationHandles")?, "fullCapsule")?
        };
        assert_eq!(field(offer, "v")?.integer(), Some(2));
        let size = usize::try_from(
            field(offer, "fullBytes")?
                .integer()
                .ok_or("missing quote")?,
        )?;
        let native = full.stdout.strip_suffix(b"\n").ok_or("newline")?;
        assert_eq!(size, native.len());
        assert_eq!(
            field(offer, "estimatedTokens")?.integer(),
            Some(i128::try_from(size.div_ceil(4))?)
        );
        assert_eq!(
            text(offer, "answer")?,
            ContentDigest::sha256(native).to_text()
        );
        let limit = size.to_string();
        let replay = |who: &str, document: &str, cap: &str| {
            orient(
                who,
                &[
                    "--hydrate-compact",
                    document.trim_end(),
                    "--max-hydration-bytes",
                    cap,
                ],
            )
        };
        let hydrated = replay(PRINCIPAL, &wire, &limit)?;
        assert!(hydrated.status.success());
        assert_eq!(hydrated.stdout, full.stdout);
        let rpc = format!(
            r#"{{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{{"name":"session_orient","arguments":{{"hydrate_compact":{},"max_hydration_bytes":{limit}}}}}}}"#,
            quote(wire.trim_end())
        );
        let reply = f.call_mcp(&[], &rpc)?;
        let content = array(field(&reply, "result")?, "content")?;
        assert_eq!(
            parse_mcp_reply(text(content.first().ok_or("content")?, "text")?)?,
            original
        );
        let tampered = wire.replace("protectedWorlds", "otherWorlds");
        let old = wire.replace(r#""v":2"#, r#""v":1"#);
        let legacy = wire.replace(
            "fss.agent_response_compact_envelope.v1",
            "fss.agent_response_envelope.v1",
        );
        let wrong_basis = wire.replace(text(&value, "contractBasisDigest")?, "changed");
        let wrong_root = wire.replace(text(field(&value, "anchor")?, "root")?, "changed");
        let stale_basis = wire.replace(
            text(&value, "contractBasisDigest")?,
            &ContentDigest::sha256(b"stale basis").to_text(),
        );
        let stale_root = wire.replace(
            text(field(&value, "anchor")?, "root")?,
            &ContentDigest::sha256(b"stale root").to_text(),
        );
        let changed_view = if view == "pulse" {
            wire.replace("AVIEW-001", "AVIEW-002")
        } else {
            wire.replace(text(&value, "effectiveViewId")?, "AVIEW-001")
        };
        let stale = "ERR-AGENT-SESSION-STALE-001";
        // An untrusted price cannot turn malformed, legacy or foreign input
        // into advice to spend more, even with a deliberately short grant.
        for document in [
            &tampered,
            &legacy,
            &wrong_basis,
            &old,
            &stale_basis,
            &stale_root,
            &changed_view,
        ] {
            assert_ne!(document, &wire);
            let output = replay(PRINCIPAL, document, "1")?;
            assert_eq!(output.status.code(), Some(5));
            let refused = parse_mcp_reply(std::str::from_utf8(&output.stdout)?)?;
            assert_eq!(text(&refused, "errorId")?, stale);
            assert_eq!(field(&refused, "resnapshotRequired")?, &Value::Bool(true));
        }
        for (output, error) in [
            (replay("principal:foreign", &wire, &limit)?, stale),
            (replay("principal:foreign", &wire, "1")?, stale),
            (replay(PRINCIPAL, &legacy, &limit)?, stale),
            (replay(PRINCIPAL, &tampered, &limit)?, stale),
            (replay(PRINCIPAL, &wrong_basis, &limit)?, stale),
            (replay(PRINCIPAL, &wrong_root, &limit)?, stale),
            (replay(PRINCIPAL, &old, &limit)?, stale),
            (replay(PRINCIPAL, &changed_view, &limit)?, stale),
            (
                replay(PRINCIPAL, &wire, &(size - 1).to_string())?,
                "ERR-AGENT-CONTEXT-INCOMPLETE-001",
            ),
        ] {
            assert!(!output.status.success());
            let refused = parse_mcp_reply(std::str::from_utf8(&output.stdout)?)?;
            assert_eq!(text(&refused, "outcome")?, "refused");
            assert_eq!(text(&refused, "errorId")?, error);
            assert_eq!(
                field(&refused, "resnapshotRequired")?,
                &Value::Bool(error == stale)
            );
            assert_eq!(field(&refused, "payload")?, &Value::Null);
            // Even an early refusal verifies a fresh anchor. Charge its read
            // without claiming a context pack was compiled or published.
            let cost = field(field(&refused, "budgets")?, "consumed")?;
            for dimension in ["bytes", "storageOperations"] {
                assert!(field(cost, dimension)?.integer().is_some_and(|n| n > 0));
                assert_eq!(
                    field(cost, dimension)?,
                    field(field(field(&original, "budgets")?, "consumed")?, dimension)?
                );
            }
            assert_eq!(field(cost, "tokens")?.integer(), Some(0));
        }
        let mismatch = orient(
            PRINCIPAL,
            &[
                "--hydrate-compact",
                wire.trim_end(),
                "--max-hydration-bytes",
                &limit,
                "--site",
                "site:wrong",
            ],
        )?;
        assert_site_refusal(&mismatch, root, "site:wrong", Some("AOP-003"))?;
        assert_eq!(before, inventory(&f.root)?);
    }
    Ok(())
}

#[test]
fn compact_replay_rejects_other_deployments_and_privacy_drift() -> TestResult {
    let original = RcT15Fixture::build("original")?;
    let other = RcT15Fixture::build_at("other", "site:rc-t15-other")?;
    let read = |site: &RcT15Fixture, args: &[&str]| -> TestResult<std::process::Output> {
        Ok(Command::new(env!("CARGO_BIN_EXE_fss"))
            .current_dir(&site.dir)
            .args([
                "orient",
                "--json",
                "--root",
                site.root_str()?,
                "--principal",
                PRINCIPAL,
            ])
            .args(args)
            .output()?)
    };
    let issued = read(
        &original,
        &["--compact", "--view", "brief", "--budget-tokens", "1600"],
    )?;
    assert!(issued.status.success());
    let wire = String::from_utf8(issued.stdout)?;
    let verify = |site: &RcT15Fixture, grant: &str, expect_match: bool| -> TestResult {
        let before = inventory(&site.root)?;
        let reply = read(
            site,
            &[
                "--hydrate-compact",
                wire.trim_end(),
                "--max-hydration-bytes",
                grant,
            ],
        )?;
        let value = parse_mcp_reply(std::str::from_utf8(&reply.stdout)?)?;
        assert_eq!(reply.status.success(), expect_match);
        if expect_match {
            assert_eq!(text(&value, "outcome")?, "ok");
            assert_eq!(
                field(field(field(&value, "budgets")?, "requested")?, "tokens")?.integer(),
                Some(1600)
            );
        } else {
            assert_eq!(text(&value, "errorId")?, "ERR-AGENT-SESSION-STALE-001");
            assert_eq!(field(&value, "resnapshotRequired")?, &Value::Bool(true));
            assert_eq!(field(&value, "payload")?, &Value::Null);
        }
        assert_eq!(before, inventory(&site.root)?);
        Ok(())
    };
    verify(&original, "1048576", true)?;
    verify(&other, "1048576", false)?;
    verify(&other, "1", false)?;

    let cx = RcT15Fixture::context(&original.root)?;
    let mut deployment = ReferenceDeployment::open(&original.root, SITE_ID, &cx)?;
    let mask = PrivacyMaskPolicy::new(
        SensorId::parse("sensor:porch-cam")?,
        [128, 96],
        &[[0, 0, 68, 48]],
    )?;
    let preview = preview_mask(&deployment, &mask)?;
    assert!(preview.replaces.is_some());
    declare_mask(&mut deployment, &mask, preview.approval, &cx)?;
    drop(deployment);
    verify(&original, "1", false)?;
    verify(&original, "1048576", false)
}

#[test]
fn rc_t15_compact_envelopes_meet_byte_budgets_and_preserve_compression_receipt() -> TestResult {
    let t0 = Instant::now();
    let f = RcT15Fixture::build("compact-env")?;
    let fss = env!("CARGO_BIN_EXE_fss");

    // 1. Measure full vs compact `session open --json`.
    let full_open_out = Command::new(fss)
        .args([
            "session",
            "open",
            "--json",
            "--root",
            f.root_str()?,
            "--site",
            SITE_ID,
            "--principal",
            PRINCIPAL,
            "--mission-text",
            "Monitor porch entry zone",
            "--objective",
            "Verify compact wire envelopes and contractBasis elision",
        ])
        .output()?;
    assert_eq!(
        full_open_out.status.code(),
        Some(0),
        "full session open failed: {}",
        String::from_utf8_lossy(&full_open_out.stdout)
    );
    let full_open_str = String::from_utf8(full_open_out.stdout)?;
    let full_open_bytes = full_open_str.len();

    let compact_open_out = Command::new(fss)
        .args([
            "session",
            "open",
            "--json",
            "--compact",
            "--root",
            f.root_str()?,
            "--site",
            SITE_ID,
            "--principal",
            PRINCIPAL,
            "--mission-text",
            "Monitor porch entry zone",
            "--objective",
            "Verify compact wire envelopes and contractBasis elision",
        ])
        .output()?;
    assert_eq!(
        compact_open_out.status.code(),
        Some(0),
        "compact session open failed: {}",
        String::from_utf8_lossy(&compact_open_out.stdout)
    );
    let compact_open_str = String::from_utf8(compact_open_out.stdout)?;
    let compact_open_bytes = compact_open_str.len();
    assert!(
        compact_open_bytes <= COMPACT_ENVELOPE_MAX_BYTES,
        "session.open --compact exceeded 4,096 B ceiling: {compact_open_bytes} B (full={full_open_bytes} B)\n{compact_open_str}"
    );
    assert!(
        compact_open_bytes < full_open_bytes,
        "compact session.open ({compact_open_bytes} B) must shrink below full ({full_open_bytes} B)"
    );

    let open_json = parse_mcp_reply(&compact_open_str)?;
    assert_eq!(
        text(&open_json, "schema")?,
        fss_cli::compact_envelope::COMPACT_RESPONSE_ENVELOPE_SCHEMA
    );
    assert_eq!(
        text(&open_json, "fullSchema")?,
        AgentResponseEnvelope::SCHEMA
    );
    assert_eq!(text(&open_json, "wireProfile")?, "compact");
    assert_eq!(text(&open_json, "operationId")?, "AOP-001");
    let open_basis_digest = text(&open_json, "contractBasisDigest")?.to_owned();
    assert!(
        open_basis_digest.starts_with("sha256:"),
        "expected sha256 contractBasisDigest, got {open_basis_digest}"
    );
    // Full 7-digest ContractBasis MUST be present ONCE on session.open.
    let basis_obj = field(&open_json, "contractBasis")?;
    assert_eq!(text(basis_obj, "schema")?, "fss.agent_contract_basis.v1");
    for digest_key in [
        "schemaCatalogDigest",
        "operationRegistryDigest",
        "viewRegistryDigest",
        "capabilityRegistryDigest",
        "errorRegistryDigest",
        "costRegistryDigest",
    ] {
        assert!(
            text(basis_obj, digest_key)?.starts_with("sha256:"),
            "missing 7-digest contractBasis field `{digest_key}`"
        );
    }
    let session_id = text(&open_json, "sessionId")?.to_owned();

    // An existing session cannot be recovered by another open.
    let open_receipt = field(&open_json, "compressionReceipt")?;
    assert_eq!(
        text(open_receipt, "schema")?,
        "fss.semantic_compression_receipt.v1"
    );
    assert!(text(open_receipt, "receiptDigest")?.starts_with("sha256:"));
    let open_handles = field(&open_json, "hydrationHandles")?;
    let opening = field(open_handles, "fullCapsule")?;
    assert_eq!(text(opening, "status")?, "resnapshot_required");
    assert!(!compact_open_str.contains("fss session open"));

    // 2. Subsequent `fss session orient --json --compact` omits full contractBasis,
    //    carries the matching digest and reports the clock admission constraint.
    let compact_orient_out = Command::new(fss)
        .args([
            "session",
            "orient",
            "--json",
            "--compact",
            "--root",
            f.root_str()?,
            "--site",
            SITE_ID,
            "--principal",
            PRINCIPAL,
            "--session",
            &session_id,
        ])
        .output()?;
    assert_eq!(
        compact_orient_out.status.code(),
        Some(0),
        "compact session orient failed: {}",
        String::from_utf8_lossy(&compact_orient_out.stdout)
    );
    let compact_orient_str = String::from_utf8(compact_orient_out.stdout)?;
    let compact_orient_bytes = compact_orient_str.len();
    assert!(
        compact_orient_bytes <= COMPACT_ENVELOPE_MAX_BYTES,
        "session.orient --compact exceeded 4,096 B ceiling: {compact_orient_bytes} B\n{compact_orient_str}"
    );
    let orient_json = parse_mcp_reply(&compact_orient_str)?;
    assert_eq!(text(&orient_json, "operationId")?, "AOP-003");
    assert_eq!(
        text(&orient_json, "contractBasisDigest")?,
        open_basis_digest.as_str(),
        "orient contractBasisDigest must match session.open"
    );
    assert!(
        orient_json
            .object()
            .is_some_and(|o| !o.contains_key("contractBasis")),
        "orient --compact must elide full contractBasis after session.open"
    );
    let orient_handles = field(&orient_json, "hydrationHandles")?;
    assert_eq!(
        text(field(orient_handles, "contractBasis")?, "via")?,
        "fullCapsule"
    );
    assert_eq!(
        text(field(orient_handles, "fullCapsule")?, "status")?,
        "resnapshot_required"
    );
    let orient_payload = field(&orient_json, "payload")?;
    assert!(field(orient_payload, "protectedWorlds")?.array().is_some());
    assert!(field(orient_payload, "coverageGaps")?.array().is_some());
    assert!(field(orient_payload, "obligations")?.array().is_some());
    assert!(field(orient_payload, "contradictions")?.array().is_some());

    // 3. `fss session orient --json --view pulse --compact` <= 1,536 B!
    let pulse_out = Command::new(fss)
        .args([
            "session",
            "orient",
            "--json",
            "--compact",
            "--view",
            "pulse",
            "--root",
            f.root_str()?,
            "--site",
            SITE_ID,
            "--principal",
            PRINCIPAL,
            "--session",
            &session_id,
        ])
        .output()?;
    assert_eq!(
        pulse_out.status.code(),
        Some(0),
        "compact pulse orient failed: {}",
        String::from_utf8_lossy(&pulse_out.stdout)
    );
    let pulse_str = String::from_utf8(pulse_out.stdout)?;
    let pulse_bytes = pulse_str.len();
    assert!(
        pulse_bytes <= COMPACT_PULSE_MAX_BYTES,
        "pulse --compact exceeded 1,536 B ceiling: {pulse_bytes} B\n{pulse_str}"
    );
    let pulse_json = parse_mcp_reply(&pulse_str)?;
    assert_eq!(text(&pulse_json, "wireProfile")?, "compact_pulse");
    assert_eq!(
        text(field(&pulse_json, "hydration")?, "status")?,
        "resnapshot_required"
    );
    let before = inventory(&f.root)?;
    let journal_records = || -> TestResult<usize> {
        let bytes = fs::read(f.root.join("agent/sessions/journal.fssj"))?;
        let journal = fss_ledger::recover_bytes(&bytes)?;
        assert_eq!(journal.incomplete_tail(), None);
        Ok(journal.records().len())
    };
    let committed_records = journal_records()?;
    assert!(committed_records > 0);
    for session_wire in [&compact_open_str, &compact_orient_str, &pulse_str] {
        let replay = Command::new(fss)
            .current_dir(&f.dir)
            .args([
                "orient",
                "--json",
                "--root",
                f.root_str()?,
                "--principal",
                PRINCIPAL,
                "--hydrate-compact",
                session_wire.trim_end(),
                "--max-hydration-bytes",
                "1048576",
            ])
            .output()?;
        assert!(!replay.status.success());
        let refused = parse_mcp_reply(std::str::from_utf8(&replay.stdout)?)?;
        assert_eq!(text(&refused, "outcome")?, "refused");
        assert_eq!(field(&refused, "payload")?, &Value::Null);
        assert_eq!(field(&refused, "resnapshotRequired")?, &Value::Bool(true));
        assert_eq!(journal_records()?, committed_records);
        assert_eq!(before, inventory(&f.root)?);
    }
    check_bound_site_refusal(&f, &session_id)?;
    assert_eq!(
        text(&pulse_json, "contractBasisDigest")?,
        open_basis_digest.as_str()
    );
    assert!(field(&pulse_json, "protectedWorlds")?.array().is_some());
    assert!(field(&pulse_json, "coverageGaps")?.array().is_some());
    assert!(field(&pulse_json, "obligations")?.array().is_some());
    assert!(field(&pulse_json, "contradictions")?.array().is_some());
    assert!(field(&pulse_json, "compressionReceipt")?.object().is_some());

    // 4. FSS_COMPACT_ENVELOPE=1 activates compact mode and --full overrides it back to full schema.
    let env_compact = Command::new(fss)
        .env("FSS_COMPACT_ENVELOPE", "1")
        .args(["orient", "--json", "--root", f.root_str()?])
        .output()?;
    assert_eq!(env_compact.status.code(), Some(0));
    let env_compact_str = String::from_utf8(env_compact.stdout)?;
    assert!(env_compact_str.len() <= COMPACT_ENVELOPE_MAX_BYTES);

    emit_jsonl(&JsonlRecord {
        test_name: "rc_t15_compact_envelopes_meet_byte_budgets_and_preserve_compression_receipt",
        step_id: "compact_envelope_budgets",
        plane: "cognition",
        latency_ms: u64::try_from(t0.elapsed().as_millis()).unwrap_or(0),
        input_digest: &ContentDigest::sha256(full_open_str.as_bytes()).to_text(),
        output_digest: &ContentDigest::sha256(pulse_str.as_bytes()).to_text(),
        outcome: "pass",
        error_code: "",
        detail: &format!(
            "full_open={full_open_bytes}B, compact_open={compact_open_bytes}B (<=4096), compact_orient={compact_orient_bytes}B (<=4096), compact_pulse={pulse_bytes}B (<=1536), journal_records_unchanged={committed_records}"
        ),
    })?;
    Ok(())
}

#[test]
fn rc_t15_visual_hydration_refuses_without_opt_in_and_zeroes_magenta_mask_canary() -> TestResult {
    let t0 = Instant::now();
    let f = RcT15Fixture::build("visual-privacy")?;

    let crop_call = format!(
        r#"{{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{{"name":"query","arguments":{{"target":"evidence-hydration","level":"H3","import_id":{},"segment_indices":[0],"crop_box":"16,8,96,72","max_h3_frames":1}}}}}}"#,
        quote(&f.import_id.to_text()),
    );

    // 1. Adversarial refusal: WITHOUT `--allow-visual-hydration` (even WITH capability grant),
    //    must refuse fail-closed with ERR-CAPABILITY-DENIED-001 and zero image blocks!
    let denied = f.call_mcp(&["--grant-capability", CAP_AGENT_HYDRATE_H3], &crop_call)?;
    let denied_res = field(&denied, "result")?;
    assert_eq!(field(denied_res, "isError")?.boolean(), Some(true));
    let denied_content = array(denied_res, "content")?;
    assert_eq!(denied_content.len(), 1);
    assert!(
        text(&denied_content[0], "text")?.contains(ERR_CAPABILITY_DENIED),
        "expected {ERR_CAPABILITY_DENIED} without --allow-visual-hydration"
    );

    // 2. Authorized visual hydration WITH `--allow-visual-hydration` + `CAP-AGENT-HYDRATE-H3-001`:
    //    decode returned base64 JPEG crop and prove 0 bright canary pixels leak inside (0..48, 0..40).
    let allowed = f.call_mcp(
        &[
            "--allow-visual-hydration",
            "--grant-capability",
            CAP_AGENT_HYDRATE_H3,
        ],
        &crop_call,
    )?;
    let ok_res = field(&allowed, "result")?;
    assert_eq!(field(ok_res, "isError")?.boolean(), Some(false));
    let content = array(ok_res, "content")?;
    assert_eq!(content.len(), 2, "expected text + image MCP content blocks");
    assert_eq!(text(&content[1], "type")?, "image");
    assert_eq!(text(&content[1], "mimeType")?, "image/jpeg");
    let jpeg_bytes = decode_base64(text(&content[1], "data")?)?;

    // Pure-Rust JPEG decode: verify 96x72 crop dimensions and 0 canary pixels in masked (0..48, 0..40).
    let jpeg_digest = ContentDigest::sha256(&jpeg_bytes);
    let limits = DecodeLimits::default();
    let mut budget = DecodeBudget::new(limits.luma_work_bound());
    let decoded = decode_luma_v1(
        &jpeg_bytes,
        jpeg_digest.bytes(),
        ComponentInterpretation::YCbCr,
        limits,
        &mut budget,
    )?;
    assert_eq!(decoded.dimensions(), [96, 72]);
    let pixels = decoded.pixels();
    let mut max_masked_luma = 0_u8;
    for y in 0..40_usize {
        for x in 0..48_usize {
            let luma = pixels[y * 96 + x];
            if luma > max_masked_luma {
                max_masked_luma = luma;
            }
            assert!(
                luma <= 28,
                "INV-017 canary leak at crop ({x},{y}): luma={luma}, expected near MASK_FILL_LUMA={MASK_FILL_LUMA}"
            );
        }
    }

    emit_jsonl(&JsonlRecord {
        test_name: "rc_t15_visual_hydration_refuses_without_opt_in_and_zeroes_magenta_mask_canary",
        step_id: "h3_privacy_mask_canary_proof",
        plane: "authority",
        latency_ms: u64::try_from(t0.elapsed().as_millis()).unwrap_or(0),
        input_digest: &f.import_id.to_text(),
        output_digest: &jpeg_digest.to_text(),
        outcome: "pass",
        error_code: "",
        detail: &format!(
            "refused without --allow-visual-hydration ({ERR_CAPABILITY_DENIED}); authorized H3 crop decoded 96x72 JPEG with max_masked_luma={max_masked_luma}<=28 (0 canary pixels leaked)"
        ),
    })?;
    Ok(())
}

#[test]
fn rc_t15_cli_ux_doctor_envelope_site_filter_budget_name_and_mcp_15_target_parity() -> TestResult {
    let t0 = Instant::now();
    let f = RcT15Fixture::build("cli-ux")?;
    let fss = env!("CARGO_BIN_EXE_fss");
    let root_repo = repo_root()?;

    // 1. `fss doctor --json --envelope` wraps fss.doctor.v1 in schema-valid AgentResponseEnvelope!
    let doc_env = Command::new(fss)
        .args([
            "doctor",
            "--json",
            "--envelope",
            "--root",
            f.root_str()?,
            "--site",
            SITE_ID,
            "--principal",
            PRINCIPAL,
        ])
        .output()?;
    assert!(
        matches!(doc_env.status.code(), Some(0) | Some(3)),
        "fss doctor --envelope unexpected exit {:?}: {}",
        doc_env.status.code(),
        String::from_utf8_lossy(&doc_env.stdout)
    );
    let doc_env_str = String::from_utf8(doc_env.stdout)?;
    let doc_parsed = parse_mcp_reply(&doc_env_str)?;
    assert_eq!(text(&doc_parsed, "schema")?, AgentResponseEnvelope::SCHEMA);
    assert_eq!(text(&doc_parsed, "operationId")?, "AOP-014");
    assert_eq!(text(&doc_parsed, "payloadSchema")?, "fss.doctor.v1");
    assert_eq!(
        text(field(&doc_parsed, "payload")?, "schema")?,
        "fss.doctor.v1"
    );

    // Also verify no-root `fss doctor --json --envelope` exits 0 and wraps fss.doctor.v1 cleanly.
    let doc_noroot = Command::new(fss)
        .args(["doctor", "--json", "--envelope"])
        .output()?;
    assert_eq!(doc_noroot.status.code(), Some(0));
    let doc_noroot_parsed = parse_mcp_reply(&String::from_utf8(doc_noroot.stdout)?)?;
    assert_eq!(text(&doc_noroot_parsed, "operationId")?, "AOP-014");
    assert_eq!(text(&doc_noroot_parsed, "payloadSchema")?, "fss.doctor.v1");

    // Validate doctor envelope against schemas/agent_response_envelope.v1.json via json_instance_validate.py.
    let tmp_doc = f.dir.join("doctor_envelope.json");
    fs::write(&tmp_doc, &doc_env_str)?;
    let py_val = Command::new("python3")
        .current_dir(&root_repo)
        .args([
            "scripts/json_instance_validate.py",
            "schemas/agent_response_envelope.v1.json",
            tmp_doc.to_str().ok_or("utf8 tmp_doc")?,
        ])
        .output()?;
    assert!(
        py_val.status.success(),
        "doctor AgentResponseEnvelope failed schema validation: {}{}",
        String::from_utf8_lossy(&py_val.stdout),
        String::from_utf8_lossy(&py_val.stderr)
    );

    // 2. Uniform `--site` mismatch refuses fail-closed across doctor, status, orient, session open.
    let wrong_site = "site:wrong-property-99";
    let before = inventory(&f.root)?;
    for (operation, args) in [
        (
            None,
            vec![
                "doctor",
                "--json",
                "--root",
                f.root_str()?,
                "--site",
                wrong_site,
            ],
        ),
        (
            None,
            vec![
                "status",
                "--json",
                "--root",
                f.root_str()?,
                "--site",
                wrong_site,
            ],
        ),
        (
            Some("AOP-003"),
            vec![
                "orient",
                "--json",
                "--root",
                f.root_str()?,
                "--site",
                wrong_site,
            ],
        ),
        (
            Some("AOP-001"),
            vec![
                "session",
                "open",
                "--json",
                "--root",
                f.root_str()?,
                "--site",
                wrong_site,
                "--mission-text",
                "m",
                "--objective",
                "o",
            ],
        ),
    ] {
        let out = Command::new(fss).args(&args).output()?;
        assert_site_refusal(&out, f.root_str()?, wrong_site, operation)?;
        assert_eq!(before, inventory(&f.root)?, "mutation during {args:?}");
    }

    // 3. Known command name is NOT redacted to `[redacted]` on unknown option error.
    let bogus = Command::new(fss).args(["session", "--bogus"]).output()?;
    assert_ne!(bogus.status.code(), Some(0));
    let bogus_err = String::from_utf8_lossy(&bogus.stderr);
    assert!(
        bogus_err.contains("\"command\":\"session\""),
        "known command `session` must not be redacted: {bogus_err}"
    );
    assert!(
        !bogus_err.contains("\"command\":\"[redacted]\""),
        "known command must not appear as [redacted]: {bogus_err}"
    );

    // 4. Exact tripped budget name (`max_tensor_bytes` vs `max_macs`) in RgbInferenceError.
    let err_bytes = RgbInferenceError::Execution(ExecError::BudgetExceeded {
        macs: 100,
        max_macs: 1_000,
        bytes: 2_048,
        max_bytes: 1_024,
    })
    .to_string();
    assert!(
        err_bytes.contains("max_tensor_bytes") && !err_bytes.contains("and max_macs"),
        "expected exact tripped max_tensor_bytes: {err_bytes}"
    );
    let err_macs = RgbInferenceError::Execution(ExecError::BudgetExceeded {
        macs: 5_000,
        max_macs: 1_000,
        bytes: 512,
        max_bytes: 1_024,
    })
    .to_string();
    assert!(
        err_macs.contains("max_macs") && !err_macs.contains("max_tensor_bytes"),
        "expected exact tripped max_macs: {err_macs}"
    );

    // 5. Verify 15/15 MCP `query` target parity from live fss-mcp schema resource.
    let query_schema_reply = f.call_mcp(
        &[],
        r#"{"jsonrpc":"2.0","id":9,"method":"resources/read","params":{"uri":"fss://schemas/tools/query.json"}}"#,
    )?;
    let contents = array(field(&query_schema_reply, "result")?, "contents")?;
    let schema_text = text(&contents[0], "text")?;
    let schema_json = parse_mcp_reply(schema_text)?;
    let target_enum = array(
        field(
            field(field(&schema_json, "inputSchema")?, "properties")?,
            "target",
        )?,
        "enum",
    )?;
    let exposed: BTreeSet<&str> = target_enum.iter().filter_map(Value::text).collect();
    let expected: BTreeSet<&str> = [
        "events",
        "footage",
        "recordings",
        "onvif",
        "qsr",
        "tracks",
        "reports",
        "evidence-hydration",
        "sources",
        "localizations",
        "cameras",
        "graph",
        "fusion",
        "holds",
        "privacy-masks",
    ]
    .into_iter()
    .collect();
    assert_eq!(
        exposed, expected,
        "fss-mcp query tool must expose exact 15/15 query targets"
    );

    emit_jsonl(&JsonlRecord {
        test_name: "rc_t15_cli_ux_doctor_envelope_site_filter_budget_name_and_mcp_15_target_parity",
        step_id: "cli_ux_and_mcp_15_parity",
        plane: "support",
        latency_ms: u64::try_from(t0.elapsed().as_millis()).unwrap_or(0),
        input_digest: &ContentDigest::sha256(doc_env_str.as_bytes()).to_text(),
        output_digest: &ContentDigest::sha256(schema_text.as_bytes()).to_text(),
        outcome: "pass",
        error_code: "",
        detail: "verified doctor AgentResponseEnvelope schema conformance, --site fail-closed across 4 commands, non-redacted command name, tripped budget names, and 15/15 MCP query targets",
    })?;
    Ok(())
}
