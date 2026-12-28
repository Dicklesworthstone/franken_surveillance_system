#![forbid(unsafe_code)]
//! E2E contract & adversarial privacy tests for H2 (structured analytic) and H3 (redacted visual)
//! hydration over both `fss` CLI and `fss-mcp` JSON-RPC 2.0 stdio transport.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use fss_cli::crosswalk::response::{ResponseStatus, validate_live_response};
use fss_cli::escape_json_str;
use fss_cli::query_cmd::hydration::{
    CAP_AGENT_HYDRATE_H2, CAP_AGENT_HYDRATE_H3, ERR_CAPABILITY_DENIED, ERR_HYDRATION_BOUNDS,
    H2_PAYLOAD_SCHEMA, H2_RECEIPT_DOMAIN, H3_PAYLOAD_SCHEMA, H3_RECEIPT_DOMAIN, decode_base64,
};
use fss_codec_jpeg_encode::{EncodeBudget, EncodeConfig, EncodeLimits, PixelFormat, encode_jpeg};
use fss_codec_mjpeg::{ComponentInterpretation, DecodeBudget, DecodeLimits, decode_luma_v1};
use fss_core::json_input::{Value, parse_mcp_reply};
use fss_core::{
    AgentView, BudgetVector, ContentDigest, ContextAuthority, HydrationLevel, OperationId,
    PrincipalId, RootAuthoritySpec, SensorId, StreamId, TimestampNs,
};
use fss_reference::agent_follow::{AnchorToken, snapshot_anchor_token};
use fss_reference::agent_orient::{OrientLimits, read_deployment};
use fss_reference::deployment_session::evidence_hydration::{
    EvidenceHydrationRequest, hydrate_event_evidence,
};
use fss_reference::deployment_session::{OpenSessionRequest, SESSION_LEASE_NS, open_session};
use fss_reference::ingest::file_adapter::{FileIngestAdapter, FileIngestLimits, FileIngestRequest};
use fss_reference::ingest::privacy_mask::{
    MASK_FILL_LUMA, PrivacyMaskPolicy, declare_mask, preview_mask,
};
use fss_reference::ingest::recorded_watch::{
    WatchDetectorConfig, WatchLimits, WatchPlan, WatchReport, WatchTrackerConfig, WatchZone,
};
use fss_reference::{ADP_REPLAY_ROW_ID, ReferenceDeployment, ReplayCx, ReplayIoAuthority};

#[path = "hydration_h2_h3_contract/profile.rs"]
mod profile;

type Test<T = ()> = Result<T, Box<dyn Error>>;
static SEQ: AtomicU64 = AtomicU64::new(0);

const PRINCIPAL: &str = "principal:hydration-e2e-owner";
const INIT: &str = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"hydration-e2e","version":"1"}}}"#;
const READY: &str = r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;

fn quote(s: &str) -> String {
    format!("\"{}\"", escape_json_str(s))
}

fn field<'a>(v: &'a Value, name: &str) -> Test<&'a Value> {
    v.object()
        .and_then(|o| o.get(name))
        .ok_or_else(|| format!("missing field {name}").into())
}

fn text<'a>(v: &'a Value, name: &str) -> Test<&'a str> {
    field(v, name)?
        .text()
        .ok_or_else(|| format!("field {name} is not text").into())
}

fn array<'a>(v: &'a Value, name: &str) -> Test<&'a [Value]> {
    field(v, name)?
        .array()
        .ok_or_else(|| format!("field {name} is not an array").into())
}

fn authority_snapshot(root: &Path) -> Test<BTreeMap<PathBuf, Vec<u8>>> {
    let mut out = BTreeMap::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(path) = stack.pop() {
        let meta = fs::symlink_metadata(&path)?;
        let rel = path.strip_prefix(root)?.to_path_buf();
        if meta.is_dir() {
            for entry in fs::read_dir(&path)? {
                stack.push(entry?.path());
            }
        } else if meta.is_file() {
            out.insert(rel, fs::read(&path)?);
        }
    }
    Ok(out)
}

fn encode_scene_frame(frame_idx: u32) -> Test<Vec<u8>> {
    let (w, h) = (128_u32, 96_u32);
    let mut rgb = vec![0_u8; (w as usize) * (h as usize) * 3];
    for y in 0..h {
        for x in 0..w {
            let idx = ((y as usize) * (w as usize) + (x as usize)) * 3;
            if x < 64 && y < 48 {
                // Bright 255 sensitive zone covered by PrivacyMaskPolicy (0,0,64,48).
                rgb[idx..idx + 3].copy_from_slice(&[255, 255, 255]);
            } else if frame_idx >= 3 {
                // Moving foreground box inside unmasked WatchZone (70, 50, 52, 42).
                let bx = 76 + (frame_idx - 3);
                if x >= bx && x < bx + 24 && (56..80).contains(&y) {
                    rgb[idx..idx + 3].copy_from_slice(&[245, 240, 235]);
                } else {
                    rgb[idx..idx + 3].copy_from_slice(&[100, 120, 85]);
                }
            } else {
                // Clean background frames 0..3 for foreground background model.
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

#[derive(Clone, Copy)]
enum SessionClock {
    Evidence,
    Runtime,
}

struct E2eFixture {
    dir: PathBuf,
    root: PathBuf,
    import_id: ContentDigest,
    event_id: String,
    revision_digest: ContentDigest,
    policy_digest: ContentDigest,
    anchor: String,
    session_id: String,
    descriptor_digest: Option<String>,
}

impl Drop for E2eFixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

impl E2eFixture {
    fn build(tag: &str, clock: SessionClock) -> Test<Self> {
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "fss-hydration-e2e-{tag}-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir)?;
        let root = dir.join("deployment");

        let authority = ContextAuthority::new_root(RootAuthoritySpec {
            trace_id: "trace:hydration-e2e".into(),
            operation_id: OperationId::parse("operation:hydration-e2e")?,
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
            anchor_universe: ContentDigest::sha256(b"hydration-e2e"),
            generation: 1,
        })?;
        let cx = ReplayCx::new(ReplayIoAuthority::from_context_authority(
            &authority,
            root.clone(),
        )?);
        let mut deployment = ReferenceDeployment::open(&root, "site:hydration-e2e", &cx)?;

        // 1. Write and ingest a real 8-frame MJPEG recording.
        let mut mjpeg = Vec::new();
        for i in 0..8_u32 {
            mjpeg.extend_from_slice(&encode_scene_frame(i)?);
        }
        let mjpeg_path = dir.join("watch_scene.mjpeg");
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

        // 2. Declare active PrivacyMaskPolicy on (0, 0, 64, 48).
        let policy = PrivacyMaskPolicy::new(sensor, [128, 96], &[[0, 0, 64, 48]])?;
        let preview = preview_mask(&deployment, &policy)?;
        let declared = declare_mask(&mut deployment, &policy, preview.approval, &cx)?;

        // 3. Run native recorded watch and publish a real watch event with track provenance.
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
        assert!(
            !report.candidates().is_empty(),
            "watch fixture must produce at least one real track candidate"
        );
        let approvals: BTreeSet<ContentDigest> = report
            .candidates()
            .iter()
            .map(|c| c.proposal_digest())
            .collect();
        let published = report.publish(&mut deployment, &approvals, &cx)?;
        assert!(published >= 1);

        let snapshot = read_deployment(&root, &OrientLimits::default())?;
        let retained_event = snapshot
            .events
            .first()
            .ok_or("expected published watch event")?;
        let event_id = retained_event.event.event_id.as_str().to_owned();
        let revision_digest = retained_event.revision_digest;
        let anchor = snapshot_anchor_token(&snapshot);

        drop(deployment);

        // 4. The success contract discovers its actual H0 descriptor through the native
        // evidence-clock owner. Descriptor expiry comes from the real seven-day session.
        // A separate runtime-clock fixture exercises the explicit read-only refusal below.
        let (session_id, descriptor_digest) = match clock {
            SessionClock::Evidence => {
                let principal = PrincipalId::parse(PRINCIPAL)?;
                let opened = open_session(
                    &root,
                    &OpenSessionRequest {
                        mission: "Investigate entry_zone motion with H2/H3 hydration".into(),
                        objective: "Verify track trajectory and privacy-masked keyframe".into(),
                        principal: principal.clone(),
                        view: AgentView::Brief,
                        token_budget: 100_000,
                    },
                )?;
                assert_eq!(
                    opened.session.expires_at_ns - opened.session.created_at_ns,
                    SESSION_LEASE_NS
                );
                let h0 = hydrate_event_evidence(
                    &root,
                    &EvidenceHydrationRequest {
                        session_id: opened.session.session_id.clone(),
                        principal,
                        generation: opened.session.symbol_table_generation,
                        event_id: retained_event.event.event_id.clone(),
                        expected_revision: revision_digest,
                        expected_anchor: AnchorToken::parse(&anchor).ok_or("fixture anchor")?,
                        expected_descriptor: None,
                        level: HydrationLevel::H0,
                        budget_tokens: 5_000,
                        continuation: None,
                    },
                    &|| false,
                )?;
                h0.response.validate_for(&h0.request, &h0.descriptor)?;
                assert_eq!(h0.session.expires_at_ns, opened.session.expires_at_ns);
                (
                    h0.session.session_id.as_str().to_owned(),
                    Some(h0.descriptor.descriptor_digest.to_text()),
                )
            }
            SessionClock::Runtime => {
                // This is the real CLI runtime owner, not a fabricated clock or descriptor.
                let output = Command::new(env!("CARGO_BIN_EXE_fss"))
                    .args([
                        "session",
                        "open",
                        "--json",
                        "--root",
                        root.to_str().ok_or("utf8 root")?,
                        "--principal",
                        PRINCIPAL,
                        "--mission-text",
                        "Inspect explicit runtime-session hydration refusal",
                        "--objective",
                        "Withhold media when read-only session admission is unavailable",
                        "--budget-tokens",
                        "100000",
                    ])
                    .output()?;
                assert_eq!(
                    output.status.code(),
                    Some(0),
                    "runtime session open failed: {}",
                    String::from_utf8_lossy(&output.stdout)
                );
                let opened = parse_mcp_reply(&String::from_utf8(output.stdout)?)?;
                validate_live_response(
                    opened.object().ok_or("session response")?,
                    Some(ResponseStatus::Process(output.status.code())),
                )?;
                (text(&opened, "sessionId")?.to_owned(), None)
            }
        };

        Ok(Self {
            dir,
            root,
            import_id: receipt.import_identity,
            event_id,
            revision_digest,
            policy_digest: declared.policy_digest,
            anchor,
            session_id,
            descriptor_digest,
        })
    }

    fn compare_event_transports(&self, level: &str, expected: &Value) -> Test {
        use fss_cli::event_hydration_query_cmd::{
            execute_event_hydration_query, parse_event_hydration_query_args,
        };
        let descriptor = self.descriptor_digest.as_deref().ok_or("H0 required")?;
        let revision = self.revision_digest.to_text();
        let mut argv = vec![
            "query",
            "--json",
            "--target",
            "evidence-hydration",
            "--root",
            self.root.to_str().ok_or("utf8")?,
            "--principal",
            PRINCIPAL,
            "--session",
            &self.session_id,
            "--event-id",
            &self.event_id,
            "--revision-digest",
            &revision,
            "--descriptor-digest",
            descriptor,
            "--anchor",
            &self.anchor,
            "--level",
            level,
        ];
        let other = match level {
            "H2" => {
                argv.extend(["--capability", CAP_AGENT_HYDRATE_H2]);
                let args = format!(
                    r#"{{"target":"evidence-hydration","level":"H2","session":{},"event_id":{},"revision_digest":{},"descriptor_digest":{},"anchor":{}}}"#,
                    quote(&self.session_id),
                    quote(&self.event_id),
                    quote(&revision),
                    quote(descriptor),
                    quote(&self.anchor),
                );
                let mcp = self.call_mcp(&["--grant-capability", CAP_AGENT_HYDRATE_H2], &args)?;
                let result = field(&mcp, "result")?;
                assert_eq!(field(result, "isError")?.boolean(), Some(false));
                // Only visual replies duplicate the envelope in structuredContent.
                let content = array(result, "content")?;
                assert_eq!(content.len(), 1);
                assert_eq!(text(&content[0], "type")?, "text");
                parse_mcp_reply(text(&content[0], "text")?)?
            }
            "H3" => {
                argv.extend([
                    "--capability",
                    CAP_AGENT_HYDRATE_H3,
                    "--allow-visual-hydration",
                    "--max-h3-frames",
                    "2",
                    "--max-dimension",
                    "640",
                ]);
                let cli = Command::new(env!("CARGO_BIN_EXE_fss"))
                    .args(&argv)
                    .output()?;
                assert!(cli.status.success());
                let body = parse_mcp_reply(std::str::from_utf8(&cli.stdout)?)?;
                validate_live_response(
                    body.object().ok_or("CLI H3 response")?,
                    Some(ResponseStatus::Process(cli.status.code())),
                )?;
                body
            }
            _ => return Err("unexpected hydration level".into()),
        };
        let tokens = fss_cli::tokenize_os_args(argv.into_iter().map(Into::into))?;
        let (body, exit) =
            execute_event_hydration_query(&parse_event_hydration_query_args(&tokens)?);
        assert_eq!(exit, fss_cli::error::ExitIdentity::SUCCESS);
        let library = parse_mcp_reply(&body)?;
        validate_live_response(
            library.object().ok_or("hydration response")?,
            Some(ResponseStatus::Identity(exit)),
        )?;
        // Full envelope equality includes the dependency receipts, redactions and
        // consumed/remaining budgets. Never print the image payload on a mismatch.
        assert!(expected == &library, "{level} library mismatch");
        assert!(expected == &other, "{level} transport mismatch");
        profile::compare_universal(self, level, expected)?;
        Ok(())
    }

    fn call_mcp(&self, launcher_flags: &[&str], tool_args_json: &str) -> Test<Value> {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_fss-mcp"));
        cmd.arg("--root")
            .arg(&self.root)
            .arg("--principal")
            .arg(PRINCIPAL);
        for flag in launcher_flags {
            cmd.arg(flag);
        }
        let mut child = cmd
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let call = format!(
            r#"{{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{{"name":"query","arguments":{tool_args_json}}}}}"#
        );
        {
            let mut stdin = child.stdin.take().ok_or("mcp stdin")?;
            writeln!(stdin, "{INIT}")?;
            writeln!(stdin, "{READY}")?;
            writeln!(stdin, "{call}")?;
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
        let reply = parse_mcp_reply(last_line)?;
        // JSON-RPC argument errors have no agent envelope. Every tool result,
        // including a refusal, must bind to the query row before comparison.
        if let Some(result) = reply.object().and_then(|fields| fields.get("result")) {
            let failed = field(result, "isError")?.boolean().ok_or("tool status")?;
            let first = array(result, "content")?.first().ok_or("tool body")?;
            let envelope = parse_mcp_reply(text(first, "text")?)?;
            assert_eq!(text(&envelope, "operationId")?, "AOP-005");
            validate_live_response(
                envelope.object().ok_or("hydration tool response")?,
                Some(ResponseStatus::ErrorFlag(failed)),
            )?;
        }
        Ok(reply)
    }
}

fn assert_masked_luma(jpeg_bytes: &[u8], expected_dims: [u32; 2], mask_w: usize, mask_h: usize) {
    let digest = ContentDigest::sha256(jpeg_bytes).bytes();
    let limits = DecodeLimits::default();
    let mut budget = DecodeBudget::new(limits.luma_work_bound());
    let decoded = decode_luma_v1(
        jpeg_bytes,
        digest,
        ComponentInterpretation::YCbCr,
        limits,
        &mut budget,
    );
    assert!(
        decoded.is_ok(),
        "pure-Rust JPEG luma decode failed: {:?}",
        decoded.as_ref().err()
    );
    let Ok(decoded) = decoded else {
        return;
    };
    assert_eq!(decoded.dimensions(), expected_dims);
    let w = expected_dims[0] as usize;
    let pixels = decoded.pixels();
    for y in 0..mask_h {
        for x in 0..mask_w {
            let luma = pixels[y * w + x];
            assert!(
                luma <= 28,
                "unmasked pixel leak at ({x},{y}): luma={luma}, expected near MASK_FILL_LUMA={MASK_FILL_LUMA}"
            );
        }
    }
}

#[test]
fn final_hydration_payload_must_fit_its_actual_token_quote() -> Test {
    let f = E2eFixture::build("complete-quote", SessionClock::Evidence)?;
    let before = authority_snapshot(&f.root)?;
    let mut problems = Vec::new();
    for (level, cap) in [("H2", CAP_AGENT_HYDRATE_H2), ("H3", CAP_AGENT_HYDRATE_H3)] {
        let fetch = |budget: Option<u64>| -> Test<(bool, Value)> {
            let mut cmd = Command::new(env!("CARGO_BIN_EXE_fss"));
            cmd.args([
                "query",
                "--json",
                "--target",
                "evidence-hydration",
                "--principal",
                PRINCIPAL,
                "--root",
            ])
            .arg(&f.root)
            .args([
                "--import-id",
                &f.import_id.to_text(),
                "--level",
                level,
                "--capability",
                cap,
            ]);
            if level == "H3" {
                cmd.args(["--allow-visual-hydration", "--max-h3-bytes", "4096"]);
            }
            if let Some(tokens) = budget {
                cmd.arg(format!("--budget-tokens={tokens}"));
            }
            let output = cmd.output()?;
            let doc = parse_mcp_reply(std::str::from_utf8(&output.stdout)?)?;
            validate_live_response(
                doc.object().ok_or("expected hydration envelope")?,
                Some(ResponseStatus::Process(output.status.code())),
            )?;
            Ok((output.status.success(), doc))
        };
        let (ok, reply) = fetch(None)?;
        assert!(ok, "unrestricted fixture failed for {level}");
        let payload = field(&reply, "payload")?;
        let bytes = fss_cli::json_output::render_canonical_json_value(payload).len();
        let exact = u64::try_from(bytes.div_ceil(4))?;
        let cost = field(payload, "budget")?;
        let quoted = field(cost, "payloadTokens")?.integer();
        let priced = field(cost, "serializedBytes")?.integer();
        let summary = field(&reply, "budgets")?;
        let consumed = field(summary, "consumed")?;
        let requested = field(summary, "requested")?;
        let (fits, admitted) = fetch(Some(exact))?;
        let (under, refused) = fetch(Some(exact - 1))?;
        let charge = field(consumed, "bytes")?.integer().ok_or("charge")?;
        let allowance = field(requested, "bytes")?.integer().ok_or("allowance")?;
        eprintln!(
            "quote {level} payload={bytes} priced={priced:?} tokens={exact} quoted={quoted:?} one_short_accepted={under} charged_bytes={charge} allowed_bytes={allowance}"
        );
        assert!(fits && field(&admitted, "payload")? == payload);
        if priced != Some(i128::try_from(bytes)?)
            || quoted != Some(i128::from(exact))
            || under
            || charge > allowance
        {
            problems.push(level);
            continue;
        }
        assert_eq!(text(&refused, "errorId")?, ERR_HYDRATION_BOUNDS);
        assert!(matches!(field(&refused, "payload")?, Value::Null));
        assert_eq!(field(consumed, "tokens")?.integer(), quoted);
        assert_eq!(
            text(cost, "pricingProfile")?,
            "payload_and_retained_bytes_v3"
        );
        assert_eq!(field(cost, "budgetVector")?, consumed);
        let retained = field(cost, "retainedReadBytes")?
            .integer()
            .ok_or("retained bytes")?;
        let media = field(cost, "mediaBytesRead")?.integer().ok_or("media")?;
        assert!(retained > media && media >= 0);
        assert_eq!(retained + i128::try_from(bytes)?, charge);
        let payload_limit = if level == "H3" { 1_048_576 } else { 262_144 };
        assert_eq!(allowance, 134_217_728 + payload_limit);
        let rest = field(summary, "remaining")?;
        assert_eq!(field(rest, "bytes")?.integer(), Some(allowance - charge));
        let operations = field(consumed, "storageOperations")?
            .integer()
            .ok_or("operations")?;
        assert!(operations > 0);
        assert_eq!(
            field(cost, "storageOperations")?.integer(),
            Some(operations)
        );
        assert_eq!(
            field(rest, "storageOperations")?.integer(),
            Some(65_536 - operations)
        );
        for name in ["decodeWorkUnits", "encodeWorkUnits", "mediaBytesRead"] {
            assert_eq!(
                field(cost, name)?.integer().ok_or("cost")? > 0,
                level == "H3"
            );
        }
        assert_eq!(
            field(consumed, "privacyExposure")?,
            field(requested, "privacyExposure")?
        );
        let as_number =
            |v: &Value| fss_cli::json_output::render_canonical_json_value(v).parse::<f64>();
        let exposure = if level == "H3" { 0.5 } else { 0.25 };
        assert!((as_number(field(consumed, "privacyExposure")?)? - exposure).abs() < f64::EPSILON);
        assert!(as_number(field(rest, "privacyExposure")?)?.abs() < f64::EPSILON);
        let refusal = field(&refused, "budgets")?;
        let spent = field(refusal, "consumed")?;
        assert_eq!(field(spent, "tokens")?.integer(), Some(0));
        assert_eq!(field(spent, "bytes")?.integer(), Some(retained));
        assert_eq!(
            field(spent, "storageOperations")?.integer(),
            Some(operations)
        );
        assert_eq!(
            field(field(refusal, "remaining")?, "tokens")?.integer(),
            Some(i128::from(exact - 1))
        );
        assert!(as_number(field(spent, "privacyExposure")?)?.abs() < f64::EPSILON);
        assert!(
            !fss_cli::json_output::render_canonical_json_value(&refused).contains("jpegBase64")
        );
        assert_eq!(
            field(field(field(&admitted, "budgets")?, "remaining")?, "tokens")?.integer(),
            Some(0)
        );
    }
    assert!(authority_snapshot(&f.root)? == before);
    assert!(
        problems.is_empty(),
        "incorrect final payload price {problems:?}"
    );
    Ok(())
}

#[test]
fn analytic_and_visual_routes_must_negotiate_before_dispatch() -> Test {
    let f = E2eFixture::build("negotiation", SessionClock::Evidence)?;
    let before = authority_snapshot(&f.root)?;
    let mut drifts = 0;
    for (level, cap) in [("H2", CAP_AGENT_HYDRATE_H2), ("H3", CAP_AGENT_HYDRATE_H3)] {
        let mut command = Command::new(env!("CARGO_BIN_EXE_fss"));
        command
            .args([
                "query",
                "--json",
                "--target",
                "evidence-hydration",
                "--principal",
                PRINCIPAL,
                "--root",
            ])
            .arg(&f.root)
            .args([
                "--import-id",
                &f.import_id.to_text(),
                "--level",
                level,
                "--capability",
                cap,
            ]);
        if level == "H3" {
            command.arg("--allow-visual-hydration");
        }
        let output = command.output()?;
        assert!(
            output.status.success(),
            "fixture must yield a real {level} response"
        );
        let doc = parse_mcp_reply(std::str::from_utf8(&output.stdout)?)?;
        let row = doc.object().ok_or("object")?;
        let basis =
            validate_live_response(row, Some(ResponseStatus::Process(output.status.code())))?;
        let valid = fss_core::AgentOperation::Query
            .response_payload_schemas_for_basis(&basis)
            .is_some_and(|names| names.contains(&text(&doc, "payloadSchema").unwrap_or("")));
        let mut changed = row.clone();
        changed.insert("effectiveCapabilities".to_owned(), Value::Array(vec![]));
        let grant_drift = validate_live_response(&changed, None).is_ok();
        let agreed = basis != fss_core::reference_contract_basis() && valid && !grant_drift;
        eprintln!(
            "level={level} bytes={} sha={} basis={} registered={valid} accepts_missing_grant={grant_drift}",
            output.stdout.len(),
            ContentDigest::sha256(&output.stdout).to_text(),
            basis.basis_digest().to_text()
        );
        if !agreed {
            drifts += 1;
        }
    }
    assert!(authority_snapshot(&f.root)? == before);
    assert_eq!(drifts, 0, "live answers must be registered and scoped");
    Ok(())
}

#[test]
fn h2_and_h3_end_to_end_cli_mcp_and_adversarial_privacy_audit() -> Test {
    let f = E2eFixture::build("contract", SessionClock::Evidence)?;
    let descriptor = f.descriptor_digest.as_deref().ok_or("real H0 descriptor")?;
    let before_authority = authority_snapshot(&f.root)?;

    // 1. H2 structured analytic hydration over CLI on the real published watch event.
    let h2_cli = Command::new(env!("CARGO_BIN_EXE_fss"))
        .args([
            "query",
            "--json",
            "--target",
            "evidence-hydration",
            "--root",
            f.root.to_str().ok_or("utf8")?,
            "--principal",
            PRINCIPAL,
            "--session",
            &f.session_id,
            "--event-id",
            &f.event_id,
            "--revision-digest",
            &f.revision_digest.to_text(),
            "--descriptor-digest",
            descriptor,
            "--anchor",
            &f.anchor,
            "--level",
            "H2",
            "--capability",
            CAP_AGENT_HYDRATE_H2,
        ])
        .output()?;
    assert_eq!(
        h2_cli.status.code(),
        Some(0),
        "H2 CLI failed: {}",
        String::from_utf8_lossy(&h2_cli.stdout)
    );
    let h2_env = parse_mcp_reply(&String::from_utf8(h2_cli.stdout)?)?;
    validate_live_response(
        h2_env.object().ok_or("CLI H2 response")?,
        Some(ResponseStatus::Process(h2_cli.status.code())),
    )?;
    f.compare_event_transports("H2", &h2_env)?;
    assert_eq!(text(&h2_env, "outcome")?, "ok");
    assert_eq!(text(&h2_env, "payloadSchema")?, H2_PAYLOAD_SCHEMA);
    let h2_payload = field(&h2_env, "payload")?;
    assert!(!array(h2_payload, "trackTrajectories")?.is_empty());
    assert!(!array(h2_payload, "failureDomains")?.is_empty());
    assert_eq!(
        field(h2_payload, "calibrated")?.boolean(),
        Some(false),
        "uncalibrated event must declare calibrated=false"
    );
    assert!(field(h2_payload, "graphNeighborhood")?.object().is_some());
    assert_eq!(
        text(field(h2_payload, "receipt")?, "schema")?,
        H2_RECEIPT_DOMAIN
    );
    assert_eq!(
        field(h2_payload, "rawMediaDisclosed")?.boolean(),
        Some(false)
    );

    // 2. H3 visual keyframe hydration via fss-mcp JSON-RPC 2.0 WITH dual gate:
    //    launcher --allow-visual-hydration AND --grant-capability CAP-AGENT-HYDRATE-H3-001.
    let h3_args = format!(
        r#"{{"target":"evidence-hydration","level":"H3","session":{},"event_id":{},"revision_digest":{},"descriptor_digest":{},"anchor":{},"max_h3_frames":2,"max_dimension":640}}"#,
        quote(&f.session_id),
        quote(&f.event_id),
        quote(&f.revision_digest.to_text()),
        quote(descriptor),
        quote(&f.anchor),
    );
    let mcp_h3 = f.call_mcp(
        &[
            "--allow-visual-hydration",
            "--grant-capability",
            CAP_AGENT_HYDRATE_H3,
        ],
        &h3_args,
    )?;
    let result = field(&mcp_h3, "result")?;
    assert_eq!(field(result, "isError")?.boolean(), Some(false));

    // Verify BOTH structuredContent AND content[] with text + image blocks.
    let structured = field(result, "structuredContent")?;
    f.compare_event_transports("H3", structured)?;
    assert_eq!(text(structured, "payloadSchema")?, H3_PAYLOAD_SCHEMA);
    let h3_payload = field(structured, "payload")?;
    let frames = array(h3_payload, "frames")?;
    assert!(!frames.is_empty() && frames.len() <= 2);

    let content = array(result, "content")?;
    assert_eq!(content.len(), 1 + frames.len());
    assert_eq!(text(&content[0], "type")?, "text");
    assert!(&parse_mcp_reply(text(&content[0], "text")?)? == structured);

    for (idx, frame_val) in frames.iter().enumerate() {
        let img_block = &content[idx + 1];
        assert_eq!(text(img_block, "type")?, "image");
        assert_eq!(text(img_block, "mimeType")?, "image/jpeg");
        let b64 = text(img_block, "data")?;
        assert_eq!(b64, text(frame_val, "jpegBase64")?);

        let receipt = field(frame_val, "receipt")?;
        assert_eq!(text(receipt, "schema")?, H3_RECEIPT_DOMAIN);
        assert_eq!(text(receipt, "privacyMaskBinding")?, "sensor_policy");
        assert_eq!(
            text(receipt, "privacyMaskPolicyDigest")?,
            f.policy_digest.to_text()
        );
        assert_eq!(
            text(receipt, "appliedRedactionTransform")?,
            "transform:bounding_box_redact"
        );
        assert_eq!(text(receipt, "unmaskedAccess")?, "refused");

        let jpeg_bytes = decode_base64(b64)?;
        assert_eq!(
            ContentDigest::sha256(&jpeg_bytes).to_text(),
            text(receipt, "outputJpegSha256")?
        );
        assert_masked_luma(&jpeg_bytes, [128, 96], 64, 48);
    }

    // The watch starts after the background frames. Frame zero is available on the
    // exact import (below), but an event-scoped request cannot widen to this frame.
    let unrelated = h3_args.replace(
        "\"max_h3_frames\":2",
        "\"segment_indices\":[0],\"max_h3_frames\":1",
    );
    let refused = f.call_mcp(
        &[
            "--allow-visual-hydration",
            "--grant-capability",
            CAP_AGENT_HYDRATE_H3,
        ],
        &unrelated,
    )?;
    let result = field(&refused, "result")?;
    assert_eq!(field(result, "isError")?.boolean(), Some(true));
    let content = array(result, "content")?;
    assert_eq!(content.len(), 1);
    assert_eq!(text(&content[0], "type")?, "text");
    assert!(text(&content[0], "text")?.contains(fss_cli::error::ERR_CLI_MALFORMED_VALUE));

    // 3. Overlapping crop via fss-mcp on import_id: crop (16, 8, 96, 72) -> masked region (0..48, 0..40).
    let crop_args = format!(
        r#"{{"target":"evidence-hydration","level":"H3","import_id":{},"segment_indices":[0],"crop_box":"16,8,96,72","max_h3_frames":1}}"#,
        quote(&f.import_id.to_text()),
    );
    let mcp_crop = f.call_mcp(
        &[
            "--allow-visual-hydration",
            "--grant-capability",
            CAP_AGENT_HYDRATE_H3,
        ],
        &crop_args,
    )?;
    let crop_result = field(&mcp_crop, "result")?;
    assert_eq!(field(crop_result, "isError")?.boolean(), Some(false));
    let crop_content = array(crop_result, "content")?;
    assert_eq!(crop_content.len(), 2);
    let crop_jpeg = decode_base64(text(&crop_content[1], "data")?)?;
    assert_masked_luma(&crop_jpeg, [96, 72], 48, 40);

    // 4. Adversarial gate checks on fss-mcp:
    // 4a. Missing --allow-visual-hydration (even WITH capability) -> ERR-CAPABILITY-DENIED-001.
    let no_launcher = f.call_mcp(&["--grant-capability", CAP_AGENT_HYDRATE_H3], &h3_args)?;
    let no_launcher_res = field(&no_launcher, "result")?;
    assert_eq!(field(no_launcher_res, "isError")?.boolean(), Some(true));
    assert!(
        no_launcher_res
            .object()
            .is_some_and(|o| !o.contains_key("structuredContent"))
    );
    let no_launcher_text = text(&array(no_launcher_res, "content")?[0], "text")?;
    assert!(no_launcher_text.contains(ERR_CAPABILITY_DENIED));

    // 4b. Missing CAP-AGENT-HYDRATE-H3-001 (even WITH --allow-visual-hydration) -> ERR-CAPABILITY-DENIED-001.
    let no_cap = f.call_mcp(&["--allow-visual-hydration"], &h3_args)?;
    let no_cap_res = field(&no_cap, "result")?;
    assert_eq!(field(no_cap_res, "isError")?.boolean(), Some(true));
    let no_cap_text = text(&array(no_cap_res, "content")?[0], "text")?;
    assert!(no_cap_text.contains(ERR_CAPABILITY_DENIED));

    // 4c. Client attempting authority escalation via arguments -> JSON-RPC -32602.
    for hijack in [
        format!(
            r#"{{"target":"evidence-hydration","level":"H3","import_id":{},"allow_visual_hydration":true}}"#,
            quote(&f.import_id.to_text())
        ),
        format!(
            r#"{{"target":"evidence-hydration","level":"H3","import_id":{},"capability":"CAP-AGENT-HYDRATE-H3-001"}}"#,
            quote(&f.import_id.to_text())
        ),
    ] {
        let reply = f.call_mcp(&[], &hijack)?;
        assert_eq!(
            field(field(&reply, "error")?, "code")?.integer(),
            Some(-32602)
        );
    }

    // 4d. Bounds overflow via MCP -> ERR-HYDRATION-BOUNDS-001.
    let over_frames = format!(
        r#"{{"target":"evidence-hydration","level":"H3","import_id":{},"max_h3_frames":5}}"#,
        quote(&f.import_id.to_text()),
    );
    let bounds_reply = f.call_mcp(
        &[
            "--allow-visual-hydration",
            "--grant-capability",
            CAP_AGENT_HYDRATE_H3,
        ],
        &over_frames,
    )?;
    let bounds_res = field(&bounds_reply, "result")?;
    assert_eq!(field(bounds_res, "isError")?.boolean(), Some(true));
    assert!(text(&array(bounds_res, "content")?[0], "text")?.contains(ERR_HYDRATION_BOUNDS));

    // 5. Authority tree must remain strictly unchanged (read-only invariant).
    assert_eq!(authority_snapshot(&f.root)?, before_authority);
    Ok(())
}

#[test]
fn runtime_cli_session_refuses_readonly_h2_h3_without_media_or_writes() -> Test {
    let f = E2eFixture::build("runtime-refusal", SessionClock::Runtime)?;
    assert!(
        f.descriptor_digest.is_none(),
        "no H0 descriptor is fabricated"
    );
    let before = authority_snapshot(&f.root)?;

    // The explicit capability cannot bypass admission of a supplied runtime session.
    let h2 = Command::new(env!("CARGO_BIN_EXE_fss"))
        .args([
            "query",
            "--json",
            "--target",
            "evidence-hydration",
            "--root",
            f.root.to_str().ok_or("utf8 root")?,
            "--principal",
            PRINCIPAL,
            "--session",
            &f.session_id,
            "--import-id",
            &f.import_id.to_text(),
            "--level",
            "H2",
            "--capability",
            CAP_AGENT_HYDRATE_H2,
        ])
        .output()?;
    assert!(
        !h2.status.success(),
        "runtime-only session must not be admitted by the read-only path"
    );
    let h2_text = String::from_utf8(h2.stdout)?;
    let h2_envelope = parse_mcp_reply(&h2_text)?;
    validate_live_response(
        h2_envelope.object().ok_or("CLI H2 refusal")?,
        Some(ResponseStatus::Process(h2.status.code())),
    )?;
    assert_eq!(text(&h2_envelope, "outcome")?, "refused");
    assert!(matches!(field(&h2_envelope, "payload")?, Value::Null));
    assert!(h2_text.contains("runtime-only sessions"));
    assert_eq!(authority_snapshot(&f.root)?, before);

    let h3_args = format!(
        r#"{{"target":"evidence-hydration","level":"H3","session":{},"import_id":{},"segment_indices":[0]}}"#,
        quote(&f.session_id),
        quote(&f.import_id.to_text()),
    );
    let reply = f.call_mcp(
        &[
            "--allow-visual-hydration",
            "--grant-capability",
            CAP_AGENT_HYDRATE_H3,
        ],
        &h3_args,
    )?;
    let result = field(&reply, "result")?;
    assert_eq!(field(result, "isError")?.boolean(), Some(true));
    assert!(
        result
            .object()
            .is_some_and(|fields| !fields.contains_key("structuredContent"))
    );
    let content = array(result, "content")?;
    assert!(!content.is_empty());
    for block in content {
        assert_eq!(
            text(block, "type")?,
            "text",
            "refusal must contain no image block"
        );
    }
    assert!(text(&content[0], "text")?.contains("runtime-only sessions"));
    assert_eq!(authority_snapshot(&f.root)?, before);
    Ok(())
}
