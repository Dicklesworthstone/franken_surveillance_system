#![forbid(unsafe_code)]
//! Scenario 3 runs four independent MCP readers against eight continuously recording cameras.
//! The owner commits the privacy mask before the readers start. Only the daemon writes live media.

use std::time::Duration;

use fss_cli::agent_json::{object, string};
use fss_cli::query_cmd::hydration::{CAP_AGENT_HYDRATE_H3, ERR_CAPABILITY_DENIED, decode_base64};
use fss_cli::query_cmd::ops_targets::{
    CAP_AGENT_PLAN_COMMIT, CAP_AGENT_PLAN_PREPARE, CAP_AGENT_QUERY, CAP_OBSERVE_STATUS,
};
use fss_core::ContentDigest;
use fss_ledger::{EpochLedgerConfig, IncompleteTailPolicy, MerkleEpochLedger};
use fss_vault::{CanaryLeakScanner, SecretScope};

use super::TestResult;
use super::fixtures::{
    CANARY_CAM_RTSP_PASS, CANARY_UNIFI_API_KEY, CANARY_WEBHOOK_HMAC, LiveDaemonHandle, PRINCIPAL,
    SITE_ID, TempWorkspace, VaultCanaryRig, build_site_manifest, import_sentinel_and_watch_event,
    init_empty_deployment,
};
use super::harness::{
    LatencyStats, McpClient, TranscriptEntry, array, bool_field, field, orientation_anchor, quote,
    text,
};
use super::report::Scenario3Report;

const STRESS_CAPS: &[&str] = &[
    CAP_AGENT_QUERY,
    CAP_OBSERVE_STATUS,
    CAP_AGENT_HYDRATE_H3,
    CAP_AGENT_PLAN_PREPARE,
    CAP_AGENT_PLAN_COMMIT,
];

struct WorkerOutcome {
    total_rpcs: usize,
    orient_query_us: Vec<u64>,
    h3_us: Vec<u64>,
    locked_errors: usize,
    protocol_errors: usize,
    transcript: Vec<TranscriptEntry>,
}

// Join even after an earlier refusal or panic. Only propagate a failure once every
// client has dropped its pipes, so the daemon can safely begin draining.
fn join_readers<T>(
    handles: Vec<std::thread::ScopedJoinHandle<'_, Result<T, String>>>,
) -> TestResult<Vec<T>> {
    let mut results = Vec::with_capacity(handles.len());
    for handle in handles {
        results.push(
            handle
                .join()
                .unwrap_or_else(|_| Err("worker panicked".into())),
        );
    }
    results
        .into_iter()
        .collect::<Result<_, _>>()
        .map_err(|error| format!("concurrent MCP worker failed: {error}").into())
}

#[test]
fn denied_reader_does_not_strand_other_clients_or_daemon() -> TestResult {
    super::with_serial_guard(|| {
        let ws = TempWorkspace::new("deny")?;
        let root = init_empty_deployment(&ws)?;
        let (import, _) = import_sentinel_and_watch_event(&ws, "sensor:cam-01", 6)?;
        let args = format!(
            r#"{{"target":"evidence-hydration","level":"H3","import_id":{},"segment_indices":[0],"max_h3_frames":1}}"#,
            quote(&import.to_text()),
        );
        let manifest = build_site_manifest(&ws.v2_root, &root, 8, 4 * 1024 * 1024, 65_536)?;
        let daemon = LiveDaemonHandle::start(manifest, Duration::from_millis(12), false)?;
        let controls = daemon.controls.clone();
        let finished = std::sync::atomic::AtomicBool::new(false);
        std::thread::scope(|scope| -> TestResult {
            let denied = scope.spawn(|| -> Result<(), String> {
                let mut client = McpClient::spawn(
                    "scenario_3",
                    "denied",
                    &root,
                    "principal:mcp14-denied",
                    true,
                    &[],
                )
                .map_err(|e| e.to_string())?;
                let reply = client.call("query", &args).map_err(|e| e.to_string())?;
                let kind = text(&reply.envelope, &["errorId"]).map_err(|e| e.to_string())?;
                assert!(reply.is_error && !reply.raw_wire.contains("\"type\":\"image\""));
                client.finish().map_err(|e| e.to_string())?;
                Err(kind.to_owned())
            });
            let reader = scope.spawn(|| -> Result<(), String> {
                let mut client = McpClient::spawn(
                    "scenario_3",
                    "observing",
                    &root,
                    "principal:mcp14-observer",
                    false,
                    &[CAP_AGENT_QUERY, CAP_OBSERVE_STATUS],
                )
                .map_err(|e| e.to_string())?;
                let reply = client
                    .call("query", r#"{"target":"cameras"}"#)
                    .map_err(|e| e.to_string())?;
                assert!(!reply.is_error);
                client.finish().map_err(|e| e.to_string())?;
                finished.store(true, std::sync::atomic::Ordering::Release);
                Ok(())
            });
            let error = join_readers(vec![denied, reader]).expect_err("missing capability");
            assert!(error.to_string().contains(ERR_CAPABILITY_DENIED));
            assert!(finished.load(std::sync::atomic::Ordering::Acquire));
            Ok(())
        })?;
        drop(daemon);
        assert!(
            controls
                .values()
                .all(|control| control.active_session_count() == 0)
        );
        assert!(!fss_ipc::default_socket_path(&root).exists());
        Ok(())
    })
}

pub fn run() -> TestResult<Scenario3Report> {
    let ws = TempWorkspace::new("s3")?;
    let deploy_root = init_empty_deployment(&ws)?;

    // Seed compact 6-frame sentinel MJPEG (motion frames 3..5 for confirmation_hits: 2) + privacy mask.
    let (import_id, _watch_event_id) = import_sentinel_and_watch_event(&ws, "sensor:cam-01", 6)?;
    let import_hex = import_id.to_text();

    let mut setup_mcp = McpClient::spawn(
        "scenario_3",
        "s3-setup",
        &deploy_root,
        PRINCIPAL,
        false,
        STRESS_CAPS,
    )?;
    let pm_plan = setup_mcp.call(
        "plan",
        r#"{"intent":"privacy-mask","sensor":"sensor:cam-01","resolution":[128,96],"rectangles":[[16,16,48,32]]}"#,
    )?;
    assert!(!pm_plan.is_error);
    let pm_app = text(&pm_plan.envelope, &["payload", "approvalDigest"])?.to_owned();
    let pm_commit = setup_mcp.call(
        "commit",
        &format!(
            r#"{{"intent":"privacy-mask","sensor":"sensor:cam-01","resolution":[128,96],"rectangles":[[16,16,48,32]],"approval_digest":{}}}"#,
            quote(&pm_app)
        ),
    )?;
    assert!(!pm_commit.is_error);
    let initial_orient =
        setup_mcp.call("session_orient", r#"{"view":"brief","budget_tokens":1600}"#)?;
    assert!(!initial_orient.is_error);
    orientation_anchor(&initial_orient.body_text)?;
    let _ = setup_mcp.finish()?;

    // Open vault canary rig for leak check.
    let _rig = VaultCanaryRig::open(
        &ws.vault_dir,
        SecretScope::new(
            fss_vault::AdapterFamily::AlertWebhook,
            "webhook-s3",
            "https://hooks.fss.test/stress",
        )?,
    )?;

    // Start after vault setup. The duration of key derivation is not sensor traffic.
    let manifest = build_site_manifest(&ws.v2_root, &deploy_root, 8, 4 * 1024 * 1024, 65_536)?;
    let daemon = LiveDaemonHandle::start(manifest, Duration::from_millis(12), true)?;
    let agent_count = 4_usize;
    let rounds_per_agent = 6_usize;

    let worker_results = std::thread::scope(|scope| {
        // Each reader schedules one pair. Ordinary frames stream continuously.
        // The maximum is eight hints and 28 camera pairs even on a slow host.
        let mut handles = Vec::with_capacity(agent_count);
        for agent_idx in 0..agent_count {
            let root_ref = &deploy_root;
            let controls = &daemon.controls;
            let import_ref = &import_hex;
            handles.push(scope.spawn(move || -> Result<WorkerOutcome, String> {
                let mut client = McpClient::spawn(
                    "scenario_3",
                    &format!("s3-agent-{agent_idx}"),
                    root_ref,
                    &format!("principal:mcp14-reader-{agent_idx}"),
                    true,
                    &[CAP_AGENT_QUERY, CAP_OBSERVE_STATUS, CAP_AGENT_HYDRATE_H3],
                )
                .map_err(|e| e.to_string())?;

                // Warm up binary & caches with 1 unmeasured orient before steady-state loop.
                let warm = client
                    .call("session_orient", r#"{"view":"brief","budget_tokens":1600}"#)
                    .map_err(|e| e.to_string())?;
                let anchor = orientation_anchor(&warm.body_text).map_err(|e| e.to_string())?;
                for index in [2 * agent_idx + 1, 2 * agent_idx + 2] {
                    let control = controls
                        .get(&format!("sensor:cam-{index:02}"))
                        .ok_or("missing camera")?;
                    let rect = fss_reference::ingest::osd_mask::ImageRect::new(
                        3 + 2 * index as u32, 8, 12, 12,
                    )
                    .map_err(|e| e.to_string())?;
                    control.inject_motion(rect, "person", 930_000, None, 1000 + index as u64);
                }

                let mut total_rpcs = 0_usize;
                let mut orient_query_us = Vec::new();
                let mut h3_us = Vec::new();
                let mut locked_errors = 0_usize;
                let mut protocol_errors = 0_usize;

                let record_reply = |label: &str,
                                    r: &super::harness::ToolReply,
                                    rpcs: &mut usize,
                                    locked: &mut usize,
                                    proto: &mut usize| {
                    *rpcs += 1;
                    if r.raw_wire.contains("DeploymentLocked")
                        || r.body_text.contains("DeploymentLocked")
                    {
                        *locked += 1;
                    }
                    if r.is_error {
                        *proto += 1;
                        eprintln!("s3-agent-{agent_idx} error on {label}");
                    }
                };

                for round in 0..rounds_per_agent {
                    // 1. session_orient (warm read)
                    let r_orient = client
                        .call("session_orient", r#"{"view":"brief","budget_tokens":1600}"#)
                        .map_err(|e| e.to_string())?;
                    record_reply(
                        "session_orient",
                        &r_orient,
                        &mut total_rpcs,
                        &mut locked_errors,
                        &mut protocol_errors,
                    );
                    orient_query_us.push(r_orient.latency_us);

                    // 2. query(cameras) over live UDS fss-ipc against 8-camera daemon!
                    let r_cams = client
                        .call("query", r#"{"target":"cameras"}"#)
                        .map_err(|e| e.to_string())?;
                    record_reply(
                        "query:cameras",
                        &r_cams,
                        &mut total_rpcs,
                        &mut locked_errors,
                        &mut protocol_errors,
                    );
                    orient_query_us.push(r_cams.latency_us);
                    if !bool_field(&r_cams.envelope, &["payload", "daemonLive"]).unwrap_or(false)
                        || array(&r_cams.envelope, &["payload", "cameras"])
                            .map(|c| c.len())
                            .unwrap_or(0)
                            != 8
                    {
                        protocol_errors += 1;
                    }

                    // 3. query(events)
                    let r_events = client
                        .call("query", r#"{"target":"events","max_entries":8}"#)
                        .map_err(|e| e.to_string())?;
                    record_reply(
                        "query:events",
                        &r_events,
                        &mut total_rpcs,
                        &mut locked_errors,
                        &mut protocol_errors,
                    );
                    orient_query_us.push(r_events.latency_us);

                    // 4. session_follow
                    let r_follow = client
                        .call(
                            "session_follow",
                            &object(&[
                                ("since", string(&anchor)),
                                ("view", string("brief")),
                                ("max_entries", "8".to_owned()),
                            ]),
                        )
                        .map_err(|e| e.to_string())?;
                    record_reply(
                        "session_follow",
                        &r_follow,
                        &mut total_rpcs,
                        &mut locked_errors,
                        &mut protocol_errors,
                    );
                    orient_query_us.push(r_follow.latency_us);

                    // 5. Periodic concurrent H3 redacted JPEG hydration (every 3rd round)
                    if round % 3 == 0 {
                        let r_h3 = client
                            .call(
                                "query",
                                &format!(
                                    r#"{{"target":"evidence-hydration","level":"H3","import_id":{},"segment_indices":[0],"max_h3_frames":1}}"#,
                                    quote(import_ref)
                                ),
                            )
                            .map_err(|e| e.to_string())?;
                        record_reply(
                            "query:h3",
                            &r_h3,
                            &mut total_rpcs,
                            &mut locked_errors,
                            &mut protocol_errors,
                        );
                        h3_us.push(r_h3.latency_us);
                        let blocks = r_h3.content_blocks().map_err(|e| e.to_string())?;
                        if blocks.len() != 2
                            || text(&blocks[1], &["mimeType"]).ok() != Some("image/jpeg")
                        {
                            protocol_errors += 1;
                        } else {
                            let bytes = decode_base64(
                                text(&blocks[1], &["data"]).map_err(|e| e.to_string())?,
                            )
                            .map_err(|e| e.to_string())?;
                            let expected_sha = text(
                                &array(&r_h3.envelope, &["payload", "frames"])
                                    .map_err(|e| e.to_string())?[0],
                                &["receipt", "outputJpegSha256"],
                            )
                            .map_err(|e| e.to_string())?;
                            if ContentDigest::sha256(&bytes).to_text() != expected_sha {
                                protocol_errors += 1;
                            }
                        }
                    }
                }

                let (transcript, _, _) = client.finish().map_err(|e| e.to_string())?;
                Ok(WorkerOutcome {
                    total_rpcs,
                    orient_query_us,
                    h3_us,
                    locked_errors,
                    protocol_errors,
                    transcript,
                })
            }));
        }
        join_readers(handles)
    })?;

    // Clean graceful shutdown of live 8-camera fss-daemon!
    let (shutdown, telemetry_lines) = daemon.stop_gracefully()?;
    assert_eq!(shutdown.active_tasks, 0);
    assert_eq!(shutdown.leaked_obligations, 0);
    assert!(shutdown.corroborated_events > 0);
    assert!(
        !fss_ipc::default_socket_path(&deploy_root).exists(),
        "daemon.sock must be removed on graceful shutdown"
    );

    // Reopen v2 Merkle epoch ledger strictly rejecting incomplete tails!
    let reopened = MerkleEpochLedger::open(
        ws.v2_root.join("ledger"),
        SITE_ID,
        EpochLedgerConfig::default(),
        IncompleteTailPolicy::Reject,
    )?;
    assert_eq!(reopened.commit_sequence(), shutdown.head_commit_sequence);
    assert_eq!(shutdown.verified_batches, shutdown.head_commit_sequence);
    let _ = reopened.verify_full_chain()?;

    let mut total_rpcs = 0_usize;
    let mut all_orient_query_us = Vec::new();
    let mut all_h3_us = Vec::new();
    let mut locked_errors = 0_usize;
    let mut protocol_errors = 0_usize;
    let mut all_tx = Vec::new();
    for w in worker_results {
        total_rpcs += w.total_rpcs;
        all_orient_query_us.extend(w.orient_query_us);
        all_h3_us.extend(w.h3_us);
        locked_errors += w.locked_errors;
        protocol_errors += w.protocol_errors;
        all_tx.extend(w.transcript);
    }

    assert_eq!(total_rpcs, agent_count * (rounds_per_agent * 4 + 2));
    assert_eq!(locked_errors, 0, "expected 0 DeploymentLocked errors");
    assert_eq!(
        protocol_errors, 0,
        "expected 0 corrupt reads or JSON-RPC protocol errors"
    );
    let orient_query_stats = LatencyStats::from_micros(&all_orient_query_us);
    let h3_stats = LatencyStats::from_micros(&all_h3_us);
    assert_eq!(orient_query_stats.count, 96);
    assert_eq!(h3_stats.count, 8);

    let mut scanner = CanaryLeakScanner::new();
    scanner.register_bytes("webhook-hmac-canary", CANARY_WEBHOOK_HMAC)?;
    scanner.register_bytes("camera-rtsp-canary", CANARY_CAM_RTSP_PASS)?;
    scanner.register_bytes("unifi-api-canary", CANARY_UNIFI_API_KEY)?;
    for (idx, e) in all_tx.iter().enumerate() {
        scanner.assert_clean(&format!("s3_resp_{idx}"), e.response_json.as_bytes())?;
    }
    let mut peak_ring = 0;
    let mut sensors = std::collections::BTreeSet::new();
    for (idx, line) in telemetry_lines.iter().enumerate() {
        scanner.assert_clean(&format!("s3_telemetry_{idx}"), line.as_bytes())?;
        let sample = fss_core::json_input::parse(line)?;
        match text(&sample, &["schema"])? {
            "fss.daemon_telemetry.v1" => {
                assert!(!bool_field(&sample, &["retention_quota_pinned"])?);
                sensors.insert(text(&sample, &["sensor_id"])?.to_owned());
                continue;
            }
            "fss.daemon_tick_summary.v1" => {
                assert_eq!(field(&sample, &["sensor_count"])?.integer(), Some(8));
            }
            _ => return Err("unknown daemon telemetry schema".into()),
        }
        assert!(!bool_field(&sample, &["quota_pinned"])?);
        assert_eq!(
            field(&sample, &["ring_cap_bytes"])?.integer(),
            Some(4 * 1024 * 1024)
        );
        let used = field(&sample, &["ring_used_bytes"])?
            .integer()
            .ok_or("ring usage")?;
        peak_ring = peak_ring.max(used);
    }
    assert_eq!(sensors.len(), 8);
    assert!(peak_ring > 0 && peak_ring < 4 * 1024 * 1024);
    eprintln!(
        "METRIC mcp_stress rpcs={total_rpcs} peak_ring_bytes={peak_ring} verified_batches={} corroborated={} p99_ms={:.3}",
        shutdown.verified_batches, shutdown.corroborated_events, orient_query_stats.p99_ms
    );
    assert!(
        orient_query_stats.p99_ms < 15.0,
        "concurrent 4-agent orient/query p99 latency {:.3}ms >= 15.0ms budget",
        orient_query_stats.p99_ms
    );

    Ok(Scenario3Report {
        camera_count: 8,
        agent_count,
        total_rpcs,
        orient_query_latency: orient_query_stats,
        h3_hydration_latency: h3_stats,
        deployment_locked_errors: locked_errors,
        corrupt_or_protocol_errors: protocol_errors,
        daemon_active_tasks_after_stop: shutdown.active_tasks,
        daemon_leaked_obligations_after_stop: shutdown.leaked_obligations,
        daemon_verified_batches: shutdown.verified_batches,
        canary_leaks: 0,
        transcript: all_tx,
    })
}
