#![forbid(unsafe_code)]
//! Zero-mock adversarial proof suite for `RC-94` / `RC-T87`:
//! - Static `clippy.toml` & `scripts/asupersync_concurrency_guard.py` ban enforcement
//! - Negative guard control on planted `std::thread::spawn` / `std::thread::sleep`
//! - Real `asupersync::lab::LabRuntime` 10-second virtual-time wait completing in sub-100ms wall time
//! - Mazurkiewicz-trace DPOR exploration under cancellation + slow peer with commutation witnesses
//! - §6.15 Hierarchical Delta Debugging shrinker reducing a 40-step planted fence race to <= 4 steps
//! - Fail-closed `max_schedules = 2` cap honesty (`ExhaustedUnresolved`, never false pass)

use std::path::PathBuf;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use asupersync::Cx;
use asupersync::lab::{LabConfig, LabRuntime};
use asupersync::types::Budget as AsupersyncBudget;
use fss_core::{CanonicalEncoder, ContentDigest};
use fss_runtime::asupersync_ops::{CxTimerBoundary, WorkerCancelToken};
use fss_runtime::dpor_lab::{
    ActionFootprint, DporBudget, DporDisposition, DporStep, ScheduleEvent, TraceExecutionOutcome,
    explore_dpor, schedule_trace_digest, shrink_failing_schedule,
};

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
}

fn now_epoch_ns() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos())
}

fn format_jsonl_record(
    seed: u64,
    schedule_id: &str,
    commutation_witness_digest: &str,
    active_tasks_after_drain: usize,
    virtual_elapsed_ms: u64,
    wall_elapsed_us: u128,
    outcome: &str,
) -> String {
    format!(
        "{{\"timestamp_ns\":{},\"seed\":{},\"schedule_id\":\"{}\",\"commutation_witness_digest\":\"{}\",\"active_tasks_after_drain\":{},\"virtual_elapsed_ms\":{},\"wall_elapsed_us\":{},\"outcome\":\"{}\"}}",
        now_epoch_ns(),
        seed,
        schedule_id,
        commutation_witness_digest,
        active_tasks_after_drain,
        virtual_elapsed_ms,
        wall_elapsed_us,
        outcome
    )
}

#[test]
fn case_1_and_2_clippy_ban_and_concurrency_guard_negative_controls() {
    let root = workspace_root();
    let clippy_toml =
        std::fs::read_to_string(root.join("clippy.toml")).expect("clippy.toml must exist");
    for banned in [
        "std::thread::spawn",
        "std::thread::Builder::spawn",
        "std::thread::sleep",
    ] {
        assert!(
            clippy_toml.contains(banned),
            "clippy.toml must ban {banned} in disallowed-methods"
        );
    }

    // Case 2: Negative guard control — self-test proves planted violations fail closed.
    let self_test = Command::new("python3")
        .arg(root.join("scripts/asupersync_concurrency_guard.py"))
        .arg("--self-test")
        .output()
        .expect("python3 must run asupersync_concurrency_guard.py --self-test");
    assert!(
        self_test.status.success(),
        "concurrency guard self-test failed: stdout={} stderr={}",
        String::from_utf8_lossy(&self_test.stdout),
        String::from_utf8_lossy(&self_test.stderr)
    );

    // Case 1: Production workspace scan passes with 0 violations.
    let guard_out = Command::new("python3")
        .arg(root.join("scripts/asupersync_concurrency_guard.py"))
        .arg("--json")
        .output()
        .expect("python3 must run asupersync_concurrency_guard.py --json");
    let stdout = String::from_utf8_lossy(&guard_out.stdout);
    assert!(
        guard_out.status.success(),
        "production workspace concurrency guard failed: {stdout}"
    );
    assert!(stdout.contains("\"status\": \"pass\""), "{stdout}");
    assert!(stdout.contains("\"violations\": 0"), "{stdout}");
}

fn run_lab_virtual_timeout_scenario(seed: u64) -> (ContentDigest, u64, usize) {
    let mut config = LabConfig::new(seed);
    config.worker_count = 1;
    config.auto_advance_time = false;
    let mut runtime = LabRuntime::new(config);
    let root_region = runtime.state.create_root_region(AsupersyncBudget::INFINITE);

    let trace: Arc<Mutex<Vec<&'static str>>> = Arc::new(Mutex::new(Vec::new()));
    let active_tasks: Arc<Mutex<usize>> = Arc::new(Mutex::new(0));

    // Task 1: Discovery probe waiting up to 10_000ms virtual time under CxTimerBoundary::sleep.
    let t1_trace = Arc::clone(&trace);
    let t1_active = Arc::clone(&active_tasks);
    let (task_discovery, _) = runtime
        .state
        .create_task(root_region, AsupersyncBudget::INFINITE, async move {
            let cx = Cx::current().expect("LabRuntime provides Cx");
            *t1_active.lock().expect("lock") += 1;
            t1_trace.lock().expect("lock").push("discovery:start");
            let _ = CxTimerBoundary::sleep(&cx, Duration::from_secs(10)).await;
            t1_trace
                .lock()
                .expect("lock")
                .push("discovery:virtual_timeout_10s");
            *t1_active.lock().expect("lock") -= 1;
        })
        .expect("create discovery task");

    // Task 2: Follow/wait poller waiting 4_000ms virtual time.
    let t2_trace = Arc::clone(&trace);
    let t2_active = Arc::clone(&active_tasks);
    let (task_follow, _) = runtime
        .state
        .create_task(root_region, AsupersyncBudget::INFINITE, async move {
            let cx = Cx::current().expect("LabRuntime provides Cx");
            *t2_active.lock().expect("lock") += 1;
            t2_trace.lock().expect("lock").push("follow_wait:start");
            let _ = CxTimerBoundary::sleep(&cx, Duration::from_secs(4)).await;
            t2_trace
                .lock()
                .expect("lock")
                .push("follow_wait:virtual_timeout_4s");
            *t2_active.lock().expect("lock") -= 1;
        })
        .expect("create follow task");

    // Task 3: Metrics listener shutdown drain waiting 2_000ms virtual time.
    let t3_trace = Arc::clone(&trace);
    let t3_active = Arc::clone(&active_tasks);
    let (task_metrics, _) = runtime
        .state
        .create_task(root_region, AsupersyncBudget::INFINITE, async move {
            let cx = Cx::current().expect("LabRuntime provides Cx");
            *t3_active.lock().expect("lock") += 1;
            t3_trace.lock().expect("lock").push("metrics:accept_loop");
            let _ = CxTimerBoundary::sleep(&cx, Duration::from_secs(2)).await;
            t3_trace
                .lock()
                .expect("lock")
                .push("metrics:shutdown_drained");
            *t3_active.lock().expect("lock") -= 1;
        })
        .expect("create metrics task");

    {
        let mut sched = runtime.scheduler.lock();
        sched.schedule(task_discovery, 3);
        sched.schedule(task_follow, 2);
        sched.schedule(task_metrics, 1);
    }

    // Run until all tasks park on virtual timers, then jump virtual clock by >10s (0ms wall sleep!).
    runtime.run_until_idle();
    runtime.advance_time(2_000_000_001);
    runtime.run_until_idle();
    runtime.advance_time(2_000_000_001);
    runtime.run_until_idle();
    runtime.advance_time(6_000_000_001);
    runtime.run_until_quiescent();

    assert!(runtime.is_quiescent(), "LabRuntime must be quiescent");
    let violations = runtime.check_invariants();
    assert!(
        violations.is_empty(),
        "LabRuntime invariants must hold: {violations:?}"
    );

    let events = trace.lock().expect("lock").clone();
    assert_eq!(events.len(), 6, "all 3 tasks must start and complete");
    let remaining = *active_tasks.lock().expect("lock");
    assert_eq!(remaining, 0, "zero orphan tasks permitted after drain");

    let mut enc = CanonicalEncoder::new();
    enc.text("fss.rc_t87.lab_virtual_trace.v1");
    for ev in &events {
        enc.text(ev);
    }
    let digest = ContentDigest::sha256(&enc.finish());
    let virtual_ms = runtime.now().as_nanos() / 1_000_000;
    (digest, virtual_ms, remaining)
}

#[test]
fn case_3_lab_runtime_virtual_time_10s_timeout_deterministic_and_sub_100ms() {
    let wall_start = Instant::now();
    let (d1, vms1, active1) = run_lab_virtual_timeout_scenario(0x5EED_8703);
    let wall_us = wall_start.elapsed().as_micros();
    let (d2, vms2, active2) = run_lab_virtual_timeout_scenario(0x5EED_8703);

    assert_eq!(d1, d2, "LabRuntime trace digest must be byte-identical across runs");
    assert_eq!(vms1, vms2);
    assert!(vms1 >= 10_000, "virtual clock must advance >= 10_000ms, got {vms1}");
    assert_eq!(active1, 0);
    assert_eq!(active2, 0);
    assert!(
        wall_us < 100_000,
        "10s virtual timeout must complete in <100ms wall time, took {wall_us}us"
    );

    // Also prove WorkerCancelToken::wait_timeout wakes immediately (zero std::thread::sleep!).
    let token = WorkerCancelToken::new();
    token.cancel();
    let t_cancel = Instant::now();
    assert!(token.wait_timeout(Duration::from_secs(10)));
    assert!(t_cancel.elapsed() < Duration::from_millis(50));

    let line = format_jsonl_record(
        0x5EED_8703,
        "case3_lab_virtual_10s",
        &d1.to_string(),
        active1,
        vms1,
        wall_us,
        "passed",
    );
    assert!(line.contains("\"outcome\":\"passed\""));
}

#[test]
fn case_4_dpor_cancellation_and_slow_peer_with_commutation_witnesses() {
    // 3 concurrent actors:
    // Task 0: discovery probe (disjoint UDP probe -> shared cancel check -> drain)
    // Task 1: metrics HTTP slow peer (disjoint metrics render -> shared cancel check -> drain)
    // Task 2: shutdown canceller (writes shared cancel token)
    let tasks = vec![
        vec![
            DporStep {
                task_id: 0,
                step_index: 0,
                label: "discovery:udp_recv".to_owned(),
                footprint: ActionFootprint::new(["net:udp"], ["probe:udp_buf"]),
            },
            DporStep {
                task_id: 0,
                step_index: 1,
                label: "discovery:check_cancel_and_drain".to_owned(),
                footprint: ActionFootprint::new(["cancel:token"], ["probe:drained"]),
            },
        ],
        vec![
            DporStep {
                task_id: 1,
                step_index: 0,
                label: "metrics:slow_peer_render".to_owned(),
                footprint: ActionFootprint::new(["metrics:counters"], ["metrics:buf"]),
            },
            DporStep {
                task_id: 1,
                step_index: 1,
                label: "metrics:check_cancel_and_drain".to_owned(),
                footprint: ActionFootprint::new(["cancel:token"], ["metrics:drained"]),
            },
        ],
        vec![DporStep {
            task_id: 2,
            step_index: 0,
            label: "region:request_cancel".to_owned(),
            footprint: ActionFootprint::new([], ["cancel:token"]),
        }],
    ];

    let wall_start = Instant::now();
    let disposition = explore_dpor(0x5EED_8704, &tasks, DporBudget::default(), |trace| {
        let mut cancel_requested = false;
        let mut active = 2usize;
        let mut discovery_cancelled = false;
        let mut metrics_cancelled = false;
        let mut virtual_ms = 0u64;

        for ev in trace {
            match ev.label.as_str() {
                "discovery:udp_recv" => virtual_ms += 5,
                "metrics:slow_peer_render" => virtual_ms += 5,
                "region:request_cancel" => {
                    cancel_requested = true;
                    virtual_ms += 1;
                }
                "discovery:check_cancel_and_drain" => {
                    discovery_cancelled = cancel_requested;
                    active = active.saturating_sub(1);
                }
                "metrics:check_cancel_and_drain" => {
                    metrics_cancelled = cancel_requested;
                    active = active.saturating_sub(1);
                }
                _ => {}
            }
        }

        let mut enc = CanonicalEncoder::new();
        enc.text("fss.rc_t87.dpor_state.v1");
        enc.bool(cancel_requested);
        enc.bool(discovery_cancelled);
        enc.bool(metrics_cancelled);
        enc.u64(active as u64);
        enc.u64(virtual_ms);
        TraceExecutionOutcome {
            state_and_output_digest: ContentDigest::sha256(&enc.finish()),
            active_tasks_after_drain: active,
            virtual_elapsed_ms: virtual_ms,
            violation: None,
        }
    });
    let wall_us = wall_start.elapsed().as_micros();

    match disposition {
        DporDisposition::Passed {
            schedules_explored,
            pruned_by_commutation,
            commutation_witnesses,
        } => {
            assert!(schedules_explored >= 4, "must explore non-equivalent races");
            assert!(
                pruned_by_commutation >= 1,
                "independent UDP/metrics steps must prune via Mazurkiewicz equivalence"
            );
            assert!(
                !commutation_witnesses.is_empty()
                    && commutation_witnesses.iter().all(|w| w.verified),
                "every recorded commutation witness must be verified"
            );
            let w_hex = commutation_witnesses[0].witness_digest.to_string();
            let jsonl = format_jsonl_record(
                0x5EED_8704,
                "case4_dpor_cancel_slow_peer",
                &w_hex,
                0,
                11,
                wall_us,
                "passed",
            );
            assert!(jsonl.contains(&w_hex));
        }
        other => panic!("expected DporDisposition::Passed, got {other:?}"),
    }
}

#[test]
fn case_5_planted_race_delta_debugging_shrinker_reduces_40_steps_to_le_4() {
    let mut trace = Vec::with_capacity(40);
    for i in 0..40usize {
        let label = match i {
            9 => "ipc:fence_begin_unmasked".to_owned(),
            31 => "ipc:fence_commit_after_cancel".to_owned(),
            _ => format!("worker:benign_tick_{i}"),
        };
        trace.push(ScheduleEvent {
            task_id: i % 5,
            step_index: i / 5,
            label,
        });
    }

    let oracle = |events: &[ScheduleEvent]| {
        let mut saw_begin = false;
        let mut bug = false;
        for ev in events {
            if ev.label == "ipc:fence_begin_unmasked" {
                saw_begin = true;
            } else if ev.label == "ipc:fence_commit_after_cancel" && saw_begin {
                bug = true;
            }
        }
        TraceExecutionOutcome {
            state_and_output_digest: schedule_trace_digest(events),
            active_tasks_after_drain: 0,
            virtual_elapsed_ms: events.len() as u64,
            violation: bug.then(|| "ERR-DPOR-PLANTED-FENCE-BUG".to_owned()),
        }
    };

    let artifact_a = shrink_failing_schedule(0x5EED_8705, &trace, "ERR-DPOR-PLANTED-FENCE-BUG", oracle);
    let artifact_b = shrink_failing_schedule(0x5EED_8705, &trace, "ERR-DPOR-PLANTED-FENCE-BUG", oracle);

    assert_eq!(artifact_a.original_len, 40);
    assert!(
        artifact_a.minimal_events.len() <= 4,
        "shrinker must reduce 40 events to <= 4, got {}",
        artifact_a.minimal_events.len()
    );
    assert_eq!(artifact_a.minimal_trace_digest, artifact_b.minimal_trace_digest);
    // Replay minimal trace directly to verify exact reproduction.
    let replay = oracle(&artifact_a.minimal_events);
    assert_eq!(
        replay.violation.as_deref(),
        Some("ERR-DPOR-PLANTED-FENCE-BUG")
    );
    assert!(artifact_a.repro_lock_json.contains("fss.dpor_repro_lock.v1"));
    assert!(artifact_a.env_json.contains("fss.dpor_env.v1"));
}

#[test]
fn case_6_budget_cap_exhaustion_reports_exhausted_unresolved_never_pass() {
    // 2 tasks with 3 conflicting steps each -> C(6,3) = 20 non-equivalent schedules!
    let make_step = |tid: usize, idx: usize, lbl: &str| DporStep {
        task_id: tid,
        step_index: idx,
        label: lbl.to_owned(),
        footprint: ActionFootprint::new(["shared:state"], ["shared:state"]),
    };
    let tasks = vec![
        vec![
            make_step(0, 0, "t0:s0"),
            make_step(0, 1, "t0:s1"),
            make_step(0, 2, "t0:s2"),
        ],
        vec![
            make_step(1, 0, "t1:s0"),
            make_step(1, 1, "t1:s1"),
            make_step(1, 2, "t1:s2"),
        ],
    ];
    let budget = DporBudget {
        max_schedules: 2,
        max_wall_ms: 5_000,
        max_commutation_prunes: 128,
    };
    let disp = explore_dpor(0x5EED_8706, &tasks, budget, |trace| TraceExecutionOutcome {
        state_and_output_digest: schedule_trace_digest(trace),
        active_tasks_after_drain: 0,
        virtual_elapsed_ms: trace.len() as u64,
        violation: None,
    });
    assert_eq!(
        disp,
        DporDisposition::ExhaustedUnresolved {
            schedules_explored: 2,
            max_schedules: 2,
            reason: "max_schedules_reached",
        },
        "hitting max_schedules MUST report ExhaustedUnresolved and NEVER false-pass"
    );
}
