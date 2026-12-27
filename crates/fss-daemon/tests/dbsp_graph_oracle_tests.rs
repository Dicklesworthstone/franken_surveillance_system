#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]
//! `RC-T11` (`fss-rc-bridge-epic-tzu2o.21`) / `RC-17` (`fss-rc-bridge-epic-tzu2o.5`):
//! DBSP (`ALG-ZSET-001`) + `ALG-BRIDGE-001` + `ALG-DOM-001` (dominators) + `ALG-GH-001`
//! (Gomory-Hu minimum blind-spot cuts) live equivalence oracle across 1,000 randomized camera
//! connect/disconnect/tamper/privacy-mask-edit traces (`< 2 ms` per update) plus synthetic delta
//! drift injection proving automatic full-recompute fallback!

use std::error::Error;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use fss_core::ContentDigest;
use fss_daemon::escape_json;
use fss_daemon::perception::LiveCoverageTopologyTracker;

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

struct JsonlLogger {
    path: PathBuf,
}

impl JsonlLogger {
    fn open(test_name: &str) -> TestResult<Self> {
        let dir = std::env::var_os("FSS_TEST_LOG_DIR")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                std::env::temp_dir().join(format!("fss-rct11-logs-{}", std::process::id()))
            });
        fs::create_dir_all(&dir)?;
        let path = dir.join(format!("rc_t11_{test_name}_{}.jsonl", std::process::id()));
        Ok(Self { path })
    }

    #[allow(clippy::too_many_arguments)]
    fn emit(
        &self,
        test_name: &str,
        step_id: &str,
        correlation_id: &str,
        plane: &str,
        seed: u64,
        latency_ms: u64,
        obligations_open: u64,
        input_bytes: &[u8],
        output_bytes: &[u8],
        outcome: &str,
        error_code: Option<&str>,
        detail: &str,
    ) -> TestResult {
        let ts_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        let input_digest = ContentDigest::sha256(input_bytes).to_string();
        let output_digest = ContentDigest::sha256(output_bytes).to_string();
        let err_json = match error_code {
            Some(code) => format!("\"{}\"", escape_json(code)),
            None => "null".to_owned(),
        };
        let line = format!(
            "{{\"ts_ms\":{ts_ms},\"bead_id\":\"fss-rc-bridge-epic-tzu2o.21\",\"test_name\":\"{}\",\"step_id\":\"{}\",\"correlation_id\":\"{}\",\"plane\":\"{}\",\"seed\":{seed},\"latency_ms\":{latency_ms},\"obligations_open\":{obligations_open},\"input_digest\":\"{}\",\"output_digest\":\"{}\",\"outcome\":\"{}\",\"error_code\":{err_json},\"detail\":\"{}\"}}\n",
            escape_json(test_name),
            escape_json(step_id),
            escape_json(correlation_id),
            escape_json(plane),
            escape_json(&input_digest),
            escape_json(&output_digest),
            escape_json(outcome),
            escape_json(detail),
        );
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        f.write_all(line.as_bytes())?;
        Ok(())
    }
}

#[test]
fn rc_t11_dbsp_1000_trace_oracle_bridge_dominators_mincut_and_drift_fallback() -> TestResult {
    let test_name = "dbsp_1000_trace_graph_oracle";
    let logger = JsonlLogger::open(test_name)?;
    let started = Instant::now();

    let sensors = [
        "sensor:cam-1",
        "sensor:cam-2",
        "sensor:cam-3",
        "sensor:cam-4",
        "sensor:cam-5",
    ];
    let zones = [
        "zone:entry",
        "zone:driveway",
        "zone:backyard",
        "zone:garage",
    ];
    // Static multi-zone camera topology (some redundant, some single-observer bridges).
    let declared_links: Vec<(usize, usize)> = vec![
        (0, 0),
        (1, 0), // entry covered by cam-1 & cam-2 (min cut = 2 when both active!)
        (1, 1),
        (2, 1), // driveway covered by cam-2 & cam-3
        (2, 2), // backyard covered ONLY by cam-3 (single-observer dominator & min cut = 1)
        (3, 3),
        (4, 3), // garage covered by cam-4 & cam-5
        (4, 2), // cam-5 also backs up backyard
    ];

    let mut tracker = LiveCoverageTopologyTracker::new("site-rc17-dbsp");
    let mut active_flags = vec![true; declared_links.len()];
    let mut rng: u64 = 0x5EED_1717_CAFE_BABEu64;
    let mut latencies_us = Vec::with_capacity(1000);

    for step in 0_u64..1_000 {
        // Deterministic LCG toggling camera/zone observability (simulating disconnects, tamper, mask edits).
        rng = rng
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        let flip_idx = ((rng >> 32) as usize) % active_flags.len();
        active_flags[flip_idx] = !active_flags[flip_idx];

        let obs: Vec<(String, String, bool)> = declared_links
            .iter()
            .enumerate()
            .map(|(idx, &(si, zi))| {
                (
                    sensors[si].to_owned(),
                    zones[zi].to_owned(),
                    active_flags[idx],
                )
            })
            .collect();

        let t0 = Instant::now();
        let inc = tracker
            .reconcile_live_sensors(&obs)?
            .ok_or("expected non-empty topology snapshot")?
            .clone();
        let elapsed_us = u64::try_from(t0.elapsed().as_micros()).unwrap_or(u64::MAX);
        latencies_us.push(elapsed_us);

        let oracle = LiveCoverageTopologyTracker::recompute_batch_oracle(
            "site-rc17-dbsp",
            inc.generation,
            &obs,
        )?;

        // Bit-identical CGSE output digests across ALL THREE registered graph families:
        // ALG-BRIDGE-001, ALG-DOM-001, and ALG-GH-001!
        if inc.projection_digest != oracle.projection_digest
            || inc.output_digest != oracle.output_digest
            || inc.decision_path_digest != oracle.decision_path_digest
            || inc.dominators_output_digest != oracle.dominators_output_digest
            || inc.min_cut_output_digest != oracle.min_cut_output_digest
            || inc.zone_immediate_dominators != oracle.zone_immediate_dominators
            || inc.zone_min_cuts != oracle.zone_min_cuts
            || inc.not_observable_zones != oracle.not_observable_zones
            || inc.single_observer_zones != oracle.single_observer_zones
            || inc.redundant_zones != oracle.redundant_zones
        {
            return Err(format!("DBSP diverged from full batch oracle at step {step}").into());
        }

        // Cross-check mathematical invariants between ALG-BRIDGE-001, ALG-DOM-001, and ALG-GH-001:
        for (z, sole_sensor) in &inc.single_observer_zones {
            let expected_idom = format!("sensor/{sole_sensor}");
            let idom = inc
                .zone_immediate_dominators
                .iter()
                .find(|(zn, _)| zn == z)
                .map(|(_, d)| d.as_str());
            if idom != Some(expected_idom.as_str()) {
                return Err(format!(
                    "step {step}: single-observer zone {z} expected idom {expected_idom}, got {idom:?}"
                )
                .into());
            }
            let cut = inc
                .zone_min_cuts
                .iter()
                .find(|(zn, _)| zn == z)
                .map(|(_, c)| *c);
            if cut != Some(1) {
                return Err(format!(
                    "step {step}: single-observer zone {z} expected min_cut=1, got {cut:?}"
                )
                .into());
            }
        }
        for z in &inc.not_observable_zones {
            let cut = inc
                .zone_min_cuts
                .iter()
                .find(|(zn, _)| zn == z)
                .map(|(_, c)| *c);
            if cut != Some(0) {
                return Err(format!(
                    "step {step}: not_observable zone {z} expected min_cut=0, got {cut:?}"
                )
                .into());
            }
        }
    }

    latencies_us.sort_unstable();
    let p95_us = latencies_us[(latencies_us.len() * 95) / 100];
    let max_us = *latencies_us.last().unwrap_or(&0);
    // p95 update latency must stay strictly < 2,000 us (< 2 ms) even in unoptimized debug builds!
    if p95_us >= 2_000 {
        return Err(format!("DBSP incremental update p95 {p95_us} us exceeded 2 ms SLO").into());
    }

    // Inject synthetic Z-set multiplicity drift -> assert automatic full-recompute fallback!
    let final_obs: Vec<(String, String, bool)> = declared_links
        .iter()
        .enumerate()
        .map(|(idx, &(si, zi))| {
            (
                sensors[si].to_owned(),
                zones[zi].to_owned(),
                active_flags[idx],
            )
        })
        .collect();
    tracker.inject_zset_drift("sensor:cam-1", "zone:entry", 5)?;
    let (drift_detected, recovered_opt) = tracker.reconcile_with_drift_guard(&final_obs)?;
    let recovered = recovered_opt
        .ok_or("drift fallback returned empty snapshot")?
        .clone();
    if !drift_detected || tracker.drift_fallbacks() != 1 {
        return Err(format!(
            "expected drift fallback trigger, got detected={drift_detected} count={}",
            tracker.drift_fallbacks()
        )
        .into());
    }
    let oracle_after = LiveCoverageTopologyTracker::recompute_batch_oracle(
        "site-rc17-dbsp",
        recovered.generation,
        &final_obs,
    )?;
    if recovered.output_digest != oracle_after.output_digest
        || recovered.dominators_output_digest != oracle_after.dominators_output_digest
        || recovered.min_cut_output_digest != oracle_after.min_cut_output_digest
    {
        return Err("drift fallback snapshot did not match batch oracle bit-for-bit".into());
    }

    logger.emit(
        test_name,
        "1000_traces_and_synthetic_drift_fallback",
        "corr:rc-t11:dbsp:1",
        "cognition",
        1701,
        started.elapsed().as_millis() as u64,
        0,
        b"1000-random-camera-mask-traces",
        recovered.min_cut_output_digest.bytes().as_slice(),
        "pass",
        None,
        &format!(
            "1000 traces matched ALG-BRIDGE-001 + ALG-DOM-001 + ALG-GH-001 oracle bit-for-bit (p95={p95_us}us max={max_us}us <2ms); synthetic ZSet drift triggered automatic fallback count=1"
        ),
    )?;
    Ok(())
}
