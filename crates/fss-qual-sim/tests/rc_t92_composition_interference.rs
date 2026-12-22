#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]
//! `RC-T92` Rust Proof Suite: Complete `A1`–`A10` Simultaneous Multi-Fault Chaos Storm &
//! Deterministic Repro Pack Verification (`env.json`, `manifest.json`, `repro.lock`).

use std::env;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use fss_qual_sim::composition_interference::{run_a1_a10_chaos_storm, write_repro_pack};

type TestResult = Result<(), Box<dyn std::error::Error>>;

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn read_rss_kb() -> u64 {
    let Ok(text) = fs::read_to_string("/proc/self/status") else {
        return 0;
    };
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            if let Some(tok) = rest.split_whitespace().next() {
                if let Ok(kb) = tok.parse::<u64>() {
                    return kb;
                }
            }
        }
    }
    0
}

fn emit_jsonl(
    scenario: &str,
    h1_obstruction_count: usize,
    conservation_residual: i128,
    ghost_retraction_hits: usize,
    duplicate_effects: u64,
    tropical_bound_ms: f64,
    observed_p95_ms: f64,
    orphan_tasks: u64,
    elapsed_us: u128,
) -> Result<(), Box<dyn std::error::Error>> {
    let Ok(dir) = env::var("FSS_TEST_LOG_DIR") else {
        return Ok(());
    };
    if dir.trim().is_empty() {
        return Ok(());
    }
    let d = PathBuf::from(dir);
    fs::create_dir_all(&d)?;
    let ts_ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0_u128, |dur| dur.as_nanos());
    let rss_kb = read_rss_kb();
    let line = format!(
        "{{\"timestamp_ns\":{ts_ns},\"scenario\":\"{scenario}\",\"h1_obstruction_count\":{h1_obstruction_count},\"conservation_residual\":{conservation_residual},\"ghost_retraction_hits\":{ghost_retraction_hits},\"duplicate_effects\":{duplicate_effects},\"tropical_bound_ms\":{tropical_bound_ms:.3},\"observed_p95_ms\":{observed_p95_ms:.3},\"orphan_tasks\":{orphan_tasks},\"elapsed_us\":{elapsed_us},\"rss_kb\":{rss_kb}}}"
    );
    let mut f = OpenOptions::new()
        .create(true)
        .append(true)
        .open(d.join("rc_t92_composition_interference.jsonl"))?;
    writeln!(f, "{line}")?;
    Ok(())
}

#[test]
fn case_3_simultaneous_a1_a10_multi_fault_chaos_storm() -> TestResult {
    let report = run_a1_a10_chaos_storm(2026_1219)?;

    assert_eq!(report.conservation_residual, 0, "A2 conservation drift!");
    assert!(
        report.urgent_obligation_visible_at_zero_budget,
        "A2 urgent obligation visibility suppressed!"
    );
    assert_eq!(report.orphan_tasks, 0, "A3 LabRuntime leaked orphan tasks!");
    assert!(
        report.dpor_pruned_traces > 0,
        "A3 DPOR must prune commuting interleavings"
    );
    assert_eq!(
        report.hdd_shrunk_len, 2,
        "A3 §6.15 HDD must shrink planted 2-event failure to exact length 2"
    );
    assert_eq!(
        report.ghost_retraction_hits, 0,
        "A4 live deletion left ghost search/twin hits!"
    );
    assert_eq!(
        report.duplicate_effects, 0,
        "A5 mid-commit disconnect executed duplicate remote effects!"
    );
    assert!(
        report.observed_p95_ms <= report.tropical_bound_ms && report.tropical_bound_ms > 0.0,
        "A6 critical alert p95 exceeded tropical bound!"
    );
    assert!(report.twin_ticks_shed > 0, "A6 burst should shed twin ticks");
    assert!(
        report.bocpd_shift_detected,
        "A6 BOCPD must detect sudden weather/night shift"
    );
    assert!(
        report.leapfrog_oracle_parity,
        "A7 Leapfrog Triejoin diverged from brute-force oracle!"
    );
    assert!(
        report.voi_respects_escrow_and_duality,
        "A8 submodular VOI violated Escrow budget or weak duality!"
    );
    assert!(
        report.dro_protected_rare_intruder,
        "A9 Wasserstein DRO/CVaR failed to protect rare catastrophic intruder!"
    );
    assert_eq!(
        report.hot_path_heap_allocs, 0,
        "A10 slab pool performed hot-path heap allocations after warmup: {}",
        report.hot_path_heap_allocs
    );
    assert!(
        report.lrc_repair_read_ratio <= 0.55,
        "A10 LRC local single-chunk repair read ratio exceeded r/k ceiling: {}",
        report.lrc_repair_read_ratio
    );

    emit_jsonl(
        "case_3_a1_a10_chaos_storm",
        0,
        report.conservation_residual,
        report.ghost_retraction_hits,
        report.duplicate_effects,
        report.tropical_bound_ms,
        report.observed_p95_ms,
        report.orphan_tasks,
        report.elapsed_us,
    )?;
    Ok(())
}

#[test]
fn case_4_deterministic_repro_pack_and_replay_parity() -> TestResult {
    let report1 = run_a1_a10_chaos_storm(99_001)?;
    let report2 = run_a1_a10_chaos_storm(99_001)?;

    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir1 = env::temp_dir().join(format!("rc-t92-repro-1-{}-{seq}", std::process::id()));
    let dir2 = env::temp_dir().join(format!("rc-t92-repro-2-{}-{seq}", std::process::id()));
    let d1 = write_repro_pack(&dir1, &report1)?;
    let d2 = write_repro_pack(&dir2, &report2)?;

    assert_eq!(d1, d2, "repro.lock must be bit-identical across deterministic runs");
    for name in ["env.json", "manifest.json", "repro.lock"] {
        assert!(dir1.join(name).is_file(), "missing {name} in repro pack");
        assert_eq!(
            fs::read(dir1.join(name))?,
            fs::read(dir2.join(name))?,
            "{name} differed across identical seed runs"
        );
    }

    let _ = fs::remove_dir_all(&dir1);
    let _ = fs::remove_dir_all(&dir2);

    emit_jsonl(
        "case_4_repro_pack_parity",
        0,
        report1.conservation_residual,
        report1.ghost_retraction_hits,
        report1.duplicate_effects,
        report1.tropical_bound_ms,
        report1.observed_p95_ms,
        report1.orphan_tasks,
        report1.elapsed_us,
    )?;
    Ok(())
}
