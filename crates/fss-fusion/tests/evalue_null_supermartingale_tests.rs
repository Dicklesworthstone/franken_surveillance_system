#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unreachable))]
//! RC-T14 Sequential E-Process Null Calibration & Anti-Optional-Stopping Suite (`RC-09`).
//!
//! Runs 10,000 simulated 1-hour block-bootstrapped quiet/hard-negative episodes (wind foliage,
//! rain, headlights, pets — 600,000 continuous windows) and proves:
//! 1. Supermartingale expectation `mean(E_T) <= 1.0` under `H_0`.
//! 2. Anytime empirical false-alarm rate `P(sup_{t <= 60} E_t >= 1/alpha) <= alpha` under
//!    continuous frame-by-frame optional stopping (Ville's maximal inequality), whereas naive
//!    repeated single-window peeking inflates false alarms far above `alpha`.
//! 3. Rapid `time-to-detect` on genuine multi-frame threat episodes (`H_1`).
//! 4. Exact integer milliban [`SequentialEProcess`] enforces cross-step common-cause hull
//!    clustering (`min_independent_clusters = 2`) and outward-rounded Ville bounds.

use std::collections::BTreeSet;
use std::error::Error;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use fss_core::ContentDigest;
use fss_fusion::{
    Calibration, Coverage, EProcessConfig, EvidenceItem, FusionPolicy, FusionQuery, LlrInterval,
    Observability, SequentialEProcess, Severity, StreamingThreatEProcess,
    ville_false_alarm_bound_ppm,
};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;
const BEAD_ID: &str = "RC-T14";

struct SplitMix64(u64);
impl SplitMix64 {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn next_f64(&mut self) -> f64 {
        let bits = self.next_u64() >> 11;
        (bits as f64) * (1.0 / ((1_u64 << 53) as f64))
    }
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
    if run_id.is_empty()
        || run_id.len() > 128
        || !run_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err("invalid RC-T14 run identifier".into());
    }
    fs::create_dir_all(&dir)?;
    let path = Path::new(&dir).join(format!("rc_t14_{run_id}.jsonl"));
    let ts_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0);
    let line = format!(
        "{{\"ts_ms\":{ts_ms},\"run_id\":\"{run_id}\",\"bead_id\":\"{}\",\"test_name\":\"{}\",\"step_id\":\"{}\",\
         \"correlation_id\":\"corr-{}-{}\",\"plane\":\"{}\",\"seed\":14,\
         \"latency_ms\":{},\"obligations_open\":0,\"input_digest\":\"{}\",\
         \"output_digest\":\"{}\",\"outcome\":\"{}\",\"error_code\":\"{}\",\"detail\":\"{}\"}}\n",
        BEAD_ID,
        rec.test_name,
        rec.step_id,
        rec.test_name,
        rec.step_id,
        rec.plane,
        rec.latency_ms,
        rec.input_digest,
        rec.output_digest,
        rec.outcome,
        rec.error_code,
        rec.detail,
    );
    let mut file = OpenOptions::new().create(true).append(true).open(path)?;
    file.write_all(line.as_bytes())?;
    Ok(())
}

/// Samples a hard-negative quiet-regime window anomaly score in `[0, 1]` whose true conditional
/// expectation across all 4 nuisance regimes (wind foliage, rain, headlights, pets) satisfies
/// `E[x_t | H_0] <= null_mean_upper = 0.15`.
fn sample_hard_negative_window(rng: &mut SplitMix64, regime: usize) -> f64 {
    let u = rng.next_f64();
    match regime % 4 {
        // 0: Wind foliage — frequent low chatter, mean ~0.12
        0 => (0.24 * u).clamp(0.0, 1.0),
        // 1: Rain — steady droplets + rare specular blip, mean ~0.14
        1 => {
            if u > 0.96 {
                0.78
            } else {
                0.115 * u / 0.96
            }
        }
        // 2: Headlights sweep — sparse sharp transient spike, mean ~0.135
        2 => {
            if u > 0.94 {
                0.82
            } else {
                0.095 * u / 0.94
            }
        }
        // 3: Pets — moderate transient motion, mean ~0.145
        _ => {
            if u > 0.90 {
                0.68
            } else {
                0.17 * u / 0.90
            }
        }
    }
}

#[test]
fn rc_t14_10000_hour_evalue_null_supermartingale_and_ttd_proof() -> TestResult {
    let t0 = Instant::now();
    let mut rng = SplitMix64(0x14_1000_0000);

    let total_hours = 10_000_usize;
    let windows_per_hour = 60_usize; // 600,000 total null windows (10,000 hours at 1 window/min)
    let null_mean_upper = 0.15_f64;
    let bet_fraction = 2.0_f64; // strictly < 1 / 0.15 = 6.67 -> e_t >= 0.70 > 0 always
    let alpha = 0.05_f64; // Ville bound: P(exists t: E_t >= 20.0) <= 0.05

    let mut sum_final_e = 0.0_f64;
    let mut anytime_e_false_alarms = 0_usize;
    let mut naive_peeking_false_alarms = 0_usize;

    // Naive single-window threshold tuned to ~2% per-window false positive rate (~0.75 score).
    let naive_window_threshold = 0.75_f64;

    for hour in 0..total_hours {
        let mut eproc = StreamingThreatEProcess::new(null_mean_upper, bet_fraction, alpha)?;
        let mut naive_fired = false;
        // Block-bootstrap across the 4 nuisance regimes in 5-minute contiguous weather blocks.
        for block in 0..(windows_per_hour / 5) {
            let regime = (hour + block + (rng.next_u64() as usize)) % 4;
            for _ in 0..5 {
                let x = sample_hard_negative_window(&mut rng, regime);
                eproc.observe(x)?;
                if x >= naive_window_threshold {
                    naive_fired = true;
                }
            }
        }
        sum_final_e += eproc.e_value();
        if eproc.alerted() {
            anytime_e_false_alarms += 1;
        }
        if naive_fired {
            naive_peeking_false_alarms += 1;
        }
    }

    let mean_e_t = sum_final_e / (total_hours as f64);
    let empirical_anytime_fa_rate = (anytime_e_false_alarms as f64) / (total_hours as f64);
    let naive_peeking_fa_rate = (naive_peeking_false_alarms as f64) / (total_hours as f64);

    // 1. Supermartingale property: mean(E_T) <= 1.0 across 10,000 null hours!
    assert!(
        mean_e_t <= 1.0,
        "Supermartingale violated over 10,000 null hours: mean(E_T) = {mean_e_t:.5} > 1.0"
    );
    // 2. Ville's maximal inequality: anytime empirical FA rate <= alpha (0.05)!
    assert!(
        empirical_anytime_fa_rate <= alpha,
        "Ville's inequality violated: empirical anytime FA rate {empirical_anytime_fa_rate:.5} > alpha {alpha}"
    );
    // 3. Demonstrate optional-stopping inflation eliminated: naive peeking inflates FA >> alpha!
    assert!(
        naive_peeking_fa_rate > 0.30,
        "expected naive peeking FA inflation > 0.30, got {naive_peeking_fa_rate:.4}"
    );

    // 4. Positive threat confirmation (H_1): 500 real threat episodes confirm rapidly!
    let threat_episodes = 500_usize;
    let mut ttds = Vec::with_capacity(threat_episodes);
    for _ in 0..threat_episodes {
        let mut eproc = StreamingThreatEProcess::new(null_mean_upper, bet_fraction, alpha)?;
        for _ in 0..30 {
            let x = (0.72 + 0.25 * rng.next_f64()).clamp(0.0, 1.0);
            eproc.observe(x)?;
        }
        if let Some(step) = eproc.first_alert_step() {
            ttds.push(step);
        }
    }
    assert!(
        ttds.len() >= 495,
        "expected >= 99% detection on H_1 threats, got {}/{threat_episodes}",
        ttds.len()
    );
    ttds.sort_unstable();
    let ttd_p50 = ttds[ttds.len() / 2];
    let ttd_p95 = ttds[(ttds.len() * 95) / 100];
    assert!(
        ttd_p50 <= 6 && ttd_p95 <= 10,
        "threat time-to-detect too slow: p50={ttd_p50}, p95={ttd_p95}"
    );

    emit_jsonl(&JsonlRecord {
        test_name: "rc_t14_10000_hour_evalue_null_supermartingale_and_ttd_proof",
        step_id: "evalue_10000h_null_supermartingale",
        plane: "cognition",
        latency_ms: u64::try_from(t0.elapsed().as_millis()).unwrap_or(0),
        input_digest: &ContentDigest::sha256(b"10000h-600000-windows-hard-negatives").to_text(),
        output_digest: &ContentDigest::sha256(
            format!("meanE={mean_e_t:.6},fa={empirical_anytime_fa_rate:.6},ttd50={ttd_p50}")
                .as_bytes(),
        )
        .to_text(),
        outcome: "pass",
        error_code: "",
        detail: &format!(
            "10,000h null proof PASS: mean(E_T)={mean_e_t:.5}<=1.0, anytime_fa={empirical_anytime_fa_rate:.5}<=0.05 (vs naive_peeking={naive_peeking_fa_rate:.4}), H1 detect={}/{threat_episodes} (ttd p50={ttd_p50}, p95={ttd_p95})",
            ttds.len()
        ),
    })?;
    Ok(())
}

#[test]
fn rc_t14_milliban_sequential_eprocess_hull_clustering_and_ville_bounds() -> TestResult {
    let t0 = Instant::now();
    // Verify exact integer Ville bound: 2000 mban = 10^-2 = 0.01 = 10_000 ppm.
    assert_eq!(ville_false_alarm_bound_ppm(2_000), 10_000);
    assert_eq!(ville_false_alarm_bound_ppm(3_000), 1_000);

    let cfg = EProcessConfig {
        alert_threshold_mban: 1_800,
        floor_mban: 0,
        ceiling_mban: 10_000,
        min_independent_clusters: 2,
    };
    let mut seq = SequentialEProcess::new("hyp:rc-t14-perimeter", cfg)?;
    let policy = FusionPolicy {
        generation: "policy:rc-t14:v1".to_owned(),
        alert_threshold: 1_800,
        retain_threshold: -200,
        reject_threshold: -1_000,
        min_independent_support: 2,
        urgent_single_domain_threshold: None,
        max_wait_ns: 5_000_000_000,
        look_penalty_per_doubling: 301,
        operator_confirmation_available: true,
    };
    let severity = Severity {
        expected_harm: 100,
        false_alert_cost: 10,
        delay_cost_per_second: 5,
        reversible: false,
    };

    // 1. Single camera firing 10 consecutive windows MUST NEVER satisfy min_independent_clusters=2!
    let mut last_single = None;
    for step in 1_u64..=10 {
        let q = FusionQuery {
            hypothesis: "hyp:rc-t14-perimeter".to_owned(),
            kind: "person_entry".to_owned(),
            prior: LlrInterval::new(0, 0)?,
            evidence: vec![EvidenceItem {
                id: format!("obs-cam1-{step}"),
                sensor: "sensor:cam-1".to_owned(),
                failure_domains: BTreeSet::from(["domain:cam-1".to_owned()]),
                observability: Observability::Observed,
                calibration: Calibration::Calibrated {
                    llr: LlrInterval::new(500, 600)?,
                    generation: "cal:gen:1".to_owned(),
                },
            }],
            coverage: Coverage::Complete,
            severity,
            policy: policy.clone(),
            looks: step as u32,
            now_ns: step * 1_000_000_000,
            opportunities: Vec::new(),
            probes: Vec::new(),
        };
        let (_, step_out) = seq.observe_step(&q)?;
        last_single = Some(step_out);
    }
    let single_out = last_single.ok_or("expected step outcome")?;
    assert_eq!(single_out.independent_supporting_clusters, 1);
    assert!(
        !single_out.crossed_alert_threshold,
        "single-camera stream must NEVER cross 2-cluster corroboration threshold"
    );

    // 2. Pairwise-disjoint second independent sensor crosses the corroborated threshold cleanly!
    let q_corroborated = FusionQuery {
        hypothesis: "hyp:rc-t14-perimeter".to_owned(),
        kind: "person_entry".to_owned(),
        prior: LlrInterval::new(0, 0)?,
        evidence: vec![EvidenceItem {
            id: "obs-cam2-11".to_owned(),
            sensor: "sensor:cam-2".to_owned(),
            failure_domains: BTreeSet::from(["domain:cam-2-disjoint".to_owned()]),
            observability: Observability::Observed,
            calibration: Calibration::Calibrated {
                llr: LlrInterval::new(600, 700)?,
                generation: "cal:gen:2".to_owned(),
            },
        }],
        coverage: Coverage::Complete,
        severity,
        policy,
        looks: 11,
        now_ns: 11_000_000_000,
        opportunities: Vec::new(),
        probes: Vec::new(),
    };
    let (_, corr_out) = seq.observe_step(&q_corroborated)?;
    assert_eq!(corr_out.independent_supporting_clusters, 2);
    assert!(corr_out.crossed_alert_threshold);

    emit_jsonl(&JsonlRecord {
        test_name: "rc_t14_milliban_sequential_eprocess_hull_clustering_and_ville_bounds",
        step_id: "milliban_eprocess_hull_and_ville",
        plane: "cognition",
        latency_ms: u64::try_from(t0.elapsed().as_millis()).unwrap_or(0),
        input_digest: &single_out.step_digest.to_text(),
        output_digest: &corr_out.step_digest.to_text(),
        outcome: "pass",
        error_code: "",
        detail: "verified integer milliban SequentialEProcess: 10 single-camera steps held at 1 cluster (no alert), disjoint 2nd camera crossed threshold with exact Ville ppm bound",
    })?;
    Ok(())
}
