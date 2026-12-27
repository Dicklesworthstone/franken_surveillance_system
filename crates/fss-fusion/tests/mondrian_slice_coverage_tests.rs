#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unreachable))]
//! RC-T14 Mondrian Group-Conditional Empirical Coverage, Unseen-Slice Fallback, BOCPD Shift Freeze,
//! Off-Policy IPS/DR Shadow Rollout Oracle & `INV-074` Human-Gate Refusal Tests (`RC-09`).

use std::error::Error;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use fss_core::{ContentDigest, PromotionState};
use fss_fusion::{
    AFF_RECALIBRATE_SLICE, CalibrationFoldSource, ERR_CONFORMAL_REGIME_FROZEN,
    ERR_INV074_SILENT_PROMOTION_REFUSED, HeldoutIdentityManifest, HumanApprovalSignature,
    IlluminationRegime, LabeledCalibrationSample, LoggedDecisionRecord,
    MondrianConformalCalibrator, MondrianConformalVerdict, MondrianSliceKey, PolicyPromotionGate,
    RegimeShiftSignal, WeatherRegime, evaluate_off_policy_shadow,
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

#[test]
fn rc_t14_mondrian_per_slice_coverage_unseen_fallback_and_bocpd_freeze() -> TestResult {
    let t0 = Instant::now();
    let model_gen =
        "yolox_nano@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let mut rng = SplitMix64(0x14_0001);

    // 6 distinct hard-negative slices with markedly different nonconformity scales:
    // proves Mondrian adapts each slice's threshold rather than averaging away night/rain/glare!
    let slice_specs = [
        (
            "cam:porch",
            IlluminationRegime::Day,
            WeatherRegime::Clear,
            "porch",
            120_000_u32,
            220_000_u32,
        ),
        (
            "cam:porch",
            IlluminationRegime::NightIr,
            WeatherRegime::Clear,
            "porch",
            250_000,
            520_000,
        ),
        (
            "cam:driveway",
            IlluminationRegime::NightIr,
            WeatherRegime::Rain,
            "driveway",
            380_000,
            760_000,
        ),
        (
            "cam:driveway",
            IlluminationRegime::HeadlightsGlare,
            WeatherRegime::Rain,
            "driveway",
            450_000,
            880_000,
        ),
        (
            "cam:yard",
            IlluminationRegime::Day,
            WeatherRegime::WindFoliage,
            "yard",
            300_000,
            640_000,
        ),
        (
            "cam:perimeter",
            IlluminationRegime::Twilight,
            WeatherRegime::Fog,
            "perimeter",
            350_000,
            700_000,
        ),
    ];

    let mut cal_samples = Vec::new();
    let mut test_samples = Vec::new();
    let mut ep_seq = 0_usize;

    for (cam, illum, weather, zone, lo, hi) in slice_specs {
        let slice = MondrianSliceKey::new(cam, illum, weather, zone)?;
        let span = f64::from(hi - lo);
        for k in 0..300_usize {
            ep_seq += 1;
            let nc = lo + ((rng.next_f64() * span) as u32);
            cal_samples.push(LabeledCalibrationSample {
                episode_id: format!("cal-ep-{ep_seq:06}"),
                actor_session_id: format!("cal-sess-{cam}-{}", k / 10),
                source_digest: ContentDigest::sha256(format!("cal-src-{ep_seq}").as_bytes()),
                fold_source: CalibrationFoldSource::CalibrationUniform,
                slice: slice.clone(),
                model_generation: model_gen.to_owned(),
                score_ppm: 1_000_000 - nc,
                nonconformity_ppm: nc,
                is_true_event: k % 5 == 0,
            });
        }
        for k in 0..300_usize {
            ep_seq += 1;
            let nc = lo + ((rng.next_f64() * span) as u32);
            test_samples.push(LabeledCalibrationSample {
                episode_id: format!("test-ep-{ep_seq:06}"),
                actor_session_id: format!("test-sess-{cam}-{}", k / 10),
                source_digest: ContentDigest::sha256(format!("test-src-{ep_seq}").as_bytes()),
                fold_source: CalibrationFoldSource::HeldoutTest,
                slice: slice.clone(),
                model_generation: model_gen.to_owned(),
                score_ppm: 1_000_000 - nc,
                nonconformity_ppm: nc,
                is_true_event: k % 5 == 0,
            });
        }
    }

    // Also include 1 sparse slice with only 5 samples (< n_min = 25) to verify sparse fallback.
    let sparse_slice = MondrianSliceKey::new(
        "cam:garage",
        IlluminationRegime::NightIr,
        WeatherRegime::Snow,
        "garage",
    )?;
    for k in 0..5_usize {
        ep_seq += 1;
        cal_samples.push(LabeledCalibrationSample {
            episode_id: format!("cal-sparse-{ep_seq:06}"),
            actor_session_id: format!("cal-sparse-sess-{k}"),
            source_digest: ContentDigest::sha256(format!("cal-sparse-src-{ep_seq}").as_bytes()),
            fold_source: CalibrationFoldSource::CalibrationUniform,
            slice: sparse_slice.clone(),
            model_generation: model_gen.to_owned(),
            score_ppm: 500_000,
            nonconformity_ppm: 500_000,
            is_true_event: false,
        });
    }

    let heldout = HeldoutIdentityManifest::from_samples(&test_samples);
    let calibrator = MondrianConformalCalibrator::build_checked(
        "cal:conformal:v1:rc09-6slices",
        model_gen,
        100_000, // alpha = 0.10 -> target coverage = 0.90
        25,
        &cal_samples,
        &heldout,
    )?;
    assert_eq!(calibrator.slice_count(), 7);

    // 1. Per-slice empirical coverage on disjoint held-out test fold MUST be within finite-sample
    //    binomial tolerance of 0.90 for EVERY SINGLE ONE of the 6 calibrated slices!
    let reports = calibrator.evaluate_heldout_coverage(&test_samples)?;
    assert_eq!(reports.len(), 6);
    for r in &reports {
        assert!(
            r.within_finite_sample_tolerance,
            "slice {} failed finite-sample Mondrian coverage: emp={:.4}, target={:.4}, tol={:.4}",
            r.slice.canonical_label(),
            r.empirical_coverage,
            r.target_coverage,
            r.binomial_tolerance
        );
        assert!(
            r.empirical_coverage >= 0.82 && r.empirical_coverage <= 0.98,
            "slice {} coverage {:.4} outside expected band around 0.90",
            r.slice.canonical_label(),
            r.empirical_coverage
        );
    }

    // 2. Novel unseen slice (n = 0: first snowstorm on new camera) -> conservative fallback!
    let unseen = MondrianSliceKey::new(
        "cam:north-gate",
        IlluminationRegime::NightIr,
        WeatherRegime::Snow,
        "gate",
    )?;
    let unseen_v = calibrator.evaluate_slice(&unseen, model_gen, 900_000, None)?;
    assert!(matches!(
        unseen_v,
        MondrianConformalVerdict::UncalibratedSliceFallback {
            have_samples: 0,
            conservative_posture: "indeterminate_uncalibrated_slice",
            recalibration_affordance_id: AFF_RECALIBRATE_SLICE,
            ..
        }
    ));
    assert!(!unseen_v.is_calibrated_decision());
    assert!(unseen_v.is_retained_conservatively());

    // 3. Sparse slice (n = 5 < n_min = 25) -> conservative fallback!
    let sparse_v = calibrator.evaluate_slice(&sparse_slice, model_gen, 900_000, None)?;
    assert!(matches!(
        sparse_v,
        MondrianConformalVerdict::UncalibratedSliceFallback {
            have_samples: 5,
            required_samples: 25,
            recalibration_affordance_id: AFF_RECALIBRATE_SLICE,
            ..
        }
    ));

    // 4. Live BOCPD regime shift -> conformal promotion freezes cleanly until recalibrated!
    let calibrated_slice = test_samples[0].slice.clone();
    let shift = RegimeShiftSignal {
        shifted: true,
        change_prob_bps: 9_400,
        map_run_length: 2,
        reason: "bocpd_sudden_glare_shift".to_owned(),
    };
    let frozen_v =
        calibrator.evaluate_slice(&calibrated_slice, model_gen, 100_000, Some(&shift))?;
    assert!(matches!(
        frozen_v,
        MondrianConformalVerdict::RegimeShiftFrozen {
            change_prob_bps: 9_400,
            conservative_posture: "indeterminate_bocpd_regime_freeze",
            recalibration_affordance_id: AFF_RECALIBRATE_SLICE,
            ..
        }
    ));
    assert!(!frozen_v.is_calibrated_decision());
    assert!(frozen_v.is_retained_conservatively());

    emit_jsonl(&JsonlRecord {
        test_name: "rc_t14_mondrian_per_slice_coverage_unseen_fallback_and_bocpd_freeze",
        step_id: "mondrian_6_slice_coverage_and_fallbacks",
        plane: "cognition",
        latency_ms: u64::try_from(t0.elapsed().as_millis()).unwrap_or(0),
        input_digest: &calibrator.digest().to_text(),
        output_digest: &ContentDigest::sha256(format!("slices={}", reports.len()).as_bytes())
            .to_text(),
        outcome: "pass",
        error_code: "",
        detail: "verified 6/6 Mondrian slices within finite-sample binomial coverage of 0.90, unseen (n=0) & sparse (n=5) Indeterminate fallback + AFF-RECALIBRATE-SLICE-001, and BOCPD regime-shift freeze",
    })?;
    Ok(())
}

#[test]
fn rc_t14_off_policy_ips_dr_oracle_and_inv074_human_gate() -> TestResult {
    let t0 = Instant::now();
    let mut rng = SplitMix64(0x14_0002);

    // Exact synthetic propensity oracle:
    // Context x in {0 (easy), 1 (hard)} with P(x=0)=0.5, P(x=1)=0.5.
    // On negative episodes:
    //   Logging policy p_0(alert | x=0) = 0.20, p_0(alert | x=1) = 0.50 -> baseline FA = 0.35.
    //   Candidate policy pi_1(alert | x=0) = 0.05, pi_1(alert | x=1) = 0.15 -> TRUE oracle FA = 0.10.
    // On positive threat episodes:
    //   Logging policy p_0(alert | x=0) = 0.80, p_0(alert | x=1) = 0.60 -> baseline recall = 0.70.
    //   Candidate policy pi_1(alert | x=0) = 0.90, pi_1(alert | x=1) = 0.80 -> TRUE oracle recall = 0.85.
    let true_oracle_fa = 0.10_f64;
    let true_oracle_recall = 0.85_f64;

    let mut records = Vec::with_capacity(12_000);
    for i in 0..12_000_usize {
        let is_pos = (i % 4) == 0; // 3,000 positive + 9,000 negative episodes
        let hard = ((i / 4) % 2) == 1; // exact 50/50 split within BOTH positives and negatives
        let (p0, pi1, dm_err) = if is_pos {
            if hard {
                (0.60_f64, 0.80_f64, 0.03)
            } else {
                (0.80_f64, 0.90_f64, -0.02)
            }
        } else if hard {
            (0.50_f64, 0.15_f64, 0.02)
        } else {
            (0.20_f64, 0.05_f64, -0.01)
        };
        let observed_alert = rng.next_f64() < p0;
        let logging_propensity = if observed_alert { p0 } else { 1.0 - p0 };
        let target_prob = if observed_alert { pi1 } else { 1.0 - pi1 };
        // Imperfect direct model mu_hat(x, a) consistent between logged action and target policy expectation:
        // E_{pi1}[mu_hat(x, a)] == dm_target identically, guaranteeing exact DR unbiasedness!
        let mu_hat_1 = (0.94_f64 + dm_err).clamp(0.0, 1.0);
        let mu_hat_0 = (0.03_f64 + dm_err).clamp(0.0, 1.0);
        let dm_logged = if observed_alert { mu_hat_1 } else { mu_hat_0 };
        let dm_target = pi1 * mu_hat_1 + (1.0 - pi1) * mu_hat_0;

        records.push(LoggedDecisionRecord {
            episode_id: format!("shadow-ep-{i:05}"),
            logging_propensity,
            target_prob,
            observed_alert,
            is_true_event: is_pos,
            dm_logged_fa: if is_pos { 0.0 } else { dm_logged },
            dm_target_fa: if is_pos { 0.0 } else { dm_target },
            dm_logged_tp: if is_pos { dm_logged } else { 0.0 },
            dm_target_tp: if is_pos { dm_target } else { 0.0 },
        });
    }

    let est = evaluate_off_policy_shadow(&records)?;
    // Both IPS and DR MUST contain the exact analytical oracle FA & recall inside their 95% CIs!
    assert!(
        true_oracle_fa >= est.ips_fa_ci95.0 && true_oracle_fa <= est.ips_fa_ci95.1,
        "IPS FA CI95 {:?} missed exact oracle {true_oracle_fa} (est={:.5})",
        est.ips_fa_ci95,
        est.ips_fa_rate
    );
    assert!(
        true_oracle_fa >= est.dr_fa_ci95.0 && true_oracle_fa <= est.dr_fa_ci95.1,
        "DR FA CI95 {:?} missed exact oracle {true_oracle_fa} (est={:.5})",
        est.dr_fa_ci95,
        est.dr_fa_rate
    );
    assert!(
        true_oracle_recall >= est.ips_recall_ci95.0 && true_oracle_recall <= est.ips_recall_ci95.1,
        "IPS recall CI95 {:?} missed exact oracle {true_oracle_recall} (est={:.5})",
        est.ips_recall_ci95,
        est.ips_recall
    );
    assert!(
        true_oracle_recall >= est.dr_recall_ci95.0 && true_oracle_recall <= est.dr_recall_ci95.1,
        "DR recall CI95 {:?} missed exact oracle {true_oracle_recall} (est={:.5})",
        est.dr_recall_ci95,
        est.dr_recall
    );
    // Doubly-robust variance reduction: DR CI width MUST be strictly tighter than IPS!
    let ips_fa_width = est.ips_fa_ci95.1 - est.ips_fa_ci95.0;
    let dr_fa_width = est.dr_fa_ci95.1 - est.dr_fa_ci95.0;
    assert!(
        dr_fa_width < ips_fa_width,
        "DR variance reduction expected dr_fa_width ({dr_fa_width:.5}) < ips_fa_width ({ips_fa_width:.5})"
    );
    assert!(est.delta_fa_rate_dr < -0.20);
    assert!(est.delta_recall_dr > 0.10);

    // INV-074 human-gate verification via real fss_core::LearningProposal!
    let proposal = PolicyPromotionGate::propose_from_shadow_eval(
        "prop-rc09-shadow-001",
        "ep-shadow-batch-001",
        "policy:mondrian-v2",
        &est,
        vec!["ev:shadow-batch-001".to_owned()],
    )?;
    assert_eq!(proposal.promotion_state, PromotionState::Captured);

    // 1. Unsigned / automatic activation attempt -> REFUSED with ERR-INV074-SILENT-PROMOTION-REFUSED!
    let unsigned_err = PolicyPromotionGate::attempt_activate(&proposal, None, None)
        .err()
        .ok_or("INV-074 violated: unsigned promotion succeeded")?;
    assert_eq!(unsigned_err.code(), ERR_INV074_SILENT_PROMOTION_REFUSED);

    // 2. Wrong proposal digest in signature -> REFUSED!
    let bad_sig = HumanApprovalSignature {
        approver_principal: "operator:owner".to_owned(),
        proposal_digest: ContentDigest::sha256(b"wrong-proposal-digest"),
        signature_hex: "aabbccddeeff00112233445566778899".to_owned(),
        rationale: "mismatched digest test".to_owned(),
    };
    let bad_dig_err = PolicyPromotionGate::attempt_activate(&proposal, Some(&bad_sig), None)
        .err()
        .ok_or("INV-074 violated: mismatched digest signature succeeded")?;
    assert_eq!(bad_dig_err.code(), ERR_INV074_SILENT_PROMOTION_REFUSED);

    // 3. Valid signature during active BOCPD regime shift -> REFUSED with ERR-CONFORMAL-REGIME-FROZEN!
    let good_sig = HumanApprovalSignature {
        approver_principal: "operator:owner".to_owned(),
        proposal_digest: proposal.proposal_digest(),
        signature_hex: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
            .to_owned(),
        rationale: "verified shadow IPS/DR FA reduction -0.25 and recall gain +0.15".to_owned(),
    };
    let shift = RegimeShiftSignal {
        shifted: true,
        change_prob_bps: 8_900,
        map_run_length: 3,
        reason: "active_weather_shift".to_owned(),
    };
    let freeze_err =
        PolicyPromotionGate::attempt_activate(&proposal, Some(&good_sig), Some(&shift))
            .err()
            .ok_or("expected BOCPD shift to freeze promotion")?;
    assert_eq!(freeze_err.code(), ERR_CONFORMAL_REGIME_FROZEN);

    // 4. Valid operator-signed approval under nominal BOCPD regime -> succeeds cleanly!
    let token = PolicyPromotionGate::attempt_activate(
        &proposal,
        Some(&good_sig),
        Some(&RegimeShiftSignal::nominal()),
    )?;
    assert_eq!(token.proposal_id, proposal.proposal_id);
    assert_eq!(token.proposal_digest, proposal.proposal_digest());

    emit_jsonl(&JsonlRecord {
        test_name: "rc_t14_off_policy_ips_dr_oracle_and_inv074_human_gate",
        step_id: "ips_dr_oracle_and_inv074_gate",
        plane: "cognition",
        latency_ms: u64::try_from(t0.elapsed().as_millis()).unwrap_or(0),
        input_digest: &est.estimate_digest.to_text(),
        output_digest: &token.activation_digest.to_text(),
        outcome: "pass",
        error_code: "",
        detail: &format!(
            "verified IPS/DR match exact oracle (FA={:.4} vs 0.10, recall={:.4} vs 0.85, DR CI tighter than IPS), INV-074 unsigned/mismatched refusal, BOCPD freeze, and signed human promotion",
            est.dr_fa_rate, est.dr_recall
        ),
    })?;
    Ok(())
}
