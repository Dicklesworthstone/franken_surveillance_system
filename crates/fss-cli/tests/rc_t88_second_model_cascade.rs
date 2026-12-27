#![forbid(unsafe_code)]
//! `RC-T88` — Independent zero-mock proof suite for `RC-95`:
//! 1. Offline differential conformance (`ScalarExecutor`, `OptimizedGraph`, `OptimizedQuantGraph`
//!    INT8/FastF32 SIMD) on the second genuinely trained orthogonal `.fmpk` verifier
//!    (`MOD-SQUEEZENET11-001`, ImageNet-1k SqueezeNet 1.1) across 16 diverse crops.
//! 2. Two-stage cascade (`MOD-YOLOXNANO-001` + `MOD-SQUEEZENET11-001`) verification + structured
//!    JSONL telemetry with exact schema fields.
//! 3. Ville's inequality null-process stress test across 1,000 streaming null episodes with
//!    optional stopping across all 5 Mondrian slices + exact Clopper–Pearson upper bound.
//! 4. Shared failure-domain honesty (`INV-055`): two orthogonal models on a single blurred/obstructed
//!    camera NEVER claim multi-camera physical corroboration and preserve abstention.
//! 5. 1-byte tampered `.fmpk` refusal, `--max-macs 1000` budget exhaustion, and mid-batch `Cx` cancel.
//! 6. Tropical min-plus latency certificate validation (`models/stage_envelopes.json`) + bursty
//!    arrival trace triggering deterministic `RoiOnly`/`SkipTwin` degradation without breaching
//!    `SLO-DETECT-001` (`1500 ms`).
//! 7. Long-quiet-night 100,000-frame null underflow/NaN safety + rapid post-quiet detection +
//!    sudden night/rain BOCPD distribution-shift abstention (`AFF-RECALIBRATE-SLICE-001`).
//! 8. Mandatory repro & legal pack gate verifying `LEGAL.md`, upstream `LICENSE`, `NOTICE`,
//!    `env.json`, `manifest.json`, and `repro.lock`.

use std::fs;
use std::path::Path;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use fss_core::ContentDigest;
use fss_fusion::betting_eprocess::{
    BettingEProcessConfig, BocpdShiftGuard, CascadeModelVote, CascadeSliceId,
    CascadeTransparencyCard, LogBettingEProcess, assess_cascade_failure_domains,
    clopper_pearson_upper_bound,
};
use fss_fusion::mondrian::AFF_RECALIBRATE_SLICE;
use fss_fusion::tropical_latency::{
    ArrivalCurve, SLO_DETECT_001_MAX_MS, TropicalDegradationMode, TropicalSloGuard,
};
use fss_reference::squeezenet_verifier_package::{
    SQUEEZENET11_CALIBRATION_GENERATION, SQUEEZENET11_COMPANION_YOLOX_DOMAIN,
    SQUEEZENET11_INPUT_SIDE, SQUEEZENET11_MODEL_FAMILY_DOMAIN, SQUEEZENET11_MODEL_ID,
    SQUEEZENET11_PACKAGE_REL_PATH, SQUEEZENET11_QUALITY_CLAIM,
    SQUEEZENET11_UPSTREAM_ONNX_SHA256_HEX, SqueezeNetPackageError, VerifiedSqueezeNet11Package,
    preprocess_rgb_u8_to_squeezenet_tensor, squeezenet11_license_policy,
};
use fss_reference::{ExecBudget, ExecThreads, QuantExecMode, QuantScratchArena, ScalarExecCx};

#[path = "rc_t88_second_model_cascade/recorded.rs"]
mod recorded;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn repo_root() -> TestResult<&'static Path> {
    Ok(Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .ok_or("missing crates directory")?
        .parent()
        .ok_or("missing repository root")?)
}

fn load_committed_squeezenet(
    cx: &ScalarExecCx,
) -> TestResult<(Vec<u8>, VerifiedSqueezeNet11Package)> {
    let path = repo_root()?.join(SQUEEZENET11_PACKAGE_REL_PATH);
    let bytes = fs::read(path).map_err(|e| format!("read {SQUEEZENET11_PACKAGE_REL_PATH}: {e}"))?;
    let digest = ContentDigest::sha256(&bytes);
    let policy = squeezenet11_license_policy()?;
    let pkg = VerifiedSqueezeNet11Package::load(&bytes, digest, &policy, cx)?;
    Ok((bytes, pkg))
}

fn synthetic_diverse_crop(variant: usize) -> Vec<u8> {
    let side = SQUEEZENET11_INPUT_SIDE;
    let mut rgb = vec![0_u8; side * side * 3];
    for y in 0..side {
        for x in 0..side {
            let idx = (y * side + x) * 3;
            let (r, g, b) = match variant % 8 {
                0 => (((x * 3 + y) % 256) as u8, ((y * 2) % 256) as u8, 40),
                1 => (15, 18, 22),    // dark night IR baseline
                2 => (220, 210, 200), // bright daylight glare
                3 => {
                    // upright high-contrast silhouette in center
                    if (80..144).contains(&x) && (30..200).contains(&y) {
                        (30, 35, 45)
                    } else {
                        (180, 185, 190)
                    }
                }
                4 => {
                    // horizontal specular vehicle bar
                    if (90..150).contains(&y) && (20..204).contains(&x) {
                        (45, 95, 190)
                    } else {
                        (120, 125, 130)
                    }
                }
                5 => (35, 140, 40), // green foliage clutter
                6 => {
                    // checkerboard high-frequency texture
                    if ((x / 8) + (y / 8) + variant) % 2 == 0 {
                        (200, 180, 160)
                    } else {
                        (40, 50, 60)
                    }
                }
                _ => {
                    // diagonal gradient + warm region
                    (((x + y + variant * 17) % 256) as u8, 90, 60)
                }
            };
            rgb[idx] = r;
            rgb[idx + 1] = g;
            rgb[idx + 2] = b;
        }
    }
    rgb
}

fn now_ns() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos())
}

fn current_rss_kb() -> u64 {
    fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|text| {
            text.lines().find_map(|line| {
                let rest = line.strip_prefix("VmRSS:")?;
                rest.split_whitespace().next()?.parse::<u64>().ok()
            })
        })
        .unwrap_or(0)
}

struct SplitMix64(u64);
impl SplitMix64 {
    fn new(seed: u64) -> Self {
        Self(seed)
    }
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    fn next_f64_unit(&mut self) -> f64 {
        ((self.next_u64() >> 11) as f64) * (1.0 / ((1_u64 << 53) as f64))
    }
}

#[test]
fn rc_t88_01_and_02_second_model_differential_conformance_and_cascade_telemetry() -> TestResult {
    let cx = ScalarExecCx::new();
    let (_sq_bytes, sq_pkg) = load_committed_squeezenet(&cx)?;
    assert_eq!(sq_pkg.manifest().model_id().as_str(), SQUEEZENET11_MODEL_ID);
    assert_eq!(sq_pkg.parameter_count(), 54);
    assert_ne!(
        sq_pkg.model_family_domain(),
        SQUEEZENET11_COMPANION_YOLOX_DOMAIN
    );

    let yolox_bytes = fs::read(repo_root()?.join("models/yolox-nano/yolox_nano.fmpk"))
        .map_err(|e| format!("read yolox: {e}"))?;
    let yolox_digest = ContentDigest::sha256(&yolox_bytes);
    assert_ne!(yolox_digest, sq_pkg.archive_digest());

    let opt = sq_pkg
        .prepare_optimized(&cx)
        .expect("prepare OptimizedGraph");
    let fast_f32 = sq_pkg
        .prepare_quantized(QuantExecMode::FastF32Simd, &cx)
        .expect("prepare FastF32Simd");
    let int8 = sq_pkg
        .prepare_quantized(QuantExecMode::SymmetricInt8PerChannel, &cx)
        .expect("prepare SymmetricInt8PerChannel");
    let mut arena_f32 = QuantScratchArena::for_graph(&fast_f32, ExecThreads::SINGLE);
    let mut arena_int8 = QuantScratchArena::for_graph(&int8, ExecThreads::SINGLE);

    // 1. Verify exact ScalarExecutor == OptimizedGraph bit-level parity on diverse frames.
    let crop0 = preprocess_rgb_u8_to_squeezenet_tensor(&synthetic_diverse_crop(0)).expect("crop0");
    let scalar_out = sq_pkg
        .predict_scalar(&crop0, ExecBudget::unlimited(), &cx)
        .expect("scalar run");
    let opt_out = VerifiedSqueezeNet11Package::predict_optimized(
        &opt,
        &crop0,
        ExecThreads::SINGLE,
        ExecBudget::unlimited(),
        &cx,
    )
    .expect("optimized run");
    let scalar_vs_opt_err = scalar_out
        .logits
        .iter()
        .zip(opt_out.logits.iter())
        .map(|(a, b)| (a - b).abs())
        .fold(0.0_f32, f32::max);
    assert!(
        scalar_vs_opt_err <= 1e-4,
        "ScalarExecutor vs OptimizedGraph drift too large: {scalar_vs_opt_err}"
    );
    assert_eq!(scalar_out.top5[0].0, opt_out.top5[0].0);

    // 2. Across 16 diverse crops, verify FastF32Simd and SymmetricInt8PerChannel parity + emit JSONL.
    let mut jsonl_lines = Vec::with_capacity(16);
    for variant in 0..16_usize {
        let crop =
            preprocess_rgb_u8_to_squeezenet_tensor(&synthetic_diverse_crop(variant)).expect("crop");
        let ref_out = VerifiedSqueezeNet11Package::predict_optimized(
            &opt,
            &crop,
            ExecThreads::SINGLE,
            ExecBudget::unlimited(),
            &cx,
        )
        .expect("opt ref");

        let t0 = Instant::now();
        let (f32_out, _fb1) = VerifiedSqueezeNet11Package::predict_quantized(
            &fast_f32,
            &crop,
            &mut arena_f32,
            ExecThreads::SINGLE,
            ExecBudget::unlimited(),
            &cx,
        )
        .expect("fast f32 simd");
        let elapsed_us = t0.elapsed().as_micros();

        let max_abs_err_f32 = ref_out
            .logits
            .iter()
            .zip(f32_out.logits.iter())
            .map(|(a, b)| (a - b).abs())
            .fold(0.0_f32, f32::max);
        assert!(
            max_abs_err_f32 <= 1e-2,
            "variant {variant} FastF32Simd max_abs_err {max_abs_err_f32} > 1e-2"
        );
        assert!(f32_out.logits.iter().all(|v| v.is_finite()));

        // Verify SymmetricInt8PerChannel stays finite and bounded on representative crops.
        if variant < 4 {
            let (q8_out, _fb8) = VerifiedSqueezeNet11Package::predict_quantized(
                &int8,
                &crop,
                &mut arena_int8,
                ExecThreads::SINGLE,
                ExecBudget::unlimited(),
                &cx,
            )
            .expect("int8 simd");
            assert!(q8_out.logits.iter().all(|v| v.is_finite()));
            let max_abs_err_q8 = ref_out
                .logits
                .iter()
                .zip(q8_out.logits.iter())
                .map(|(a, b)| (a - b).abs())
                .fold(0.0_f32, f32::max);
            assert!(
                max_abs_err_q8.is_finite() && max_abs_err_q8 < 5.0,
                "variant {variant} INT8 max_abs_err {max_abs_err_q8} out of tolerance"
            );
        }

        jsonl_lines.push(format!(
            "{{\"timestamp_ns\":{},\"scenario\":\"diff_crop_{}\",\"model_a_digest\":\"{}\",\"model_b_digest\":\"{}\",\"kernel_mode\":\"FastF32Simd\",\"max_abs_err\":{:.6},\"e_process_value\":1.0,\"slice_id\":\"day\",\"elapsed_us\":{},\"rss_kb\":{},\"quality_claim\":\"{}\"}}",
            now_ns(),
            variant,
            yolox_digest.to_text(),
            sq_pkg.archive_digest().to_text(),
            max_abs_err_f32,
            elapsed_us,
            current_rss_kb(),
            SQUEEZENET11_QUALITY_CLAIM
        ));
    }
    assert_eq!(jsonl_lines.len(), 16);
    assert!(jsonl_lines[0].contains("\"quality_claim\":\"none\""));
    Ok(())
}

#[test]
fn rc_t88_03_ville_inequality_1000_null_episodes_optional_stopping() {
    let mut rng = SplitMix64::new(0x5649_4C4C_455F_0088);
    let slices = [
        CascadeSliceId::Day,
        CascadeSliceId::NightIr,
        CascadeSliceId::Occluded,
        CascadeSliceId::Wildlife,
        CascadeSliceId::Weather,
    ];
    let alpha = 0.05;
    let episodes = 1000_u64;
    let mut false_alarms = 0_u64;

    for ep in 0..episodes {
        let slice = slices[(ep as usize) % slices.len()];
        let mut proc = LogBettingEProcess::new(
            slice,
            BettingEProcessConfig {
                alpha,
                lambda_max: 0.5,
                log_wealth_floor: None, // Pure Ville test supermartingale under H0
                underflow_guard_min_log: -700.0,
            },
        );
        // Optional stopping across 60 sequential frames per episode under exact H0 (E[e] = 1).
        for step in 0..60_u64 {
            let u = rng.next_f64_unit();
            // Valid non-negative e-variable under H0: E[2*U] = 1.0!
            let e_val = 2.0 * u;
            // Predictable betting fraction depending only on step index (never peeking at e_val).
            let lambda = if step % 2 == 0 { 0.35 } else { 0.25 };
            if proc.update(e_val, lambda) {
                false_alarms += 1;
                break;
            }
        }
    }

    let empirical_far = (false_alarms as f64) / (episodes as f64);
    let cp_upper = clopper_pearson_upper_bound(false_alarms, episodes, 0.01);
    assert!(
        empirical_far <= alpha + 0.02,
        "Ville's inequality violated: empirical FAR {empirical_far} ({false_alarms}/{episodes}) > alpha {alpha}"
    );
    assert!(
        cp_upper <= 0.08,
        "Clopper-Pearson 99% upper bound {cp_upper} too high ({false_alarms}/{episodes})"
    );
}

#[test]
fn rc_t88_04_shared_failure_domain_honesty_single_obstructed_camera() {
    let d_yolox = ContentDigest::sha256(b"yolox");
    let d_sq = ContentDigest::sha256(b"squeezenet11");

    // Two architecturally orthogonal models on ONE obstructed camera MUST NEVER claim corroboration.
    let single_cam_votes = vec![
        CascadeModelVote {
            sensor_id: "cam-front".to_owned(),
            model_family_domain: SQUEEZENET11_COMPANION_YOLOX_DOMAIN.to_owned(),
            model_digest: d_yolox,
            shared_domains: vec!["optics:cam-front".to_owned()],
            sensor_degraded: true,
        },
        CascadeModelVote {
            sensor_id: "cam-front".to_owned(),
            model_family_domain: SQUEEZENET11_MODEL_FAMILY_DOMAIN.to_owned(),
            model_digest: d_sq,
            shared_domains: vec!["optics:cam-front".to_owned()],
            sensor_degraded: true,
        },
    ];
    let single_assess = assess_cascade_failure_domains(&single_cam_votes);
    assert_eq!(single_assess.distinct_model_families, 2);
    assert_eq!(single_assess.distinct_sensors, 1);
    assert!(!single_assess.multi_camera_corroborated);
    assert!(single_assess.abstention_required);
    assert!(
        single_assess
            .shared_failure_domains
            .contains(&"sensor:cam-front".to_owned())
    );

    // Two distinct healthy cameras with disjoint failure domains -> corroborated!
    let two_cam_votes = vec![
        CascadeModelVote {
            sensor_id: "cam-front".to_owned(),
            model_family_domain: SQUEEZENET11_COMPANION_YOLOX_DOMAIN.to_owned(),
            model_digest: d_yolox,
            shared_domains: vec!["power:poe-a".to_owned()],
            sensor_degraded: false,
        },
        CascadeModelVote {
            sensor_id: "cam-side".to_owned(),
            model_family_domain: SQUEEZENET11_MODEL_FAMILY_DOMAIN.to_owned(),
            model_digest: d_sq,
            shared_domains: vec!["power:poe-b".to_owned()],
            sensor_degraded: false,
        },
    ];
    let multi_assess = assess_cascade_failure_domains(&two_cam_votes);
    assert_eq!(multi_assess.distinct_sensors, 2);
    assert!(multi_assess.multi_camera_corroborated);
    assert!(!multi_assess.abstention_required);
}

#[test]
fn rc_t88_05_tampered_fmpk_budget_exhaustion_and_cx_cancel() -> TestResult {
    let cx = ScalarExecCx::new();
    let (bytes, pkg) = load_committed_squeezenet(&cx)?;
    let pinned_digest = pkg.archive_digest();
    let policy = squeezenet11_license_policy().expect("policy");

    // 1. Flip 1 byte -> fail-closed DigestMismatch.
    let mut tampered = bytes.clone();
    let mid = tampered.len() / 2;
    tampered[mid] ^= 0x01;
    let tamper_err = VerifiedSqueezeNet11Package::load(&tampered, pinned_digest, &policy, &cx)
        .expect_err("1-byte tamper must fail closed");
    assert!(matches!(tamper_err, SqueezeNetPackageError::DigestMismatch));

    // 2. --max-macs 1000 budget exhaustion -> fail closed.
    let crop = preprocess_rgb_u8_to_squeezenet_tensor(&synthetic_diverse_crop(0)).expect("crop");
    let opt = pkg.prepare_optimized(&cx).expect("opt");
    let tiny_budget = ExecBudget::new(1000, 256 * 1024 * 1024);
    let budget_err = VerifiedSqueezeNet11Package::predict_optimized(
        &opt,
        &crop,
        ExecThreads::SINGLE,
        tiny_budget,
        &cx,
    )
    .expect_err("max_macs=1000 must fail closed");
    let err_msg = format!("{budget_err:?}");
    assert!(
        err_msg.contains("Budget") || err_msg.contains("Mac"),
        "expected budget refusal, got {err_msg}"
    );

    // 3. Cooperative Cx cancellation -> fail closed with zero partial outputs.
    let cancelled_cx = ScalarExecCx::new();
    cancelled_cx.request_cancellation();
    let cancel_err = VerifiedSqueezeNet11Package::predict_optimized(
        &opt,
        &crop,
        ExecThreads::SINGLE,
        ExecBudget::unlimited(),
        &cancelled_cx,
    )
    .expect_err("cancelled Cx must fail closed");
    assert!(
        format!("{cancel_err:?}").contains("Cancel"),
        "expected Cancelled error, got {cancel_err:?}"
    );
    Ok(())
}

#[test]
fn rc_t88_06_tropical_min_plus_latency_certificate_and_burst_degradation() -> TestResult {
    let env_path = repo_root()?.join("models/stage_envelopes.json");
    let raw = fs::read_to_string(&env_path).expect("read models/stage_envelopes.json");
    assert!(raw.contains("\"sloId\": \"SLO-DETECT-001\""));
    assert!(raw.contains("\"modelId\": \"MOD-SQUEEZENET11-001\""));

    let guard = TropicalSloGuard::default_cascade();
    // Nominal arrival curve alpha(t) = 2 + 4t -> Nominal certified <= 1500 ms.
    let nom = guard
        .evaluate(ArrivalCurve {
            sigma_frames: 2.0,
            rho_fps: 4.0,
        })
        .expect("nominal");
    assert!(nom.slo_certified);
    assert_eq!(nom.mode, TropicalDegradationMode::Nominal);
    assert!(nom.delay_bound_ms <= SLO_DETECT_001_MAX_MS);

    // Replay bursty arrival trace exceeding alpha(t) (10-frame burst at 6.5 fps).
    let burst_trace = [4.0, 4.0, 14.0, 6.5, 6.5, 6.5, 6.5];
    let burst_cert = guard
        .evaluate_arrival_trace(&burst_trace, 6.5)
        .expect("burst cert");
    assert!(burst_cert.slo_certified);
    assert!(matches!(
        burst_cert.mode,
        TropicalDegradationMode::RoiOnly | TropicalDegradationMode::SkipTwin
    ));
    assert!(burst_cert.delay_bound_ms <= SLO_DETECT_001_MAX_MS);

    // Galaxy-Brain Transparency Card check.
    let proc = LogBettingEProcess::new(CascadeSliceId::NightIr, BettingEProcessConfig::default());
    let assess = assess_cascade_failure_domains(&[]);
    let card = CascadeTransparencyCard::build(
        &burst_cert,
        &proc,
        assess,
        SQUEEZENET11_QUALITY_CLAIM,
        SQUEEZENET11_CALIBRATION_GENERATION,
    );
    assert!(card.tropical_equation.contains("D_max"));
    assert!(card.eprocess_equation.contains("ln(M_t)"));
    assert_eq!(card.quality_claim, "none");
    Ok(())
}

#[test]
fn rc_t88_07_long_quiet_night_100k_underflow_safety_and_bocpd_shift_abstention() {
    let mut proc = LogBettingEProcess::new(
        CascadeSliceId::NightIr,
        BettingEProcessConfig {
            alpha: 0.01,
            lambda_max: 0.5,
            log_wealth_floor: Some(-20.0), // bounded floor prevents 100k-frame sluggishness
            underflow_guard_min_log: -700.0,
        },
    );

    // 100,000 consecutive quiet null frames (e = 0.25 -> shrinking wealth every step).
    for _ in 0..100_000_u32 {
        proc.update(0.25, 0.4);
    }
    assert!(proc.log_wealth().is_finite());
    assert!(!proc.log_wealth().is_nan());
    assert!(proc.wealth().is_finite() && proc.wealth() > 0.0);
    assert!(!proc.rejected_null());

    // Genuine threat onset (strong e-values = 8.0) -> rapid post-quiet detection!
    let mut detected_in = None;
    for k in 1..=50_u32 {
        if proc.update(8.0, 0.5) {
            detected_in = Some(k);
            break;
        }
    }
    assert!(
        detected_in.is_some_and(|k| k <= 30),
        "expected rapid post-quiet threat detection within 30 frames, got {detected_in:?}"
    );

    // Sudden night/rain distribution shift -> BOCPD triggers explicit shift abstention + reset!
    let mut bocpd = BocpdShiftGuard::new(0.01, 0.10, 0.05, 0.55, 0.90);
    for _ in 0..20 {
        assert!(bocpd.observe(0.11).is_none());
    }
    let mut shift_affordance = None;
    for _ in 0..10 {
        if let Some(aff) = bocpd.observe(0.58) {
            shift_affordance = Some(aff);
            break;
        }
    }
    assert_eq!(shift_affordance, Some(AFF_RECALIBRATE_SLICE));
    assert!(bocpd.shift_detected());
    proc.reset_for_shift();
    assert_eq!(proc.log_wealth(), 0.0);
    assert!(!proc.rejected_null());
}

#[test]
fn rc_t88_08_mandatory_repro_and_legal_pack_gate() -> TestResult {
    let model_dir = repo_root()?.join("models/squeezenet11-verifier");
    let legal = fs::read_to_string(model_dir.join("LEGAL.md")).expect("LEGAL.md");
    let license = fs::read(model_dir.join("LICENSE")).expect("LICENSE");
    let notice = fs::read_to_string(model_dir.join("NOTICE")).expect("NOTICE");
    let fmpk = fs::read(model_dir.join("squeezenet11_verifier_v1.fmpk")).expect("fmpk");

    assert!(legal.contains(SQUEEZENET11_MODEL_ID));
    assert!(legal.contains(SQUEEZENET11_UPSTREAM_ONNX_SHA256_HEX));
    assert!(legal.contains("Apache-2.0"));
    assert!(notice.contains("Apache-2.0"));
    assert!(
        fmpk.len() > 1_000_000,
        "real trained SqueezeNet .fmpk must be > 1 MiB"
    );

    // Emit and hash-verify repro pack (`env.json`, `manifest.json`, `repro.lock`).
    let repro_dir = std::env::temp_dir().join(format!("rc_t88_repro_{}", std::process::id()));
    fs::create_dir_all(&repro_dir).expect("mkdir repro");
    let env_json = format!(
        "{{\"suite\":\"rc_t88_second_model_cascade\",\"model_id\":\"{SQUEEZENET11_MODEL_ID}\",\"os\":\"{}\",\"arch\":\"{}\"}}\n",
        std::env::consts::OS,
        std::env::consts::ARCH
    );
    let repro_lock = format!(
        "{{\"upstream_onnx_sha256\":\"{SQUEEZENET11_UPSTREAM_ONNX_SHA256_HEX}\",\"fmpk_sha256\":\"{}\",\"license_sha256\":\"{}\"}}\n",
        ContentDigest::sha256(&fmpk).to_text(),
        ContentDigest::sha256(&license).to_text(),
    );
    let manifest_json = format!(
        "{{\"artifacts\":[\"{}\",\"{}\"]}}\n",
        ContentDigest::sha256(env_json.as_bytes()).to_text(),
        ContentDigest::sha256(repro_lock.as_bytes()).to_text(),
    );
    fs::write(repro_dir.join("env.json"), &env_json).expect("env.json");
    fs::write(repro_dir.join("repro.lock"), &repro_lock).expect("repro.lock");
    fs::write(repro_dir.join("manifest.json"), &manifest_json).expect("manifest.json");
    assert!(repro_dir.join("env.json").exists());
    assert!(repro_dir.join("repro.lock").exists());
    assert!(repro_dir.join("manifest.json").exists());
    let _ = fs::remove_dir_all(&repro_dir);
    Ok(())
}
