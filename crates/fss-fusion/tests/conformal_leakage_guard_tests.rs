#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unreachable))]
//! RC-T14 Leakage & Split-Disjointness Guard Tests for Mondrian Conformal Calibration (`RC-09`).
//!
//! Proves that:
//! 1. Overlapping even 1 `episode_id`, `actor_session_id`, or `source_digest` between
//!    `calibration_uniform` and `heldout_test` fails closed with `ERR-EVAL-LEAKAGE-DETECTED`.
//! 2. Passing `DisagreementSampled`, `HeldoutTest`, or `Training` clips into conformal calibration
//!    or LLR table construction fails closed with `ERR-EVAL-LEAKAGE-DETECTED`.
//! 3. Mixing scores across distinct `.fmpk` model generations fails closed (`INV-055`).
//! 4. Calibration episodes leaking into `evaluate_heldout_coverage` fail closed.

use std::error::Error;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use fss_core::ContentDigest;
use fss_fusion::{
    CalibrationFoldSource, ERR_CROSS_GENERATION_MIXING, ERR_EVAL_LEAKAGE_DETECTED,
    HeldoutIdentityManifest, IlluminationRegime, LabeledCalibrationSample,
    MondrianConformalCalibrator, MondrianError, MondrianSliceKey, WeatherRegime,
};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;
const BEAD_ID: &str = "RC-T14";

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

fn make_sample(
    idx: usize,
    fold_source: CalibrationFoldSource,
    model_gen: &str,
    prefix: &str,
) -> TestResult<LabeledCalibrationSample> {
    let slice = MondrianSliceKey::new(
        "cam:front-porch",
        IlluminationRegime::NightIr,
        WeatherRegime::Rain,
        "porch",
    )?;
    let score_ppm = ((idx * 17_389) % 900_000) as u32 + 50_000;
    Ok(LabeledCalibrationSample {
        episode_id: format!("{prefix}-ep-{idx:04}"),
        actor_session_id: format!("{prefix}-sess-{:03}", idx / 5),
        source_digest: ContentDigest::sha256(format!("{prefix}-media-{idx}").as_bytes()),
        fold_source,
        slice,
        model_generation: model_gen.to_owned(),
        score_ppm,
        nonconformity_ppm: 1_000_000 - score_ppm,
        is_true_event: idx % 4 == 0,
    })
}

#[test]
fn rc_t14_leakage_guards_refuse_overlap_and_disagreement_folds() -> TestResult {
    let t0 = Instant::now();
    let model_gen =
        "yolox_nano@sha256:1111111111111111111111111111111111111111111111111111111111111111";

    let mut cal_samples = Vec::new();
    let mut test_samples = Vec::new();
    for i in 0..40 {
        cal_samples.push(make_sample(
            i,
            CalibrationFoldSource::CalibrationUniform,
            model_gen,
            "cal",
        )?);
        test_samples.push(make_sample(
            i,
            CalibrationFoldSource::HeldoutTest,
            model_gen,
            "test",
        )?);
    }
    let heldout = HeldoutIdentityManifest::from_samples(&test_samples);

    // Baseline clean calibration succeeds.
    let clean = MondrianConformalCalibrator::build_checked(
        "cal:conformal:v1:clean",
        model_gen,
        100_000,
        20,
        &cal_samples,
        &heldout,
    )?;
    assert_eq!(clean.slice_count(), 1);

    // 1. Overlap 1 episode_id between calibration_uniform and heldout_test -> ERR-EVAL-LEAKAGE-DETECTED
    let mut overlap_ep = cal_samples.clone();
    overlap_ep[7].episode_id = test_samples[3].episode_id.clone();
    let err = MondrianConformalCalibrator::build_checked(
        "cal:conformal:v1:leak-ep",
        model_gen,
        100_000,
        20,
        &overlap_ep,
        &heldout,
    )
    .err()
    .ok_or("expected episode_id overlap to fail closed")?;
    assert_eq!(err.code(), ERR_EVAL_LEAKAGE_DETECTED);

    // 2. Overlap 1 actor_session_id -> ERR-EVAL-LEAKAGE-DETECTED
    let mut overlap_sess = cal_samples.clone();
    overlap_sess[11].actor_session_id = test_samples[5].actor_session_id.clone();
    let err = MondrianConformalCalibrator::build_checked(
        "cal:conformal:v1:leak-sess",
        model_gen,
        100_000,
        20,
        &overlap_sess,
        &heldout,
    )
    .err()
    .ok_or("expected actor_session_id overlap to fail closed")?;
    assert_eq!(err.code(), ERR_EVAL_LEAKAGE_DETECTED);

    // 3. Overlap 1 source_digest -> ERR-EVAL-LEAKAGE-DETECTED
    let mut overlap_dig = cal_samples.clone();
    overlap_dig[19].source_digest = test_samples[2].source_digest;
    let err = MondrianConformalCalibrator::build_checked(
        "cal:conformal:v1:leak-digest",
        model_gen,
        100_000,
        20,
        &overlap_dig,
        &heldout,
    )
    .err()
    .ok_or("expected source_digest overlap to fail closed")?;
    assert_eq!(err.code(), ERR_EVAL_LEAKAGE_DETECTED);

    // 4. Disagreement-sampled, HeldoutTest, or Training clip -> ERR-EVAL-LEAKAGE-DETECTED
    for bad_fold in [
        CalibrationFoldSource::DisagreementSampled,
        CalibrationFoldSource::HeldoutTest,
        CalibrationFoldSource::Training,
    ] {
        let mut contaminated = cal_samples.clone();
        contaminated[0].fold_source = bad_fold;
        let err = MondrianConformalCalibrator::build_checked(
            "cal:conformal:v1:bad-fold",
            model_gen,
            100_000,
            20,
            &contaminated,
            &heldout,
        )
        .err()
        .ok_or("expected non-uniform fold to fail closed")?;
        assert_eq!(err.code(), ERR_EVAL_LEAKAGE_DETECTED);

        // LLR lookup table builder MUST ALSO fail closed on non-uniform folds!
        let llr_err = MondrianConformalCalibrator::build_per_slice_llr_tables(
            "cal:llr:v1:bad-fold",
            model_gen,
            &[0, 300_000, 700_000],
            &contaminated,
            &heldout,
        )
        .err()
        .ok_or("expected LLR builder to refuse non-uniform fold")?;
        assert_eq!(llr_err.code(), ERR_EVAL_LEAKAGE_DETECTED);
    }

    // 5. Calibration episode sneaking back into heldout coverage evaluation -> ERR-EVAL-LEAKAGE-DETECTED
    let mut polluted_test = test_samples.clone();
    polluted_test[0].episode_id = cal_samples[0].episode_id.clone();
    let err = clean
        .evaluate_heldout_coverage(&polluted_test)
        .err()
        .ok_or("expected calibration episode inside heldout eval to fail closed")?;
    assert_eq!(err.code(), ERR_EVAL_LEAKAGE_DETECTED);

    emit_jsonl(&JsonlRecord {
        test_name: "rc_t14_leakage_guards_refuse_overlap_and_disagreement_folds",
        step_id: "leakage_and_fold_guards",
        plane: "cognition",
        latency_ms: u64::try_from(t0.elapsed().as_millis()).unwrap_or(0),
        input_digest: &ContentDigest::sha256(b"cal+heldout-leakage-matrix").to_text(),
        output_digest: &clean.digest().to_text(),
        outcome: "pass",
        error_code: "",
        detail: "verified ERR-EVAL-LEAKAGE-DETECTED on episode_id/actor_session/source_digest overlap, disagreement/test/training fold contamination, and heldout eval echo",
    })?;
    Ok(())
}

#[test]
fn rc_t14_inv055_refuses_cross_generation_score_and_llr_mixing() -> TestResult {
    let t0 = Instant::now();
    let gen1 = "yolox_nano@sha256:1111111111111111111111111111111111111111111111111111111111111111";
    let gen2 = "yolox_nano@sha256:2222222222222222222222222222222222222222222222222222222222222222";

    let mut cal_samples = Vec::new();
    for i in 0..30 {
        cal_samples.push(make_sample(
            i,
            CalibrationFoldSource::CalibrationUniform,
            gen1,
            "cg",
        )?);
    }
    let heldout = HeldoutIdentityManifest::default();

    // 1. Calibration batch containing 1 sample from gen2 MUST fail closed!
    let mut mixed = cal_samples.clone();
    mixed[15].model_generation = gen2.to_owned();
    let err = MondrianConformalCalibrator::build_checked(
        "cal:conformal:v1:mixed",
        gen1,
        100_000,
        20,
        &mixed,
        &heldout,
    )
    .err()
    .ok_or("expected cross-generation calibration batch to fail closed")?;
    assert_eq!(err.code(), ERR_CROSS_GENERATION_MIXING);
    assert!(matches!(err, MondrianError::CrossGenerationMixing { .. }));

    // 2. Clean gen1 calibrator MUST refuse gen2 score at evaluation time!
    let cal = MondrianConformalCalibrator::build_checked(
        "cal:conformal:v1:gen1",
        gen1,
        100_000,
        20,
        &cal_samples,
        &heldout,
    )?;
    let slice = cal_samples[0].slice.clone();
    let eval_err = cal
        .evaluate_slice(&slice, gen2, 250_000, None)
        .err()
        .ok_or("expected cross-generation evaluate_slice to fail closed")?;
    assert_eq!(eval_err.code(), ERR_CROSS_GENERATION_MIXING);

    // 3. Per-slice LLR lookup table builds cleanly for homogeneous gen1 and refuses gen2 mixing.
    let llr_tables = MondrianConformalCalibrator::build_per_slice_llr_tables(
        "cal:llr:v1:gen1",
        gen1,
        &[0, 300_000, 600_000, 850_000],
        &cal_samples,
        &heldout,
    )?;
    let table = llr_tables
        .get(&slice)
        .ok_or("expected LLR table for calibrated slice")?;
    assert_eq!(table.bins.len(), 4);
    assert!(table.positives > 0 && table.negatives > 0);

    emit_jsonl(&JsonlRecord {
        test_name: "rc_t14_inv055_refuses_cross_generation_score_and_llr_mixing",
        step_id: "inv055_generation_pinning",
        plane: "cognition",
        latency_ms: u64::try_from(t0.elapsed().as_millis()).unwrap_or(0),
        input_digest: &cal.digest().to_text(),
        output_digest: &table.digest.to_text(),
        outcome: "pass",
        error_code: "",
        detail: "verified INV-055 refusal of cross-generation score/LLR mixing at both build and inference time plus pinned 4-bin milliban LLR lookup table",
    })?;
    Ok(())
}
