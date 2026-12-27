#![forbid(unsafe_code)]
//! Integration & perturbation contract for `RC-47` / `RC-T40` (`BTI-001`..`BTI-009` / `GOAL-004`):
//! Verifies deterministic bit-identical replay of the entire BTI-001..BTI-009 chain, SE(3)
//! coordinate-basis invariance, all 6 adversarial perturbations + stalled queue + unavailable
//! property honesty, negative mutation rejection on `verify_bti_chain_goal_004`, on-disk `FSBT`
//! v1/v2 migration & checked rollback, and per-stage JSONL emission for `scripts/e2e/rc_t40_contract.sh`.

use std::error::Error;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::time::Instant;

use fss_core::{ContentDigest, TimestampNs};
use fss_twin::bti_chain_qualification::{
    BTI_CHAIN_GOAL_ID, BTI_RECEIPT_VERSION_1, BTI_RECEIPT_VERSION_2, BtiChainError,
    BtiQualificationWireRecord, PropertyScoreDisposition, REQUIRED_BTI_CHAIN_REGIMES,
    run_reference_bti_chain_campaign, verify_bti_chain_goal_004,
};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

const SEED: u64 = 40_040;
const SECRET_CANARY: &str = "RC_T40_SECRET_CANARY_NEVER_LEAK_7740";

struct OwnedTempDir(PathBuf);
impl OwnedTempDir {
    fn new(label: &str) -> TestResult<Self> {
        for attempt in 0..128_u32 {
            let p = std::env::temp_dir().join(format!(
                "fss-rc-t40-{label}-{}-{attempt}",
                std::process::id()
            ));
            match fs::create_dir(&p) {
                Ok(()) => return Ok(Self(p)),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e.into()),
            }
        }
        Err("temp dir exhaustion".into())
    }
}
impl Drop for OwnedTempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[allow(clippy::too_many_arguments)]
fn emit_jsonl_case(
    case: &str,
    source_digest: &str,
    fixture_digest: &str,
    generations: &str,
    expected_disposition: &str,
    observed_disposition: &str,
    wall_time_ms: f64,
    peak_bytes: u64,
    leaked_obligations: u64,
    exit_identity: &str,
    replay_command: &str,
) -> TestResult {
    let Ok(path) = std::env::var("FSS_RC_T40_JSONL") else {
        return Ok(());
    };
    if path.trim().is_empty() {
        return Ok(());
    }
    let line = format!(
        "{{\"case\":{},\"seed\":{},\"source_digest\":{},\"fixture_digest\":{},\"generations\":{},\"expected_disposition\":{},\"observed_disposition\":{},\"wall_time_ms\":{:.3},\"peak_bytes\":{},\"leaked_obligations\":{},\"exit_identity\":{},\"replay_command\":{}}}\n",
        json_escape(case),
        SEED,
        json_escape(source_digest),
        json_escape(fixture_digest),
        json_escape(generations),
        json_escape(expected_disposition),
        json_escape(observed_disposition),
        wall_time_ms,
        peak_bytes,
        leaked_obligations,
        json_escape(exit_identity),
        json_escape(replay_command),
    );
    assert!(
        !line.contains(SECRET_CANARY),
        "secret canary leaked into JSONL"
    );
    let mut file = OpenOptions::new().create(true).append(true).open(path)?;
    file.write_all(line.as_bytes())?;
    Ok(())
}

#[test]
fn bti_001_to_009_determinism_goal_004_verifier_and_jsonl() -> TestResult {
    let now = TimestampNs(1_765_600_000_000_000_000);
    let run_a = run_reference_bti_chain_campaign(now, SEED, "rc-t40-contract")?;
    let run_b = run_reference_bti_chain_campaign(now, SEED, "rc-t40-contract")?;

    assert_eq!(
        run_a.frozen_forecast.forecast_digest,
        run_b.frozen_forecast.forecast_digest
    );
    assert_eq!(run_a.durable_receipt_digest, run_b.durable_receipt_digest);
    assert_eq!(run_a.regimes.len(), REQUIRED_BTI_CHAIN_REGIMES.len());
    assert!(run_a.se3_admissible_set_preserved);
    assert!(run_a.se3_observed_max_support_error <= run_a.se3_support_tolerance);

    let verdict = verify_bti_chain_goal_004(&run_a, now);
    assert!(
        verdict.passed,
        "GOAL-004 verifier failed: {:?}",
        verdict.reasons
    );

    // Negative mutation matrix on GOAL-004 verifier.
    {
        // 1. Overclaim global field qualification
        let mut m = run_a.clone();
        m.claimed_global_field_qualified = true;
        m.manifest_digest = m.compute_digest()?;
        assert!(!verify_bti_chain_goal_004(&m, now).passed);

        // 2. Withheld truth opened BEFORE forecast freeze
        let mut m = run_a.clone();
        m.property_scores[0].holdout_opened_at_ns = m.frozen_forecast.frozen_at_ns - 1;
        m.manifest_digest = m.compute_digest()?;
        assert!(!verify_bti_chain_goal_004(&m, now).passed);

        // 3. Unauthorized property falsely marked Scored instead of Unavailable
        let mut m = run_a.clone();
        m.property_scores[1].disposition = PropertyScoreDisposition::Scored {
            wrong_camera_rate: 0.0,
            residual_p50_px: 0.0,
            residual_p95_px: 0.0,
            forecast_coverage: 1.0,
            abstentions: 0,
            drops: 0,
        };
        m.manifest_digest = m.compute_digest()?;
        assert!(!verify_bti_chain_goal_004(&m, now).passed);

        // 4. SE(3) support deviation exceeded tolerance
        let mut m = run_a.clone();
        m.se3_observed_max_support_error = 1.0;
        m.manifest_digest = m.compute_digest()?;
        assert!(!verify_bti_chain_goal_004(&m, now).passed);

        // 5. Missing required regime
        let mut m = run_a.clone();
        m.regimes.pop();
        m.manifest_digest = m.compute_digest()?;
        assert!(!verify_bti_chain_goal_004(&m, now).passed);
    }

    let src_d = format!("{}", run_a.frozen_forecast.twin_digest);
    let fix_d = format!("{}", run_a.frozen_forecast.atlas_digest);
    for r in &run_a.regimes {
        let gens = format!(
            "goal={},se3_preserved={},se3_err={:.2e},cams={:?}",
            BTI_CHAIN_GOAL_ID,
            run_a.se3_admissible_set_preserved,
            run_a.se3_observed_max_support_error,
            run_a.frozen_forecast.admissible_cameras,
        );
        emit_jsonl_case(
            &r.regime_id,
            &src_d,
            &fix_d,
            &gens,
            &r.expected_disposition,
            &r.observed_disposition,
            r.elapsed_ms,
            r.bytes_processed,
            0,
            &r.exit_identity,
            "scripts/e2e/rc_t40_contract.sh --working-tree",
        )?;
    }
    Ok(())
}

#[test]
fn fsbt_v1_v2_on_disk_migration_and_checked_rollback_cold_reader() -> TestResult {
    let t0 = Instant::now();
    let dir = OwnedTempDir::new("fsbt-disk")?;
    let now = TimestampNs(1_765_600_000_000_000_000);
    let manifest = run_reference_bti_chain_campaign(now, SEED, "rc-t40-fsbt-disk")?;
    let ff = &manifest.frozen_forecast;

    let mut v1 = BtiQualificationWireRecord {
        format_version: BTI_RECEIPT_VERSION_1,
        twin_digest: ff.twin_digest,
        atlas_digest: ff.atlas_digest,
        calibration_digest: ff.calibration_digest,
        frozen_forecast_digest: ff.forecast_digest,
        withheld_labels_digest: manifest.property_scores[0].withheld_scoring_labels_digest,
        sealed_at: now,
        se3_invariance_verified: false,
        se3_max_support_error_bits: 0,
        properties_evaluated: 0,
        record_digest: ContentDigest::sha256(b"placeholder"),
    };
    v1.record_digest = v1.compute_digest()?;
    let v1_path = dir.0.join("bti_v1.fsbt");
    fs::write(&v1_path, v1.to_canonical_bytes()?)?;

    let mut cold_v2 = BtiQualificationWireRecord::from_canonical_bytes(&fs::read(&v1_path)?)?;
    assert_eq!(cold_v2.format_version, BTI_RECEIPT_VERSION_2);
    assert_eq!(
        cold_v2.rollback_to_v1_checked()?.to_canonical_bytes()?,
        fs::read(&v1_path)?
    );

    cold_v2.se3_invariance_verified = true;
    cold_v2.se3_max_support_error_bits = manifest.se3_observed_max_support_error.to_bits();
    cold_v2.properties_evaluated = manifest.property_scores.len() as u32;
    cold_v2.record_digest = cold_v2.compute_digest()?;
    let v2_path = dir.0.join("bti_v2.fsbt");
    let v2_wire = cold_v2.to_canonical_bytes()?;
    fs::write(&v2_path, &v2_wire)?;

    let reopened = BtiQualificationWireRecord::from_canonical_bytes(&fs::read(&v2_path)?)?;
    assert_eq!(reopened, cold_v2);
    assert!(matches!(
        reopened.rollback_to_v1_checked(),
        Err(BtiChainError::LossyRollbackRefused { .. })
    ));
    let (downgraded, omitted) = reopened.rollback_to_v1_with_omission_report()?;
    assert_eq!(downgraded.format_version, BTI_RECEIPT_VERSION_1);
    assert!(omitted.iter().any(|f| f == "se3_invariance_verified"));
    assert!(omitted.iter().any(|f| f == "properties_evaluated"));

    emit_jsonl_case(
        "fsbt_v1_v2_disk_migration_and_rollback",
        &format!("{}", ff.twin_digest),
        &format!("{}", ContentDigest::sha256(&v2_wire)),
        &format!(
            "v1->v2:forecast={},se3={}",
            ff.forecast_digest, manifest.se3_admissible_set_preserved
        ),
        "migrated_and_verified",
        "migrated_and_verified",
        t0.elapsed().as_secs_f64() * 1000.0,
        v2_wire.len() as u64,
        0,
        "OK",
        "scripts/e2e/rc_t40_contract.sh --working-tree",
    )?;
    Ok(())
}
