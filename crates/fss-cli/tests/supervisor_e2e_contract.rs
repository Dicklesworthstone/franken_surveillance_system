#![forbid(unsafe_code)]
//! End-to-end contract tests for the bounded multi-camera supervisor loop (`fss-becce` / `fss-wbt3y` /
//! `GOAL-003` / `NS-1`).
//!
//! Verifies:
//! 1. 3-camera deterministic simulation (`east`, `west`, and degraded/occluded `south` per `NS-1`)
//!    reaching corroborated alert readiness within `<= 1.5s` latency over `fss-event supervise`.
//! 2. Optional-stopping Ville maximal inequality bound and `NEG-004` single-domain / shared
//!    common-cause non-corroboration across sequential windows.
//! 3. Cooperative `request -> drain -> finalize` cancellation leaving zero orphan obligations and
//!    zero uncommitted staging artifacts.
//! 4. Failure-first refusals: `WorkBudgetExceeded`, `CorruptInput`, `StaleAuthorityAnchor`, and
//!    `InsufficientCameras` / `DuplicateSensor`.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

use fss_cli::json_input::parse;
use fss_cli::supervisor::{
    ERR_SUPERVISOR_BUDGET_EXCEEDED, ERR_SUPERVISOR_CORRUPT_INPUT, ERR_SUPERVISOR_DUPLICATE_SENSOR,
    ERR_SUPERVISOR_INSUFFICIENT_CAMERAS, ERR_SUPERVISOR_STALE_ANCHOR, SupervisorCameraSpec,
    SupervisorError, SupervisorPlan, SupervisorWindowObservation, SupervisorWindowSpec,
    run_supervisor, run_unique_source_supervisor,
};
use fss_core::region::{ContextAuthority, RootAuthoritySpec};
use fss_core::{BudgetVector, ContentDigest, OperationId};
use fss_fusion::{EProcessConfig, ScoreCalibration, SourceDisposition, UniqueSourceError};
use fss_reference::media_fixture::jpeg::{JpegConfig, Subsampling, encode_jpeg};
use fss_reference::{ReferenceDeployment, ReplayCx};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

#[test]
fn explicit_source_once_profile_prevents_replay_alerts_and_refuses_reinterpretation() -> TestResult
{
    let dir = OwnedDirectory::new("unique-source-profile")?;
    let deployment = initialize_deployment(&dir)?;
    let calibration = sample_calibration()?;
    let bin = calibration.bin(900_000).ok_or("score bin")?;
    assert_eq!(
        bin.llr,
        calibration.bin(900_001).ok_or("neighbor score bin")?.llr
    );
    let first_lo = bin.llr.lo().checked_mul(2).ok_or("first interval")?;
    assert!(first_lo > 0 && first_lo * 2 < 100_000);
    let threshold = first_lo + 1;
    let east = ContentDigest::sha256(b"declared-east-source");
    let west = ContentDigest::sha256(b"declared-west-source");
    let observations: BTreeMap<_, _> = [("east", east), ("west", west)]
        .into_iter()
        .map(|(camera, evidence_digest)| {
            (
                camera.to_owned(),
                SupervisorWindowObservation::CalibratedDetection {
                    score_ppm: 900_000,
                    label: "person".to_owned(),
                    evidence_digest,
                },
            )
        })
        .collect();
    let plan = SupervisorPlan {
        site_lineage: SITE.to_owned(),
        hypothesis_id: "hyp:source-once".to_owned(),
        expected_authority_root: Some(deployment.current_anchor().state_root),
        cameras: three_cameras(),
        windows: (0..2)
            .map(|window_index| SupervisorWindowSpec {
                window_index,
                timestamp_ns: 1_000_000_000 + window_index * 100_000_000,
                observations: observations.clone(),
            })
            .collect(),
        calibration: calibration.clone(),
        eprocess_config: EProcessConfig {
            alert_threshold_mban: threshold,
            ceiling_mban: 100_000,
            ..EProcessConfig::default()
        },
        max_work_units: 1_000,
        work_units_per_camera_window: 10,
        tolerate_corrupt_segments: false,
        cancel_after_window: None,
        stop_on_corroborated_alert: true,
    };
    let legacy = run_supervisor(&deployment, Some(&dir.root()), &make_cx(&dir)?, &plan)?;
    assert_eq!(legacy.status, "corroborated_alert_warranted");
    let unique =
        run_unique_source_supervisor(&deployment, Some(&dir.root()), &make_cx(&dir)?, &plan, 2)?;
    assert_eq!(unique.report().status, "completed_monitoring");
    assert_eq!(unique.sources_seen(), 2);
    assert_eq!(unique.steps().len(), 2);
    assert_eq!(unique.report().final_accumulated_llr.lo(), first_lo);
    assert_eq!(unique.steps()[1].outcome().step().step_delta_llr.lo(), 0);
    assert!(
        unique.steps()[1]
            .outcome()
            .admissions()
            .iter()
            .all(|row| row.disposition() == SourceDisposition::AlreadyAdmitted)
    );

    for change_label in [false, true] {
        let mut conflicting = plan.clone();
        let Some(SupervisorWindowObservation::CalibratedDetection {
            score_ppm, label, ..
        }) = conflicting.windows[1].observations.get_mut("east")
        else {
            return Err("missing east observation".into());
        };
        if change_label {
            *label = "vehicle".to_owned();
        } else {
            *score_ppm = 900_001;
        }
        assert!(matches!(
            run_unique_source_supervisor(
                &deployment,
                Some(&dir.root()),
                &make_cx(&dir)?,
                &conflicting,
                2
            ),
            Err(SupervisorError::UniqueSource(
                UniqueSourceError::ConflictingSource { .. }
            ))
        ));
    }

    let mut reset_plan = plan.clone();
    reset_plan.windows.insert(
        1,
        SupervisorWindowSpec {
            window_index: 1,
            timestamp_ns: 1_050_000_000,
            observations: [(
                "east".to_owned(),
                SupervisorWindowObservation::ClockDiscontinuity { gap_ns: 10_000 },
            )]
            .into_iter()
            .collect(),
        },
    );
    reset_plan.windows[2].window_index = 2;
    let reset = run_unique_source_supervisor(
        &deployment,
        Some(&dir.root()),
        &make_cx(&dir)?,
        &reset_plan,
        2,
    )?;
    assert_eq!(reset.sources_seen(), 2);
    assert_eq!(reset.report().final_accumulated_llr.lo(), 0);
    assert_eq!(reset.steps()[1].raw_input_digest(), None);
    assert_eq!(
        reset.steps()[0].outcome().inventory_digest(),
        reset.steps()[2].outcome().inventory_digest()
    );

    let mut cancelled = plan.clone();
    cancelled.cancel_after_window = Some(0);
    let before = run_unique_source_supervisor(
        &deployment,
        Some(&dir.root()),
        &make_cx(&dir)?,
        &cancelled,
        2,
    )?;
    cancelled.eprocess_config.ceiling_mban -= 1;
    let changed = run_unique_source_supervisor(
        &deployment,
        Some(&dir.root()),
        &make_cx(&dir)?,
        &cancelled,
        2,
    )?;
    assert!(before.steps().is_empty() && changed.steps().is_empty());
    assert_eq!(before.sources_seen(), 0);
    assert_ne!(
        before.configuration_digest(),
        changed.configuration_digest()
    );
    assert_ne!(before.receipt_digest(), changed.receipt_digest());

    let source_json = |camera: &str, digest: ContentDigest| {
        format!(
            r#""{camera}":{{"kind":"calibrated_detection","score_ppm":900000,"label":"person","evidence_digest":"{digest}"}}"#
        )
    };
    let observations_json = format!(
        "{},{}",
        source_json("east", east),
        source_json("west", west)
    );
    let plan_json = format!(
        r#"{{"schema":"fss.supervisor_plan.v1","hypothesis_id":"hyp:source-once","expected_authority_root":"{}","max_work_units":1000,"work_units_per_camera_window":10,"tolerate_corrupt_segments":false,"stop_on_corroborated_alert":true,"eprocess":{{"alert_threshold_mban":{threshold},"floor_mban":0,"ceiling_mban":100000,"min_independent_clusters":2}},"score_calibration":{{"schema":"fss.score_calibration.v1","generation":"{}","digest":"{}","bins":[{{"lo_ppm":0,"true_positives":5,"false_positives":500}},{{"lo_ppm":500000,"true_positives":20,"false_positives":80}},{{"lo_ppm":850000,"true_positives":180,"false_positives":2}}]}},"cameras":[{{"camera_id":"east","sensor_id":"sensor:east","failure_domains":[]}},{{"camera_id":"west","sensor_id":"sensor:west","failure_domains":[]}},{{"camera_id":"south","sensor_id":"sensor:south","failure_domains":[]}}],"windows":[{{"window_index":0,"timestamp_ns":1000000000,"observations":{{{observations_json}}}}},{{"window_index":1,"timestamp_ns":1100000000,"observations":{{{observations_json}}}}}]}}"#,
        deployment.current_anchor().state_root,
        calibration.generation,
        calibration.digest,
    );
    let plan_file = dir.0.join("unique-plan.json");
    fs::write(&plan_file, &plan_json)?;
    drop(deployment);
    let output = Command::new(fss_cli::multicall::test_shim_path(env!("CARGO_BIN_EXE_fss"), "fss-event"))
        .args(["supervise", "--root"])
        .arg(dir.root())
        .args(["--site", SITE, "--plan"])
        .arg(&plan_file)
        .args(["--unique-sources", "2"])
        .output()?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let parsed = parse(String::from_utf8(output.stdout)?.trim_end())?;
    let report = parsed.object().ok_or("source-once wrapper")?;
    assert_eq!(
        report.get("schema").and_then(|v| v.text()),
        Some("fss.unique_source_supervisor_report.v1")
    );
    assert_eq!(
        report.get("receipt_digest").and_then(|v| v.text()),
        Some(unique.receipt_digest().to_text().as_str())
    );
    assert_eq!(
        report.get("sources_seen").and_then(|v| v.integer()),
        Some(2)
    );
    assert_eq!(
        report
            .get("unique_source_steps")
            .and_then(|v| v.array())
            .map(|rows| rows.len()),
        Some(2)
    );
    let refused_path = dir.0.join("refused-report.json");
    let refused = Command::new(fss_cli::multicall::test_shim_path(env!("CARGO_BIN_EXE_fss"), "fss-event"))
        .args(["supervise", "--root"])
        .arg(dir.root())
        .args(["--site", SITE, "--plan"])
        .arg(&plan_file)
        .args(["--unique-sources", "1", "--report-out"])
        .arg(&refused_path)
        .output()?;
    assert!(!refused.status.success());
    assert!(refused.stdout.is_empty() && !refused_path.exists());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("ERR-FUSION-SOURCE-CAPACITY-001"));
    let mut conflict_json = plan_json;
    let score = "\"score_ppm\":900000";
    let position = conflict_json.rfind(score).ok_or("last window score")?;
    conflict_json.replace_range(position..position + score.len(), "\"score_ppm\":900001");
    let conflict_plan = dir.0.join("conflicting-source-plan.json");
    fs::write(&conflict_plan, conflict_json)?;
    let conflict_path = dir.0.join("conflicting-source-report.json");
    let conflict = Command::new(fss_cli::multicall::test_shim_path(env!("CARGO_BIN_EXE_fss"), "fss-event"))
        .args(["supervise", "--root"])
        .arg(dir.root())
        .args(["--site", SITE, "--plan"])
        .arg(&conflict_plan)
        .args(["--unique-sources", "2", "--report-out"])
        .arg(&conflict_path)
        .output()?;
    assert!(!conflict.status.success());
    assert!(conflict.stdout.is_empty() && !conflict_path.exists());
    assert!(String::from_utf8_lossy(&conflict.stderr).contains("ERR-FUSION-SOURCE-CONFLICT-001"));
    emit_log(
        "unique_source",
        "replay_threshold_raw_conflict_reset_cancel_cli",
        "ok",
    );
    Ok(())
}

#[test]
fn unique_source_cli_rejects_ambiguous_and_incompatible_selectors_before_io() -> TestResult {
    for (arguments, diagnostic) in [
        (
            vec!["--unique-sources", "0"],
            "--unique-sources must be in 1..=4096",
        ),
        (
            vec!["--unique-sources", "4097"],
            "--unique-sources must be in 1..=4096",
        ),
        (
            vec!["--unique-sources", "+1"],
            "--unique-sources must be in 1..=4096",
        ),
        (
            vec!["--unique-sources", "2", "--transcript", "yes"],
            "--unique-sources and --transcript are separate profiles",
        ),
        (
            vec![
                "--unique-sources",
                "2",
                "--retained-plan",
                "not-opened.json",
            ],
            "--transcript and --unique-sources are supported only with --plan",
        ),
    ] {
        let result = Command::new(fss_cli::multicall::test_shim_path(env!("CARGO_BIN_EXE_fss"), "fss-event"))
            .arg("supervise")
            .args(arguments)
            .output()?;
        assert!(!result.status.success());
        assert!(result.stdout.is_empty());
        assert!(String::from_utf8_lossy(&result.stderr).contains(diagnostic));
    }
    Ok(())
}

const SITE: &str = "site:supervisor-e2e";

fn emit_log(step: &str, case: &str, outcome: &str) {
    println!(
        "{{\"bead\":\"fss-wbt3y\",\"step\":\"{step}\",\"case\":\"{case}\",\"outcome\":\"{outcome}\",\"verdict\":\"valid\"}}"
    );
}

struct OwnedDirectory(PathBuf);

impl OwnedDirectory {
    fn new(name: &str) -> TestResult<Self> {
        let base = std::env::temp_dir().canonicalize()?;
        for attempt in 0..100_u32 {
            let path = base.join(format!(
                "fss-supervisor-e2e-{name}-{}-{attempt}",
                std::process::id()
            ));
            match fs::create_dir(&path) {
                Ok(()) => return Ok(Self(path)),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e.into()),
            }
        }
        Err(std::io::Error::other("test directory capacity").into())
    }

    fn root(&self) -> PathBuf {
        self.0.join("deployment")
    }
}

impl Drop for OwnedDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn make_cx(dir: &OwnedDirectory) -> TestResult<ReplayCx> {
    let authority = ContextAuthority::new_root(RootAuthoritySpec {
        trace_id: "trace:supervisor-test".into(),
        operation_id: OperationId::parse("operation:supervisor-test")?,
        principal: "principal:supervisor-test".into(),
        capabilities: vec!["ADP-REPLAY-001".to_owned()],
        deadline: None,
        priority: 10,
        budgets: BudgetVector::builder().bytes(64 * 1024 * 1024).build()?,
        privacy_scope: "privacy:local-authorized-files".into(),
        retention_scope: "retention:existing-deployment-policy".into(),
        anchor_universe: ContentDigest::sha256(SITE.as_bytes()),
        generation: 1,
    })?;
    Ok(ReplayCx::from_context_authority(&authority, dir.root())?)
}

fn initialize_deployment(dir: &OwnedDirectory) -> TestResult<ReferenceDeployment> {
    let config = JpegConfig {
        quality: 85,
        subsampling: Subsampling::Grayscale,
        restart_interval: 0,
        custom_markers: Vec::new(),
    };
    let pixels = vec![64_u8; 32 * 32];
    let frame = encode_jpeg(32, 32, &pixels, &config)?;
    let input = dir.0.join("seed.mjpeg");
    fs::write(&input, frame)?;

    let out = Command::new(fss_cli::multicall::test_shim_path(env!("CARGO_BIN_EXE_fss"), "fss-file"))
        .arg("import")
        .arg("--root")
        .arg(dir.root())
        .args(["--site", SITE, "--input"])
        .arg(&input)
        .args([
            "--sensor",
            "sensor:east",
            "--stream",
            "stream:east",
            "--receive-time-ns",
            "1000000000",
            "--media-format",
            "mjpeg",
        ])
        .output()?;
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );

    let cx = make_cx(dir)?;
    Ok(ReferenceDeployment::open(&dir.root(), SITE, &cx)?)
}

fn sample_calibration() -> TestResult<ScoreCalibration> {
    Ok(ScoreCalibration::from_counts(
        "cal:yolox-nano:site-v1",
        &[0, 500_000, 850_000],
        &[(5, 500), (20, 80), (180, 2)],
    )?)
}

fn three_cameras() -> Vec<SupervisorCameraSpec> {
    vec![
        SupervisorCameraSpec {
            camera_id: "east".to_owned(),
            sensor_id: "sensor:east".to_owned(),
            failure_domains: BTreeSet::new(),
        },
        SupervisorCameraSpec {
            camera_id: "west".to_owned(),
            sensor_id: "sensor:west".to_owned(),
            failure_domains: BTreeSet::new(),
        },
        SupervisorCameraSpec {
            camera_id: "south".to_owned(),
            sensor_id: "sensor:south".to_owned(),
            failure_domains: BTreeSet::new(),
        },
    ]
}

#[test]
fn ns1_multi_camera_supervisor_corroborates_under_1500ms_and_cli_matches() -> TestResult {
    let dir = OwnedDirectory::new("ns1-corroborate")?;
    let deployment = initialize_deployment(&dir)?;
    let cal = sample_calibration()?;
    let ev_east = ContentDigest::sha256(b"east-window-0-detection");
    let ev_west = ContentDigest::sha256(b"west-window-1-detection");

    let mut w0_obs = BTreeMap::new();
    w0_obs.insert(
        "east".to_owned(),
        SupervisorWindowObservation::CalibratedDetection {
            score_ppm: 920_000,
            label: "person".to_owned(),
            evidence_digest: ev_east,
        },
    );
    w0_obs.insert(
        "south".to_owned(),
        SupervisorWindowObservation::HealthDegraded {
            reason: "flat_dark_field".to_owned(),
        },
    );

    let mut w1_obs = BTreeMap::new();
    w1_obs.insert(
        "west".to_owned(),
        SupervisorWindowObservation::CalibratedDetection {
            score_ppm: 910_000,
            label: "person".to_owned(),
            evidence_digest: ev_west,
        },
    );
    w1_obs.insert(
        "south".to_owned(),
        SupervisorWindowObservation::Occluded {
            reason: "foliage_occlusion".to_owned(),
        },
    );

    let plan = SupervisorPlan {
        site_lineage: SITE.to_owned(),
        hypothesis_id: "hyp:zone:door:entry".to_owned(),
        expected_authority_root: Some(deployment.current_anchor().state_root),
        cameras: three_cameras(),
        windows: vec![
            SupervisorWindowSpec {
                window_index: 0,
                timestamp_ns: 1_000_000_000,
                observations: w0_obs,
            },
            SupervisorWindowSpec {
                window_index: 1,
                timestamp_ns: 1_200_000_000,
                observations: w1_obs,
            },
        ],
        calibration: cal.clone(),
        eprocess_config: EProcessConfig {
            alert_threshold_mban: 1_800,
            floor_mban: 0,
            ceiling_mban: 10_000,
            min_independent_clusters: 2,
        },
        max_work_units: 1_000,
        work_units_per_camera_window: 10,
        tolerate_corrupt_segments: false,
        cancel_after_window: None,
        stop_on_corroborated_alert: true,
    };

    let cx = make_cx(&dir)?;
    let report = run_supervisor(&deployment, Some(&dir.root()), &cx, &plan)?;

    // Matching numeric likelihoods are not matching evidence. Preserve the historical receipt
    // while requiring the new transcript to distinguish an otherwise identical source swap.
    let mut changed_source = plan.clone();
    if let Some(SupervisorWindowObservation::CalibratedDetection {
        evidence_digest, ..
    }) = changed_source.windows[0].observations.get_mut("east")
    {
        *evidence_digest = ContentDigest::sha256(b"different-east-window-0-detection");
    } else {
        return Err("missing expected east observation".into());
    }
    let changed = run_supervisor(
        &deployment,
        Some(&dir.root()),
        &make_cx(&dir)?,
        &changed_source,
    )?;
    assert_eq!(report.receipt_digest, changed.receipt_digest);
    assert_ne!(report.transcript_digest, changed.transcript_digest);
    assert_eq!(
        report.window_records[0].step_outcome.transcript.previous(),
        None
    );
    assert_eq!(
        report.window_records[1].step_outcome.transcript.previous(),
        Some(report.window_records[0].step_outcome.transcript.digest())
    );

    assert_eq!(report.status, "corroborated_alert_warranted");
    assert_eq!(report.windows_evaluated, 2);
    assert_eq!(report.corroborated_at_window, Some(1));
    assert_eq!(report.independent_supporting_clusters, 2);
    assert!(report.final_accumulated_llr.lo() >= 1_800);
    assert!(
        report.ville_false_alarm_bound_ppm <= report.threshold_ville_bound_ppm,
        "Ville false-alarm bound {} must be <= threshold bound {}",
        report.ville_false_alarm_bound_ppm,
        report.threshold_ville_bound_ppm
    );
    assert!(
        report.elapsed_ns <= 1_500_000_000,
        "NS-1 supervisor loop latency {} ns exceeded 1.5s budget",
        report.elapsed_ns
    );
    emit_log("ns1_simulation", "three_camera_with_degraded_south", "ok");

    // Verify CLI `fss-event supervise --plan` execution produces the exact same receipt_digest
    let plan_json = format!(
        r#"{{"schema":"fss.supervisor_plan.v1","hypothesis_id":"hyp:zone:door:entry","expected_authority_root":"{}","max_work_units":1000,"work_units_per_camera_window":10,"tolerate_corrupt_segments":false,"stop_on_corroborated_alert":true,"eprocess":{{"alert_threshold_mban":1800,"floor_mban":0,"ceiling_mban":10000,"min_independent_clusters":2}},"score_calibration":{{"schema":"fss.score_calibration.v1","generation":"{}","digest":"{}","bins":[{{"lo_ppm":0,"true_positives":5,"false_positives":500}},{{"lo_ppm":500000,"true_positives":20,"false_positives":80}},{{"lo_ppm":850000,"true_positives":180,"false_positives":2}}]}},"cameras":[{{"camera_id":"east","sensor_id":"sensor:east","failure_domains":[]}},{{"camera_id":"west","sensor_id":"sensor:west","failure_domains":[]}},{{"camera_id":"south","sensor_id":"sensor:south","failure_domains":[]}}],"windows":[{{"window_index":0,"timestamp_ns":1000000000,"observations":{{"east":{{"kind":"calibrated_detection","score_ppm":920000,"label":"person","evidence_digest":"{}"}},"south":{{"kind":"health_degraded","reason":"flat_dark_field"}}}}}},{{"window_index":1,"timestamp_ns":1200000000,"observations":{{"west":{{"kind":"calibrated_detection","score_ppm":910000,"label":"person","evidence_digest":"{}"}},"south":{{"kind":"occluded","reason":"foliage_occlusion"}}}}}}]}}"#,
        deployment.current_anchor().state_root.to_text(),
        cal.generation,
        cal.digest.to_text(),
        ev_east.to_text(),
        ev_west.to_text()
    );
    let plan_file = dir.0.join("plan.json");
    let report_out = dir.0.join("report_out.json");
    fs::write(&plan_file, plan_json)?;
    // Drop open deployment lock before spawning child CLI process on the same root!
    drop(deployment);

    let cli_out = Command::new(fss_cli::multicall::test_shim_path(env!("CARGO_BIN_EXE_fss"), "fss-event"))
        .args(["supervise", "--root"])
        .arg(dir.root())
        .args(["--site", SITE, "--plan"])
        .arg(&plan_file)
        .arg("--report-out")
        .arg(&report_out)
        .output()?;
    assert!(
        cli_out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&cli_out.stderr)
    );
    let parsed_cli = parse(String::from_utf8(cli_out.stdout)?.trim_end())?;
    let labels = parsed_cli.object().ok_or("report object")?;
    assert_eq!(
        labels
            .get("observation_basis")
            .and_then(|value| value.text()),
        Some("caller_supplied_simulation")
    );
    for key in [
        "source_custody_verified",
        "effects_authorized",
        "anytime_bound_verified",
    ] {
        assert_eq!(
            labels.get(key).and_then(|value| value.boolean()),
            Some(false)
        );
    }
    let cli_receipt = parsed_cli
        .object()
        .and_then(|o| o.get("receipt_digest"))
        .and_then(|v| v.text())
        .ok_or("missing receipt_digest")?;
    assert_eq!(cli_receipt, report.receipt_digest.to_text());
    assert!(!labels.contains_key("transcript_digest"));
    assert!(!labels.contains_key("fusion_transcripts"));
    assert!(report_out.is_file());

    let transcript_out = Command::new(fss_cli::multicall::test_shim_path(env!("CARGO_BIN_EXE_fss"), "fss-event"))
        .args(["supervise", "--root"])
        .arg(dir.root())
        .args(["--site", SITE, "--plan"])
        .arg(&plan_file)
        .args(["--transcript", "yes"])
        .output()?;
    assert!(
        transcript_out.status.success(),
        "{}",
        String::from_utf8_lossy(&transcript_out.stderr)
    );
    let parsed_transcript = parse(String::from_utf8(transcript_out.stdout)?.trim_end())?;
    let wrapper = parsed_transcript.object().ok_or("transcript wrapper")?;
    assert_eq!(
        wrapper.get("schema").and_then(|v| v.text()),
        Some("fss.supervisor_transcript_report.v1")
    );
    let cli_transcript = parsed_transcript
        .object()
        .and_then(|o| o.get("transcript_digest"))
        .and_then(|v| v.text())
        .ok_or("missing transcript_digest")?;
    assert_eq!(cli_transcript, report.transcript_digest.to_text());
    let nested = wrapper
        .get("report")
        .and_then(|v| v.object())
        .ok_or("nested v1 report")?;
    assert_eq!(
        nested.get("schema").and_then(|v| v.text()),
        Some("fss.supervisor_report.v1")
    );
    assert_eq!(
        nested.get("receipt_digest").and_then(|v| v.text()),
        Some(cli_receipt)
    );
    let transitions = wrapper
        .get("fusion_transcripts")
        .and_then(|v| v.array())
        .ok_or("fusion transcripts")?;
    assert_eq!(transitions.len(), report.window_records.len());
    emit_log("cli_supervise", "receipt_digest_parity", "ok");

    Ok(())
}

#[test]
fn shared_failure_domain_and_optional_stopping_preserve_ville_and_neg_004() -> TestResult {
    let dir = OwnedDirectory::new("neg004-ville")?;
    let deployment = initialize_deployment(&dir)?;
    let cal = sample_calibration()?;
    let ev = ContentDigest::sha256(b"shared-switch-detection");

    // Both east and west share `network:poe-switch-a`: must form 1 cluster and never corroborate!
    let shared_domain: BTreeSet<String> = ["network:poe-switch-a".to_owned()].into_iter().collect();
    let cameras = vec![
        SupervisorCameraSpec {
            camera_id: "east".to_owned(),
            sensor_id: "sensor:east".to_owned(),
            failure_domains: shared_domain.clone(),
        },
        SupervisorCameraSpec {
            camera_id: "west".to_owned(),
            sensor_id: "sensor:west".to_owned(),
            failure_domains: shared_domain,
        },
    ];

    let mut windows = Vec::new();
    for idx in 0..5_u64 {
        let mut obs = BTreeMap::new();
        obs.insert(
            "east".to_owned(),
            SupervisorWindowObservation::CalibratedDetection {
                score_ppm: 920_000,
                label: "person".to_owned(),
                evidence_digest: ev,
            },
        );
        obs.insert(
            "west".to_owned(),
            SupervisorWindowObservation::CalibratedDetection {
                score_ppm: 920_000,
                label: "person".to_owned(),
                evidence_digest: ev,
            },
        );
        windows.push(SupervisorWindowSpec {
            window_index: idx,
            timestamp_ns: 1_000_000_000 + idx * 100_000_000,
            observations: obs,
        });
    }

    let plan = SupervisorPlan {
        site_lineage: SITE.to_owned(),
        hypothesis_id: "hyp:shared-switch".to_owned(),
        expected_authority_root: None,
        cameras,
        windows,
        calibration: cal,
        eprocess_config: EProcessConfig::default(),
        max_work_units: 1_000,
        work_units_per_camera_window: 10,
        tolerate_corrupt_segments: false,
        cancel_after_window: None,
        stop_on_corroborated_alert: true,
    };

    let cx = make_cx(&dir)?;
    let report = run_supervisor(&deployment, Some(&dir.root()), &cx, &plan)?;

    assert_eq!(report.status, "completed_monitoring");
    assert_eq!(report.corroborated_at_window, None);
    assert_eq!(report.independent_supporting_clusters, 1);
    assert!(report.final_accumulated_llr.lo() >= 1_800);
    emit_log(
        "optional_stopping_neg004",
        "shared_poe_switch_never_corroborates",
        "ok",
    );

    Ok(())
}

#[test]
fn cooperative_cancellation_drains_cleanly_and_failure_cases_refuse() -> TestResult {
    let dir = OwnedDirectory::new("cancel-and-failures")?;
    let deployment = initialize_deployment(&dir)?;
    let cal = sample_calibration()?;
    let ev = ContentDigest::sha256(b"window-detection");

    let mut obs = BTreeMap::new();
    obs.insert(
        "east".to_owned(),
        SupervisorWindowObservation::CalibratedDetection {
            score_ppm: 900_000,
            label: "person".to_owned(),
            evidence_digest: ev,
        },
    );

    let base_plan = SupervisorPlan {
        site_lineage: SITE.to_owned(),
        hypothesis_id: "hyp:cancel-test".to_owned(),
        expected_authority_root: Some(deployment.current_anchor().state_root),
        cameras: three_cameras(),
        windows: vec![
            SupervisorWindowSpec {
                window_index: 0,
                timestamp_ns: 1_000_000_000,
                observations: obs.clone(),
            },
            SupervisorWindowSpec {
                window_index: 1,
                timestamp_ns: 1_100_000_000,
                observations: obs,
            },
        ],
        calibration: cal,
        eprocess_config: EProcessConfig::default(),
        max_work_units: 1_000,
        work_units_per_camera_window: 10,
        tolerate_corrupt_segments: false,
        cancel_after_window: Some(1),
        stop_on_corroborated_alert: true,
    };

    let cx = make_cx(&dir)?;

    // 1. Cooperative cancellation after window 0 (`request -> drain -> finalize`)
    let cancelled_report = run_supervisor(&deployment, Some(&dir.root()), &cx, &base_plan)?;
    assert_eq!(cancelled_report.status, "cancelled_drained");
    assert_eq!(cancelled_report.windows_evaluated, 1);
    let receipt = cancelled_report
        .cancellation
        .ok_or("cancellation receipt present")?;
    assert_eq!(receipt.requested_at_window, 1);
    assert_eq!(receipt.drained_in_flight_windows, 1);
    assert!(receipt.finalized_cleanly);
    assert!(receipt.zero_orphan_obligations);
    assert!(receipt.zero_staging_artifacts);
    emit_log(
        "cooperative_cancellation",
        "request_drain_finalize_clean",
        "cancelled",
    );

    // 2. Failure-first: WorkBudgetExceeded refusal
    let mut budget_plan = base_plan.clone();
    budget_plan.cancel_after_window = None;
    budget_plan.max_work_units = 20; // 3 cameras * 10 = 30 > 20
    let Err(budget_err) = run_supervisor(&deployment, Some(&dir.root()), &cx, &budget_plan) else {
        return Err("must refuse when WorkBudget is exceeded".into());
    };
    assert_eq!(budget_err.stable_id(), ERR_SUPERVISOR_BUDGET_EXCEEDED);
    emit_log("failure_budget", "work_budget_exceeded", "budget_exhausted");

    // 3. Failure-first: CorruptInput refusal
    let mut corrupt_plan = base_plan.clone();
    corrupt_plan.cancel_after_window = None;
    corrupt_plan.windows[0].observations.insert(
        "west".to_owned(),
        SupervisorWindowObservation::CorruptSegment {
            reason: "truncated_nal_unit".to_owned(),
        },
    );
    let Err(corrupt_err) = run_supervisor(&deployment, Some(&dir.root()), &cx, &corrupt_plan)
    else {
        return Err("must refuse corrupt segment in strict mode".into());
    };
    assert_eq!(corrupt_err.stable_id(), ERR_SUPERVISOR_CORRUPT_INPUT);
    emit_log("failure_corrupt", "truncated_segment_refused", "error");

    // 4. Failure-first: StaleAuthorityAnchor refusal
    let mut stale_plan = base_plan.clone();
    stale_plan.cancel_after_window = None;
    stale_plan.expected_authority_root = Some(ContentDigest::sha256(b"stale-anchor"));
    let Err(stale_err) = run_supervisor(&deployment, Some(&dir.root()), &cx, &stale_plan) else {
        return Err("must refuse stale authority anchor".into());
    };
    assert_eq!(stale_err.stable_id(), ERR_SUPERVISOR_STALE_ANCHOR);
    emit_log(
        "failure_stale_anchor",
        "stale_contract_basis_refused",
        "error",
    );

    // 5. Failure-first: InsufficientCameras & DuplicateSensor (NEG-004)
    let mut single_cam_plan = base_plan.clone();
    single_cam_plan.cameras.truncate(1);
    let Err(single_err) = run_supervisor(&deployment, Some(&dir.root()), &cx, &single_cam_plan)
    else {
        return Err("must refuse single camera".into());
    };
    assert_eq!(single_err.stable_id(), ERR_SUPERVISOR_INSUFFICIENT_CAMERAS);

    let mut dup_sensor_plan = base_plan;
    dup_sensor_plan.cameras[1].sensor_id = "sensor:east".to_owned();
    let Err(dup_err) = run_supervisor(&deployment, Some(&dir.root()), &cx, &dup_sensor_plan) else {
        return Err("must refuse duplicate sensor binding".into());
    };
    assert_eq!(dup_err.stable_id(), ERR_SUPERVISOR_DUPLICATE_SENSOR);
    emit_log(
        "failure_neg004",
        "single_or_duplicate_sensor_refused",
        "error",
    );

    Ok(())
}
