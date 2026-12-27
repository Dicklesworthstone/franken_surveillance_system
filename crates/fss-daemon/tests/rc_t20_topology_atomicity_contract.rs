#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]
//! `RC-27` (`fss-rc-bridge-epic-tzu2o.34`) & `RC-T20` (`fss-rc-bridge-epic-tzu2o.35`):
//! Atomic publication of active coverage topology + ZSet delta, fail-closed invalidation on
//! computation/cancellation/drift/capacity faults, empty-delta recovery convergence against clean
//! graph rebuild, `CoverageWitness` enforcement for certified negative reads, and seeded
//! `DaemonSupervisor` add/retract schedule differential parity.

use std::collections::BTreeSet;
use std::error::Error;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use fss_core::{ContentDigest, SensorId};
use fss_daemon::{
    CoverageTopologyFault, CoverageTopologyReadState, DaemonStartConfig, DaemonSupervisor,
    LiveCoverageTopologySnapshot, LiveCoverageTopologyTracker, SensorDisconnectReason,
    SiteManifest, SyntheticCameraControl, SyntheticCameraDriver, SyntheticFrameSpec, escape_json,
};
use fss_reference::ingest::privacy_mask::PrivacyMaskPolicy;

type TestResult<T = ()> = Result<T, Box<dyn Error>>;
static DIR_SEQ: AtomicU64 = AtomicU64::new(1);

const NS_PER_SEC: i128 = 1_000_000_000;
const BASE_UNIX_NS: i128 = 1_760_000_000_i128 * NS_PER_SEC;
const SEED_BASE: u64 = 2_026_121_220;

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> TestResult<Self> {
        let seq = DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("fss-rc-t20-{tag}-{}-{seq}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path)?;
        Ok(Self { path })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

struct StageRecord<'a> {
    case: &'a str,
    seed: u64,
    source_digest: ContentDigest,
    fixture_digest: ContentDigest,
    topology_generation: u64,
    expected_disposition: &'a str,
    observed_disposition: &'a str,
    wall_time_ms: u64,
    peak_bytes: u64,
    work_operations: u64,
    leaked_obligations: u64,
    exit_identity: &'a str,
}

struct RcT20Logger {
    path: PathBuf,
    replay_command: String,
}

impl RcT20Logger {
    fn open(tag: &str) -> TestResult<Self> {
        let dir = std::env::var_os("FSS_RC_T20_LOG_DIR")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                std::env::temp_dir().join(format!("fss-rc-t20-logs-{}", std::process::id()))
            });
        fs::create_dir_all(&dir)?;
        let replay_command = std::env::var("FSS_RC_T20_REPLAY_CMD")
            .unwrap_or_else(|_| "scripts/e2e/rc_t20_contract.sh HEAD".to_owned());
        let path = dir.join(format!("rc_t20_{tag}_{}.jsonl", std::process::id()));
        Ok(Self {
            path,
            replay_command,
        })
    }

    fn emit(&self, rec: &StageRecord<'_>) -> TestResult {
        let line = format!(
            "{{\"case\":\"{}\",\"seed\":{},\"source_digest\":\"{}\",\"fixture_digest\":\"{}\",\"topology_generation\":{},\"expected_disposition\":\"{}\",\"observed_disposition\":\"{}\",\"wall_time_ms\":{},\"peak_bytes\":{},\"work_operations\":{},\"leaked_obligations\":{},\"exit_identity\":\"{}\",\"replay_command\":\"{}\"}}\n",
            escape_json(rec.case),
            rec.seed,
            escape_json(&rec.source_digest.to_text()),
            escape_json(&rec.fixture_digest.to_text()),
            rec.topology_generation,
            escape_json(rec.expected_disposition),
            escape_json(rec.observed_disposition),
            rec.wall_time_ms,
            rec.peak_bytes,
            rec.work_operations,
            rec.leaked_obligations,
            escape_json(rec.exit_identity),
            escape_json(&self.replay_command),
        );
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        f.write_all(line.as_bytes())?;
        Ok(())
    }
}

fn assert_snapshot_matches_clean_rebuild(
    inc: &LiveCoverageTopologySnapshot,
    site_id: &str,
    obs: &[(String, String, bool)],
    context: &str,
) -> TestResult {
    let oracle = LiveCoverageTopologyTracker::recompute_batch_oracle(site_id, inc.generation, obs)?;
    assert_eq!(
        inc.projection_digest, oracle.projection_digest,
        "{context}: projection_digest mismatch"
    );
    assert_eq!(
        inc.output_digest, oracle.output_digest,
        "{context}: ALG-BRIDGE-001 output_digest mismatch"
    );
    assert_eq!(
        inc.decision_path_digest, oracle.decision_path_digest,
        "{context}: ALG-BRIDGE-001 CGSE decision_path_digest mismatch"
    );
    assert_eq!(
        inc.dominators_output_digest, oracle.dominators_output_digest,
        "{context}: ALG-DOM-001 output_digest mismatch"
    );
    assert_eq!(
        inc.dominators_decision_path_digest, oracle.dominators_decision_path_digest,
        "{context}: ALG-DOM-001 decision_path_digest mismatch"
    );
    assert_eq!(
        inc.min_cut_output_digest, oracle.min_cut_output_digest,
        "{context}: ALG-GH-001 output_digest mismatch"
    );
    assert_eq!(
        inc.min_cut_decision_path_digest, oracle.min_cut_decision_path_digest,
        "{context}: ALG-GH-001 decision_path_digest mismatch"
    );
    assert_eq!(
        inc.bridge_operations, oracle.bridge_operations,
        "{context}: ALG-BRIDGE-001 work cost mismatch"
    );
    assert_eq!(
        inc.dominators_operations, oracle.dominators_operations,
        "{context}: ALG-DOM-001 work cost mismatch"
    );
    assert_eq!(
        inc.min_cut_operations, oracle.min_cut_operations,
        "{context}: ALG-GH-001 work cost mismatch"
    );
    assert_eq!(
        inc.peak_working_bytes, oracle.peak_working_bytes,
        "{context}: peak_working_bytes mismatch"
    );
    assert_eq!(inc.not_observable_zones, oracle.not_observable_zones);
    assert_eq!(inc.single_observer_zones, oracle.single_observer_zones);
    assert_eq!(inc.redundant_zones, oracle.redundant_zones);
    assert_eq!(inc.single_point_sensors, oracle.single_point_sensors);
    assert_eq!(inc.bridge_uplink_sensors, oracle.bridge_uplink_sensors);
    assert_eq!(
        inc.zone_immediate_dominators,
        oracle.zone_immediate_dominators
    );
    assert_eq!(inc.zone_min_cuts, oracle.zone_min_cuts);
    Ok(())
}

fn three_cam_manifest(root: &Path, site_id: &str) -> TestResult<SiteManifest> {
    let root_str = root.to_string_lossy().replace('\\', "\\\\");
    let json = format!(
        r#"{{
  "schema": "fss.site_manifest.v1",
  "site_id": "{site_id}",
  "deployment_root": "{root_str}",
  "ring_cap_bytes": 67108864,
  "soft_watermark_pct": 75,
  "hard_watermark_pct": 95,
  "pack_target_bytes": 65536,
  "scrub_budget_bytes_per_tick": 1048576,
  "cameras": [
    {{
      "sensor_id": "sensor:cam-a",
      "adapter": "synthetic",
      "endpoint": "synthetic://cam-a",
      "priority_tier": "high_consequence_zone",
      "zone_id": "entry",
      "dimensions": [32, 32],
      "failure_domains": ["poe:sw-1"],
      "reconnect_min_ms": 100,
      "reconnect_max_ms": 500,
      "stall_timeout_ms": 10000,
      "ring_max_frames": 32,
      "ring_max_bytes": 262144,
      "gop_frames": 2
    }},
    {{
      "sensor_id": "sensor:cam-b",
      "adapter": "synthetic",
      "endpoint": "synthetic://cam-b",
      "priority_tier": "high_consequence_zone",
      "zone_id": "entry",
      "dimensions": [32, 32],
      "failure_domains": ["poe:sw-2"],
      "reconnect_min_ms": 100,
      "reconnect_max_ms": 500,
      "stall_timeout_ms": 10000,
      "ring_max_frames": 32,
      "ring_max_bytes": 262144,
      "gop_frames": 2
    }},
    {{
      "sensor_id": "sensor:cam-c",
      "adapter": "synthetic",
      "endpoint": "synthetic://cam-c",
      "priority_tier": "high_consequence_zone",
      "zone_id": "yard",
      "dimensions": [32, 32],
      "failure_domains": ["poe:sw-3"],
      "reconnect_min_ms": 100,
      "reconnect_max_ms": 500,
      "stall_timeout_ms": 10000,
      "ring_max_frames": 32,
      "ring_max_bytes": 262144,
      "gop_frames": 2
    }}
  ],
  "topology": {{
    "shared_zones": [
      {{
        "zone_id": "entry",
        "cameras": ["sensor:cam-a", "sensor:cam-b"],
        "max_separation_ns": 5000000000
      }}
    ]
  }}
}}"#
    );
    Ok(SiteManifest::parse_json(&json)?)
}

#[test]
fn test_01_fault_matrix_atomicity_invalidation_and_never_licenses_negative_read() -> TestResult {
    let logger = RcT20Logger::open("fault_matrix")?;
    let fixture_digest = ContentDigest::sha256(b"rc-t20:fault-matrix:v1");
    let site_id = "site-rc-t20-atomic";

    let obs_both_active = vec![
        ("sensor:cam-a".to_owned(), "zone:entry".to_owned(), true),
        ("sensor:cam-b".to_owned(), "zone:entry".to_owned(), true),
        ("sensor:cam-c".to_owned(), "zone:yard".to_owned(), true),
    ];
    let obs_cam_a_down = vec![
        ("sensor:cam-a".to_owned(), "zone:entry".to_owned(), false),
        ("sensor:cam-b".to_owned(), "zone:entry".to_owned(), true),
        ("sensor:cam-c".to_owned(), "zone:yard".to_owned(), true),
    ];
    let obs_zone_removed = vec![
        ("sensor:cam-a".to_owned(), "zone:entry".to_owned(), true),
        ("sensor:cam-b".to_owned(), "zone:entry".to_owned(), true),
    ];
    let obs_privacy_held = vec![
        ("sensor:cam-a".to_owned(), "zone:entry".to_owned(), false),
        ("sensor:cam-b".to_owned(), "zone:entry".to_owned(), false),
        ("sensor:cam-c".to_owned(), "zone:yard".to_owned(), false),
    ];

    // 1. Failure AFTER candidate construction on a non-empty delta + identical next-tick retry!
    {
        let t0 = Instant::now();
        let mut tracker = LiveCoverageTopologyTracker::new(site_id);
        let snap1 = tracker
            .reconcile_live_sensors(&obs_both_active)?
            .ok_or("expected initial snapshot")?
            .clone();
        assert_snapshot_matches_clean_rebuild(&snap1, site_id, &obs_both_active, "initial")?;
        assert!(tracker.allows_negative_read("zone:entry"));
        assert!(tracker.allows_negative_read("zone:yard"));

        let prior_zset = tracker.active_zset().clone();
        let prior_declared = tracker.declared_pairs().clone();
        let prior_gen = tracker.generation();

        // Arm fault AFTER candidate construction on non-empty delta (cam-a disconnects!).
        tracker.inject_next_fault(CoverageTopologyFault::FailAfterCandidateConstruction);
        let err = tracker.reconcile_live_sensors(&obs_cam_a_down);
        assert!(err.is_err(), "injected post-candidate fault must fail");

        // ATOMICITY INVARIANT: prior inputs MUST remain intact + explicit Stale invalidity +
        // latest() == None + NEVER licenses a negative read!
        assert_eq!(tracker.active_zset(), &prior_zset);
        assert_eq!(tracker.declared_pairs(), &prior_declared);
        assert_eq!(tracker.generation(), prior_gen);
        assert!(tracker.latest().is_none());
        assert!(tracker.has_pending_dirty_work());
        assert!(
            !tracker.allows_negative_read("zone:entry"),
            "failed computation must NEVER license a negative read"
        );
        assert!(
            !tracker.allows_negative_read("zone:yard"),
            "failed computation must NEVER license a negative read"
        );
        assert!(matches!(
            tracker.read_state(),
            CoverageTopologyReadState::Stale {
                last_valid_generation: 1,
                reason: "post_candidate_fault",
                dirty_attempts: 1,
            }
        ));

        logger.emit(&StageRecord {
            case: "fault_after_candidate_construction",
            seed: SEED_BASE + 1,
            source_digest: snap1.projection_digest,
            fixture_digest,
            topology_generation: tracker.generation(),
            expected_disposition: "stale_old_inputs_preserved",
            observed_disposition: "stale_old_inputs_preserved",
            wall_time_ms: t0.elapsed().as_millis() as u64,
            peak_bytes: snap1.peak_working_bytes,
            work_operations: snap1.bridge_operations
                + snap1.dominators_operations
                + snap1.min_cut_operations,
            leaked_obligations: 0,
            exit_identity: "EXIT-OK-000",
        })?;

        // IDENTICAL NEXT TICK with NO further source updates MUST retry and converge bit-for-bit
        // to a clean full rebuild!
        let t1 = Instant::now();
        let recovered = tracker
            .reconcile_live_sensors(&obs_cam_a_down)?
            .ok_or("expected recovered snapshot on identical next tick")?
            .clone();
        assert_eq!(recovered.generation, 2);
        assert!(matches!(
            tracker.read_state(),
            CoverageTopologyReadState::Valid(_)
        ));
        assert!(!tracker.has_pending_dirty_work());
        assert_snapshot_matches_clean_rebuild(
            &recovered,
            site_id,
            &obs_cam_a_down,
            "identical_next_tick_recovery",
        )?;
        assert_eq!(
            recovered.single_observer_zones,
            vec![
                ("zone:entry".to_owned(), "sensor:cam-b".to_owned()),
                ("zone:yard".to_owned(), "sensor:cam-c".to_owned()),
            ]
        );
        assert!(tracker.allows_negative_read("zone:entry"));

        logger.emit(&StageRecord {
            case: "failed_nonempty_delta_identical_retry_recovery",
            seed: SEED_BASE + 2,
            source_digest: recovered.output_digest,
            fixture_digest,
            topology_generation: recovered.generation,
            expected_disposition: "converged_to_clean_rebuild",
            observed_disposition: "converged_to_clean_rebuild",
            wall_time_ms: t1.elapsed().as_millis() as u64,
            peak_bytes: recovered.peak_working_bytes,
            work_operations: recovered.bridge_operations
                + recovered.dominators_operations
                + recovered.min_cut_operations,
            leaked_obligations: 0,
            exit_identity: "EXIT-OK-000",
        })?;
    }

    // 2. Cooperative cancellation during reconcile -> old inputs + Stale + dirty retry recovers!
    {
        let t0 = Instant::now();
        let mut tracker = LiveCoverageTopologyTracker::new(site_id);
        let _ = tracker.reconcile_live_sensors(&obs_both_active)?;
        let prior_zset = tracker.active_zset().clone();
        let prior_declared = tracker.declared_pairs().clone();

        let res = tracker.reconcile_with_drift_guard_and_cancel(&obs_cam_a_down, None, &|| true);
        assert!(res.is_err());
        assert_eq!(tracker.active_zset(), &prior_zset);
        assert_eq!(tracker.declared_pairs(), &prior_declared);
        assert!(tracker.latest().is_none());
        assert!(!tracker.allows_negative_read("zone:entry"));
        assert!(matches!(
            tracker.read_state(),
            CoverageTopologyReadState::Stale {
                reason: "cancelled",
                ..
            }
        ));

        let (_, retried) = tracker.retry_dirty_reconcile()?;
        let snap = retried.ok_or("expected dirty retry recovery")?.clone();
        assert_snapshot_matches_clean_rebuild(&snap, site_id, &obs_cam_a_down, "cancel_retry")?;

        logger.emit(&StageRecord {
            case: "fault_cancellation_and_dirty_retry",
            seed: SEED_BASE + 3,
            source_digest: snap.output_digest,
            fixture_digest,
            topology_generation: snap.generation,
            expected_disposition: "stale_then_converged",
            observed_disposition: "stale_then_converged",
            wall_time_ms: t0.elapsed().as_millis() as u64,
            peak_bytes: snap.peak_working_bytes,
            work_operations: snap.bridge_operations
                + snap.dominators_operations
                + snap.min_cut_operations,
            leaked_obligations: 0,
            exit_identity: "EXIT-OK-000",
        })?;
    }

    // 3. Zone removal (partial zone removal AND full empty removal -> Unknown, never stale Valid)
    {
        let t0 = Instant::now();
        let mut tracker = LiveCoverageTopologyTracker::new(site_id);
        let _ = tracker.reconcile_live_sensors(&obs_both_active)?;
        let snap_removed = tracker
            .reconcile_live_sensors(&obs_zone_removed)?
            .ok_or("expected zone-removed snapshot")?
            .clone();
        assert_snapshot_matches_clean_rebuild(
            &snap_removed,
            site_id,
            &obs_zone_removed,
            "zone_removed",
        )?;
        assert!(!tracker.allows_negative_read("zone:yard"));
        assert!(tracker.allows_negative_read("zone:entry"));

        // Removing all zones transitions cleanly to Unknown (never licenses negative reads).
        assert!(tracker.reconcile_live_sensors(&[])?.is_none());
        assert_eq!(tracker.read_state(), CoverageTopologyReadState::Unknown);
        assert!(!tracker.allows_negative_read("zone:entry"));
        assert!(tracker.declared_pairs().is_empty());

        logger.emit(&StageRecord {
            case: "zone_removal_and_empty_unknown",
            seed: SEED_BASE + 4,
            source_digest: snap_removed.output_digest,
            fixture_digest,
            topology_generation: tracker.generation(),
            expected_disposition: "removed_then_unknown",
            observed_disposition: "removed_then_unknown",
            wall_time_ms: t0.elapsed().as_millis() as u64,
            peak_bytes: snap_removed.peak_working_bytes,
            work_operations: snap_removed.bridge_operations
                + snap_removed.dominators_operations
                + snap_removed.min_cut_operations,
            leaked_obligations: 0,
            exit_identity: "EXIT-OK-000",
        })?;
    }

    // 4. Privacy hold -> all zones NotObservable, ZERO negative reads licensed!
    {
        let t0 = Instant::now();
        let mut tracker = LiveCoverageTopologyTracker::new(site_id);
        let _ = tracker.reconcile_live_sensors(&obs_both_active)?;
        let snap_held = tracker
            .reconcile_live_sensors(&obs_privacy_held)?
            .ok_or("expected privacy-held snapshot")?
            .clone();
        assert_snapshot_matches_clean_rebuild(
            &snap_held,
            site_id,
            &obs_privacy_held,
            "privacy_hold",
        )?;
        assert_eq!(
            snap_held.not_observable_zones,
            vec!["zone:entry".to_owned(), "zone:yard".to_owned()]
        );
        assert!(!tracker.allows_negative_read("zone:entry"));
        assert!(!tracker.allows_negative_read("zone:yard"));

        logger.emit(&StageRecord {
            case: "privacy_hold_forbids_negative_read",
            seed: SEED_BASE + 5,
            source_digest: snap_held.output_digest,
            fixture_digest,
            topology_generation: snap_held.generation,
            expected_disposition: "not_observable_no_negative_read",
            observed_disposition: "not_observable_no_negative_read",
            wall_time_ms: t0.elapsed().as_millis() as u64,
            peak_bytes: snap_held.peak_working_bytes,
            work_operations: snap_held.bridge_operations
                + snap_held.dominators_operations
                + snap_held.min_cut_operations,
            leaked_obligations: 0,
            exit_identity: "EXIT-OK-000",
        })?;
    }

    // 5. Unchanged delta (steady-state skip when Valid vs forced recompute when Stale)
    {
        let t0 = Instant::now();
        let mut tracker = LiveCoverageTopologyTracker::new(site_id);
        let snap1 = tracker
            .reconcile_live_sensors(&obs_both_active)?
            .ok_or("expected initial")?
            .clone();
        // Steady-state unchanged delta keeps generation == 1.
        let steady = tracker
            .reconcile_live_sensors(&obs_both_active)?
            .ok_or("expected steady")?
            .clone();
        assert_eq!(steady.generation, snap1.generation);
        assert_eq!(steady.output_digest, snap1.output_digest);

        // Now invalidate externally; an unchanged delta MUST recompute and clear Stale!
        tracker.mark_invalidated("storage_projection_unavailable");
        assert!(tracker.latest().is_none());
        assert!(!tracker.allows_negative_read("zone:entry"));
        let recovered = tracker
            .reconcile_live_sensors(&obs_both_active)?
            .ok_or("expected unchanged-delta recovery from Stale")?
            .clone();
        assert_eq!(recovered.generation, snap1.generation + 1);
        assert!(matches!(
            tracker.read_state(),
            CoverageTopologyReadState::Valid(_)
        ));
        assert_snapshot_matches_clean_rebuild(
            &recovered,
            site_id,
            &obs_both_active,
            "unchanged_delta_stale_recovery",
        )?;

        logger.emit(&StageRecord {
            case: "unchanged_delta_steady_and_stale_recovery",
            seed: SEED_BASE + 6,
            source_digest: recovered.output_digest,
            fixture_digest,
            topology_generation: recovered.generation,
            expected_disposition: "recomputed_and_valid",
            observed_disposition: "recomputed_and_valid",
            wall_time_ms: t0.elapsed().as_millis() as u64,
            peak_bytes: recovered.peak_working_bytes,
            work_operations: recovered.bridge_operations
                + recovered.dominators_operations
                + recovered.min_cut_operations,
            leaked_obligations: 0,
            exit_identity: "EXIT-OK-000",
        })?;
    }

    // 6. Generation drift + ZSet multiplicity drift -> Stale / automatic atomic rebuild!
    {
        let t0 = Instant::now();
        let mut tracker = LiveCoverageTopologyTracker::new(site_id);
        let _ = tracker.reconcile_live_sensors(&obs_both_active)?;
        let prior_zset = tracker.active_zset().clone();

        // Wrong expected_generation -> fails closed without mutating state!
        let drift_err =
            tracker.reconcile_with_drift_guard_and_cancel(&obs_cam_a_down, Some(99), &|| false);
        assert!(drift_err.is_err());
        assert_eq!(tracker.active_zset(), &prior_zset);
        assert!(!tracker.allows_negative_read("zone:entry"));
        assert!(matches!(
            tracker.read_state(),
            CoverageTopologyReadState::Stale {
                reason: "generation_drift",
                ..
            }
        ));

        // Inject ZSet multiplicity drift AND arm post-candidate fault: failed rebuild must NOT
        // corrupt generation or clear Stale; subsequent clean rebuild succeeds atomically!
        tracker.inject_zset_drift("sensor:cam-a", "zone:entry", 4)?;
        tracker.inject_next_fault(CoverageTopologyFault::FailAfterCandidateConstruction);
        assert!(tracker.reconcile_with_drift_guard(&obs_cam_a_down).is_err());
        assert_eq!(tracker.drift_fallbacks(), 0);
        assert!(tracker.latest().is_none());

        let (drift_detected, snap_opt) = tracker.reconcile_with_drift_guard(&obs_cam_a_down)?;
        assert!(drift_detected);
        let snap = snap_opt.ok_or("expected drift rebuild snapshot")?.clone();
        assert_eq!(tracker.drift_fallbacks(), 1);
        assert_snapshot_matches_clean_rebuild(
            &snap,
            site_id,
            &obs_cam_a_down,
            "generation_and_zset_drift_recovery",
        )?;

        logger.emit(&StageRecord {
            case: "fault_generation_and_zset_drift",
            seed: SEED_BASE + 7,
            source_digest: snap.output_digest,
            fixture_digest,
            topology_generation: snap.generation,
            expected_disposition: "stale_then_rebuilt",
            observed_disposition: "stale_then_rebuilt",
            wall_time_ms: t0.elapsed().as_millis() as u64,
            peak_bytes: snap.peak_working_bytes,
            work_operations: snap.bridge_operations
                + snap.dominators_operations
                + snap.min_cut_operations,
            leaked_obligations: 0,
            exit_identity: "EXIT-OK-000",
        })?;
    }

    // 7. Capacity overflow -> refuses without mutating inputs or retaining unbounded work!
    {
        let t0 = Instant::now();
        let mut tracker = LiveCoverageTopologyTracker::new(site_id).with_max_observations(2);
        let _ = tracker.reconcile_live_sensors(&obs_zone_removed)?;
        let prior_zset = tracker.active_zset().clone();
        let prior_declared = tracker.declared_pairs().clone();

        // 3 observations > max_observations (2) -> capacity_overflow!
        let err = tracker.reconcile_live_sensors(&obs_both_active);
        assert!(err.is_err());
        assert_eq!(tracker.active_zset(), &prior_zset);
        assert_eq!(tracker.declared_pairs(), &prior_declared);
        assert!(tracker.latest().is_none());
        assert!(!tracker.has_pending_dirty_work());
        assert!(!tracker.allows_negative_read("zone:entry"));
        assert!(matches!(
            tracker.read_state(),
            CoverageTopologyReadState::Stale {
                reason: "capacity_overflow",
                ..
            }
        ));

        // Bounded input succeeds cleanly and clears Stale.
        let recovered = tracker
            .reconcile_live_sensors(&obs_zone_removed)?
            .ok_or("expected bounded recovery")?
            .clone();
        assert_snapshot_matches_clean_rebuild(
            &recovered,
            site_id,
            &obs_zone_removed,
            "capacity_overflow_recovery",
        )?;

        logger.emit(&StageRecord {
            case: "fault_capacity_overflow",
            seed: SEED_BASE + 8,
            source_digest: recovered.output_digest,
            fixture_digest,
            topology_generation: recovered.generation,
            expected_disposition: "overflow_stale_then_recovered",
            observed_disposition: "overflow_stale_then_recovered",
            wall_time_ms: t0.elapsed().as_millis() as u64,
            peak_bytes: recovered.peak_working_bytes,
            work_operations: recovered.bridge_operations
                + recovered.dominators_operations
                + recovered.min_cut_operations,
            leaked_obligations: 0,
            exit_identity: "EXIT-OK-000",
        })?;
    }

    Ok(())
}

#[test]
fn test_02_seeded_supervisor_add_retract_schedule_witness_parity_and_empty_delta_recovery()
-> TestResult {
    let logger = RcT20Logger::open("supervisor_schedule")?;
    let t0 = Instant::now();
    let dir = TempDir::new("sup-schedule")?;
    let site_id = "site-rc-t20-supervisor";
    let fixture_digest = ContentDigest::sha256(b"rc-t20:supervisor-seeded-schedule:v1");
    let manifest = three_cam_manifest(dir.path(), site_id)?;

    let sensors = [
        SensorId::parse("sensor:cam-a")?,
        SensorId::parse("sensor:cam-b")?,
        SensorId::parse("sensor:cam-c")?,
    ];
    let ctrls = [
        SyntheticCameraControl::new(sensors[0].clone()),
        SyntheticCameraControl::new(sensors[1].clone()),
        SyntheticCameraControl::new(sensors[2].clone()),
    ];

    let mut cfg = DaemonStartConfig::new(manifest.clone());
    cfg.started_at_ns = BASE_UNIX_NS;
    cfg.enable_ipc = false;
    for idx in 0..3 {
        cfg.custom_drivers.insert(
            sensors[idx].clone(),
            Box::new(SyntheticCameraDriver::new(
                &manifest.cameras[idx],
                Arc::clone(&ctrls[idx]),
            )),
        );
    }

    let mut supervisor = DaemonSupervisor::start(cfg)?;

    // Before 2 contiguous frames commit a real CoverageWitness, NO zone licenses a negative read!
    assert!(
        !supervisor.live_coverage_allows_negative_read("entry"),
        "declared primary zone alone must NEVER prove physical coverage before CoverageWitness"
    );
    assert!(!supervisor.live_coverage_allows_negative_read("yard"));

    // Seeded deterministic schedule across 18 supervisor ticks exercising:
    // - bring-up (all 3 online -> CoverageWitness Covered)
    // - disconnect/retract cam-a (entry -> SingleObserver)
    // - injected post-candidate fault during cam-b disconnect + identical next-tick recovery!
    // - privacy mask declaration + reconnect recovery!
    let mut now_ns = BASE_UNIX_NS;
    let mut verified_successes = 0_u64;
    let mut saw_stale_after_fault = false;
    let mut saw_empty_delta_recovery = false;
    let mut last_output_digest = ContentDigest::sha256(b"initial");
    let mut max_peak_bytes = 0_u64;
    let mut total_ops = 0_u64;

    for step in 1_u64..=18 {
        now_ns += NS_PER_SEC;
        match step {
            // Ticks 1..=3: all 3 cameras deliver contiguous frames -> Covered witnesses!
            1..=3 => {
                for ctrl in &ctrls {
                    ctrl.push_spec(SyntheticFrameSpec::Quiescent { is_keyframe: true });
                }
            }
            // Tick 4: kill cam-a (disconnect -> active_gaps > 0 -> retracted from entry!)
            4 => {
                ctrls[0].kill_camera(SensorDisconnectReason::NetworkDrop);
                ctrls[1].push_spec(SyntheticFrameSpec::Quiescent { is_keyframe: true });
                ctrls[2].push_spec(SyntheticFrameSpec::Quiescent { is_keyframe: true });
            }
            // Tick 5: inject post-candidate fault WHILE cam-b disconnects (non-empty delta)!
            5 => {
                supervisor.inject_next_coverage_topology_fault(
                    CoverageTopologyFault::FailAfterCandidateConstruction,
                );
                ctrls[1].kill_camera(SensorDisconnectReason::NetworkDrop);
                ctrls[2].push_spec(SyntheticFrameSpec::Quiescent { is_keyframe: true });
            }
            // Tick 6: identical desired state (cam-a & cam-b still offline, cam-c active) —
            // NO further source updates on cam-a/cam-b; MUST recover cleanly from Stale!
            6 => {
                ctrls[2].push_spec(SyntheticFrameSpec::Quiescent { is_keyframe: true });
            }
            // Tick 7: inject cancellation fault on steady tick -> Stale!
            7 => {
                supervisor.inject_next_coverage_topology_fault(
                    CoverageTopologyFault::CancelDuringReconcile,
                );
                ctrls[2].push_spec(SyntheticFrameSpec::Quiescent { is_keyframe: true });
            }
            // Tick 8: identical unchanged state -> MUST recover from Stale!
            8 => {
                ctrls[2].push_spec(SyntheticFrameSpec::Quiescent { is_keyframe: true });
            }
            // Tick 9: declare a valid privacy mask on cam-a & restore cam-a and cam-b!
            9 => {
                let mask_a = PrivacyMaskPolicy::new(sensors[0].clone(), [32, 32], &[[0, 0, 8, 8]])?;
                let _ = supervisor.declare_privacy_mask(&mask_a, now_ns)?;
                ctrls[0].restore_camera();
                ctrls[1].restore_camera();
                for ctrl in &ctrls {
                    ctrl.push_spec(SyntheticFrameSpec::Quiescent { is_keyframe: true });
                }
            }
            // Ticks 10..=18: seeded LCG toggle of cam-c disconnect/restore + steady ticks!
            _ => {
                let seed_step = SEED_BASE.wrapping_mul(step).wrapping_add(17);
                if step == 13 {
                    ctrls[2].kill_camera(SensorDisconnectReason::NetworkDrop);
                } else if step == 15 {
                    ctrls[2].restore_camera();
                } else if seed_step.is_multiple_of(5) {
                    supervisor.inject_next_coverage_topology_fault(
                        CoverageTopologyFault::GenerationDrift,
                    );
                }
                for ctrl in &ctrls {
                    ctrl.push_spec(SyntheticFrameSpec::Quiescent { is_keyframe: true });
                }
            }
        }

        let _tick = supervisor.step_tick(now_ns)?;

        // Independently reconstruct expected observations from canonical storage CoverageWitness
        // + camera live views so we can compare every valid supervisor topology snapshot against
        // a fresh clean graph rebuild!
        let projection = supervisor.storage().projection().try_snapshot_latest()?;
        let views = supervisor.camera_views();
        let expected_obs: Vec<(String, String, bool)> = views
            .values()
            .map(|view| {
                let sid = view.sensor_id.as_str().to_owned();
                let zone = manifest
                    .cameras
                    .iter()
                    .find(|c| c.sensor_id == view.sensor_id)
                    .map_or_else(|| "entry".to_owned(), |c| c.primary_zone.clone());
                let witness_ok =
                    projection
                        .get_coverage(&view.sensor_id, &zone)
                        .is_some_and(|cov| {
                            cov.status == fss_projection_store::CoverageStatus::Covered
                                && cov.active_gaps == 0
                                && cov.health_conflicts == 0
                        });
                let health_held = view
                    .sensor_health
                    .as_ref()
                    .is_some_and(|h| h.state == fss_daemon::SensorHealthState::Held);
                let active =
                    view.state == fss_daemon::SensorState::Streaming && !health_held && witness_ok;
                (sid, zone, active)
            })
            .collect();
        drop(projection);

        match supervisor.live_coverage_topology_state() {
            CoverageTopologyReadState::Stale { .. } => {
                assert!(
                    supervisor.live_coverage_topology().is_none(),
                    "step {step}: stale state must return None from live_coverage_topology()"
                );
                assert!(
                    !supervisor.live_coverage_allows_negative_read("entry"),
                    "step {step}: stale state must NEVER license a negative read"
                );
                assert!(
                    !supervisor.live_coverage_allows_negative_read("yard"),
                    "step {step}: stale state must NEVER license a negative read"
                );
                if step == 5 {
                    saw_stale_after_fault = true;
                }
            }
            CoverageTopologyReadState::Valid(snap) => {
                assert_snapshot_matches_clean_rebuild(
                    snap,
                    site_id,
                    &expected_obs,
                    &format!("supervisor_step_{step}"),
                )?;
                // Verify public uncertainty: any zone with zero witnessed observers is explicitly
                // in not_observable_zones and NEVER licenses a negative read!
                let active_zones: BTreeSet<&str> = expected_obs
                    .iter()
                    .filter(|(_, _, a)| *a)
                    .map(|(_, z, _)| z.as_str())
                    .collect();
                for zone in ["entry", "yard"] {
                    assert_eq!(
                        supervisor.live_coverage_allows_negative_read(zone),
                        active_zones.contains(zone),
                        "step {step}: zone={zone} negative-read license must match CoverageWitness"
                    );
                }
                if step == 6 {
                    assert!(
                        snap.not_observable_zones.iter().any(|z| z == "entry"),
                        "step 6 recovery must surface entry as NotObservable after cam-a & cam-b disconnect"
                    );
                    saw_empty_delta_recovery = true;
                }
                verified_successes += 1;
                last_output_digest = snap.output_digest;
                max_peak_bytes = max_peak_bytes.max(snap.peak_working_bytes);
                total_ops +=
                    snap.bridge_operations + snap.dominators_operations + snap.min_cut_operations;
            }
            CoverageTopologyReadState::Unknown => {
                return Err(
                    format!("step {step}: unexpected Unknown with 3 declared cameras").into(),
                );
            }
        }
    }

    assert!(
        saw_stale_after_fault,
        "must have observed Stale after tick 5 injected fault"
    );
    assert!(
        saw_empty_delta_recovery,
        "must have recovered bit-for-bit on tick 6 identical-input retry"
    );
    assert!(verified_successes >= 14);

    let final_gen = supervisor.coverage_topology_tracker().generation();
    let report = supervisor.shutdown_graceful()?;
    assert_eq!(report.active_tasks, 0);
    assert_eq!(report.leaked_obligations, 0);

    logger.emit(&StageRecord {
        case: "supervisor_seeded_schedule_and_witness_parity",
        seed: SEED_BASE + 9,
        source_digest: last_output_digest,
        fixture_digest,
        topology_generation: final_gen,
        expected_disposition: "all_valid_steps_matched_rebuild",
        observed_disposition: "all_valid_steps_matched_rebuild",
        wall_time_ms: t0.elapsed().as_millis() as u64,
        peak_bytes: max_peak_bytes,
        work_operations: total_ops,
        leaked_obligations: report.leaked_obligations as u64,
        exit_identity: "EXIT-OK-000",
    })?;
    Ok(())
}
