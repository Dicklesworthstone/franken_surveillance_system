#![forbid(unsafe_code)]
//! Typed event-history refusal at the actual supervisor publication boundary.

use fss_core::CanonicalDecoder;
use fss_pack::PackError;
use fss_reference::ingest::osd_mask::ImageRect;

use super::*;
use crate::error::{DaemonError, EVENT_HISTORY_BUDGET_ERROR_ID};

#[test]
fn event_history_budget_refusal_retains_unavailability_and_keeps_recording() -> TestResult {
    let dir = TempDir::new()?;
    let (mut supervisor, controls) = start_supervisor(&dir)?;
    for tick in 1..=2 {
        supervisor.step_tick(START_NS + i128::from(tick) * 100_000_000)?;
    }
    controls[0].inject_motion(
        ImageRect::new(10, 10, 12, 12)?,
        "person",
        930_000,
        None,
        101,
    );
    let observed = supervisor.step_tick(START_NS + 300_000_000)?;
    assert!(observed.frames_committed >= 2);
    assert!(supervisor.perception.corroborator().window_len() > 0);
    let before = supervisor.storage.projection().try_snapshot_latest()?;
    let sources_before = supervisor.storage.retention_candidates().len();

    // Inject only the typed result of event verification at its real supervisor boundary.
    // The source drivers, retained GOPs, projections and subsequent capture remain real.
    assert!(
        supervisor
            .finish_perception_attempt(Err(DaemonError::EventHistoryBudgetExhausted))?
            .is_none()
    );
    assert_eq!(supervisor.perception.corroborator().window_len(), 0);
    assert_eq!(
        supervisor.perception_event_history_refusal,
        Some(EVENT_HISTORY_BUDGET_ERROR_ID)
    );
    assert!(supervisor.perception_privacy_refusal.is_none());
    assert!(!supervisor.is_shutdown_requested());
    let refused = supervisor.storage.projection().try_snapshot_latest()?;
    for camera in &supervisor.manifest.cameras {
        let sensor = &camera.sensor_id;
        let coverage = refused
            .get_coverage(sensor, "entry")
            .ok_or("coverage missing")?;
        let old_coverage = before
            .get_coverage(sensor, "entry")
            .ok_or("prior coverage missing")?;
        let liveness = refused
            .get_sensor_liveness(sensor)
            .ok_or("source liveness missing")?;
        let old_liveness = before
            .get_sensor_liveness(sensor)
            .ok_or("prior liveness missing")?;
        assert_eq!(coverage.status, CoverageStatus::NotObservable);
        assert_eq!(coverage.active_gaps, old_coverage.active_gaps);
        assert_eq!(coverage.health_conflicts, old_coverage.health_conflicts);
        assert_eq!(liveness.state, SensorLivenessStatus::Online);
        assert_eq!(liveness.last_seen_ns, old_liveness.last_seen_ns);
        let bytes = supervisor
            .storage
            .pack_store()
            .read_verified(&coverage.latest_witness_digest)?;
        let mut proof = CanonicalDecoder::new(&bytes);
        assert_eq!(proof.text()?, "fss.canonical.v1");
        assert_eq!(
            proof.text()?,
            "fss.daemon.perception_event_history_refusal.v1"
        );
        assert_eq!(proof.text()?, sensor.as_str());
        assert_eq!(proof.text()?, EVENT_HISTORY_BUDGET_ERROR_ID);
        assert_eq!(proof.i128()?, START_NS + 300_000_000);
        assert_eq!(proof.u64()?, before.anchor().commit_sequence);
        assert_eq!(proof.digest()?, before.anchor().history_root);
        proof.ensure_finished()?;
    }
    assert_eq!(
        supervisor.storage.retention_candidates().len(),
        sources_before
    );

    // Repeated exhaustion also leaves durable reason evidence when coverage was already
    // unavailable. A refusal must not silently disappear behind that prior projection state.
    let first_refusal_anchor = refused.anchor();
    assert!(
        supervisor
            .finish_perception_attempt(Err(DaemonError::EventHistoryBudgetExhausted))?
            .is_none()
    );
    assert!(
        supervisor
            .storage
            .projection()
            .try_snapshot_latest()?
            .anchor()
            .commit_sequence
            > first_refusal_anchor.commit_sequence
    );
    let recovered = supervisor.step_tick(START_NS + 400_000_000)?;
    assert!(recovered.frames_received >= 2);
    assert!(recovered.frames_committed >= 2);
    assert!(recovered.perception_event_history_refusal.is_none());
    assert!(recovered.perception_privacy_refusal.is_none());
    assert!(
        recovered.decisions.is_empty(),
        "refused observations cannot seed a later event"
    );
    assert!(supervisor.storage.retention_candidates().len() > sources_before);
    assert!(
        controls
            .iter()
            .all(|control| control.active_session_count() == 1)
    );
    let shutdown = supervisor.shutdown_graceful()?;
    assert_eq!(shutdown.active_tasks, 0);
    assert_eq!(shutdown.leaked_obligations, 0);
    Ok(())
}

#[test]
fn unrelated_storage_budget_and_corrupt_evidence_still_propagate() -> TestResult {
    let dir = TempDir::new()?;
    let (mut supervisor, _) = start_supervisor(&dir)?;
    supervisor.step_tick(START_NS + 100_000_000)?;
    let before = supervisor.storage.head_snapshot()?.commit_sequence;
    let errors = [
        PackError::ReadLimitExceeded {
            current: 1,
            requested: 1,
            maximum: 1,
        },
        PackError::DigestMismatch {
            expected: ContentDigest::sha256(b"expected"),
            actual: ContentDigest::sha256(b"corrupt"),
        },
    ];
    for error in errors {
        let result = supervisor.finish_perception_attempt(Err(DaemonError::Pack(error)));
        assert!(matches!(result, Err(DaemonError::Pack(_))));
        assert!(supervisor.perception_event_history_refusal.is_none());
        assert_eq!(supervisor.storage.head_snapshot()?.commit_sequence, before);
        assert_eq!(supervisor.perception.corroborator().window_len(), 0);
    }
    let shutdown = supervisor.shutdown_graceful()?;
    assert_eq!(shutdown.active_tasks, 0);
    assert_eq!(shutdown.leaked_obligations, 0);
    Ok(())
}
