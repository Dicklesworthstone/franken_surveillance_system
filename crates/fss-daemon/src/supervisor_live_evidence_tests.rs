#![forbid(unsafe_code)]
//! Complete native supervisor publication and invalidation across real perception epochs.

use fss_core::{EventHypothesis, TimestampNs};
use fss_pack::{RetentionCandidate, RetentionPlanOutcome, RetentionRingConfig, plan_retention};
use fss_reference::ingest::live_corroborate::verify_live_explanation;
use fss_reference::ingest::osd_mask::ImageRect;

use super::*;

fn warm(supervisor: &mut DaemonSupervisor) -> TestResult {
    for tick in 1..=2 {
        supervisor.step_tick(START_NS + i128::from(tick) * 100_000_000)?;
    }
    Ok(())
}

fn motion(control: &SyntheticCameraControl, track: u64) -> TestResult {
    control.inject_motion(
        ImageRect::new(10, 10, 12, 12)?,
        "person",
        930_000,
        None,
        track,
    );
    Ok(())
}

#[test]
fn cross_epoch_native_incident_reopens_with_complete_matched_explanation() -> TestResult {
    let dir = TempDir::new()?;
    let (mut supervisor, controls) = start_supervisor(&dir)?;
    warm(&mut supervisor)?;
    motion(&controls[0], 101)?;
    let earlier = supervisor.step_tick(START_NS + 300_000_000)?;
    assert!(earlier.decisions.is_empty());
    assert!(supervisor.perception.corroborator().window_len() > 0);
    let source = latest(&supervisor, &SensorId::parse("sensor:a")?)?.source_digest;

    motion(&controls[1], 202)?;
    let later = supervisor.step_tick(START_NS + 400_000_000)?;
    let decision = later.decisions.first().ok_or("matched incident missing")?;
    let event = decision
        .outcome
        .event()
        .ok_or("live event missing")?
        .clone();
    let proof = decision
        .retained_proof()
        .ok_or("complete explanation missing")?;
    let root = proof.explanation_digest();
    let expected = proof.objects().to_vec();
    for (digest, bytes) in &expected {
        assert_eq!(
            supervisor.storage.pack_store().read_verified(digest)?,
            *bytes
        );
    }
    let explained = verify_live_explanation(&event, root, &expected)?;
    assert!(
        explained
            .observations
            .iter()
            .any(|observation| { observation.source_capsule_digest == source }),
        "the prior epoch's full observation must be in the retained decision closure"
    );
    assert!(event.evidence.iter().any(|edge| edge.digest == root));
    let manifest = supervisor.manifest.clone();
    let shutdown = supervisor.shutdown_graceful()?;
    assert_eq!(shutdown.active_tasks, 0);
    assert_eq!(shutdown.leaked_obligations, 0);
    assert!(
        controls
            .iter()
            .all(|control| control.active_session_count() == 0)
    );

    let reopened = crate::StorageEngine::open(&manifest, Some(&dir.0))?;
    let snapshot = reopened.projection().try_snapshot_latest()?;
    let projected = snapshot
        .get_event(&event.event_id)
        .ok_or("persisted event missing")?;
    let bytes = reopened.pack_store().read_verified(&projected.event_root)?;
    let persisted = EventHypothesis::from_revision_bytes(&bytes)?;
    assert_eq!(persisted, event);
    let retained = expected
        .iter()
        .map(|(digest, _)| {
            reopened
                .pack_store()
                .read_verified(digest)
                .map(|bytes| (*digest, bytes))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let recovered = verify_live_explanation(&persisted, root, &retained)?;
    assert_eq!(recovered.observations, explained.observations);
    assert_eq!(recovered.fusion_outcome, explained.fusion_outcome);
    reopened.shutdown_and_flush()?;
    Ok(())
}

#[test]
fn deleted_earlier_window_source_cannot_join_or_survive_failed_publication() -> TestResult {
    let dir = TempDir::new()?;
    let (mut supervisor, controls) = start_supervisor(&dir)?;
    warm(&mut supervisor)?;
    motion(&controls[0], 101)?;
    let earlier = supervisor.step_tick(START_NS + 300_000_000)?;
    assert!(earlier.decisions.is_empty());
    assert!(supervisor.perception.corroborator().window_len() > 0);
    let source = latest(&supervisor, &SensorId::parse("sensor:a")?)?.source_digest;

    // Logical frame deletion is authoritative even while its enclosing FSMC object remains.
    // This test changes the real pack deletion owner, not the perception output or a fake read.
    let candidate = RetentionCandidate {
        import_id: "fixture:live-observation-deletion".to_owned(),
        sensor_id: "sensor:a".to_owned(),
        capture_end_ns: TimestampNs(0),
        byte_size: 1,
        object_digests: vec![source],
        is_derived_proxy: false,
        held_by: Vec::new(),
        active_obligation_ids: Vec::new(),
        active_event_ids: Vec::new(),
    };
    let config = RetentionRingConfig::new(1, 67_108_864, 67_108_864, 75, 95)?;
    let RetentionPlanOutcome::Evict(batch) =
        plan_retention(&config, &[candidate], TimestampNs(10))?
    else {
        return Err("logical source deletion fixture was not selected".into());
    };
    let deleted = supervisor
        .storage
        .pack_store()
        .commit_eviction_tombstones(&batch, None)?;
    assert!(deleted.covers_digest(&source));

    motion(&controls[1], 202)?;
    assert!(supervisor.step_tick(START_NS + 400_000_000).is_err());
    assert_eq!(supervisor.perception.corroborator().window_len(), 0);
    assert!(
        supervisor
            .storage
            .projection()
            .try_snapshot_latest()?
            .query_events(&Default::default(), 1)
            .entries
            .is_empty()
    );
    let next = supervisor.step_tick(START_NS + 500_000_000)?;
    assert!(next.frames_received >= 2);
    assert!(next.frames_committed >= 2);
    assert!(
        next.decisions.is_empty(),
        "failed proof custody must clear every future match"
    );
    let shutdown = supervisor.shutdown_graceful()?;
    assert_eq!(shutdown.active_tasks, 0);
    assert_eq!(shutdown.leaked_obligations, 0);
    Ok(())
}
