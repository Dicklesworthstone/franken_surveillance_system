#![forbid(unsafe_code)]
//! Canonical privacy admission for ordinary perception and explicitly requested model probes.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use fss_core::{CaptureInterval, DeltaPriority, MeaningfulDeltaClass, SensorId, TimestampNs};
use fss_pack::PackReadBudget;
use fss_projection_store::{CoverageStatus, SensorLivenessStatus};
use fss_reference::ingest::privacy_mask::{MaskBinding, PrivacyMaskError};

use crate::error::{DaemonError, EVENT_HISTORY_BUDGET_ERROR_ID};
use crate::observer_supervisor::ObserverMaskedFrameHandle;
use crate::perception::PerceptionTickOutcome;
use crate::sensor::{CameraFrame, SensorState};
use crate::storage::privacy::MAX_PRIVACY_READ_BYTES;
use crate::supervisor::DaemonSupervisor;

impl DaemonSupervisor {
    /// Restore the same authority used by live perception when there is no
    /// camera frame to drive policy resolution (startup or delayed output).
    pub(crate) fn refresh_observer_privacy(&mut self, now_ns: i128) {
        if !self.observer_manager.is_configured() {
            return;
        }
        let sensors: Vec<_> = self.sensors.keys().cloned().collect();
        let budget = PackReadBudget::new(MAX_PRIVACY_READ_BYTES);
        match self.storage.resolve_privacy_bindings(
            &sensors,
            &budget,
            self.regions.storage_pack_cx(),
            self.regions.region_tree(),
        ) {
            Ok(bindings) => self
                .observer_manager
                .on_privacy_bindings_resolved(&bindings, now_ns),
            Err(_) => self.observer_manager.on_privacy_refusal(&sensors, now_ns),
        }
    }

    /// Both runtime paths share admission, masked execution, custody revalidation, retained
    /// derivative proofs and event publication. Refused privacy never becomes NoPolicy.
    pub(super) fn run_privacy_perception(
        &mut self,
        frames: &[Arc<CameraFrame>],
        forced_probe: bool,
    ) -> Result<Option<PerceptionTickOutcome>, DaemonError> {
        if frames.is_empty() {
            self.refresh_observer_privacy(self.last_now_ns);
            return Ok(None);
        }
        let sensors: Vec<_> = self.sensors.keys().cloned().collect();
        let budget = PackReadBudget::new(MAX_PRIVACY_READ_BYTES);
        let result: Result<Option<PerceptionTickOutcome>, DaemonError> = (|| {
            let bindings = self.storage.resolve_privacy_bindings(
                &sensors,
                &budget,
                self.regions.storage_pack_cx(),
                self.regions.region_tree(),
            )?;
            self.observer_manager
                .on_privacy_bindings_resolved(&bindings, self.last_now_ns);
            self.perception.synchronize_privacy(&bindings)?;
            // A mask may have changed since a health-cleared frame entered the ring.
            // Recheck its interpretation against this very inference snapshot, also for
            // explicit probes that run before the next camera poll.
            for frame in frames {
                if let Some(health) = self
                    .sensors
                    .get(&frame.sensor_id)
                    .and_then(|slot| slot.health.as_ref())
                {
                    let binding = bindings
                        .get(&frame.sensor_id)
                        .ok_or(PrivacyMaskError::InvalidRecord)?;
                    if !health.admits_at_binding(frame, binding) {
                        return Err(PrivacyMaskError::UnmaskedAccessRefused.into());
                    }
                }
            }
            let outcome = if forced_probe {
                self.perception.probe_frames(frames)?
            } else {
                let observer_epochs: BTreeMap<SensorId, u64> = self
                    .sensors
                    .keys()
                    .filter_map(|sid| {
                        self.observer_manager
                            .current_mask_epoch(sid.as_str())
                            .map(|epoch| (sid.clone(), epoch))
                    })
                    .collect();
                self.perception
                    .process_frames_with_observer_epochs(frames, &observer_epochs)?
            };
            let Some(outcome) = outcome else {
                return Ok(None);
            };
            // Admit all privacy/calibration and matched explanation preimages under one
            // epoch allowance before writing any object. Earlier-window observations are
            // included by the producer's immutable pair proof, never reconstructed here.
            let prepared = outcome.prepare_retained_evidence(&|| {
                if self
                    .regions
                    .storage_pack_cx()
                    .is_cancel_requested(self.regions.region_tree())?
                {
                    return Err(fss_projection_store::CombinerError::Cancelled.into());
                }
                Ok(())
            })?;
            self.storage.revalidate_privacy_bindings(
                &bindings,
                &budget,
                self.regions.storage_pack_cx(),
                self.regions.region_tree(),
            )?;
            let evidence = self.storage.retain_perception_evidence(
                prepared,
                &bindings,
                self.regions.storage_pack_cx(),
                self.regions.region_tree(),
            )?;
            self.commit_perception_decisions(&outcome.decisions, &bindings, &evidence)?;
            if !forced_probe {
                self.perception_privacy_refusal = None;
                self.perception_event_history_refusal = None;
                // Route only sealed post-privacy-mask handles into the scoped semantic observer
                // strictly after custody revalidation and canonical decision publication (`RC-25`).
                for admitted in &outcome.masked_frames {
                    let sensor_held = self.perception_privacy_refusal.is_some()
                        || self.sensors.get(&admitted.sensor_id).is_none_or(|slot| {
                            slot.retention_blocked
                                || slot.ingest_paused
                                || slot.health.as_ref().is_some_and(|h| {
                                    h.status().state == crate::health::SensorHealthState::Held
                                })
                        });
                    let handle = ObserverMaskedFrameHandle {
                        sensor_id: admitted.sensor_id.clone(),
                        stream_generation: admitted.stream_generation,
                        frame_sequence: admitted.frame_sequence,
                        host_receive_ns: admitted.host_receive_ns,
                        source_digest: admitted.source_digest,
                        dimensions: admitted.dimensions,
                        mask_binding_digest: admitted.mask_binding_digest,
                        mask_epoch: admitted.mask_epoch,
                        privacy_receipt_digest: admitted
                            .privacy_receipt
                            .as_ref()
                            .map(|r| r.receipt_digest),
                        masked_view: Arc::clone(&admitted.masked_view),
                        motion_or_detection_wake: admitted.motion_or_detection_wake,
                        sensor_held,
                    };
                    let investigation_active = self
                        .observer_investigations_active
                        .contains(&admitted.sensor_id);
                    let _ = self.observer_manager.admit_masked_frame_nonblocking(
                        &handle,
                        self.last_now_ns,
                        investigation_active,
                    );
                }
                if !self.pending_coverage_recovery.is_empty() {
                    let admitted_sensors: BTreeSet<&SensorId> =
                        frames.iter().map(|frame| &frame.sensor_id).collect();
                    let now = TimestampNs(self.last_now_ns);
                    let snapshot = self.storage.projection().try_snapshot_latest()?;
                    let mut recoverable = Vec::new();
                    let mut to_remove = Vec::new();
                    for sid in &self.pending_coverage_recovery {
                        let Some(slot) = self.sensors.get(sid) else {
                            to_remove.push(sid.clone());
                            continue;
                        };
                        let unmasked = matches!(bindings.get(sid), Some(MaskBinding::NoPolicy));
                        let currently_unobservable = snapshot
                            .get_coverage(sid, &slot.entry.primary_zone)
                            .is_some_and(|cov| cov.status == CoverageStatus::NotObservable);
                        if !(unmasked
                            && currently_unobservable
                            && slot.state == SensorState::Streaming)
                        {
                            to_remove.push(sid.clone());
                            continue;
                        }
                        let healthy = slot.active_gaps == 0
                            && !slot.retention_blocked
                            && (!slot.has_sender_timestamps() || slot.sender_clock.ready())
                            && slot
                                .health
                                .as_ref()
                                .is_none_or(|health| health.allows_coverage());
                        if !healthy || !admitted_sensors.contains(sid) {
                            continue;
                        }
                        let observed_at = slot.last_observation.unwrap_or(now);
                        recoverable.push((
                            sid.clone(),
                            slot.entry.primary_zone.clone(),
                            observed_at,
                            slot.health
                                .as_ref()
                                .and_then(|health| health.evidence())
                                .map(<[u8]>::to_vec),
                        ));
                    }
                    drop(snapshot);
                    for sid in to_remove {
                        self.pending_coverage_recovery.remove(&sid);
                    }
                    let point_window = CaptureInterval::point(now);
                    for (sid, zone, observed_at, health_evidence) in recoverable {
                        let receipt = if let Some(evidence) = health_evidence {
                            self.storage.commit_health_window(
                                &sid,
                                &zone,
                                CoverageStatus::Covered,
                                SensorLivenessStatus::Online,
                                0,
                                0,
                                observed_at,
                                point_window,
                                &evidence,
                                self.regions.storage_ledger_cx(),
                                self.regions.region_tree(),
                            )?
                        } else {
                            self.storage.commit_coverage_window(
                                &sid,
                                &zone,
                                CoverageStatus::Covered,
                                SensorLivenessStatus::Online,
                                0,
                                observed_at,
                                point_window,
                                self.regions.storage_ledger_cx(),
                                self.regions.region_tree(),
                            )?
                        };
                        let effective_covered = self
                            .storage
                            .projection()
                            .try_snapshot_latest()?
                            .get_coverage(&sid, &zone)
                            .is_some_and(|cov| cov.status == CoverageStatus::Covered);
                        self.pending_coverage_recovery.remove(&sid);
                        if effective_covered {
                            self.broadcast_delta(
                                receipt.commit_sequence,
                                receipt.batch_digest,
                                MeaningfulDeltaClass::CoverageRecovery,
                                DeltaPriority::Normal,
                                format!("perception_coverage_recovered sensor={}", sid.as_str()),
                            );
                        }
                    }
                }
            }
            Ok(Some(outcome))
        })();
        self.finish_perception_attempt(result)
    }

    fn notify_observer_privacy_refusal(&mut self, sensors: &[SensorId]) {
        self.observer_manager
            .on_privacy_refusal(sensors, self.last_now_ns);
    }

    fn finish_perception_attempt(
        &mut self,
        result: Result<Option<PerceptionTickOutcome>, DaemonError>,
    ) -> Result<Option<PerceptionTickOutcome>, DaemonError> {
        match result {
            Err(DaemonError::EventHistoryBudgetExhausted) => {
                self.refuse_event_history_perception()?;
                Ok(None)
            }
            Err(DaemonError::PrivacyMask(error)) => {
                self.refuse_privacy_perception(&error)?;
                Ok(None)
            }
            Err(error) => {
                // No later event may reuse observations whose proof custody or publication
                // failed, including non-privacy I/O and cancellation errors.
                let sensor_ids: Vec<SensorId> = self.sensors.keys().cloned().collect();
                self.notify_observer_privacy_refusal(&sensor_ids);
                self.perception.invalidate_privacy()?;
                Err(error)
            }
            outcome => outcome,
        }
    }

    fn refuse_event_history_perception(&mut self) -> Result<(), DaemonError> {
        // Unpublished successors cannot seed another continuation. Source custody and
        // native transport ownership are independent of this bounded cognition refusal.
        let sensor_ids: Vec<SensorId> = self.sensors.keys().cloned().collect();
        self.notify_observer_privacy_refusal(&sensor_ids);
        self.perception.invalidate_privacy()?;
        let sensors: Vec<_> = self
            .sensors
            .values()
            .map(|slot| {
                (
                    slot.entry.sensor_id.clone(),
                    slot.entry.primary_zone.clone(),
                )
            })
            .collect();
        self.storage.record_perception_event_history_refusal(
            &sensors,
            EVENT_HISTORY_BUDGET_ERROR_ID,
            TimestampNs(self.last_now_ns),
            self.regions.storage_ledger_cx(),
            self.regions.region_tree(),
        )?;
        for (sid, _) in &sensors {
            self.pending_coverage_recovery.insert(sid.clone());
        }
        if self.perception_event_history_refusal != Some(EVENT_HISTORY_BUDGET_ERROR_ID) {
            let head = self.storage.head_snapshot()?;
            self.broadcast_delta(
                head.commit_sequence,
                head.history_root,
                MeaningfulDeltaClass::BudgetPressure,
                DeltaPriority::High,
                format!(
                    "perception_event_history_refused error_id={EVENT_HISTORY_BUDGET_ERROR_ID} analytics=unavailable"
                ),
            );
        }
        self.perception_event_history_refusal = Some(EVENT_HISTORY_BUDGET_ERROR_ID);
        Ok(())
    }

    fn refuse_privacy_perception(&mut self, error: &PrivacyMaskError) -> Result<(), DaemonError> {
        let sensor_ids: Vec<SensorId> = self.sensors.keys().cloned().collect();
        self.notify_observer_privacy_refusal(&sensor_ids);
        self.perception.invalidate_privacy()?;
        let error_id = error.stable_id();
        // Reassert analytic coverage on every refused epoch: a healthy unmasked camera
        // can publish fresh physical liveness between repeated global refusals.
        let sensors: Vec<_> = self
            .sensors
            .values()
            .map(|slot| {
                (
                    slot.entry.sensor_id.clone(),
                    slot.entry.primary_zone.clone(),
                )
            })
            .collect();
        self.storage.record_perception_privacy_refusal(
            &sensors,
            error_id,
            TimestampNs(self.last_now_ns),
            self.regions.storage_ledger_cx(),
            self.regions.region_tree(),
        )?;
        for (sid, _) in &sensors {
            self.pending_coverage_recovery.insert(sid.clone());
        }
        // Only the operational notification is deduplicated, never the coverage check.
        if self.perception_privacy_refusal != Some(error_id) {
            let head = self.storage.head_snapshot()?;
            self.broadcast_delta(
                head.commit_sequence,
                head.history_root,
                MeaningfulDeltaClass::SensorHealth,
                DeltaPriority::High,
                format!("perception_privacy_refused error_id={error_id} analytics=withheld"),
            );
        }
        self.perception_privacy_refusal = Some(error_id);
        Ok(())
    }
}

#[cfg(test)]
#[path = "supervisor_privacy_tests.rs"]
mod tests;

#[cfg(test)]
mod forced_probe_recovery_tests {
    use std::collections::BTreeMap;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};

    use fss_core::{SensorId, TimestampNs};
    use fss_pack::{PACK_KIND_METADATA, PackObjectInput};
    use fss_projection_store::CoverageStatus;
    use fss_reference::ingest::privacy_mask::PrivacyMaskPolicy;

    use crate::{
        DaemonStartConfig, DaemonSupervisor, SensorDriver, SiteManifest, SyntheticCameraControl,
        SyntheticCameraDriver, SyntheticFrameSpec,
    };

    const START_NS: i128 = 1_700_000_000_000_000_000;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> std::io::Result<Self> {
            static SEQ: AtomicU64 = AtomicU64::new(0);
            let id = SEQ.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "fss-privacy-probe-recovery-{}-{id}",
                std::process::id()
            ));
            fs::create_dir(&path)?;
            Ok(Self(path))
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    type TwoCameraSupervisor = (DaemonSupervisor, Vec<Arc<SyntheticCameraControl>>);

    fn start_two_camera_supervisor(
        dir: &TempDir,
    ) -> Result<TwoCameraSupervisor, Box<dyn std::error::Error>> {
        let cam = |name: &str| {
            format!(
                r#"{{
                "sensor_id":"sensor:{name}", "adapter":"synthetic",
                "endpoint":"synthetic://{name}", "zone_id":"entry", "zones":["entry"],
                "dimensions":[32,32], "failure_domains":["power:{name}"],
                "ring_max_frames":64, "ring_max_bytes":32768, "gop_frames":1
            }}"#
            )
        };
        let root = crate::telemetry::escape_json(&dir.0.to_string_lossy());
        let manifest = SiteManifest::parse_json(&format!(
            r#"{{
                "schema":"fss.site_manifest.v1", "site_id":"site-probe-recovery",
                "deployment_root":"{root}", "ring_cap_bytes":67108864,
                "soft_watermark_pct":75, "hard_watermark_pct":95,
                "pack_target_bytes":65536, "scrub_budget_bytes_per_tick":1048576,
                "retain_hot_ns":86400000000000,
                "cameras":[{},{}]
            }}"#,
            cam("a"),
            cam("b"),
        ))?;
        let mut drivers: BTreeMap<SensorId, Box<dyn SensorDriver>> = BTreeMap::new();
        let mut controls = Vec::new();
        for entry in &manifest.cameras {
            let ctrl = SyntheticCameraControl::new(entry.sensor_id.clone());
            drivers.insert(
                entry.sensor_id.clone(),
                Box::new(SyntheticCameraDriver::new(entry, Arc::clone(&ctrl))),
            );
            controls.push(ctrl);
        }
        let mut config = DaemonStartConfig::new(manifest);
        config.custom_drivers = drivers;
        config.started_at_ns = START_NS;
        config.enable_ipc = false;
        Ok((DaemonSupervisor::start(config)?, controls))
    }

    #[test]
    fn forced_probe_does_not_wipe_privacy_refusal_and_idle_sensor_waits_for_admitted_frame()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = TempDir::new()?;
        let (mut supervisor, controls) = start_two_camera_supervisor(&dir)?;
        let sensor_a = SensorId::parse("sensor:a")?;
        let sensor_b = SensorId::parse("sensor:b")?;
        let policy = PrivacyMaskPolicy::new(sensor_a.clone(), [32, 32], &[[0, 0, 8, 8]])?;

        // Declare policy without appending bytes so privacy admission refuses both cameras.
        supervisor.storage.declare_privacy_policy_for_test(
            &supervisor.regions,
            &sensor_a,
            policy.digest(),
        )?;
        for tick in 1..=2 {
            let report = supervisor.step_tick(START_NS + i128::from(tick) * 100_000_000)?;
            assert_eq!(
                report.perception_privacy_refusal.as_deref(),
                Some("ERR-PRIVACY-MASK-001")
            );
        }

        // Repair policy custody, then run a forced probe BEFORE the next ordinary tick.
        supervisor
            .storage
            .pack_store()
            .append_batch(&[PackObjectInput::new(
                PACK_KIND_METADATA,
                0,
                &policy.to_bytes(),
            )])?;
        let frame_b = supervisor
            .sensors
            .get(&sensor_b)
            .and_then(|slot| slot.ring.latest())
            .ok_or("missing buffered sensor:b frame")?;
        let probe = supervisor.run_privacy_perception(&[frame_b], true)?;
        assert!(probe.is_some(), "repaired custody should admit probe");
        assert_eq!(
            supervisor.perception_privacy_refusal,
            Some("ERR-PRIVACY-MASK-001"),
            "forced_probe == true must not clear pending privacy refusal"
        );
        let snap_after_probe = supervisor.storage.projection().try_snapshot_latest()?;
        assert_eq!(
            snap_after_probe
                .get_coverage(&sensor_b, "entry")
                .ok_or("missing sensor:b coverage")?
                .status,
            CoverageStatus::NotObservable
        );
        drop(snap_after_probe);

        // On tick 3, stall unmasked sensor:b while masked sensor:a contributes a frame:
        // the active privacy refusal clears honestly because the epoch succeeded, while
        // sensor:b has not yet contributed a fresh admitted frame, so it stays NotObservable
        // in `pending_coverage_recovery`.
        controls[1].push_spec(SyntheticFrameSpec::Stall);
        let tick3 = supervisor.step_tick(START_NS + 300_000_000)?;
        assert!(tick3.perception_privacy_refusal.is_none());
        assert!(supervisor.pending_coverage_recovery.contains(&sensor_b));
        let snap_tick3 = supervisor.storage.projection().try_snapshot_latest()?;
        assert_eq!(
            snap_tick3
                .get_coverage(&sensor_b, "entry")
                .ok_or("missing sensor:b coverage")?
                .status,
            CoverageStatus::NotObservable
        );
        drop(snap_tick3);

        // On tick 4, sensor:b emits a fresh frame -> recovers to Covered with a point window at
        // last_now_ns and drains `pending_coverage_recovery`.
        let tick4_ns = START_NS + 400_000_000;
        let tick4 = supervisor.step_tick(tick4_ns)?;
        assert!(tick4.perception_privacy_refusal.is_none());
        assert!(supervisor.pending_coverage_recovery.is_empty());
        let snap_tick4 = supervisor.storage.projection().try_snapshot_latest()?;
        let cov_b = snap_tick4
            .get_coverage(&sensor_b, "entry")
            .ok_or("missing sensor:b coverage")?;
        assert_eq!(cov_b.status, CoverageStatus::Covered);
        assert_eq!(
            cov_b.window,
            fss_core::CaptureInterval::point(TimestampNs(tick4_ns))
        );
        assert_eq!(
            snap_tick4
                .get_sensor_liveness(&sensor_b)
                .ok_or("missing sensor:b liveness")?
                .observed_at_ns,
            TimestampNs(tick4_ns)
        );
        assert_eq!(
            snap_tick4
                .get_coverage(&sensor_a, "entry")
                .ok_or("missing sensor:a coverage")?
                .status,
            CoverageStatus::NotObservable
        );
        drop(snap_tick4);
        supervisor.shutdown_graceful()?;
        Ok(())
    }

    #[test]
    fn retention_blocked_sibling_recovers_with_point_window_and_rerefusal_emits_high_delta()
    -> Result<(), Box<dyn std::error::Error>> {
        use fss_core::{CaptureInterval, DeltaPriority, MeaningfulDeltaClass};

        let dir = TempDir::new()?;
        let (mut supervisor, _controls) = start_two_camera_supervisor(&dir)?;
        let initial_seq = supervisor.storage.head_snapshot()?.commit_sequence;
        let sensor_a = SensorId::parse("sensor:a")?;
        let sensor_b = SensorId::parse("sensor:b")?;
        let policy1 = PrivacyMaskPolicy::new(sensor_a.clone(), [32, 32], &[[0, 0, 8, 8]])?;

        // Refuse ticks 1..=2 with missing policy1 bytes; High delta emitted once.
        supervisor.storage.declare_privacy_policy_for_test(
            &supervisor.regions,
            &sensor_a,
            policy1.digest(),
        )?;
        for tick in 1..=2 {
            let rep = supervisor.step_tick(START_NS + i128::from(tick) * 100_000_000)?;
            assert_eq!(
                rep.perception_privacy_refusal.as_deref(),
                Some("ERR-PRIVACY-MASK-001")
            );
        }
        let count_high_refusals = |sup: &DaemonSupervisor| -> usize {
            sup.control_shared
                .as_ref()
                .map(|shared| {
                    shared
                        .snapshot_delta_summaries_since_for_test(initial_seq)
                        .into_iter()
                        .filter(|ev| {
                            ev.priority == DeltaPriority::High
                                && ev.summary.contains(
                                    "perception_privacy_refused error_id=ERR-PRIVACY-MASK-001",
                                )
                        })
                        .count()
                })
                .unwrap_or(0)
        };
        assert_eq!(count_high_refusals(&supervisor), 1);

        // Repair policy1, mark unmasked sibling sensor:b temporarily retention_blocked, and run
        // a successful non-probe epoch with only sensor:a's buffered frame.
        supervisor
            .storage
            .pack_store()
            .append_batch(&[PackObjectInput::new(
                PACK_KIND_METADATA,
                0,
                &policy1.to_bytes(),
            )])?;
        supervisor
            .sensors
            .get_mut(&sensor_b)
            .ok_or("missing sensor:b")?
            .retention_blocked = true;
        let frame_a1 = supervisor
            .sensors
            .get(&sensor_a)
            .and_then(|slot| slot.ring.latest())
            .ok_or("missing sensor:a frame")?;
        supervisor.last_now_ns = START_NS + 300_000_000;
        assert!(
            supervisor
                .run_privacy_perception(&[frame_a1], false)?
                .is_some()
        );
        assert!(
            supervisor.perception_privacy_refusal.is_none(),
            "successful non-probe epoch must clear active refusal"
        );
        assert!(
            supervisor.pending_coverage_recovery.contains(&sensor_b),
            "retention_blocked unmasked sibling must remain pending coverage recovery"
        );
        assert!(!supervisor.pending_coverage_recovery.contains(&sensor_a));

        // A subsequent re-refusal with the SAME error_id MUST emit a fresh High delta.
        let policy2 = PrivacyMaskPolicy::new(sensor_a.clone(), [32, 32], &[[0, 0, 12, 12]])?;
        supervisor.storage.declare_privacy_policy_for_test(
            &supervisor.regions,
            &sensor_a,
            policy2.digest(),
        )?;
        let rerefused = supervisor.step_tick(START_NS + 400_000_000)?;
        assert_eq!(
            rerefused.perception_privacy_refusal.as_deref(),
            Some("ERR-PRIVACY-MASK-001")
        );
        assert_eq!(count_high_refusals(&supervisor), 2);

        // Repair policy2; keep sensor:b retention_blocked during sensor:a's recovery epoch so
        // perception_privacy_refusal clears while sensor:b stays in pending_coverage_recovery.
        supervisor
            .storage
            .pack_store()
            .append_batch(&[PackObjectInput::new(
                PACK_KIND_METADATA,
                0,
                &policy2.to_bytes(),
            )])?;
        supervisor
            .sensors
            .get_mut(&sensor_b)
            .ok_or("missing sensor:b")?
            .retention_blocked = true;
        let frame_a2 = supervisor
            .sensors
            .get(&sensor_a)
            .and_then(|slot| slot.ring.latest())
            .ok_or("missing sensor:a frame 2")?;
        let frame_b2 = supervisor
            .sensors
            .get(&sensor_b)
            .and_then(|slot| slot.ring.latest())
            .ok_or("missing sensor:b frame 2")?;
        supervisor.last_now_ns = START_NS + 500_000_000;
        assert!(
            supervisor
                .run_privacy_perception(&[frame_a2], false)?
                .is_some()
        );
        assert!(supervisor.perception_privacy_refusal.is_none());
        assert!(supervisor.pending_coverage_recovery.contains(&sensor_b));

        // Once retention_blocked clears and sensor:b's older frame (observed at 400ms) is
        // admitted at 600ms, coverage recovers with a POINT window at 600ms (never backdated to
        // 400ms) and emits CoverageRecovery.
        supervisor
            .sensors
            .get_mut(&sensor_b)
            .ok_or("missing sensor:b")?
            .retention_blocked = false;
        let recover_ns = START_NS + 600_000_000;
        supervisor.last_now_ns = recover_ns;
        assert!(
            supervisor
                .run_privacy_perception(&[frame_b2], false)?
                .is_some()
        );
        assert!(supervisor.pending_coverage_recovery.is_empty());
        let snap = supervisor.storage.projection().try_snapshot_latest()?;
        let cov_b = snap
            .get_coverage(&sensor_b, "entry")
            .ok_or("missing sensor:b coverage")?;
        assert_eq!(cov_b.status, CoverageStatus::Covered);
        assert_eq!(
            cov_b.window,
            CaptureInterval::point(TimestampNs(recover_ns))
        );
        drop(snap);

        let recovered_deltas = supervisor
            .control_shared
            .as_ref()
            .map(|shared| {
                shared
                    .snapshot_delta_summaries_since_for_test(initial_seq)
                    .into_iter()
                    .filter(|ev| {
                        ev.delta_class == MeaningfulDeltaClass::CoverageRecovery
                            && ev.summary == "perception_coverage_recovered sensor=sensor:b"
                    })
                    .count()
            })
            .unwrap_or(0);
        assert_eq!(recovered_deltas, 1);
        supervisor.shutdown_graceful()?;
        Ok(())
    }
}
