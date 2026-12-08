#![forbid(unsafe_code)]
//! Canonical privacy admission for ordinary perception and explicitly requested model probes.

use std::collections::BTreeSet;
use std::sync::Arc;

use fss_core::{DeltaPriority, MeaningfulDeltaClass, SensorId, TimestampNs};
use fss_pack::PackReadBudget;
use fss_projection_store::{CoverageStatus, SensorLivenessStatus};
use fss_reference::ingest::privacy_mask::{MaskBinding, PrivacyMaskError};

use crate::error::{DaemonError, EVENT_HISTORY_BUDGET_ERROR_ID};
use crate::perception::PerceptionTickOutcome;
use crate::sensor::{CameraFrame, SensorState};
use crate::storage::privacy::MAX_PRIVACY_READ_BYTES;
use crate::supervisor::DaemonSupervisor;

impl DaemonSupervisor {
    /// Both runtime paths share admission, masked execution, custody revalidation, retained
    /// derivative proofs and event publication. Refused privacy never becomes NoPolicy.
    pub(super) fn run_privacy_perception(
        &mut self,
        frames: &[Arc<CameraFrame>],
        forced_probe: bool,
    ) -> Result<Option<PerceptionTickOutcome>, DaemonError> {
        if frames.is_empty() {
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
                self.perception.process_frames(frames)?
            };
            let Some(outcome) = outcome else {
                return Ok(None);
            };
            // Admit all privacy/calibration and matched explanation preimages under one
            // epoch allowance before writing any object. Earlier-window observations are
            // included by the producer's immutable pair proof, never reconstructed here.
            let prepared = outcome.prepare_retained_evidence(&|| {
                if self.regions.storage_pack_cx().is_cancel_requested(self.regions.region_tree())? {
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
                let cleared_refusal = self.perception_privacy_refusal.is_some()
                    || self.perception_event_history_refusal.is_some();
                let mut still_pending_recovery = false;
                if cleared_refusal {
                    let admitted_sensors: BTreeSet<&SensorId> =
                        frames.iter().map(|frame| &frame.sensor_id).collect();
                    let now = TimestampNs(self.last_now_ns);
                    let snapshot = self.storage.projection().try_snapshot_latest()?;
                    let mut recoverable = Vec::new();
                    for (sid, slot) in &self.sensors {
                        let unmasked = matches!(bindings.get(sid), Some(MaskBinding::NoPolicy));
                        let healthy = slot.state == SensorState::Streaming
                            && slot.active_gaps == 0
                            && !slot.retention_blocked
                            && (!slot.has_sender_timestamps() || slot.sender_clock.ready())
                            && slot
                                .health
                                .as_ref()
                                .is_none_or(|health| health.allows_coverage());
                        let currently_unobservable = snapshot
                            .get_coverage(sid, &slot.entry.primary_zone)
                            .is_some_and(|cov| cov.status == CoverageStatus::NotObservable);
                        if !(unmasked && healthy && currently_unobservable) {
                            continue;
                        }
                        if !admitted_sensors.contains(sid) {
                            still_pending_recovery = true;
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
                    for (sid, zone, observed_at, health_evidence) in recoverable {
                        let receipt = if let Some(evidence) = health_evidence {
                            self.storage.commit_health_coverage_and_liveness(
                                &sid,
                                &zone,
                                CoverageStatus::Covered,
                                SensorLivenessStatus::Online,
                                0,
                                0,
                                observed_at,
                                now,
                                &evidence,
                                self.regions.storage_ledger_cx(),
                                self.regions.region_tree(),
                            )?
                        } else {
                            self.storage.commit_coverage_and_liveness(
                                &sid,
                                &zone,
                                CoverageStatus::Covered,
                                SensorLivenessStatus::Online,
                                0,
                                observed_at,
                                now,
                                self.regions.storage_ledger_cx(),
                                self.regions.region_tree(),
                            )?
                        };
                        self.broadcast_delta(
                            receipt.commit_sequence,
                            receipt.batch_digest,
                            MeaningfulDeltaClass::CoverageRecovery,
                            DeltaPriority::Normal,
                            format!("perception_coverage_recovered sensor={}", sid.as_str()),
                        );
                    }
                }
                if !still_pending_recovery {
                    self.perception_privacy_refusal = None;
                    self.perception_event_history_refusal = None;
                }
            }
            Ok(Some(outcome))
        })();
        self.finish_perception_attempt(result)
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
                self.perception.invalidate_privacy()?;
                Err(error)
            }
            outcome => outcome,
        }
    }

    fn refuse_event_history_perception(&mut self) -> Result<(), DaemonError> {
        // Unpublished successors cannot seed another continuation. Source custody and
        // native transport ownership are independent of this bounded cognition refusal.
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

    fn start_two_camera_supervisor(
        dir: &TempDir,
    ) -> Result<(DaemonSupervisor, Vec<Arc<SyntheticCameraControl>>), Box<dyn std::error::Error>>
    {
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
        // sensor:b has not yet contributed a fresh admitted frame, so it stays NotObservable and
        // refusal recovery stays pending.
        controls[1].push_spec(SyntheticFrameSpec::Stall);
        let tick3 = supervisor.step_tick(START_NS + 300_000_000)?;
        assert_eq!(
            tick3.perception_privacy_refusal.as_deref(),
            Some("ERR-PRIVACY-MASK-001")
        );
        let snap_tick3 = supervisor.storage.projection().try_snapshot_latest()?;
        assert_eq!(
            snap_tick3
                .get_coverage(&sensor_b, "entry")
                .ok_or("missing sensor:b coverage")?
                .status,
            CoverageStatus::NotObservable
        );
        drop(snap_tick3);

        // On tick 4, sensor:b emits a fresh frame -> recovers to Covered at last_now_ns and clears
        // the pending refusal.
        let tick4_ns = START_NS + 400_000_000;
        let tick4 = supervisor.step_tick(tick4_ns)?;
        assert!(tick4.perception_privacy_refusal.is_none());
        let snap_tick4 = supervisor.storage.projection().try_snapshot_latest()?;
        assert_eq!(
            snap_tick4
                .get_coverage(&sensor_b, "entry")
                .ok_or("missing sensor:b coverage")?
                .status,
            CoverageStatus::Covered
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
}
