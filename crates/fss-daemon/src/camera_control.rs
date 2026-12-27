#![forbid(unsafe_code)]
//! Original-owner readback for bounded local camera acquisition controls.

use fss_core::{
    CaptureInterval, DeltaPriority, MeaningfulDeltaClass, ObligationState, SensorId, TimestampNs,
};
use fss_ipc::ControlPostcondition;
use fss_projection_store::SensorLivenessStatus;

use crate::error::DaemonError;
use crate::sensor::{SensorDisconnectReason, SensorState};
use crate::supervisor::DaemonSupervisor;

use super::ObservedControlOutcome;

impl DaemonSupervisor {
    /// An explicit start drives the existing one-session reconnect path in this control
    /// turn. Returning from a queued request is not a connection proof: the owner must
    /// observe exactly one live transport and a canonical liveness row. A failed
    /// attempt remains pending for ordinary automatic backoff, without claiming success.
    pub(super) fn handle_start_camera(
        &mut self,
        target: Option<&str>,
        now_ns: i128,
        now: TimestampNs,
    ) -> Result<(u64, ObservedControlOutcome), DaemonError> {
        let Some(sid) = target
            .and_then(|raw| SensorId::parse(raw).ok())
            .filter(|sid| self.sensors.contains_key(sid))
        else {
            return Ok((
                0,
                self.observe_control_outcome(ControlPostcondition::CameraStartUnavailable)?,
            ));
        };
        let already_active = {
            let slot = self.sensors.get(&sid).ok_or_else(start_unverified)?;
            matches!(slot.state, SensorState::Connecting | SensorState::Streaming)
                && slot.driver.active_session_count() == 1
        };
        let stopped = self
            .sensors
            .get(&sid)
            .is_some_and(|slot| slot.state == SensorState::Stopped);
        let mut gaps = 0;
        if stopped {
            let slot = self.sensors.get_mut(&sid).ok_or_else(start_unverified)?;
            if slot.driver.active_session_count() != 0 {
                return Err(start_unverified());
            }
            slot.state = SensorState::GapBackoff;
            slot.next_reconnect_ns = now_ns;
            // The normal poller owns generation reservation, region creation,
            // canonical connection boundary, source continuity and failures.
            // Never invent an alternative fast-path transport transition here.
            let counters = self.poll_all_cameras_step(std::slice::from_ref(&sid), now_ns, now)?;
            gaps = counters.coverage_gaps_emitted;
        }
        let slot = self.sensors.get(&sid).ok_or_else(start_unverified)?;
        if !matches!(slot.state, SensorState::Connecting | SensorState::Streaming)
            || slot.driver.active_session_count() != 1
        {
            return Ok((
                gaps,
                self.observe_control_outcome(ControlPostcondition::CameraStartPending)?,
            ));
        }
        let generation = slot.stream_generation;
        let observed = self.storage.projection().try_snapshot_latest()?;
        let liveness = observed
            .get_sensor_liveness(&sid)
            .ok_or_else(start_unverified)?;
        // A streaming session may be degraded while health/continuity is withheld.
        // Offline would contradict the executing owner's connected state.
        if liveness.state == SensorLivenessStatus::Offline || generation == 0 {
            return Err(start_unverified());
        }
        Ok((
            gaps,
            ObservedControlOutcome {
                postcondition: ControlPostcondition::CameraStartConnected {
                    stream_generation: generation,
                    already_active,
                    liveness_digest: liveness.record_digest,
                    liveness_commit_sequence: liveness.committed_sequence,
                },
                anchor: observed.anchor(),
            },
        ))
    }
    pub(super) fn handle_stop_camera(
        &mut self,
        target: Option<&str>,
        now: TimestampNs,
    ) -> Result<(u64, ObservedControlOutcome), DaemonError> {
        let Some(sid) = target
            .and_then(|raw| SensorId::parse(raw).ok())
            .filter(|sid| self.sensors.contains_key(sid))
        else {
            return Ok((
                0,
                self.observe_control_outcome(ControlPostcondition::CameraStopUnavailable)?,
            ));
        };
        let slot = self.sensors.get_mut(&sid).ok_or_else(stop_unverified)?;
        let already_stopped = slot.state == SensorState::Stopped;
        if !already_stopped {
            slot.driver.disconnect();
        }
        // A returned disconnect is not proof of a closed transport. Check its owner
        // before publishing offline status or treating the request as completed.
        if slot.driver.active_session_count() != 0 {
            return Err(stop_unverified());
        }
        let generation = slot.stream_generation;
        let adapter = slot.entry.adapter;
        let max_frames = slot.entry.ring_max_frames;
        if !already_stopped {
            let open_hold = slot.open_health_window();
            slot.state = SensorState::Stopped;
            slot.previous_frame = None;
            slot.continuity_frames = 0;
            if let Some(health) = &mut slot.health {
                health.reset();
            }
            self.observer_manager
                .on_coverage_gap_or_hold(sid.as_str(), now.0);
            self.perception.invalidate_sensor(&slot.entry)?;
            slot.active_gaps = slot.active_gaps.saturating_add(1);
            let zone = slot.entry.primary_zone.clone();
            let since = TimestampNs(slot.session_progress_ns);
            let active_gaps = slot.active_gaps;
            let last_observation = slot.last_observation;
            let _ = self.regions.drain_failed_sensor_region(
                &sid,
                SensorDisconnectReason::OperatorStopped.as_str(),
                now,
            )?;
            // Closing acquisition must not leave its last partial GOP invisible until
            // a future reconnect or whole-daemon shutdown. The source producer is now
            // closed, so draining the admitted bounded ring cannot race new frames.
            let (_, failure) = self.ingest_camera_ring_step(&sid, max_frames);
            if let Some(error) = failure {
                return Err(error);
            }
            self.storage.flush_camera_gop(
                &sid,
                adapter,
                self.regions.storage_ledger_cx(),
                self.regions.region_tree(),
            )?;
            let receipt = self.storage.commit_recorder_boundary(
                &sid,
                &zone,
                SensorLivenessStatus::Offline,
                active_gaps,
                CaptureInterval::new(since.min(now), now)?,
                last_observation,
                open_hold,
                self.regions.storage_ledger_cx(),
                self.regions.region_tree(),
            )?;
            self.broadcast_delta(
                receipt.commit_sequence,
                receipt.batch_digest,
                MeaningfulDeltaClass::CoverageLoss,
                DeltaPriority::High,
                format!("camera_stopped sensor={}", sid.as_str()),
            );
        } else {
            // A prior stop may have failed after closing acquisition but before
            // storage accepted its tail. A new authorized stop must settle that
            // source ownership too; a normal repeated stop makes no new commit.
            let (_, failure) = self.ingest_camera_ring_step(&sid, max_frames);
            if let Some(error) = failure {
                return Err(error);
            }
            self.storage.flush_camera_gop(
                &sid,
                adapter,
                self.regions.storage_ledger_cx(),
                self.regions.region_tree(),
            )?;
        }

        // Dedicated regions finalize; after the bounded region inventory fills, the
        // existing reusable region remains but must have no work or pending obligation.
        // Do not certify a whole-region close when only its acquisition work drained.
        if let Some(region_id) = self.regions.sensor_region_id(&sid) {
            let region = self.regions.region_tree().get(region_id)?;
            if !region.active_tasks.is_empty()
                || !region.reconciliation_obligations.is_empty()
                || region.obligations.values().any(|obligation| {
                    matches!(
                        obligation.state,
                        ObligationState::Pending | ObligationState::Indeterminate
                    )
                })
            {
                return Err(stop_unverified());
            }
        }
        let observed = self.storage.projection().try_snapshot_latest()?;
        let liveness = observed
            .get_sensor_liveness(&sid)
            .ok_or_else(stop_unverified)?;
        if liveness.state != SensorLivenessStatus::Offline {
            return Err(stop_unverified());
        }
        Ok((
            u64::from(!already_stopped),
            ObservedControlOutcome {
                postcondition: ControlPostcondition::CameraStopped {
                    stream_generation: generation,
                    already_stopped,
                    liveness_digest: liveness.record_digest,
                    liveness_commit_sequence: liveness.committed_sequence,
                },
                anchor: observed.anchor(),
            },
        ))
    }
}

fn stop_unverified() -> DaemonError {
    DaemonError::InvalidConfig {
        detail: "camera stop postcondition could not be verified; reconcile original operation"
            .to_owned(),
    }
}

fn start_unverified() -> DaemonError {
    DaemonError::InvalidConfig {
        detail: "camera start postcondition could not be verified; reconcile original operation"
            .to_owned(),
    }
}
