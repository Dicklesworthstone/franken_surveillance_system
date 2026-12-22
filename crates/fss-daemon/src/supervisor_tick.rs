#![forbid(unsafe_code)]
//! Per-tick camera polling, ring fan-out, and live perception steps for [`crate::supervisor::DaemonSupervisor`].
//!
//! Semantic plane: `"authority"`.

use std::collections::BTreeMap;
use std::sync::Arc;

use fss_core::{
    CanonicalEncode, CanonicalEncoder, CaptureInterval, DeltaPriority, MeaningfulDeltaClass,
    ResourcePressure, SensorId, TimestampNs,
};
use fss_ipc::{
    BoundedControlOp, ControlOutcomeReceipt, ControlPostcondition, ManifestReloadRefusal,
    ProbeUnavailableReason, SnapshotUnavailableReason,
};
use fss_projection_store::{
    CoverageStatus, ProjectionAnchor, ProjectionStore, SensorLivenessStatus,
};
use fss_reference::ingest::live_corroborate::{CorroborationOutcome, LiveCorroborationDecision};

use crate::control::PendingControlCommand;
use crate::control::journal::ControlProgress;
use crate::error::DaemonError;
use crate::health::HealthTransition;
use crate::manifest::CameraAdapterKind;
use crate::manifest_reload;
use crate::sensor::{CameraFrame, SensorDisconnectReason, SensorDriverEvent, SensorState};
use crate::storage::RetainedPerceptionEvidence;
use crate::supervisor::{DaemonSupervisor, next_stream_generation};
use crate::supervisor_types::SourceFramePoint;

const MAX_POLLS_PER_CAMERA_PER_TICK: usize = 128;

enum CameraCoverageEvent {
    SourceGap {
        evidence: Vec<u8>,
        window: CaptureInterval,
        last_seen: TimestampNs,
        generation: u64,
        previous_sequence: u64,
        sequence: u64,
        zone: String,
        gaps: u32,
        conflicts: u32,
    },
    Health {
        transition: HealthTransition,
        conflicts: u32,
        zone: String,
        last_seen: TimestampNs,
        gaps: u32,
    },
    Shed {
        evidence: Vec<u8>,
        window: CaptureInterval,
        count: u64,
        pressure: ResourcePressure,
        zone: String,
        last_seen: TimestampNs,
        gaps: u32,
        conflicts: u32,
    },
}

impl SourceFramePoint {
    fn observe(frame: &CameraFrame) -> Self {
        Self {
            stream_id: frame.stream_id.clone(),
            stream_generation: frame.stream_generation,
            sequence: frame.sequence,
            media_pts_ns: frame.media_pts_ns,
            received: TimestampNs(frame.host_receive_ns),
            // Media PTS has an independent origin. Use only the admitted host-clock
            // envelope, including uncertainty, when withdrawing time-domain coverage.
            capture: crate::health::capture_interval(frame),
            digest: frame.source_digest,
        }
    }

    fn encode(&self, encoder: &mut CanonicalEncoder) {
        encoder.text(self.stream_id.as_str());
        encoder.u64(self.stream_generation);
        encoder.u64(self.sequence);
        encoder.i128(self.media_pts_ns);
        encoder.i128(self.received.0);
        self.capture.encode_canonical(encoder);
        encoder.digest(self.digest);
    }
}

#[path = "camera_control.rs"]
mod camera_control;

#[path = "supervisor_privacy.rs"]
mod supervisor_privacy;

#[cfg(test)]
#[path = "manifest_reload_tests.rs"]
mod manifest_reload_tests;

pub(crate) struct CameraPollCounters {
    pub(crate) frames_received: u64,
    pub(crate) frames_handed_off: u64,
    pub(crate) frames_shed: u64,
    pub(crate) coverage_gaps_emitted: u64,
    pub(crate) reconnects_completed: u64,
    pub(crate) regime_shifts: u64,
    pub(crate) regime_shift_notes: Vec<(
        SensorId,
        crate::health::SensorRegimeKind,
        fss_runtime::bocpd_regime::RegimeHypothesis,
    )>,
}

struct ObservedControlOutcome {
    postcondition: ControlPostcondition,
    anchor: ProjectionAnchor,
}

impl DaemonSupervisor {
    pub(crate) fn process_control_commands_step(
        &mut self,
        now_ns: i128,
        now: TimestampNs,
    ) -> Result<(bool, u64), DaemonError> {
        let mut coverage_gaps = 0_u64;
        let Some(shared) = self.control_shared.as_ref().map(Arc::clone) else {
            return Ok((false, 0));
        };
        // Snapshot the allowance, not the contents: later admissions cannot extend
        // this turn indefinitely, and an execution error cannot drop an unstarted tail.
        let room = crate::control::MAX_QUEUED_CONTROL_COMMANDS
            .saturating_sub(self.pending_scrub_operations.len());
        let allowance = shared.queued_control_command_count()?.min(room);
        for _ in 0..allowance {
            let Some(cmd) = shared.take_control_command()? else {
                break;
            };
            let result = self
                .execute_control_command_step(&cmd, now_ns, now)
                .and_then(|(gaps, postcondition)| {
                    if let Some(observed) = postcondition {
                        shared.record_control_outcome(ControlOutcomeReceipt {
                            operation_id: cmd.operation_id.clone(),
                            approval_digest: cmd.approval_digest,
                            target_camera_id: cmd.target_camera_id.clone(),
                            observed_commit_sequence: observed.anchor.commit_sequence,
                            observed_history_root: observed.anchor.history_root,
                            observed_state_root: observed.anchor.authority_root,
                            postcondition: observed.postcondition,
                        })?;
                    }
                    if cmd.op != BoundedControlOp::TriggerScrub {
                        shared.record_control_progress(
                            &cmd.operation_id,
                            ControlProgress::SubsystemReturned,
                        )?;
                    }
                    Ok(gaps)
                });
            match result {
                Ok(gaps) => coverage_gaps = coverage_gaps.saturating_add(gaps),
                Err(cause) => {
                    // The subsystem may have changed state before returning the error.
                    // Keep its identity for reconciliation and prohibit blind replay.
                    self.indeterminate_control_operations
                        .push(cmd.operation_id.clone());
                    shared.request_shutdown();
                    return Err(DaemonError::ControlExecutionIndeterminate {
                        operation_id: cmd.operation_id,
                        cause: Box::new(cause),
                    });
                }
            }
        }
        let force_scrub = self.has_requested_scrub();
        Ok((force_scrub, coverage_gaps))
    }

    fn execute_control_command_step(
        &mut self,
        cmd: &PendingControlCommand,
        now_ns: i128,
        now: TimestampNs,
    ) -> Result<(u64, Option<ObservedControlOutcome>), DaemonError> {
        let mut coverage_gaps = 0_u64;
        let mut postcondition = None;
        match cmd.op {
            BoundedControlOp::TriggerScrub => {
                // Maintenance runs after sensor/perception work. Until it starts,
                // this is unexecuted work, not a completed scrub operation.
                self.pending_scrub_operations.push(cmd.operation_id.clone());
            }
            BoundedControlOp::StopCamera => {
                let (gaps, observed) =
                    self.handle_stop_camera(cmd.target_camera_id.as_deref(), now)?;
                coverage_gaps = coverage_gaps.saturating_add(gaps);
                postcondition = Some(observed);
            }
            BoundedControlOp::StartCamera => {
                let (gaps, observed) =
                    self.handle_start_camera(cmd.target_camera_id.as_deref(), now_ns, now)?;
                coverage_gaps = coverage_gaps.saturating_add(gaps);
                postcondition = Some(observed);
            }
            BoundedControlOp::SnapshotCamera => {
                postcondition = self.handle_snapshot_camera(cmd.target_camera_id.as_deref())?;
            }
            BoundedControlOp::ReloadManifest => {
                let result = self.handle_reload_manifest(&cmd.operation_id, cmd.approval_digest)?;
                postcondition = Some(self.observe_control_outcome(result)?);
            }
            BoundedControlOp::ProbeDetect => {
                let outcome = self.handle_probe_detect(cmd.target_camera_id.as_deref(), now_ns)?;
                postcondition = Some(self.observe_control_outcome(outcome)?);
            }
        }
        Ok((coverage_gaps, postcondition))
    }

    fn handle_snapshot_camera(
        &mut self,
        target_camera_id: Option<&str>,
    ) -> Result<Option<ObservedControlOutcome>, DaemonError> {
        let Some(sid) = target_camera_id
            .and_then(|raw| SensorId::parse(raw).ok())
            .filter(|sid| self.sensors.contains_key(sid))
        else {
            return Ok(Some(self.observe_control_outcome(
                ControlPostcondition::SnapshotUnavailable {
                    reason: SnapshotUnavailableReason::CameraUnavailable,
                },
            )?));
        };
        let (latest_frame, adapter, max_frames) = self
            .sensors
            .get(&sid)
            .map(|slot| {
                (
                    slot.ring.latest(),
                    slot.entry.adapter,
                    slot.entry.ring_max_frames,
                )
            })
            .ok_or_else(|| DaemonError::InvalidConfig {
                detail: "snapshot camera disappeared".to_owned(),
            })?;
        let Some(frame) = latest_frame else {
            return self.snapshot_unavailable(&sid, SnapshotUnavailableReason::NoBufferedFrame);
        };
        let blocked = self.storage.is_quota_pinned()
            || self.storage.is_camera_quota_pinned(&sid)
            || self
                .sensors
                .get(&sid)
                .is_some_and(|slot| slot.retention_blocked);
        if !blocked {
            // Snapshot the chosen Arc before draining. The regular ingestion cursor owns
            // handoff, so this cannot enqueue the same frame twice or substitute a newer one.
            // Publish before the bounded reverse lookup: a new pending frame need not scan
            // older unrelated imports before it can become a recent canonical candidate.
            let (_, failure) = self.ingest_camera_ring_step(&sid, max_frames);
            match failure {
                Some(DaemonError::StorageQuotaPinned { .. }) => {
                    return self
                        .snapshot_unavailable(&sid, SnapshotUnavailableReason::RetentionBlocked);
                }
                Some(error) => return Err(error),
                None => {}
            }
            match self.storage.flush_camera_gop(
                &sid,
                adapter,
                self.regions.storage_ledger_cx(),
                self.regions.region_tree(),
            ) {
                Err(DaemonError::StorageQuotaPinned { .. }) => {
                    return self
                        .snapshot_unavailable(&sid, SnapshotUnavailableReason::RetentionBlocked);
                }
                result => {
                    result?;
                }
            }
        }
        // Pressure prevents new recording, but an already-retained selected frame can
        // still prove exact custody through this read-only path without advancing cursors.
        let Some(observed) = self.storage.verify_snapshot_source(
            &frame,
            adapter,
            self.regions.storage_ledger_cx(),
            self.regions.region_tree(),
        )?
        else {
            if blocked {
                return self
                    .snapshot_unavailable(&sid, SnapshotUnavailableReason::RetentionBlocked);
            }
            let head = self.storage.projection().head_anchor();
            self.broadcast_delta(
                head.commit_sequence,
                head.history_root,
                MeaningfulDeltaClass::SensorHealth,
                DeltaPriority::Normal,
                format!("camera_snapshot_unverified sensor={}", sid.as_str()),
            );
            // Missing proof is neither successful custody nor proof of failed capture.
            return Ok(None);
        };
        self.broadcast_delta(
            observed.anchor.commit_sequence,
            observed.source.media_chunk_digest,
            MeaningfulDeltaClass::MaterialState,
            DeltaPriority::Normal,
            format!(
                "camera_snapshot sensor={} gen={} seq={} dims={}x{} digest={}",
                sid.as_str(),
                frame.stream_generation,
                frame.sequence,
                frame.dimensions[0],
                frame.dimensions[1],
                frame.source_digest.to_text()
            ),
        );
        Ok(Some(ObservedControlOutcome {
            postcondition: ControlPostcondition::SnapshotRetained {
                source: observed.source,
            },
            anchor: observed.anchor,
        }))
    }

    fn observe_control_outcome(
        &self,
        postcondition: ControlPostcondition,
    ) -> Result<ObservedControlOutcome, DaemonError> {
        Ok(ObservedControlOutcome {
            postcondition,
            anchor: self.storage.projection().try_snapshot_latest()?.anchor(),
        })
    }

    fn snapshot_unavailable(
        &mut self,
        sid: &SensorId,
        reason: SnapshotUnavailableReason,
    ) -> Result<Option<ObservedControlOutcome>, DaemonError> {
        let observed =
            self.observe_control_outcome(ControlPostcondition::SnapshotUnavailable { reason })?;
        self.broadcast_delta(
            observed.anchor.commit_sequence,
            observed.anchor.history_root,
            MeaningfulDeltaClass::SensorHealth,
            DeltaPriority::Normal,
            format!(
                "camera_snapshot_unavailable sensor={} reason={}",
                sid.as_str(),
                reason.as_str()
            ),
        );
        Ok(Some(observed))
    }

    pub(crate) fn handle_reload_manifest(
        &mut self,
        operation_id: &fss_core::OperationId,
        approval_digest: fss_core::ContentDigest,
    ) -> Result<ControlPostcondition, DaemonError> {
        let head = self.storage.head_snapshot()?;
        if self
            .control_shared
            .as_ref()
            .is_none_or(|shared| shared.is_shutdown_requested())
        {
            self.broadcast_delta(
                head.commit_sequence,
                self.manifest.digest(),
                MeaningfulDeltaClass::SensorHealth,
                DeltaPriority::High,
                format!(
                    "manifest_reload_refused reason=owner_unavailable error_id={} operation_id={}",
                    fss_ipc::ERR_IPC_SERVER_SHUTDOWN_001,
                    operation_id.as_str()
                ),
            );
            return Ok(ControlPostcondition::ManifestRefused {
                active: self.manifest.digest(),
                candidate: None,
                reason: ManifestReloadRefusal::OwnerUnavailable,
            });
        }
        let Some(path) = self.manifest_path.clone() else {
            self.broadcast_delta(
                head.commit_sequence,
                self.manifest.digest(),
                MeaningfulDeltaClass::SensorHealth,
                DeltaPriority::High,
                format!(
                    "manifest_reload_refused reason=no_manifest_path_configured error_id={} operation_id={}",
                    crate::ERR_DAEMON_MANIFEST_INVALID_001,
                    operation_id.as_str()
                ),
            );
            return Ok(ControlPostcondition::ManifestRefused {
                active: self.manifest.digest(),
                candidate: None,
                reason: ManifestReloadRefusal::SourceUnavailable,
            });
        };
        let reloaded = match crate::manifest::SiteManifest::from_file(&path) {
            Ok(m) => m,
            Err(err) => {
                self.broadcast_delta(
                    head.commit_sequence,
                    self.manifest.digest(),
                    MeaningfulDeltaClass::SensorHealth,
                    DeltaPriority::High,
                    format!(
                        "manifest_reload_refused error_id={} operation_id={}",
                        err.error_id(),
                        operation_id.as_str()
                    ),
                );
                return Ok(ControlPostcondition::ManifestRefused {
                    active: self.manifest.digest(),
                    candidate: None,
                    reason: ManifestReloadRefusal::InvalidSource,
                });
            }
        };

        // The configured file is mutable. Bind this one owned parse to the approved
        // candidate and the actual current generation before any live owner changes.
        // A later file replacement cannot alter the snapshot applied below.
        let active_digest = self.manifest.digest();
        let candidate_digest = reloaded.digest();
        if !self.control_shared.as_ref().is_some_and(|shared| {
            !shared.is_shutdown_requested()
                && shared.expected_manifest_reload_approval(active_digest, candidate_digest)
                    == approval_digest
        }) {
            self.broadcast_delta(
                head.commit_sequence, active_digest,
                MeaningfulDeltaClass::SensorHealth, DeltaPriority::High,
                format!(
                    "manifest_reload_refused reason=approval_generation_mismatch error_id={} operation_id={}",
                    crate::ERR_DAEMON_CONTROL_APPROVAL_001, operation_id.as_str()
                ),
            );
            return Ok(ControlPostcondition::ManifestRefused {
                active: active_digest,
                candidate: Some(candidate_digest),
                reason: ManifestReloadRefusal::GenerationChanged,
            });
        }

        // The runtime has fixed storage, IPC, region, ring, source, and vault owners.
        // Validate the whole candidate before changing any driver's metadata or cognition.
        if let Some(field) = manifest_reload::restart_required_field(&self.manifest, &reloaded) {
            self.broadcast_delta(
                head.commit_sequence,
                self.manifest.digest(),
                MeaningfulDeltaClass::SensorHealth,
                DeltaPriority::High,
                format!(
                    "manifest_reload_refused reason=restart_required field={field} error_id={} operation_id={}",
                    crate::ERR_DAEMON_MANIFEST_INVALID_001,
                    operation_id.as_str()
                ),
            );
            return Ok(ControlPostcondition::ManifestRefused {
                active: active_digest,
                candidate: Some(candidate_digest),
                reason: ManifestReloadRefusal::RestartRequired,
            });
        }
        if self.manifest == reloaded {
            self.broadcast_delta(
                head.commit_sequence,
                self.manifest.digest(),
                MeaningfulDeltaClass::MaterialState,
                DeltaPriority::Normal,
                format!(
                    "manifest_reload_unchanged site={} digest={} operation_id={}",
                    self.manifest.site_id,
                    self.manifest.digest().to_text(),
                    operation_id.as_str()
                ),
            );
            return Ok(ControlPostcondition::ManifestUnchanged {
                active: active_digest,
            });
        }
        if manifest_reload::perception_changed(&self.manifest, &reloaded)
            && let Err(err) = self.perception.reload_manifest(&reloaded)
        {
            self.broadcast_delta(
                head.commit_sequence,
                self.manifest.digest(),
                MeaningfulDeltaClass::SensorHealth,
                DeltaPriority::High,
                format!(
                    "manifest_reload_refused reason=perception_reload_failed error_id={} operation_id={}",
                    err.error_id(),
                    operation_id.as_str()
                ),
            );
            return Ok(ControlPostcondition::ManifestRefused {
                active: active_digest,
                candidate: Some(candidate_digest),
                reason: ManifestReloadRefusal::PerceptionFailed,
            });
        }

        let mut updated_cameras = 0_usize;
        let mut osd_changed_sensors = Vec::new();
        for new_entry in &reloaded.cameras {
            if let Some(slot) = self.sensors.get_mut(&new_entry.sensor_id) {
                if slot.entry == *new_entry {
                    continue;
                }
                if slot.entry.osd_ignore_rects != new_entry.osd_ignore_rects {
                    osd_changed_sensors.push(new_entry.sensor_id.clone());
                }
                let reconnect_changed = slot.entry.reconnect_min_ms != new_entry.reconnect_min_ms
                    || slot.entry.reconnect_max_ms != new_entry.reconnect_max_ms;
                slot.driver.update_manifest_entry(new_entry);
                slot.entry = new_entry.clone();
                if reconnect_changed {
                    slot.backoff = crate::sensor::BackoffSchedule::new(
                        new_entry.sensor_id.as_str(),
                        new_entry.reconnect_min_ms,
                        new_entry.reconnect_max_ms,
                    );
                    if slot.state == SensorState::GapBackoff {
                        let delay_ms = slot.backoff.next_delay_ms();
                        slot.next_reconnect_ns = self
                            .last_now_ns
                            .saturating_add(i128::from(delay_ms) * 1_000_000);
                    }
                }
                updated_cameras = updated_cameras.saturating_add(1);
            }
        }
        let digest = reloaded.digest();
        let site = reloaded.site_id.clone();
        self.standing_alerts
            .reload_rules(reloaded.alert_rules.clone());
        self.manifest = reloaded;
        self.observer_manager
            .on_manifest_reloaded(self.manifest.semantic_observer.as_ref(), self.last_now_ns);
        for sensor_id in osd_changed_sensors {
            let _ = self.observer_manager.trigger_camera_reset(
                sensor_id.as_str(),
                fss_core::semantic_observer::ObserverResetReason::OsdMaskChanged,
                self.last_now_ns,
            );
        }
        if let Some(shared) = &self.control_shared {
            shared.publish_active_manifest_digest(digest)?;
        }
        self.broadcast_delta(
            head.commit_sequence,
            digest,
            MeaningfulDeltaClass::MaterialState,
            DeltaPriority::Normal,
            format!(
                "manifest_reloaded site={site} digest={} updated_cameras={updated_cameras} operation_id={}",
                digest.to_text(),
                operation_id.as_str()
            ),
        );
        self.reconcile_observer_rights(self.last_now_ns)?;
        Ok(ControlPostcondition::ManifestApplied {
            previous: active_digest,
            active: self.manifest.digest(),
        })
    }

    fn handle_probe_detect(
        &mut self,
        target_camera_id: Option<&str>,
        now_ns: i128,
    ) -> Result<ControlPostcondition, DaemonError> {
        let mut probe_batch = Vec::new();
        let targets: Vec<SensorId> = match target_camera_id {
            Some(raw) => match SensorId::parse(raw) {
                Ok(sid) if self.sensors.contains_key(&sid) => vec![sid],
                _ => {
                    return Ok(ControlPostcondition::ProbeUnavailable {
                        reason: ProbeUnavailableReason::CameraUnavailable,
                    });
                }
            },
            None => self.sensors.keys().cloned().collect(),
        };
        for sid in &targets {
            if let Some(slot) = self.sensors.get(sid)
                && !slot.retention_blocked
                && matches!(slot.state, SensorState::Connecting | SensorState::Streaming)
                && let Some(frame) = slot.ring.latest()
                && frame.stream_generation == slot.stream_generation
                && slot.previous_frame.as_ref().is_some_and(|previous| {
                    previous.stream_id == frame.stream_id
                        && previous.sequence == frame.sequence
                        && previous.received.0 == frame.host_receive_ns
                })
                && crate::observation_freshness::source_is_current(
                    frame.host_receive_ns.min(slot.freshness_progress_ns()),
                    now_ns,
                    slot.entry.stall_timeout_ms,
                )
                && slot.admits_sender_frame(&frame)
                && slot
                    .health
                    .as_ref()
                    .is_none_or(|health| health.admits_frame(&frame))
            {
                probe_batch.push(frame);
            }
        }
        let label = target_camera_id.unwrap_or("all");
        if probe_batch.is_empty() {
            let head = self.storage.head_snapshot()?;
            self.broadcast_delta(
                head.commit_sequence,
                head.history_root,
                MeaningfulDeltaClass::SensorHealth,
                DeltaPriority::Normal,
                format!(
                    "probe_detect_unavailable target={label} reason=no_admissible_buffered_frames"
                ),
            );
            return Ok(ControlPostcondition::ProbeUnavailable {
                reason: ProbeUnavailableReason::NoAdmissibleFrames,
            });
        }
        let Some(outcome) = self.run_privacy_perception(&probe_batch, true)? else {
            return Ok(ControlPostcondition::ProbeUnavailable {
                reason: ProbeUnavailableReason::EngineUnavailable,
            });
        };
        let total_detections = outcome.visible_detection_count;
        let ran_ml_count = outcome
            .batch_receipt
            .frames
            .iter()
            .filter(|r| r.stage_decision.ran_ml_inference())
            .count();
        self.corroborated_events = self
            .corroborated_events
            .saturating_add(outcome.corroborated_count);
        self.shared_domain_held_events = self
            .shared_domain_held_events
            .saturating_add(outcome.shared_domain_held_count);
        let head = self.storage.head_snapshot()?;
        self.broadcast_delta(
            head.commit_sequence,
            outcome.receipt_digest,
            MeaningfulDeltaClass::Hypothesis,
            DeltaPriority::Normal,
            format!(
                "probe_detect_completed target={label} frames={} ran_ml={} detections={} decisions={} calibration_active={} calibration_profile={}",
                probe_batch.len(),
                ran_ml_count,
                total_detections,
                outcome.decisions.len(),
                outcome.detector_calibration_active,
                outcome.detector_calibration.as_ref()
                    .map_or_else(|| "none".to_owned(), |profile| profile.digest().to_text())
            ),
        );
        Ok(ControlPostcondition::ProbeEvaluated {
            batch_digest: outcome.receipt_digest,
            frames: probe_batch.len() as u64,
            inferred_frames: ran_ml_count as u64,
            detections: total_detections,
            decisions: outcome.decisions.len() as u64,
        })
    }

    pub(crate) fn poll_all_cameras_step(
        &mut self,
        sensor_ids: &[SensorId],
        now_ns: i128,
        now: TimestampNs,
    ) -> Result<CameraPollCounters, DaemonError> {
        let mut out = CameraPollCounters {
            frames_received: 0,
            frames_handed_off: 0,
            frames_shed: 0,
            coverage_gaps_emitted: 0,
            reconnects_completed: 0,
            regime_shifts: 0,
            regime_shift_notes: Vec::new(),
        };

        // Shared non-refillable policy read allowance for every screened camera this poll.
        let health_privacy_budget =
            fss_pack::PackReadBudget::new(crate::storage::privacy::MAX_PRIVACY_READ_BYTES);
        // Separate bounded allowance + reusable luma scratch buffer for unscreened BOCPD monitors
        // so unscreened cameras never starve screened `CameraHealth` allowances or alloc per frame.
        let regime_privacy_budget =
            fss_pack::PackReadBudget::new(crate::storage::privacy::MAX_PRIVACY_READ_BYTES);
        let mut regime_luma_scratch = Vec::new();
        for sid in sensor_ids {
            let mut health_bindings = BTreeMap::new();
            let reconnect_drain_limit = self
                .sensors
                .get(sid)
                .filter(|slot| {
                    slot.state == SensorState::GapBackoff && now_ns >= slot.next_reconnect_ns
                })
                .map(|slot| slot.entry.ring_max_frames);
            if let Some(max_frames) = reconnect_drain_limit {
                // Replacing a ring generation must not discard source frames still owned
                // only by that ring. Drain its bounded remainder even when ingest is paused.
                let (accepted, failure) = self.ingest_camera_ring_step(sid, max_frames);
                out.frames_handed_off = out.frames_handed_off.saturating_add(accepted);
                match failure {
                    Some(DaemonError::StorageQuotaPinned { .. }) => continue,
                    Some(err) => return Err(err),
                    None => {}
                }
            }

            let mut disconnect_ev: Option<(SensorDisconnectReason, String, TimestampNs, u32)> =
                None;
            let mut open_hold = None;
            let mut reconnect_ev: Option<(u64, String, u32)> = None;
            let mut first_frame_ev: Option<(String, TimestampNs, u32)> = None;
            let mut recovery_ev: Option<(String, TimestampNs)> = None;
            let mut retention_gap_observed = false;
            // At most one source gap, two health transitions and one shed per bounded poll.
            // Keep source order: a later gap must neither replace an earlier one nor
            // publish before an older health observation and rewind source liveness.
            let mut coverage_events = Vec::new();
            let mut invalidate_perception = false;

            if let Some(slot) = self.sensors.get_mut(sid) {
                if slot.state == SensorState::GapBackoff && now_ns >= slot.next_reconnect_ns {
                    let next_gen = next_stream_generation(slot.stream_generation)?;
                    match slot.driver.connect(next_gen) {
                        Ok(()) => {
                            slot.stream_generation = next_gen;
                            slot.sender_clock = Default::default();
                            slot.input_rate = Default::default();
                            slot.state = SensorState::Connecting;
                            slot.previous_frame = None;
                            slot.continuity_frames = 0;
                            if let Some(health) = &mut slot.health {
                                health.reset();
                            }
                            slot.regime_monitor.observe_reconnect(
                                now_ns,
                                fss_core::ContentDigest::sha256(sid.as_str().as_bytes()),
                            );
                            invalidate_perception = true;
                            slot.session_progress_ns = now_ns;
                            slot.active_gaps = slot.active_gaps.max(1);
                            slot.peak_concurrent_sessions = slot
                                .peak_concurrent_sessions
                                .max(slot.driver.active_session_count());
                            slot.ring.start_generation(next_gen);
                            slot.ingest_cursor.reset_for_generation(next_gen);
                            slot.perception_cursor.reset_for_generation(next_gen);
                            slot.preview_cursor.reset_for_generation(next_gen);
                            reconnect_ev =
                                Some((next_gen, slot.entry.primary_zone.clone(), slot.active_gaps));
                        }
                        Err(_) => {
                            let delay_ms = slot.backoff.next_delay_ms();
                            slot.next_reconnect_ns =
                                now_ns.saturating_add(i128::from(delay_ms) * 1_000_000);
                            slot.reconnects = slot.reconnects.saturating_add(1);
                        }
                    }
                }

                if matches!(slot.state, SensorState::Connecting | SensorState::Streaming) {
                    open_hold = slot.open_health_window();
                    for _ in 0..MAX_POLLS_PER_CAMERA_PER_TICK {
                        match slot.driver.poll_frame(now_ns) {
                            SensorDriverEvent::Frame(frame) => {
                                let stall_ns = i128::from(slot.entry.stall_timeout_ms)
                                    .saturating_mul(1_000_000);
                                let invalid_frame = frame.sensor_id != *sid
                                    || frame.stream_generation != slot.stream_generation
                                    || frame.sequence == 0
                                    || frame.host_receive_ns > now_ns
                                    || frame.host_receive_ns < slot.session_progress_ns
                                    || now_ns.saturating_sub(frame.host_receive_ns) > stall_ns
                                    || slot.previous_frame.as_ref().is_some_and(|previous| {
                                        frame.stream_id != previous.stream_id
                                            || frame.sequence <= previous.sequence
                                            || frame.host_receive_ns < previous.received.0
                                    });
                                // The decoder can observe a different size at startup or after
                                // a parameter change. Never feed it to the current mask, ring,
                                // health or model generation, even with detection disabled.
                                if invalid_frame || frame.dimensions != slot.entry.dimensions {
                                    slot.driver.disconnect();
                                    slot.state = SensorState::GapBackoff;
                                    slot.previous_frame = None;
                                    slot.continuity_frames = 0;
                                    if let Some(health) = &mut slot.health {
                                        health.reset();
                                    }
                                    invalidate_perception = true;
                                    slot.active_gaps = slot.active_gaps.saturating_add(1);
                                    slot.reconnects = slot.reconnects.saturating_add(1);
                                    let delay_ms = slot.backoff.next_delay_ms();
                                    slot.next_reconnect_ns =
                                        now_ns.saturating_add(i128::from(delay_ms) * 1_000_000);
                                    disconnect_ev = Some((
                                        if invalid_frame {
                                            SensorDisconnectReason::DriverError(
                                                "invalid_current_generation_frame".to_owned(),
                                            )
                                        } else {
                                            SensorDisconnectReason::FrameDimensionsMismatch
                                        },
                                        slot.entry.primary_zone.clone(),
                                        TimestampNs(slot.session_progress_ns),
                                        slot.active_gaps,
                                    ));
                                    break;
                                }

                                let previous = slot.previous_frame.take();
                                let had_frame = previous.is_some();
                                let contiguous = previous.as_ref().is_some_and(|previous| {
                                    previous.sequence.checked_add(1) == Some(frame.sequence)
                                        && !frame.discontinuity_before
                                        && frame.host_receive_ns.saturating_sub(previous.received.0)
                                            <= stall_ns
                                });
                                let received_ns = frame.host_receive_ns;
                                let current = SourceFramePoint::observe(&frame);
                                slot.previous_frame = Some(current.clone());
                                slot.peak_concurrent_sessions = slot
                                    .peak_concurrent_sessions
                                    .max(slot.driver.active_session_count());
                                slot.session_progress_ns = received_ns;
                                slot.last_observation = Some(TimestampNs(received_ns));
                                let lag_ns = now_ns.saturating_sub(received_ns).max(0);
                                slot.last_ingest_lag_ms =
                                    u64::try_from(lag_ns / 1_000_000).unwrap_or(u64::MAX);
                                out.frames_received = out.frames_received.saturating_add(1);
                                let health_transition = if let Some(health) = &mut slot.health {
                                    let binding = match self.storage.health_frame_binding(
                                        sid,
                                        &mut health_bindings,
                                        &health_privacy_budget,
                                        self.regions.storage_pack_cx(),
                                        self.regions.region_tree(),
                                    ) {
                                        Ok(binding) => Ok(binding),
                                        Err(DaemonError::PrivacyMask(error)) => {
                                            Err(error.stable_id())
                                        }
                                        Err(error) => return Err(error),
                                    };
                                    health.observe(&frame, contiguous, binding, || {
                                        self.regions.sensor_health_checkpoint()
                                    })
                                } else {
                                    None
                                };
                                let clock_transition = if slot.has_sender_timestamps() {
                                    slot.sender_clock.observe(
                                        &frame,
                                        contiguous,
                                        slot.entry.stall_timeout_ms,
                                    )
                                } else {
                                    None
                                };
                                let conflicts = u32::from(slot.sender_clock.held())
                                    + u32::from(
                                        slot.health.as_ref().is_some_and(|h| !h.allows_coverage()),
                                    );
                                open_hold = slot.open_health_window();
                                if !contiguous && let Some(ref previous) = previous {
                                    // The reset below runs before ring fanout. Start perception
                                    // at the first sample of the final continuous segment, even
                                    // when several gaps and a recovery share a poll. The recorder
                                    // still owns the full prefix through its independent cursor.
                                    slot.perception_cursor.next_sequence = current.sequence;
                                    invalidate_perception = true;
                                    slot.state = SensorState::Connecting;
                                    recovery_ev = None;
                                    slot.active_gaps = slot.active_gaps.saturating_add(1);
                                    // Transport loss remains evidence even when this frame
                                    // also causes a local retention shed below.
                                    let window = CaptureInterval::new(
                                        previous.capture.earliest.min(current.capture.earliest),
                                        previous.capture.latest.max(current.capture.latest),
                                    )?;
                                    let mut evidence = CanonicalEncoder::new();
                                    evidence.text("fss.daemon.source_continuity_gap.v1");
                                    evidence.text(sid.as_str());
                                    evidence.text(&slot.entry.primary_zone);
                                    previous.encode(&mut evidence);
                                    current.encode(&mut evidence);
                                    evidence.bool(frame.discontinuity_before);
                                    evidence.i128(stall_ns);
                                    window.encode_canonical(&mut evidence);
                                    coverage_events.push(CameraCoverageEvent::SourceGap {
                                        evidence: evidence.finish(),
                                        window,
                                        last_seen: current.received,
                                        generation: current.stream_generation,
                                        previous_sequence: previous.sequence,
                                        sequence: current.sequence,
                                        zone: slot.entry.primary_zone.clone(),
                                        gaps: slot.active_gaps,
                                        conflicts,
                                    });
                                }
                                for transition in
                                    [health_transition, clock_transition].into_iter().flatten()
                                {
                                    if transition.held {
                                        slot.state = SensorState::Connecting;
                                        slot.active_gaps = slot.active_gaps.max(1);
                                        recovery_ev = None;
                                        invalidate_perception = true;
                                    }
                                    coverage_events.push(CameraCoverageEvent::Health {
                                        // The conflict still affects the excluded interval.
                                        // Only the later point recovery is clear.
                                        conflicts: conflicts + u32::from(transition.releases_hold),
                                        transition,
                                        zone: slot.entry.primary_zone.clone(),
                                        last_seen: TimestampNs(received_ns),
                                        gaps: slot.active_gaps,
                                    });
                                }
                                let prev_received_ns = previous.as_ref().map(|p| p.received.0);
                                let regime_masked_luma: Option<&[u8]> =
                                    if let Some(health) = slot.health.as_ref() {
                                        health.masked_luma()
                                    } else {
                                        match self.storage.health_frame_binding(
                                            sid,
                                            &mut health_bindings,
                                            &regime_privacy_budget,
                                            self.regions.storage_pack_cx(),
                                            self.regions.region_tree(),
                                        ) {
                                            Ok(binding) => {
                                                if frame.pixels.validate(frame.dimensions).is_ok() {
                                                    frame
                                                        .pixels
                                                        .extract_luma_into(&mut regime_luma_scratch);
                                                    let masked_ok = match binding {
                                                        fss_reference::ingest::privacy_mask::MaskBinding::NoPolicy => true,
                                                        fss_reference::ingest::privacy_mask::MaskBinding::Policy(_) => {
                                                            binding
                                                                .apply_luma(
                                                                    &mut regime_luma_scratch,
                                                                    frame.dimensions,
                                                                )
                                                                .is_ok()
                                                        }
                                                    };
                                                    masked_ok.then_some(regime_luma_scratch.as_slice())
                                                } else {
                                                    None
                                                }
                                            }
                                            Err(_) => None,
                                        }
                                    };
                                let regime_events = slot.regime_monitor.observe_frame(
                                    &frame,
                                    regime_masked_luma,
                                    prev_received_ns,
                                    contiguous,
                                );
                                let push = slot.ring.push(frame);
                                if !contiguous {
                                    slot.input_rate = Default::default();
                                }
                                if push.admitted {
                                    slot.input_rate.observe(received_ns);
                                }
                                if !regime_events.is_empty() {
                                    for ev in &regime_events {
                                        out.regime_shifts = out.regime_shifts.saturating_add(1);
                                        out.regime_shift_notes.push((
                                            sid.clone(),
                                            ev.kind,
                                            ev.hypothesis.clone(),
                                        ));
                                    }
                                }
                                if push.shed_frames > 0 {
                                    // Do not restore pre-loss memory from a retained backlog.
                                    // A frame too large to fit never begins a new segment.
                                    slot.perception_cursor.next_sequence = if push.admitted {
                                        current.sequence
                                    } else {
                                        current.sequence.saturating_add(1)
                                    };
                                    out.frames_shed =
                                        out.frames_shed.saturating_add(push.shed_frames);
                                    slot.state = SensorState::Connecting;
                                    slot.continuity_frames = 0;
                                    if let Some(health) = &mut slot.health {
                                        health.reset();
                                    }
                                    invalidate_perception = true;
                                    recovery_ev = None;
                                    slot.active_gaps = slot.active_gaps.saturating_add(1);
                                    retention_gap_observed = true;
                                    let mut evidence = CanonicalEncoder::new();
                                    evidence.text("fss.daemon.ring_retention_gap.v1");
                                    evidence.text(sid.as_str());
                                    evidence.text(&slot.entry.primary_zone);
                                    current.encode(&mut evidence);
                                    evidence.bool(push.admitted);
                                    evidence.u64(push.shed_frames);
                                    evidence.u64(push.shed_bytes);
                                    coverage_events.push(CameraCoverageEvent::Shed {
                                        evidence: evidence.finish(),
                                        window: open_hold.map_or(current.capture, |hold| {
                                            hold.hull(current.capture)
                                        }),
                                        count: push.shed_frames,
                                        pressure: push.pressure,
                                        zone: slot.entry.primary_zone.clone(),
                                        last_seen: TimestampNs(received_ns),
                                        gaps: slot.active_gaps,
                                        conflicts,
                                    });
                                } else if push.admitted {
                                    slot.continuity_frames = if contiguous {
                                        slot.continuity_frames.saturating_add(1).min(2)
                                    } else {
                                        1
                                    };
                                    if slot.continuity_frames >= 2
                                        && slot.state == SensorState::Connecting
                                        && !retention_gap_observed
                                        && (!slot.has_sender_timestamps()
                                            || slot.sender_clock.ready())
                                        && slot
                                            .health
                                            .as_ref()
                                            .is_none_or(|health| health.allows_coverage())
                                    {
                                        slot.state = SensorState::Streaming;
                                        slot.active_gaps = 0;
                                        recovery_ev = Some((
                                            slot.entry.primary_zone.clone(),
                                            TimestampNs(received_ns),
                                        ));
                                    } else if !had_frame {
                                        first_frame_ev = Some((
                                            slot.entry.primary_zone.clone(),
                                            TimestampNs(received_ns),
                                            slot.active_gaps,
                                        ));
                                    }
                                }
                                // A finite HTTP image closes its validated response *with*
                                // the frame. Let this single sample reach the first-frame
                                // path before the next poll observes the closed transport.
                                // It cannot establish continuity or a Covered witness.
                                if !had_frame
                                    && slot.entry.adapter == CameraAdapterKind::OnvifHttp
                                    && slot.driver.active_session_count() == 0
                                {
                                    break;
                                }
                            }
                            SensorDriverEvent::Idle => {
                                let stall_ns = i128::from(slot.entry.stall_timeout_ms)
                                    .saturating_mul(1_000_000);
                                if now_ns.saturating_sub(slot.session_progress_ns) > stall_ns {
                                    slot.driver.disconnect();
                                    slot.state = SensorState::GapBackoff;
                                    slot.previous_frame = None;
                                    slot.continuity_frames = 0;
                                    if let Some(health) = &mut slot.health {
                                        health.reset();
                                    }
                                    invalidate_perception = true;
                                    slot.active_gaps = slot.active_gaps.saturating_add(1);
                                    slot.reconnects = slot.reconnects.saturating_add(1);
                                    let delay_ms = slot.backoff.next_delay_ms();
                                    slot.next_reconnect_ns =
                                        now_ns.saturating_add(i128::from(delay_ms) * 1_000_000);
                                    disconnect_ev = Some((
                                        SensorDisconnectReason::StalledPackets,
                                        slot.entry.primary_zone.clone(),
                                        TimestampNs(slot.session_progress_ns),
                                        slot.active_gaps,
                                    ));
                                }
                                break;
                            }
                            SensorDriverEvent::Disconnected(reason) => {
                                slot.driver.disconnect();
                                slot.state = SensorState::GapBackoff;
                                slot.previous_frame = None;
                                slot.continuity_frames = 0;
                                if let Some(health) = &mut slot.health {
                                    health.reset();
                                }
                                invalidate_perception = true;
                                slot.active_gaps = slot.active_gaps.saturating_add(1);
                                slot.reconnects = slot.reconnects.saturating_add(1);
                                let delay_ms = slot.backoff.next_delay_ms();
                                slot.next_reconnect_ns =
                                    now_ns.saturating_add(i128::from(delay_ms) * 1_000_000);
                                disconnect_ev = Some((
                                    reason,
                                    slot.entry.primary_zone.clone(),
                                    TimestampNs(slot.session_progress_ns),
                                    slot.active_gaps,
                                ));
                                break;
                            }
                        }
                    }
                }
            }

            let observer_gap_or_hold = disconnect_ev.is_some()
                || coverage_events.iter().any(|event| {
                    matches!(
                        event,
                        CameraCoverageEvent::SourceGap { .. } | CameraCoverageEvent::Shed { .. }
                    ) || matches!(
                        event,
                        CameraCoverageEvent::Health { transition, .. } if transition.held
                    )
                });
            if let Some((generation, _, _)) = reconnect_ev.as_ref() {
                self.observer_manager
                    .on_stream_reconnected(sid.as_str(), *generation, now_ns);
            }
            if observer_gap_or_hold {
                self.observer_manager
                    .on_coverage_gap_or_hold(sid.as_str(), now_ns);
            }
            if invalidate_perception && let Some(slot) = self.sensors.get(sid) {
                self.perception.invalidate_sensor(&slot.entry)?;
            }

            if let Some((generation, zone, gaps)) = reconnect_ev {
                let _ = self.regions.spawn_sensor_region(sid, generation, now)?;
                let open_window = self.storage.recorder_open_window(sid, &zone, now);
                let receipt = self.storage.commit_recorder_boundary(
                    sid,
                    &zone,
                    SensorLivenessStatus::Unknown,
                    gaps,
                    open_window,
                    None,
                    None,
                    self.regions.storage_ledger_cx(),
                    self.regions.region_tree(),
                )?;
                self.broadcast_delta(
                    receipt.commit_sequence,
                    receipt.batch_digest,
                    MeaningfulDeltaClass::SensorHealth,
                    DeltaPriority::Normal,
                    format!(
                        "sensor_connected sensor={} gen={generation} awaiting_continuity",
                        sid.as_str()
                    ),
                );
                out.reconnects_completed = out.reconnects_completed.saturating_add(1);
            }

            let source_gap_observed = coverage_events
                .iter()
                .any(|event| matches!(event, CameraCoverageEvent::SourceGap { .. }));
            let health_transition_observed = coverage_events
                .iter()
                .any(|event| matches!(event, CameraCoverageEvent::Health { .. }));
            for event in coverage_events {
                let (transition, conflicts, zone, last_seen, gaps) = match event {
                    CameraCoverageEvent::SourceGap {
                        evidence,
                        window,
                        last_seen,
                        generation,
                        previous_sequence,
                        sequence,
                        zone,
                        gaps,
                        conflicts,
                    } => {
                        let receipt = self.storage.commit_observation_loss(
                            sid,
                            &zone,
                            CoverageStatus::NotObservable,
                            gaps,
                            conflicts,
                            last_seen,
                            window,
                            &evidence,
                            self.regions.storage_ledger_cx(),
                            self.regions.region_tree(),
                        )?;
                        self.broadcast_delta(
                            receipt.commit_sequence,
                            receipt.batch_digest,
                            MeaningfulDeltaClass::CoverageLoss,
                            DeltaPriority::High,
                            format!(
                                "source_continuity_gap sensor={} gen={generation} previous={previous_sequence} current={sequence}",
                                sid.as_str(),
                            ),
                        );
                        out.coverage_gaps_emitted = out.coverage_gaps_emitted.saturating_add(1);
                        continue;
                    }
                    CameraCoverageEvent::Shed {
                        evidence,
                        window,
                        count,
                        pressure,
                        zone,
                        last_seen,
                        gaps,
                        conflicts,
                    } => {
                        let receipt = self.storage.commit_observation_loss(
                            sid,
                            &zone,
                            CoverageStatus::Stale,
                            gaps,
                            conflicts,
                            last_seen,
                            window.hull(CaptureInterval::point(now)),
                            &evidence,
                            self.regions.storage_ledger_cx(),
                            self.regions.region_tree(),
                        )?;
                        self.broadcast_delta(
                            receipt.commit_sequence,
                            receipt.batch_digest,
                            MeaningfulDeltaClass::BudgetPressure,
                            DeltaPriority::High,
                            format!(
                                "ring_backpressure_shed sensor={} dropped={count} pressure={pressure:?}",
                                sid.as_str(),
                            ),
                        );
                        out.coverage_gaps_emitted = out.coverage_gaps_emitted.saturating_add(1);
                        continue;
                    }
                    CameraCoverageEvent::Health {
                        transition,
                        conflicts,
                        zone,
                        last_seen,
                        gaps,
                    } => (transition, conflicts, zone, last_seen, gaps),
                };
                // A clear measurement only releases this screen's hold. Keep coverage
                // withheld until the final continuity check below, so a later loss in
                // this same poll can never emit a transient Covered recovery.
                let receipt = self.storage.commit_observation_loss(
                    sid,
                    &zone,
                    CoverageStatus::NotObservable,
                    gaps,
                    conflicts,
                    last_seen,
                    transition.blind_window,
                    &transition.evidence,
                    self.regions.storage_ledger_cx(),
                    self.regions.region_tree(),
                )?;
                // The release seals the previously unseen tail of the loss.
                // Preserve it on the bus even when the very next commit recovers.
                let excludes_history = transition.held || transition.releases_hold;
                self.broadcast_delta(
                    receipt.commit_sequence,
                    receipt.batch_digest,
                    if excludes_history {
                        MeaningfulDeltaClass::CoverageLoss
                    } else {
                        MeaningfulDeltaClass::SensorHealth
                    },
                    if excludes_history {
                        DeltaPriority::High
                    } else {
                        DeltaPriority::Normal
                    },
                    format!(
                        "{} sensor={} policy={} held={} reason={} excluded_ns=[{}..{}] clear_does_not_certify_coverage",
                        if matches!(
                            transition.policy,
                            "conservative-v1" | "conservative-optical-v1"
                        ) {
                            "sensor_visual_screen"
                        } else {
                            "sensor_clock_progress"
                        },
                        sid.as_str(),
                        transition.policy,
                        transition.held,
                        transition.reason,
                        transition.blind_window.earliest.0,
                        transition.blind_window.latest.0,
                    ),
                );
                if transition.held {
                    out.coverage_gaps_emitted = out.coverage_gaps_emitted.saturating_add(1);
                }
            }

            let readiness_blocked = retention_gap_observed || disconnect_ev.is_some();

            if let Some((reason, zone, since, gaps)) = disconnect_ev {
                let (adapter, last_observation) = self
                    .sensors
                    .get(sid)
                    .map_or((CameraAdapterKind::Synthetic, None), |slot| {
                        (slot.entry.adapter, slot.last_observation)
                    });
                if !self.storage.is_quota_pinned() {
                    let _ = self.storage.flush_camera_gop(
                        sid,
                        adapter,
                        self.regions.storage_ledger_cx(),
                        self.regions.region_tree(),
                    )?;
                }
                let _ = self
                    .regions
                    .drain_failed_sensor_region(sid, reason.as_str(), now)?;
                let receipt = self.storage.commit_recorder_boundary(
                    sid,
                    &zone,
                    SensorLivenessStatus::Offline,
                    gaps,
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
                    format!(
                        "coverage_gap sensor={} reason={}",
                        sid.as_str(),
                        reason.as_str()
                    ),
                );
                out.coverage_gaps_emitted = out.coverage_gaps_emitted.saturating_add(1);
            }

            // Never emit a transient recovery when later work in this poll discovered a loss.
            if !readiness_blocked {
                if let Some((zone, observed_at)) = recovery_ev {
                    if let Some(slot) = self.sensors.get_mut(sid) {
                        // Accepted transport alone must not erase repeated no-frame failures.
                        slot.backoff.reset();
                    }
                    let health_evidence = self
                        .sensors
                        .get(sid)
                        .and_then(|slot| slot.health.as_ref())
                        .and_then(|health| health.evidence())
                        .map(<[u8]>::to_vec);
                    let receipt = if let Some(evidence) = health_evidence {
                        self.storage.commit_health_coverage_and_liveness(
                            sid,
                            &zone,
                            CoverageStatus::Covered,
                            SensorLivenessStatus::Online,
                            0,
                            0,
                            observed_at,
                            observed_at,
                            &evidence,
                            self.regions.storage_ledger_cx(),
                            self.regions.region_tree(),
                        )?
                    } else {
                        self.storage.commit_coverage_and_liveness(
                            sid,
                            &zone,
                            CoverageStatus::Covered,
                            SensorLivenessStatus::Online,
                            0,
                            observed_at,
                            observed_at,
                            self.regions.storage_ledger_cx(),
                            self.regions.region_tree(),
                        )?
                    };
                    self.broadcast_delta(
                        receipt.commit_sequence,
                        receipt.batch_digest,
                        MeaningfulDeltaClass::CoverageRecovery,
                        DeltaPriority::Normal,
                        format!("sensor_continuity_observed sensor={}", sid.as_str()),
                    );
                } else if !source_gap_observed
                    && !health_transition_observed
                    && let Some((zone, observed_at, gaps)) = first_frame_ev
                {
                    let health_evidence = self
                        .sensors
                        .get(sid)
                        .and_then(|slot| slot.health.as_ref())
                        .and_then(|health| health.evidence())
                        .map(<[u8]>::to_vec);
                    let receipt = if let Some(evidence) = health_evidence {
                        self.storage.commit_health_coverage_and_liveness(
                            sid,
                            &zone,
                            CoverageStatus::NotObservable,
                            SensorLivenessStatus::Degraded,
                            gaps,
                            1,
                            observed_at,
                            observed_at,
                            &evidence,
                            self.regions.storage_ledger_cx(),
                            self.regions.region_tree(),
                        )?
                    } else {
                        self.storage.commit_coverage_and_liveness(
                            sid,
                            &zone,
                            CoverageStatus::NotObservable,
                            SensorLivenessStatus::Degraded,
                            gaps,
                            observed_at,
                            observed_at,
                            self.regions.storage_ledger_cx(),
                            self.regions.region_tree(),
                        )?
                    };
                    self.broadcast_delta(
                        receipt.commit_sequence,
                        receipt.batch_digest,
                        MeaningfulDeltaClass::SensorHealth,
                        DeltaPriority::Normal,
                        format!(
                            "sensor_first_frame sensor={} awaiting_continuity",
                            sid.as_str()
                        ),
                    );
                }
            }
        }
        Ok(out)
    }

    pub(crate) fn fanout_rings_step(
        &mut self,
        sensor_ids: &[SensorId],
        now_ns: i128,
    ) -> Result<(Vec<Arc<CameraFrame>>, u64), DaemonError> {
        let mut perception_batch: Vec<Arc<CameraFrame>> = Vec::new();
        let mut frames_committed = 0_u64;
        for sid in sensor_ids {
            let (ingest_enabled, batch_size) = {
                let Some(slot) = self.sensors.get_mut(sid) else {
                    continue;
                };
                let (mut perc_frames, _) =
                    slot.ring.read_for_cursor(&mut slot.perception_cursor, 8);
                let clock_current = !slot.has_sender_timestamps()
                    || crate::observation_freshness::source_is_current(
                        slot.freshness_progress_ns(),
                        now_ns,
                        slot.entry.stall_timeout_ms,
                    );
                perc_frames.retain(|frame| {
                    matches!(slot.state, SensorState::Connecting | SensorState::Streaming)
                        && frame.stream_generation == slot.stream_generation
                        && clock_current
                        && !slot.retention_blocked
                        && slot.admits_sender_frame(frame)
                        && slot.health.as_ref().is_none_or(|health| {
                            slot.state == SensorState::Streaming && health.admits_frame(frame)
                        })
                });
                slot.frames_decoded = slot.frames_decoded.saturating_add(perc_frames.len() as u64);
                perception_batch.extend(perc_frames);
                let _ = slot.ring.read_for_cursor(&mut slot.preview_cursor, 16);
                (
                    !slot.ingest_paused
                        && !slot.retention_blocked
                        && !self.storage.is_quota_pinned(),
                    slot.entry.gop_frames.max(8),
                )
            };

            if ingest_enabled {
                let (accepted, error) = self.ingest_camera_ring_step(sid, batch_size);
                frames_committed = frames_committed.saturating_add(accepted);
                match error {
                    None | Some(DaemonError::StorageQuotaPinned { .. }) => {}
                    Some(err) => return Err(err),
                }
            } else {
                self.reclaim_camera_ring(sid);
            }
        }
        Ok((perception_batch, frames_committed))
    }

    /// Transfers source ownership one frame at a time. A tentative batch read must not
    /// acknowledge or reclaim frames that storage has not accepted when an earlier flush fails.
    pub(crate) fn ingest_camera_ring_step(
        &mut self,
        sid: &SensorId,
        max_frames: usize,
    ) -> (u64, Option<DaemonError>) {
        let (frames, read_cursor, adapter, gop_frames) = {
            let Some(slot) = self.sensors.get(sid) else {
                return (0, None);
            };
            let mut cursor = slot.ingest_cursor;
            let (frames, _) = slot.ring.read_for_cursor(&mut cursor, max_frames);
            (frames, cursor, slot.entry.adapter, slot.entry.gop_frames)
        };
        let mut accepted = 0_u64;
        let mut failure = None;
        for frame in frames {
            let generation = frame.stream_generation;
            let next_sequence = frame.sequence.saturating_add(1);
            let outcome = self.storage.ingest_frame_with_outcome(
                frame,
                adapter,
                gop_frames,
                self.regions.storage_ledger_cx(),
                self.regions.region_tree(),
            );
            if outcome.accepted {
                accepted = accepted.saturating_add(1);
                if let Some(slot) = self.sensors.get_mut(sid) {
                    slot.ingest_cursor.generation = generation;
                    slot.ingest_cursor.next_sequence = next_sequence;
                    slot.ingest_cursor.lagged_frames = read_cursor.lagged_frames;
                    slot.frames_ingested = slot.frames_ingested.saturating_add(1);
                }
            }
            if let Err(err) = outcome.result {
                failure = Some(err);
                break;
            }
        }
        self.reclaim_camera_ring(sid);
        (accepted, failure)
    }

    fn reclaim_camera_ring(&mut self, sid: &SensorId) {
        if let Some(slot) = self.sensors.get_mut(sid) {
            let min_seq = slot
                .ingest_cursor
                .next_sequence
                .min(slot.perception_cursor.next_sequence)
                .min(slot.preview_cursor.next_sequence);
            slot.ring.reclaim_consumed_before(min_seq);
        }
    }

    pub(crate) fn run_perception_step(
        &mut self,
        perception_batch: &[Arc<CameraFrame>],
    ) -> Result<(u64, u64, Vec<LiveCorroborationDecision>), DaemonError> {
        let Some(outcome) = self.run_privacy_perception(perception_batch, false)? else {
            return Ok((0, 0, Vec::new()));
        };
        self.evaluate_single_sensor_standing_alerts(perception_batch, &outcome)?;
        Ok((
            outcome.corroborated_count,
            outcome.shared_domain_held_count,
            outcome.decisions,
        ))
    }

    fn commit_perception_decisions(
        &mut self,
        decisions: &[LiveCorroborationDecision],
        bindings: &std::collections::BTreeMap<
            SensorId,
            fss_reference::ingest::privacy_mask::MaskBinding,
        >,
        evidence: &RetainedPerceptionEvidence,
    ) -> Result<(), DaemonError> {
        let events = decisions
            .iter()
            .filter_map(|decision| decision.outcome.event())
            .map(|event| Ok((event, evidence.event_sensors(event)?)))
            .collect::<Result<Vec<_>, DaemonError>>()?;
        let published_before = self.storage.head_snapshot()?.commit_sequence;
        let mut receipts = self
            .storage
            .commit_event_hypotheses_with_privacy(
                &events,
                bindings,
                evidence,
                self.regions.storage_ledger_cx(),
                self.regions.region_tree(),
            )?
            .into_iter();
        let mut announced = std::collections::BTreeSet::new();
        for decision in decisions {
            if let Some(event) = decision.outcome.event() {
                let receipt = receipts.next().ok_or_else(|| DaemonError::InvalidConfig {
                    detail: "perception event publication returned an incomplete receipt set"
                        .into(),
                })?;
                // An exact retry returns its original receipt without a new batch.
                // Preserve delta-stream order, avoid reannouncing history, and never re-enqueue
                // standing live alerts on restart/retry replays.
                let first_announcement = receipt.commit_sequence > published_before
                    && announced.insert(event.revision_digest());
                if !first_announcement {
                    // Repair a commit-to-outbox gap without inventing a live disposition.
                    self.observe_committed_notification(event, &receipt);
                    continue;
                }
                let pending_before = self.standing_alerts.pending_count();
                let admission = self.evaluate_standing_alerts_for_commit(
                    event,
                    &receipt,
                    decision.retained_proof(),
                );
                // Evaluation only mutates the bounded in-memory queue. Retain
                // its result with the candidate before any dispatch callback.
                self.observe_notification_with_admission(
                    event,
                    &receipt,
                    admission
                        .as_ref()
                        .map(|decision| (decision, pending_before)),
                );
                let (priority, summary) = match &decision.outcome {
                    CorroborationOutcome::Corroborated {
                        supporting_clusters,
                        ..
                    } => (
                        DeltaPriority::High,
                        format!(
                            "corroborated event={} clusters={supporting_clusters} rev={}",
                            event.event_id.as_str(),
                            event.revision
                        ),
                    ),
                    CorroborationOutcome::SharedFailureDomainHeld { shared_domains, .. } => {
                        let mut text = format!(
                            "shared_failure_domain_held event={} domains=",
                            event.event_id.as_str()
                        );
                        for (index, domain) in shared_domains.iter().enumerate() {
                            if index > 0 {
                                text.push(',');
                            }
                            if text.len().saturating_add(domain.len()) > fss_ipc::MAX_REASON_BYTES {
                                text = format!(
                                    "shared_failure_domain_held event={} rev={} details=see_event",
                                    event.event_id.as_str(),
                                    event.revision
                                );
                                break;
                            }
                            text.push_str(domain);
                        }
                        (DeltaPriority::Normal, text)
                    }
                    CorroborationOutcome::InsufficientEvidenceHeld { .. } => (
                        DeltaPriority::Normal,
                        format!(
                            "insufficient_evidence_held event={}",
                            event.event_id.as_str()
                        ),
                    ),
                    CorroborationOutcome::ClockUncertaintyAbstained { .. } => (
                        DeltaPriority::Normal,
                        "clock_uncertainty_abstained".to_owned(),
                    ),
                };
                if let Some(shared) = &self.control_shared {
                    let base = fss_ipc::DeltaEventSummary {
                        delta_class: MeaningfulDeltaClass::Hypothesis,
                        priority,
                        summary,
                    };
                    let status = admission.map(|admission| {
                        let mut detail = base.clone();
                        let review = self.retained_review(event, &receipt);
                        admission.annotate(
                            &mut detail.summary,
                            &mut detail.priority,
                            event,
                            review,
                        );
                        detail
                    });
                    shared.publish_delta_with_status(
                        receipt.commit_sequence,
                        decision.decision_digest,
                        base,
                        status,
                    );
                }
            } else if let CorroborationOutcome::ClockUncertaintyAbstained {
                uncertainty_ns, ..
            } = &decision.outcome
            {
                let head_seq = self.storage.head_snapshot()?.commit_sequence;
                self.broadcast_delta(
                    head_seq,
                    decision.decision_digest,
                    MeaningfulDeltaClass::SensorHealth,
                    DeltaPriority::Normal,
                    format!("clock_uncertainty_abstained uncertainty_ns={uncertainty_ns}"),
                );
            }
        }
        Ok(())
    }

    /// Executes one bounded, non-blocking `LiveTwinSupervisorTick` evaluation during daemon
    /// supervision (`RC-97`, `RC-T90`), preserving fail-closed calibration/DBSP invalidation.
    #[must_use]
    pub fn evaluate_live_twin_tick(
        twin: &mut crate::twin_handoff::LiveTwinSupervisorTick,
        authority_anchor_seq: u64,
        track_id: &str,
        from_camera: &str,
        next_camera: &str,
        camera_residual_centipx: u32,
        simulated_work_us: u64,
    ) -> crate::twin_handoff::TwinTickOutcome {
        twin.run_supervisor_tick(
            authority_anchor_seq,
            track_id,
            from_camera,
            next_camera,
            camera_residual_centipx,
            simulated_work_us,
        )
    }
}
