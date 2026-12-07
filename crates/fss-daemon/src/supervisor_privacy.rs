#![forbid(unsafe_code)]
//! Canonical privacy admission for ordinary perception and explicitly requested model probes.

use std::sync::Arc;

use fss_core::{DeltaPriority, MeaningfulDeltaClass, TimestampNs};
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
            let cleared_refusal = self.perception_privacy_refusal.is_some()
                || self.perception_event_history_refusal.is_some();
            if cleared_refusal && !forced_probe {
                let snapshot = self.storage.projection().try_snapshot_latest()?;
                let recoverable: Vec<_> = self
                    .sensors
                    .iter()
                    .filter_map(|(sid, slot)| {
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
                        let observed_at = slot
                            .last_observation
                            .unwrap_or(TimestampNs(self.last_now_ns));
                        (unmasked && healthy && currently_unobservable).then(|| {
                            (
                                sid.clone(),
                                slot.entry.primary_zone.clone(),
                                observed_at,
                                slot.health
                                    .as_ref()
                                    .and_then(|health| health.evidence())
                                    .map(<[u8]>::to_vec),
                            )
                        })
                    })
                    .collect();
                drop(snapshot);
                for (sid, zone, observed_at, health_evidence) in recoverable {
                    if let Some(evidence) = health_evidence {
                        self.storage.commit_health_coverage_and_liveness(
                            &sid,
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
                        )?;
                    } else {
                        self.storage.commit_coverage_and_liveness(
                            &sid,
                            &zone,
                            CoverageStatus::Covered,
                            SensorLivenessStatus::Online,
                            0,
                            observed_at,
                            observed_at,
                            self.regions.storage_ledger_cx(),
                            self.regions.region_tree(),
                        )?;
                    }
                }
            }
            self.perception_privacy_refusal = None;
            self.perception_event_history_refusal = None;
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
