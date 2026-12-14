#![forbid(unsafe_code)]
//! Bounded observer input from the same admitted masked pass as live perception.
//!
//! Semantic plane: `"authority"`.

use std::collections::BTreeMap;
use std::sync::Arc;

use fss_core::semantic_observer::ObserverExecutionTier;
use fss_core::{ContentDigest, RuntimeGrant, SensorId};
use fss_ledger::ReceiptProofBudget;
use fss_pack::PackReadBudget;
use fss_reference::ingest::model_pool::StageDecision;
use fss_reference::ingest::privacy_mask::MaskBinding;
use fss_reference::observer_net::firewall::EgressFirewallPolicy;
use fss_vault::scope::canonicalize_observer_endpoint_scope;
use zeroize::Zeroizing;

use crate::observer_manifest::{ObserverOperatingMode, ObserverWatchContractEntry};
use crate::observer_supervisor::{
    ObserverFrameAdmission, ObserverFrameInput, ObserverProducerDisposition, PreRollSlotKey,
};
use crate::perception::{
    MAX_OBSERVER_HANDOFF_BYTES, MAX_OBSERVER_HANDOFF_FRAMES, PerceptionTickOutcome,
    PrivacyMaskedFrame,
};
use crate::ring::RingMetered;
use crate::sensor::{CameraFrame, SensorState};
use crate::supervisor::DaemonSupervisor;

type FrameKey = (SensorId, u64);
pub(crate) type ObserverFrameCandidates = BTreeMap<FrameKey, ObserverFrameAdmission>;

// One allowance is shared across every selected source and privacy proof in the tick.
const MAX_OBSERVER_SOURCE_READ_BYTES: u64 = 64 * 1024 * 1024;
const MAX_OBSERVER_PENDING_AGE_NS: i128 = 10_000_000_000;

/// One bounded, already-masked candidate per camera waits for ordinary GOP publication.
/// Original source handles are pinned only within the same hard resident-byte allowance.
#[derive(Default)]
pub(crate) struct ObserverInputQueue {
    pending: BTreeMap<SensorId, PendingObserverFrame>,
}

struct PendingObserverFrame {
    source: Arc<CameraFrame>,
    masked: PrivacyMaskedFrame,
    admission: ObserverFrameAdmission,
    wake: bool,
    resident_bytes: usize,
}

impl ObserverInputQueue {
    pub(crate) fn is_empty(&self) -> bool {
        self.pending.is_empty()
    }

    pub(crate) fn clear(&mut self) {
        self.pending.clear();
    }

    pub(crate) fn clear_sensors(&mut self, sensors: &[SensorId]) {
        for sensor in sensors {
            self.pending.remove(sensor);
        }
    }

    fn resident_bytes(&self) -> usize {
        self.pending.values().map(|frame| frame.resident_bytes).sum()
    }
}

impl DaemonSupervisor {
    /// Every derivative remains below the immutable startup authority ceiling.
    /// Resolve the selected provider through the current manifest so a reused
    /// provider id cannot inherit an earlier model or endpoint's authority.
    fn require_observer_authority(
        &self,
        sensor: &SensorId,
        admission: &ObserverFrameAdmission,
    ) -> Result<(), &'static str> {
        let cx = self.regions.observer_cx();
        if cx.is_cancel_requested(self.regions.region_tree()).unwrap_or(true) {
            return Err("observer_authority_cancelled");
        }
        let config = self.manifest.semantic_observer.as_ref()
            .ok_or("observer_authority_unconfigured")?;
        let contract = config.watch_contracts.iter().find(|contract| {
            contract.sensor_id == sensor.as_str()
                && contract.contract_id == admission.watch_contract.contract_id
        }).ok_or("observer_authority_contract_changed")?;
        if contract != &admission.watch_contract
            || contract.revoked
            || !contract.provider_chain.contains(&admission.provider_id)
            || !contract.rights_lease_expires_at_ns.is_some_and(|expiry| {
                self.last_now_ns >= 0 && self.last_now_ns < i128::from(expiry)
            })
        {
            return Err("observer_authority_contract_changed");
        }
        let provider = config.provider(&admission.provider_id)
            .filter(|provider| !provider.revoked)
            .ok_or("observer_authority_provider_refused")?;
        cx.require_grant_for(RuntimeGrant::ReadMedia, sensor.as_str())
            .map_err(|_| "observer_media_scope_refused")?;
        match provider.tier {
            ObserverExecutionTier::LocalPureRustFmpk => {
                cx.require_grant_for(RuntimeGrant::ModelInfer, &provider.model)
                    .map_err(|_| "observer_model_scope_refused")
            }
            ObserverExecutionTier::OwnerHostedLanSidecar
                if contract.mode != ObserverOperatingMode::LocalOnly =>
            {
                let scope = canonicalize_observer_endpoint_scope(&provider.endpoint)
                    .map_err(|_| "observer_model_scope_refused")?;
                cx.require_grant_for(RuntimeGrant::ModelInfer, &scope)
                    .map_err(|_| "observer_model_scope_refused")
            }
            // Cloud and LocalOnly network providers have no startup authority.
            _ => Err("observer_model_scope_refused"),
        }
    }

    /// Selects at most the newest current frame per camera before retaining pixels.
    /// Tick rotation prevents a low-sorted camera from owning a scarce global allowance.
    pub(crate) fn observer_frame_candidates(
        &mut self,
        frames: &[Arc<CameraFrame>],
        bindings: &BTreeMap<SensorId, MaskBinding>,
    ) -> ObserverFrameCandidates {
        let mut newest: BTreeMap<&SensorId, &CameraFrame> = BTreeMap::new();
        for frame in frames {
            let candidate = newest.entry(&frame.sensor_id).or_insert(frame.as_ref());
            if (frame.stream_generation, frame.sequence)
                > (candidate.stream_generation, candidate.sequence)
            {
                *candidate = frame.as_ref();
            }
        }
        let mut candidates = BTreeMap::new();
        let mut bytes = self.observer_inputs.resident_bytes();
        if newest.is_empty() {
            return candidates;
        }
        let start = (self.tick_count % newest.len() as u64) as usize;
        for (_, frame) in newest.iter().cycle().skip(start).take(newest.len()) {
            // Keep the earlier frame until its GOP closes. Replacing it on every tick
            // would leave native inter-frame streams permanently ahead of publication.
            if self.observer_inputs.pending.contains_key(&frame.sensor_id) {
                continue;
            }
            let sensor = frame.sensor_id.as_str();
            let admission = match self.observer_manager.frame_admission(sensor, self.last_now_ns) {
                Ok(admission) => admission,
                Err(reason) => {
                    self.observer_manager.record_frame_admission_refusal(sensor, reason);
                    continue;
                }
            };
            let refusal = (|| {
                self.require_observer_authority(&frame.sensor_id, &admission)?;
                let binding = bindings.get(&frame.sensor_id)
                    .ok_or("observer_mask_receipt_required")?;
                if !matches!(binding, MaskBinding::Policy(_)) {
                    return Err("observer_mask_receipt_required");
                }
                let slot = self.sensors.get(&frame.sensor_id)
                    .ok_or("observer_source_unavailable")?;
                if slot.state != SensorState::Streaming
                    || slot.active_gaps != 0
                    || slot.retention_blocked
                    || slot.ingest_paused
                    || slot.stream_generation != frame.stream_generation
                    || !slot.admits_sender_frame(frame)
                    || !crate::observation_freshness::source_is_current(
                        frame.host_receive_ns, self.last_now_ns, slot.entry.stall_timeout_ms,
                    )
                    || slot.health.as_ref().is_some_and(|health| {
                        !health.admits_at_binding(frame, binding)
                    })
                {
                    return Err("observer_source_held");
                }
                if slot.ingest_cursor.generation != frame.stream_generation
                    || slot.ingest_cursor.next_sequence <= frame.sequence
                {
                    return Err("observer_source_not_retained");
                }
                validate_supported_contract(&admission)?;
                let frame_bytes = rgb_byte_len(frame.dimensions)
                    .ok_or("observer_frame_budget_exhausted")?;
                let work_bytes = observer_candidate_bytes(frame, frame_bytes)
                    .ok_or("observer_frame_budget_exhausted")?;
                if frame_bytes > admission.watch_contract.pre_roll_frame_budget_bytes
                    || candidates.len() + self.observer_inputs.pending.len()
                        >= MAX_OBSERVER_HANDOFF_FRAMES
                    || work_bytes > MAX_OBSERVER_HANDOFF_BYTES.saturating_sub(bytes)
                {
                    return Err("observer_frame_budget_exhausted");
                }
                Ok(work_bytes)
            })();
            match refusal {
                Ok(work_bytes) => {
                    bytes += work_bytes;
                    candidates.insert((frame.sensor_id.clone(), frame.sequence), admission);
                }
                Err(reason) => {
                    self.observer_manager.record_frame_admission_refusal(sensor, reason);
                }
            }
        }
        candidates
    }


    /// Retains only derivatives from a successfully published perception pass.
    /// Source custody may finish on a later keyframe; no raw reader or flush is added.
    pub(crate) fn submit_admitted_observer_frames(
        &mut self,
        frames: &[Arc<CameraFrame>],
        outcome: &PerceptionTickOutcome,
        bindings: &BTreeMap<SensorId, MaskBinding>,
        mut candidates: ObserverFrameCandidates,
        handoff: Vec<PrivacyMaskedFrame>,
    ) {
        for masked in handoff {
            let key = (masked.receipt.sensor_id.clone(), masked.receipt.frame_sequence);
            let Some(admission) = candidates.remove(&key) else {
                continue;
            };
            let sensor = key.0.as_str();
            if let Err(reason) = self.require_observer_authority(&key.0, &admission) {
                self.observer_manager.record_frame_admission_refusal(sensor, reason);
                continue;
            }
            let Some(source) = frames.iter().find(|frame| {
                frame.sensor_id == key.0 && frame.sequence == key.1
            }) else {
                self.observer_manager.record_frame_admission_refusal(
                    sensor, "observer_source_unavailable",
                );
                continue;
            };
            if bindings.get(&key.0).is_none_or(|binding| {
                !matches!(binding, MaskBinding::Policy(_))
                    || binding.digest() != masked.receipt.mask_binding_digest
            }) {
                self.observer_manager.record_frame_admission_refusal(
                    sensor, "observer_mask_receipt_mismatch",
                );
                continue;
            }
            let resident_bytes = rgb_byte_len(source.dimensions)
                .and_then(|bytes| observer_candidate_bytes(source, bytes));
            let Some(resident_bytes) = resident_bytes.filter(|bytes| {
                self.observer_inputs.pending.len() < MAX_OBSERVER_HANDOFF_FRAMES
                    && *bytes <= MAX_OBSERVER_HANDOFF_BYTES
                        .saturating_sub(self.observer_inputs.resident_bytes())
                    && !self.observer_inputs.pending.contains_key(&key.0)
            }) else {
                self.observer_manager.record_frame_admission_refusal(
                    sensor, "observer_frame_budget_exhausted",
                );
                continue;
            };
            let wake = outcome.visible_detections_by_frame.get(&key).copied().unwrap_or(0) > 0
                || outcome.batch_receipt.frames.iter().any(|receipt| {
                    receipt.sensor_id == key.0
                        && receipt.frame_sequence == key.1
                        && receipt.source_digest == source.source_digest
                        && receipt.stage_decision == StageDecision::MotionTriggered
                });
            self.observer_inputs.pending.insert(key.0, PendingObserverFrame {
                source: Arc::clone(source),
                masked,
                admission,
                wake,
                resident_bytes,
            });
        }
        for (sensor, _) in candidates.into_keys() {
            self.observer_manager.record_frame_admission_refusal(
                sensor.as_str(), "observer_mask_receipt_unavailable",
            );
        }
    }

    /// Called once per ordinary tick, including idle ticks. Revalidate pending pixels
    /// against current rights, source continuity, privacy and actual GOP publication.
    pub(crate) fn retry_pending_observer_frames(&mut self) {
        if self.observer_inputs.is_empty() {
            return;
        }
        // Refuse and erase revoked scope before even reading privacy or source
        // objects through the storage owner's broader internal capability.
        let queued: Vec<_> = self.observer_inputs.pending.keys().cloned().collect();
        let mut sensors = Vec::with_capacity(queued.len());
        for sensor in queued {
            let authority = self.observer_manager
                .frame_admission(sensor.as_str(), self.last_now_ns)
                .and_then(|admission| self.require_observer_authority(&sensor, &admission));
            match authority {
                Ok(()) => sensors.push(sensor),
                Err(reason) => {
                    self.observer_inputs.pending.remove(&sensor);
                    self.observer_manager.record_frame_admission_refusal(
                        sensor.as_str(), reason,
                    );
                }
            }
        }
        if sensors.is_empty() {
            return;
        }
        let budget = PackReadBudget::new(MAX_OBSERVER_SOURCE_READ_BYTES);
        let bindings = match self.storage.resolve_privacy_bindings(
            &sensors, &budget,
            self.regions.storage_pack_cx(),
            self.regions.region_tree(),
        ) {
            Ok(bindings) => bindings,
            Err(_) => {
                self.observer_manager.on_privacy_refusal(&sensors, self.last_now_ns);
                self.observer_inputs.clear();
                for sensor in sensors {
                    self.observer_manager.record_frame_admission_refusal(
                        sensor.as_str(), "observer_mask_receipt_required",
                    );
                }
                return;
            }
        };
        self.observer_manager.on_privacy_bindings_resolved(&bindings, self.last_now_ns);
        let mut history_budget = ReceiptProofBudget::default();
        let pending = std::mem::take(&mut self.observer_inputs.pending);
        for (sensor_id, pending) in pending {
            let sensor = sensor_id.as_str();
            let frame = &pending.source;
            let Some(binding) = bindings.get(&sensor_id) else {
                self.observer_manager.record_frame_admission_refusal(
                    sensor, "observer_mask_receipt_required",
                );
                continue;
            };
            let active = match self.observer_manager.frame_admission(sensor, self.last_now_ns) {
                Ok(active) => active,
                Err(reason) => {
                    self.observer_manager.record_frame_admission_refusal(sensor, reason);
                    continue;
                }
            };
            if !same_admission(&pending.admission, &active) {
                self.observer_manager.record_frame_admission_refusal(
                    sensor, "observer_admission_changed",
                );
                continue;
            }
            let Some(slot) = self.sensors.get(&sensor_id) else {
                self.observer_manager.record_frame_admission_refusal(
                    sensor, "observer_source_unavailable",
                );
                continue;
            };
            let max_age = active.watch_contract.max_gap_for_memory_ns
                .min(MAX_OBSERVER_PENDING_AGE_NS);
            let fresh = self.last_now_ns.checked_sub(frame.host_receive_ns)
                .is_some_and(|age| age >= 0 && age <= max_age);
            if !fresh
                || slot.state != SensorState::Streaming
                || slot.active_gaps != 0
                || slot.retention_blocked
                || slot.ingest_paused
                || slot.stream_generation != frame.stream_generation
                || !slot.admits_sender_frame(frame)
                || slot.previous_frame.as_ref()
                    .is_none_or(|current| current.stream_id != frame.stream_id)
                || !crate::observation_freshness::source_is_current(
                    slot.freshness_progress_ns(), self.last_now_ns, slot.entry.stall_timeout_ms,
                )
                || slot.health.as_ref().is_some_and(|health| !health.admits_at_binding(frame, binding))
            {
                self.observer_manager.record_frame_admission_refusal(
                    sensor, "observer_source_held_or_expired",
                );
                continue;
            }
            let adapter = slot.entry.adapter;
            if let Err(reason) = self.require_observer_authority(&sensor_id, &active) {
                self.observer_manager.record_frame_admission_refusal(sensor, reason);
                continue;
            }

            let source_custody = match self.storage.observer_source_custody(
                frame,
                adapter,
                &pending.masked.receipt,
                binding,
                &budget,
                &mut history_budget,
                self.regions.storage_pack_cx(),
                self.regions.region_tree(),
            ) {
                Ok(Some(custody)) => custody,
                Ok(None) => {
                    self.observer_manager.record_frame_admission_refusal(
                        sensor, "observer_source_pending",
                    );
                    self.observer_inputs.pending.insert(sensor_id, pending);
                    continue;
                }
                Err(_) => {
                    self.observer_manager.record_frame_admission_refusal(
                        sensor, "observer_source_custody_refused",
                    );
                    continue;
                }
            };
            if let Err(reason) = self.require_observer_authority(&sensor_id, &active) {
                self.observer_manager.record_frame_admission_refusal(sensor, reason);
                continue;
            }
            // Custody has been proved for this exact source and masked derivative.
            // Reserve the worker's independent byte/frame allowance before allocating
            // an RGB expansion, and carry that reservation through its final sink.
            let ticket = match self.observer_manager.reserve_retained_frame(
                frame,
                binding,
                &active,
                source_custody,
                self.last_now_ns,
                self.regions.observer_cx(),
                self.regions.region_tree(),
            ) {
                Ok(ticket) => ticket,
                Err(reason) => {
                    if !matches!(reason, "observer_source_not_due" | "observer_disabled") {
                        self.observer_manager.record_frame_admission_refusal(sensor, reason);
                    }
                    continue;
                }
            };
            let input = match prepare_observer_input(
                pending.masked, &pending.source, binding, &active, pending.wake,
            ) {
                Ok(input) => input,
                Err(reason) => {
                    self.observer_manager.record_frame_admission_refusal(sensor, reason);
                    continue;
                }
            };
            // Cancellation and mask/reload barriers may advance while custody was read
            // or luma expanded. The worker independently fences again before encoding.
            let current = self.observer_manager.frame_admission(sensor, self.last_now_ns);
            let cancelled = self.regions.storage_pack_cx()
                .is_cancel_requested(self.regions.region_tree())
                .unwrap_or(true);
            if cancelled || !current.as_ref().is_ok_and(|now| same_admission(&active, now)) {
                self.observer_manager.record_frame_admission_refusal(
                    sensor, "observer_admission_changed",
                );
                continue;
            }
            if let Err(reason) = self.require_observer_authority(&sensor_id, &active) {
                self.observer_manager.record_frame_admission_refusal(sensor, reason);
                continue;
            }
            let disposition = self.observer_manager.submit_retained_frame_nonblocking(
                input,
                ticket,
                self.last_now_ns,
                self.regions.observer_cx(),
                self.regions.region_tree(),
            );
            if !matches!(
                disposition,
                ObserverProducerDisposition::Submitted
                    | ObserverProducerDisposition::NotDue
                    | ObserverProducerDisposition::Disabled
            ) {
                self.observer_manager.record_frame_admission_refusal(sensor, disposition.reason());
            }
        }
    }
}

fn same_admission(before: &ObserverFrameAdmission, after: &ObserverFrameAdmission) -> bool {
    before.mask_epoch == after.mask_epoch
        && before.provider_id == after.provider_id
        && before.watch_contract == after.watch_contract
        && before.estimated_cost_micro_usd == after.estimated_cost_micro_usd
        && before.deadline_ms == after.deadline_ms
        && before.credential_expires_at_ns == after.credential_expires_at_ns
}

fn validate_supported_contract(admission: &ObserverFrameAdmission) -> Result<(), &'static str> {
    let contract = &admission.watch_contract;
    if !contract.extra_mask_digests.is_empty()
        || contract.osd_ignore_digest != ObserverWatchContractEntry::empty_osd_ignore_digest()
    {
        return Err("observer_extra_mask_material_unavailable");
    }
    if contract.mode == ObserverOperatingMode::InvestigationOnDemand {
        // A background tick cannot manufacture an operator investigation grant.
        return Err("observer_investigation_inactive");
    }
    Ok(())
}

fn rgb_byte_len(dimensions: [u32; 2]) -> Option<usize> {
    if dimensions.contains(&0) {
        return None;
    }
    (dimensions[0] as usize)
        .checked_mul(dimensions[1] as usize)?
        .checked_mul(3)
}

fn observer_pixel_work_bytes(frame: &CameraFrame, rgb_bytes: usize) -> Option<usize> {
    rgb_bytes.checked_add(if frame.pixels.channels() == 1 {
        frame.pixels.as_bytes().len()
    } else {
        0
    })
}

fn observer_candidate_bytes(frame: &CameraFrame, rgb_bytes: usize) -> Option<usize> {
    observer_pixel_work_bytes(frame, rgb_bytes)?.checked_add(frame.ring_bytes())
}

fn prepare_observer_input(
    masked: PrivacyMaskedFrame,
    frame: &CameraFrame,
    binding: &MaskBinding,
    admission: &ObserverFrameAdmission,
    wake: bool,
) -> Result<ObserverFrameInput, &'static str> {
    validate_supported_contract(admission)?;
    let MaskBinding::Policy(policy) = binding else {
        return Err("observer_mask_receipt_required");
    };
    let PrivacyMaskedFrame { receipt, pixels } = masked;
    if receipt.sensor_id != frame.sensor_id
        || receipt.stream_id != frame.stream_id
        || receipt.stream_generation != frame.stream_generation
        || receipt.frame_sequence != frame.sequence
        || receipt.source_digest != frame.source_digest
        || receipt.dimensions != frame.dimensions
        || receipt.policy_digest != policy.digest
        || receipt.policy_generation != policy.generation
        || receipt.mask_binding_digest != binding.digest()
        || receipt.channels as usize != frame.pixels.channels()
        || receipt.to_bytes().is_err()
        || ContentDigest::sha256(pixels.as_slice()) != receipt.masked_pixels_digest
        || admission.watch_contract.sensor_id != frame.sensor_id.as_str()
    {
        return Err("observer_mask_receipt_mismatch");
    }
    let rgb_bytes = rgb_byte_len(frame.dimensions)
        .ok_or("observer_frame_budget_exhausted")?;
    if rgb_bytes > admission.watch_contract.pre_roll_frame_budget_bytes
        || observer_pixel_work_bytes(frame, rgb_bytes)
            .is_none_or(|bytes| bytes > MAX_OBSERVER_HANDOFF_BYTES)
        || pixels.len() != rgb_bytes / 3 * usize::from(receipt.channels)
    {
        return Err("observer_frame_budget_exhausted");
    }
    let rgb = match receipt.channels {
        3 => pixels,
        1 => {
            let mut rgb = Zeroizing::new(Vec::new());
            rgb.try_reserve_exact(rgb_bytes)
                .map_err(|_| "observer_frame_budget_exhausted")?;
            for value in pixels.iter().copied() {
                rgb.extend_from_slice(&[value, value, value]);
            }
            rgb
        }
        _ => return Err("observer_mask_receipt_mismatch"),
    };
    // The live gate applies its own current mask and final downscale/JPEG policy.
    // Keep source geometry intact; copying a configured mask digest is not redaction.
    let firewall = EgressFirewallPolicy::default();
    Ok(ObserverFrameInput {
        sensor_id: frame.sensor_id.clone(),
        pts_ns: frame.host_receive_ns,
        key: PreRollSlotKey {
            mask_binding_digest: receipt.mask_binding_digest,
            egress_extra_mask_digest: firewall.egress_extra_mask_digest(),
            osd_ignore_digest: firewall.osd_ignore_digest(),
            source_dims: (frame.dimensions[0], frame.dimensions[1]),
            stream_generation: frame.stream_generation,
            source_frame_digest: frame.source_digest,
            source_frame_sequence: frame.sequence,
        },
        mask_epoch: admission.mask_epoch,
        masked_downscaled_rgb: rgb,
        motion_or_detection_wake: wake,
        investigation_active: false,
        opt_out_requested: true,
        estimated_cost_micro_usd: admission.estimated_cost_micro_usd,
    })
}

#[cfg(test)]
#[path = "supervisor_observer_input_tests.rs"]
mod tests;
