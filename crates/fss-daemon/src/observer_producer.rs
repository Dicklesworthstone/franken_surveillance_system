#![forbid(unsafe_code)]
//! Bounded transfer of the actual masked perception input to optional observer workers.
//! The single upstream producer verifies exact native source custody before reserving work here.
use super::*;
use fss_core::{RegionTree, RuntimeGrant};
use fss_runtime::authority::AuthorityCx;
use crate::sensor::CameraFrame;
use crate::storage::SourceCustodyToken;

const MAX_FRAME_BYTES: u64 = 6 * 1024 * 1024;
const MAX_CAMERA_BYTES: u64 = 16 * 1024 * 1024;
const MAX_SITE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_CAMERA_FRAMES: u64 = 2;
const MAX_SITE_FRAMES: u64 = 32;

/// Process-local optional input disposition. Submission is neither delivery nor source custody.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ObserverProducerDisposition {
    /// A bounded queue owns the derivative; completion remains unknown.
    Submitted,
    /// No enabled watch admits this camera.
    Disabled,
    /// Coverage, ingestion or unwitnessed investigation withholds observation.
    Held,
    /// No retained canonical privacy policy exists for the source.
    NoMaskPolicy,
    /// Exact sensor media or selected model/provider authority is absent.
    GrantDenied,
    /// An explicit current footage-rights or credential lease is missing.
    LeaseExpired,
    /// The provider has no admissible explicit cost bound.
    UnpricedProvider,
    /// The loaded model or transport is unavailable to this producer.
    UnsupportedProvider,
    /// A privacy, watch, source-generation or provider binding changed.
    StaleBinding,
    /// Masked pixels differ from their canonical perception receipt.
    InvalidFrame,
    /// Source geometry exceeds the bounded optional RGB allowance.
    FrameTooLarge,
    /// A bounded per-camera or site reservation refuses optional work.
    Backpressure,
    /// The source is duplicate or its sampling interval has not elapsed.
    NotDue,
    /// The canonical owner or observer worker is cancelling.
    Cancelled,
    /// The source-to-consumption deadline elapsed.
    DeadlineExpired,
}
impl ObserverProducerDisposition {
    pub(crate) fn reason(self) -> &'static str {
        match self {
            Self::Submitted => "observer_frame_submitted",
            Self::Disabled => "observer_disabled",
            Self::Held => "observer_source_held",
            Self::NoMaskPolicy => "observer_mask_policy_missing",
            Self::GrantDenied => "observer_source_grant_denied",
            Self::LeaseExpired => "observer_rights_expired",
            Self::UnpricedProvider => "observer_remote_price_missing",
            Self::UnsupportedProvider => "observer_backend_unavailable",
            Self::StaleBinding => "observer_source_binding_changed",
            Self::InvalidFrame => "observer_masked_input_invalid",
            Self::FrameTooLarge => "observer_source_frame_too_large",
            Self::Backpressure => "observer_source_queue_full",
            Self::NotDue => "observer_source_not_due",
            Self::Cancelled => "observer_shutdown",
            Self::DeadlineExpired => "observer_source_deadline_expired",
        }
    }
}
/// Inspectable bounded admission progress, independent of inference and source custody.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ObserverProducerStatus {
    /// Custody-verified source candidates considered for a worker reservation.
    pub frames_considered: u64,
    /// Frames handed to the bounded queue, independently of delivery.
    pub frames_submitted: u64,
    /// Worker reservation/submission refusals; earlier source refusals use retained events.
    pub frames_refused: u64,
    /// Compatibility counter; the production path never admits a missing custody witness.
    pub source_custody_omissions: u64,
    /// Queued frames whose exact native source custody was verified before reservation.
    pub retained_source_submissions: u64,
    /// Prepared, queued, pre-roll and in-flight reserved frames.
    pub pending_frames: u64,
    /// Reserved optional pixels including concurrent luma-to-RGB conversion.
    pub pending_bytes: u64,
    /// Highest simultaneously reserved optional pixel byte count.
    pub peak_pending_bytes: u64,
    /// Discarded ticketed frames observed past their absolute source deadline.
    pub frames_expired: u64,
    /// Most recent process-local producer decision.
    pub last_disposition: Option<ObserverProducerDisposition>,
}
#[derive(Default)]
struct Counters { frames: AtomicU64, bytes: AtomicU64, peak: AtomicU64, expired: AtomicU64 }
#[derive(Default)]
pub(super) struct ObserverProducerState {
    status: ObserverProducerStatus,
    totals: Arc<Counters>,
    cameras: BTreeMap<String, Arc<Counters>>,
    last_submitted: BTreeMap<String, (u64, u64, i128)>,
}
struct Reservation { totals: Arc<Counters>, camera: Arc<Counters>, bytes: u64 }
impl Drop for Reservation {
    fn drop(&mut self) {
        self.camera.bytes.fetch_sub(self.bytes, Ordering::AcqRel);
        self.camera.frames.fetch_sub(1, Ordering::AcqRel);
        self.totals.bytes.fetch_sub(self.bytes, Ordering::AcqRel);
        self.totals.frames.fetch_sub(1, Ordering::AcqRel);
    }
}
fn reserve(counter: &AtomicU64, amount: u64, limit: u64) -> bool {
    counter.fetch_update(Ordering::AcqRel, Ordering::Acquire, |used|
        used.checked_add(amount).filter(|&next| next <= limit)).is_ok()
}
impl ObserverProducerState {
    fn reserve(&mut self, sensor: &str, bytes: u64) -> Option<Reservation> {
        let camera = self.cameras.entry(sensor.to_owned()).or_default().clone();
        if !reserve(&camera.frames, 1, MAX_CAMERA_FRAMES) { return None; }
        if !reserve(&camera.bytes, bytes, MAX_CAMERA_BYTES) {
            camera.frames.fetch_sub(1, Ordering::AcqRel); return None;
        }
        if !reserve(&self.totals.frames, 1, MAX_SITE_FRAMES) {
            camera.bytes.fetch_sub(bytes, Ordering::AcqRel);
            camera.frames.fetch_sub(1, Ordering::AcqRel); return None;
        }
        if !reserve(&self.totals.bytes, bytes, MAX_SITE_BYTES) {
            self.totals.frames.fetch_sub(1, Ordering::AcqRel);
            camera.bytes.fetch_sub(bytes, Ordering::AcqRel);
            camera.frames.fetch_sub(1, Ordering::AcqRel); return None;
        }
        self.totals.peak.fetch_max(self.totals.bytes.load(Ordering::Acquire), Ordering::AcqRel);
        Some(Reservation { totals: self.totals.clone(), camera, bytes })
    }
}

/// Immutable source/policy/provider envelope. External raw-input APIs cannot construct it.
pub(crate) struct ProductionObserverTicket {
    sensor_id: SensorId,
    stream_generation: u64,
    sequence: u64,
    source_digest: ContentDigest,
    dimensions: [u32; 2],
    rgb_bytes: u64,
    source_cancel: Arc<AtomicBool>,
    source_custody: SourceCustodyToken,
    captured_at_ns: i128,
    mask_binding: MaskBinding,
    policy: EgressFirewallPolicy,
    readiness: ObserverFrameAdmission,
    provider: ObserverProviderEntry,
    admitted_at_ns: i128,
    expires_at_ns: i128,
    shared: Arc<SharedControlState>,
    reservation: Reservation,
}
impl fmt::Debug for ProductionObserverTicket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProductionObserverTicket").field("sensor_id", &self.sensor_id)
            .field("stream_generation", &self.stream_generation).field("sequence", &self.sequence)
            .field("source_digest", &self.source_digest)
            .field("source_custody_current", &self.source_custody.is_current())
            .field("mask_epoch", &self.readiness.mask_epoch)
            .field("expires_at_ns", &self.expires_at_ns).finish()
    }
}
impl PartialEq for ProductionObserverTicket {
    fn eq(&self, other: &Self) -> bool {
        self.sensor_id == other.sensor_id && self.stream_generation == other.stream_generation
            && self.sequence == other.sequence && self.source_digest == other.source_digest
            && self.readiness.mask_epoch == other.readiness.mask_epoch
            && self.expires_at_ns == other.expires_at_ns && self.mask_binding == other.mask_binding
            && self.provider == other.provider
            && self.source_custody == other.source_custody
    }
}
impl Eq for ProductionObserverTicket {}
impl ProductionObserverTicket {
    pub(super) fn is_current(&self, now_ns: i128) -> bool {
        now_ns >= self.admitted_at_ns && now_ns < self.expires_at_ns
            && !self.source_cancel.load(Ordering::Acquire)
            && self.source_custody.is_current()
            && schedule_permits(&self.readiness.watch_contract, now_ns)
            && (self.provider.secret_ref.is_none() || self.shared.snapshot.try_lock().ok()
                .and_then(|snapshot| snapshot.cameras.iter().find(|camera|
                    camera.sensor_id == self.sensor_id.as_str()).and_then(|camera| camera.lease_expires_at_ns))
                .is_some_and(|expires| now_ns < expires))
            && !self.shared.worker_cancel_requested.load(Ordering::Acquire)
            && !self.shared.reload_pending.load(Ordering::Acquire)
            && self.shared.cameras.get(self.sensor_id.as_str()).is_some_and(|ctrl|
                ctrl.barrier.load_epoch() == self.readiness.mask_epoch)
    }
    pub(super) fn is_current_now(&self) -> bool { self.is_current(self.shared.current_clock_ns()) }
    /// Carries the same storage-owned deletion fence with a derived result.
    /// Cloning this token cannot extend source custody or the inference reservation.
    pub(super) fn source_custody(&self) -> SourceCustodyToken { self.source_custody.clone() }
    pub(super) fn permits_provider(&self, provider: &ObserverProviderEntry, now_ns: i128) -> bool {
        self.is_current(now_ns) && self.provider == *provider
    }
    pub(super) fn redaction_matches(&self, binding: &LiveCameraRedactionBinding) -> bool {
        self.mask_binding == binding.mask_binding && self.policy == binding.policy
    }
    pub(super) fn may_retain_preroll(&self) -> bool {
        self.reservation.totals.bytes.load(Ordering::Acquire) <= MAX_SITE_BYTES / 2
            && self.reservation.totals.frames.load(Ordering::Acquire) <= MAX_SITE_FRAMES / 2
    }
    pub(super) fn note_shed(&self) {
        if let Some(control) = self.shared.cameras.get(self.sensor_id.as_str()) {
            control.dropped_queue.fetch_add(1, Ordering::AcqRel);
        }
    }
    pub(super) fn note_expired(&self) {
        if self.shared.current_clock_ns() >= self.expires_at_ns {
            self.reservation.totals.expired.fetch_add(1, Ordering::AcqRel);
        }
    }
}
fn provider_resource(provider: &ObserverProviderEntry) -> Result<String, ObserverProducerDisposition> {
    match provider.tier {
        ObserverExecutionTier::LocalPureRustFmpk => Ok(provider.model.clone()),
        ObserverExecutionTier::OwnerHostedLanSidecar =>
            fss_vault::scope::canonicalize_observer_endpoint_scope(&provider.endpoint)
                .map_err(|_| ObserverProducerDisposition::GrantDenied),
        ObserverExecutionTier::ExternalCloudApi => Err(ObserverProducerDisposition::UnsupportedProvider),
    }
}
fn readiness_disposition(reason: &'static str) -> ObserverProducerDisposition {
    use ObserverProducerDisposition as D;
    match reason {
        "observer_disabled" | "observer_watch_missing" | "observer_watch_revoked" | "observer_local_only" => D::Disabled,
        "observer_shutdown" => D::Cancelled,
        "observer_rights_expired" | ERR_OBSERVER_LEASE_EXPIRED_001 => D::LeaseExpired,
        "observer_remote_price_missing" | "observer_remote_price_invalid"
        | "observer_remote_price_binding_mismatch" | "observer_price_not_yet_valid"
        | "observer_price_expired" | "observer_cloud_price_required"
        | "observer_cost_bound_required" => D::UnpricedProvider,
        "observer_reload_pending" | "observer_reset_pending" | "observer_status_busy" => D::StaleBinding,
        "observer_outside_schedule" => D::Held,
        _ => D::UnsupportedProvider,
    }
}

fn same_readiness(before: &ObserverFrameAdmission, after: &ObserverFrameAdmission) -> bool {
    before.mask_epoch == after.mask_epoch && before.provider_id == after.provider_id
        && before.watch_contract == after.watch_contract
        && before.estimated_cost_micro_usd == after.estimated_cost_micro_usd
        && before.deadline_ms == after.deadline_ms
        && before.credential_expires_at_ns == after.credential_expires_at_ns
}

impl ObserverSessionManager {
    /// Binds the immutable canonical owner cancellation fence before any source admission.
    /// A second, different fence or binding after queued work is refused.
    pub fn bind_source_cancellation(&mut self, signal: Arc<AtomicBool>) -> bool {
        if let Some(current) = &self.source_cancel { return Arc::ptr_eq(current, &signal); }
        if self.producer.status.frames_considered > 0 { return false; }
        self.source_cancel = Some(signal);
        self.shared.source_custody_required.store(true, Ordering::Release);
        true
    }
    /// Process-local progress. Queued work is never reported as delivered or retained footage.
    #[must_use]
    pub fn producer_status(&self) -> ObserverProducerStatus {
        let mut status = self.producer.status.clone();
        status.pending_frames = self.producer.totals.frames.load(Ordering::Acquire);
        status.pending_bytes = self.producer.totals.bytes.load(Ordering::Acquire);
        status.peak_pending_bytes = self.producer.totals.peak.load(Ordering::Acquire);
        status.frames_expired = self.producer.totals.expired.load(Ordering::Acquire);
        status
    }
    fn record_producer_result(&mut self, disposition: ObserverProducerDisposition) {
        if disposition == ObserverProducerDisposition::Submitted {
            self.producer.status.frames_submitted = self.producer.status.frames_submitted.saturating_add(1);
            self.producer.status.retained_source_submissions = self.producer.status.retained_source_submissions.saturating_add(1);
        } else {
            self.producer.status.frames_refused = self.producer.status.frames_refused.saturating_add(1);
        }
        // The sole upstream caller emits one coalesced native refusal if this call fails.
        self.producer.status.last_disposition = Some(disposition);
    }

    /// Reserve worker memory after the sole producer has verified exact native custody.
    /// Runs before RGB conversion; GOP waiting has its own separate 16MiB queue.
    /// The caller records the returned fixed refusal through the native event route.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn reserve_retained_frame(
        &mut self, frame: &CameraFrame, binding: &MaskBinding,
        active: &ObserverFrameAdmission, source_custody: SourceCustodyToken,
        now_ns: i128, cx: &AuthorityCx, tree: &RegionTree,
    ) -> Result<ProductionObserverTicket, &'static str> {
        self.producer.status.frames_considered = self.producer.status.frames_considered.saturating_add(1);
        self.reserve_retained_inner(frame, binding, active, source_custody, now_ns, cx, tree).map_err(|disposition| {
            self.record_producer_result(disposition);
            disposition.reason()
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn reserve_retained_inner(
        &mut self, frame: &CameraFrame, binding: &MaskBinding,
        active: &ObserverFrameAdmission, source_custody: SourceCustodyToken,
        now_ns: i128, cx: &AuthorityCx, tree: &RegionTree,
    ) -> Result<ProductionObserverTicket, ObserverProducerDisposition> {
        use ObserverProducerDisposition as D;
        // The token was sampled before the exact retained-source proof. A deletion
        // between proof and reservation must not mint a fresh admission epoch.
        if !source_custody.is_current() || !source_custody.matches_source(frame, binding) {
            return Err(D::StaleBinding);
        }
        let source_cancel = self.source_cancel.as_ref().ok_or(D::GrantDenied)?.clone();
        if source_cancel.load(Ordering::Acquire) || cx.is_cancel_requested(tree).unwrap_or(true) {
            return Err(D::Cancelled);
        }
        self.shared.advance_clock_floor(now_ns);
        let now_ns = now_ns.max(self.shared.current_clock_ns());
        let readiness = self.frame_admission(frame.sensor_id.as_str(), now_ns).map_err(readiness_disposition)?;
        if !same_readiness(active, &readiness) { return Err(D::StaleBinding); }
        let watch = &readiness.watch_contract;
        if watch.mode == ObserverOperatingMode::InvestigationOnDemand { return Err(D::Held); }
        let rights_expiry = watch.rights_lease_expires_at_ns.map(i128::from)
            .filter(|&expiry| now_ns < expiry).ok_or(D::LeaseExpired)?;
        if !matches!(binding, MaskBinding::Policy(_)) { return Err(D::NoMaskPolicy); }
        let provider = self.current_config.as_ref().and_then(|config| config.provider(&readiness.provider_id))
            .ok_or(D::UnsupportedProvider)?.clone();
        if !matches!(provider.driver_id.as_str(), LOCAL_FMPK_DRIVER_ID | SYSTEMONE_LAN_DRIVER_ID | OPENAI_COMPAT_DRIVER_ID) {
            return Err(D::UnsupportedProvider);
        }
        if cx.require_grant_for(RuntimeGrant::ReadMedia, frame.sensor_id.as_str()).is_err()
            || cx.require_grant_for(RuntimeGrant::ModelInfer, &provider_resource(&provider)?).is_err()
        { return Err(D::GrantDenied); }
        let rgb_bytes = u64::from(frame.dimensions[0]).checked_mul(u64::from(frame.dimensions[1]))
            .and_then(|n| n.checked_mul(3)).filter(|&n| n > 0 && n <= MAX_FRAME_BYTES)
            .ok_or(D::FrameTooLarge)?;
        if frame.dimensions.iter().any(|&edge| edge == 0 || edge > 4096) { return Err(D::FrameTooLarge); }
        let policy = if let Some(registry) = &self.live_redaction_registry {
            let resolved = registry.get(frame.sensor_id.as_str()).ok_or(D::NoMaskPolicy)?;
            if resolved.mask_binding != *binding || !matches!(resolved.coverage,
                EgressCoverageGate::Covered | EgressCoverageGate::PrivacyMasked) { return Err(D::StaleBinding); }
            resolved.policy
        } else { EgressFirewallPolicy::default() };
        if (!watch.extra_mask_digests.is_empty()
            && policy.egress_extra_mask_digest() != watch.canonical_extra_mask_digest())
            || (watch.osd_ignore_digest != ObserverWatchContractEntry::empty_osd_ignore_digest()
                && policy.osd_ignore_digest() != watch.osd_ignore_digest)
            || policy.validate().is_err() { return Err(D::StaleBinding); }
        if let Some(&(generation, sequence, previous)) = self.producer.last_submitted.get(frame.sensor_id.as_str()) {
            let interval = if watch.mode == ObserverOperatingMode::HeartbeatSampled {
                i128::from(watch.heartbeat_interval_ms).saturating_mul(NS_PER_MS)
            } else { 1_000_000_000_000_i128 / i128::from(watch.target_fps_millihz.max(1)) };
            if frame.stream_generation == generation && (frame.sequence <= sequence || now_ns.saturating_sub(previous) < interval) {
                return Err(D::NotDue);
            }
        }
        // A legitimate GOP wait does not consume the separate model request deadline.
        let source_max_age = watch.max_gap_for_memory_ns.min(10 * NS_PER_SEC);
        let expires_at_ns = frame.host_receive_ns.saturating_add(source_max_age)
            .min(now_ns.saturating_add(i128::from(readiness.deadline_ms) * NS_PER_MS))
            .min(rights_expiry).min(readiness.credential_expires_at_ns.unwrap_or(i128::MAX))
            .min(provider.pricing.as_ref().map_or(
                i128::MAX,
                |pricing| i128::from(pricing.valid_until_ns),
            ));
        if frame.host_receive_ns > now_ns || now_ns >= expires_at_ns { return Err(D::DeadlineExpired); }
        let reserved_bytes = if frame.pixels.channels() == 1 { rgb_bytes + rgb_bytes / 3 } else { rgb_bytes };
        let reservation = self.producer.reserve(frame.sensor_id.as_str(), reserved_bytes).ok_or(D::Backpressure)?;
        Ok(ProductionObserverTicket {
            sensor_id: frame.sensor_id.clone(), stream_generation: frame.stream_generation,
            sequence: frame.sequence, source_digest: frame.source_digest, dimensions: frame.dimensions,
            rgb_bytes, source_cancel, source_custody, captured_at_ns: frame.host_receive_ns,
            mask_binding: binding.clone(), policy, readiness, provider, admitted_at_ns: now_ns,
            expires_at_ns, shared: self.shared.clone(), reservation,
        })
    }

    /// Transfers the sole producer's validated RGB derivative under its immutable reservation.
    /// The caller records a genuine refusal once; routine sampling does not create uncertainty.
    pub(crate) fn submit_retained_frame_nonblocking(
        &mut self,
        input: ObserverFrameInput,
        ticket: ProductionObserverTicket,
        now_ns: i128,
        cx: &AuthorityCx,
        tree: &RegionTree,
    ) -> ObserverProducerDisposition {
        use ObserverProducerDisposition as D;
        let sensor = ticket.sensor_id.as_str().to_owned();
        let generation = ticket.stream_generation;
        let sequence = ticket.sequence;
        let now_ns = now_ns.max(self.shared.current_clock_ns());
        let result = (|| -> Result<(), D> {
            if cx.is_cancel_requested(tree).unwrap_or(true)
                || ticket.source_cancel.load(Ordering::Acquire)
            {
                return Err(D::Cancelled);
            }
            if !ticket.is_current(now_ns) {
                return Err(if now_ns >= ticket.expires_at_ns {
                    D::DeadlineExpired
                } else {
                    D::StaleBinding
                });
            }
            let active = self.frame_admission(&sensor, now_ns).map_err(readiness_disposition)?;
            if !same_readiness(&ticket.readiness, &active)
                || self.current_config.as_ref().and_then(|config| config.provider(&active.provider_id))
                    != Some(&ticket.provider)
            {
                return Err(D::StaleBinding);
            }
            if cx.require_grant_for(RuntimeGrant::ReadMedia, &sensor).is_err()
                || cx.require_grant_for(RuntimeGrant::ModelInfer,
                    &provider_resource(&ticket.provider)?).is_err()
            {
                return Err(D::GrantDenied);
            }
            let expected_key = PreRollSlotKey {
                mask_binding_digest: ticket.mask_binding.digest(),
                egress_extra_mask_digest: ticket.policy.egress_extra_mask_digest(),
                osd_ignore_digest: ticket.policy.osd_ignore_digest(),
                source_dims: (ticket.dimensions[0], ticket.dimensions[1]),
                stream_generation: generation,
                source_frame_sequence: sequence,
                source_frame_digest: ticket.source_digest,
            };
            if input.sensor_id != ticket.sensor_id || input.pts_ns != ticket.captured_at_ns
                || input.key != expected_key || input.mask_epoch != active.mask_epoch
                || input.masked_downscaled_rgb.len() as u64 != ticket.rgb_bytes
                || input.estimated_cost_micro_usd != active.estimated_cost_micro_usd
                || input.investigation_active || !input.opt_out_requested
            {
                return Err(D::InvalidFrame);
            }
            let tx = self.cmd_tx.as_ref().ok_or(D::Cancelled)?;
            // Both input and reservation are owned by the command; every refusal or drop
            // zeroizes the derivative and returns the reserved bytes and frame slot.
            tx.try_send(ObserverCommand::ProductionFrame(input, ticket)).map_err(|_| {
                if let Some(control) = self.shared.cameras.get(&sensor) {
                    control.dropped_queue.fetch_add(1, Ordering::AcqRel);
                }
                D::Backpressure
            })
        })();
        let disposition = match result {
            Ok(()) => {
                self.producer.last_submitted.insert(sensor.clone(), (generation, sequence, now_ns));
                self.last_frame_refusal.remove(&sensor);
                D::Submitted
            }
            Err(disposition) => disposition,
        };
        self.record_producer_result(disposition);
        disposition
    }

}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn camera_and_site_reservations_release_on_every_drop() -> Result<(), &'static str> {
        let mut state = ObserverProducerState::default();
        let a = state.reserve("sensor:a", 4 * 1024 * 1024).ok_or("first reservation failed")?;
        let b = state.reserve("sensor:a", 4 * 1024 * 1024).ok_or("second reservation failed")?;
        assert!(state.reserve("sensor:a", 1).is_none());
        let c = state.reserve("sensor:b", 6 * 1024 * 1024).ok_or("other camera reservation failed")?;
        assert!(state.reserve("sensor:c", 3 * 1024 * 1024).is_none());
        assert_eq!(state.totals.bytes.load(Ordering::Acquire), 14 * 1024 * 1024);
        drop(a); drop(b); drop(c);
        assert_eq!(state.totals.bytes.load(Ordering::Acquire), 0);
        assert_eq!(state.totals.frames.load(Ordering::Acquire), 0);
        assert!(state.reserve("sensor:c", 12 * 1024 * 1024).is_some());
        Ok(())
    }
    #[test]
    fn reservation_overflow_never_wraps() {
        let counter = AtomicU64::new(u64::MAX - 1);
        assert!(!reserve(&counter, 2, u64::MAX));
        assert_eq!(counter.load(Ordering::Acquire), u64::MAX - 1);
    }
}
