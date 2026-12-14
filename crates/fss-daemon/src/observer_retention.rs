#![forbid(unsafe_code)]
//! Bounded, process-local admission for canonical observer metadata.
//!
//! Each drained group is immutable after admission and published atomically. This preserves
//! retries and conservatively handles priority lifecycle events overtaking accepted beats.
//! The queue holds scalar metadata only; it is not a durable spool or transcript store.

use std::collections::VecDeque;

use fss_core::{ContentDigest, SensorId, TimestampNs};
use fss_projection_store::ProjectionAnchor;
use fss_reference::observer_cognition::retained::{
    RetainedObserverBeatMetadata, RetainedObserverEvent, RetainedObserverEventKind,
};

use crate::observer_supervisor::{
    MAX_OBSERVER_EVENTS_PER_TICK, ObserverInboundBeat, ObserverSupervisorEvent,
};

/// Admission reserves two groups for process boundaries, independent of ordinary saturation.
pub(crate) const MAX_PENDING_OBSERVER_GROUPS: usize = 8;
const MAX_REGULAR_GROUPS: usize = MAX_PENDING_OBSERVER_GROUPS - 2;
const MAX_PENDING_BYTES: usize = 4 * 1024 * 1024;
const MAX_GROUP_BYTES: usize = 1024 * 1024;
const MAX_BOUNDARY_BYTES: usize = 4 * 1024;
const MAX_REGULAR_BYTES: usize = MAX_PENDING_BYTES - 2 * MAX_BOUNDARY_BYTES;

const STARTUP_GAP: &str = "observer_process_start_continuity_unknown";
const SHUTDOWN_GAP: &str = "observer_process_shutdown_continuity_unknown";
const DROPPED_GAP: &str = "observer_events_not_retained";
const ORDER_GAP: &str = "observer_queue_order_unverified";
const INVALID_EVENT_GAP: &str = "observer_event_invalid";
const INVALID_SENSOR_GAP: &str = "observer_sensor_invalid";
const MISSING_RECEIPT_GAP: &str = "observer_beat_receipt_missing";
const RECEIPT_MISMATCH_GAP: &str = "observer_beat_receipt_mismatch";
const INVALID_RECEIPT_GAP: &str = "observer_beat_receipt_invalid";
const CURRENTNESS_GAP: &str = "observer_beat_currentness_refused";

/// Inspectable process-local observer retention progress, separate from source recording.
/// Publication acknowledges scalar metadata only, never answer, transcript or source custody.
/// These counters are not authenticated by the daemon's storage/region shutdown digest.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ObserverRetentionStatus {
    /// Immutable groups awaiting native publication.
    pub pending_groups: usize,
    /// Retained metadata records awaiting native publication.
    pub pending_records: usize,
    /// Encoded bytes charged against the bounded pending buffer.
    pub pending_bytes: usize,
    /// Known omitted outcomes represented by pending gaps, plus losses awaiting gap admission.
    pub pending_dropped_events: u64,
    /// Known omissions not yet represented by any admitted gap.
    pub unreported_dropped_events: u64,
    /// Cumulative known outcomes replaced by a gap or lost at a bounded admission queue.
    pub dropped_events: u64,
    /// Records acknowledged by native publication, including idempotent repeated identities.
    pub published_records: u64,
    /// Failed native publication attempts. The original pending group remains intact.
    pub publication_failures: u64,
    /// True while subsequent drained groups may contain outcomes overtaken by lifecycle events.
    pub queue_order_unverified: bool,
    /// Fixed, non-secret diagnostic. Cleared only after pending work and known losses settle.
    pub last_error: Option<&'static str>,
}

impl ObserverRetentionStatus {
    /// Renders process-local diagnostics without source, provider, answer or credential content.
    #[must_use]
    pub fn to_json(&self) -> String {
        let error = self.last_error.map_or_else(
            || "null".to_owned(),
            |code| format!("\"{}\"", crate::telemetry::escape_json(code)),
        );
        format!(
            concat!(
                "{{\"schema\":\"fss.observer_retention_status.v1\",\"durable\":false,",
                "\"retained_content\":\"scalar_metadata\",\"pending_groups\":{},",
                "\"pending_records\":{},\"pending_bytes\":{},\"pending_dropped_events\":{},",
                "\"unreported_dropped_events\":{},\"dropped_events\":{},",
                "\"published_records\":{},\"publication_failures\":{},",
                "\"queue_order_unverified\":{},\"last_error\":{}}}"
            ),
            self.pending_groups,
            self.pending_records,
            self.pending_bytes,
            self.pending_dropped_events,
            self.unreported_dropped_events,
            self.dropped_events,
            self.published_records,
            self.publication_failures,
            self.queue_order_unverified,
            error,
        )
    }
}

/// The exact basis and observation time are frozen before the first publication attempt.
pub(crate) struct ObserverRetentionContext<'a> {
    pub(crate) site_id: &'a str,
    pub(crate) daemon_id: &'a str,
    pub(crate) evidence_basis: ProjectionAnchor,
    pub(crate) recorded_at_ns: TimestampNs,
}

impl ObserverRetentionContext<'_> {
    fn record(&self, event: RetainedObserverEventKind) -> RetainedObserverEvent {
        RetainedObserverEvent {
            site_id: self.site_id.to_owned(),
            daemon_id: self.daemon_id.to_owned(),
            evidence_basis: self.evidence_basis,
            recorded_at_ns: self.recorded_at_ns,
            event,
        }
    }
}

struct PendingGroup {
    records: Vec<RetainedObserverEvent>,
    identities: Vec<ContentDigest>,
    bytes: usize,
    dropped_events: u64,
}

/// Owned by the supervisor. It never blocks on provider work or discards a failed front group.
#[derive(Default)]
pub(crate) struct ObserverRetentionState {
    pending: VecDeque<PendingGroup>,
    pending_bytes: usize,
    unreported_dropped_events: u64,
    dropped_events: u64,
    last_manager_dropped: u64,
    queue_order_unverified: bool,
    published_records: u64,
    publication_failures: u64,
    last_error: Option<&'static str>,
}

impl ObserverRetentionState {
    pub(crate) fn status(&self) -> ObserverRetentionStatus {
        ObserverRetentionStatus {
            pending_groups: self.pending.len(),
            pending_records: self.pending.iter().map(|group| group.records.len()).sum(),
            pending_bytes: self.pending_bytes,
            pending_dropped_events: self.pending.iter().fold(
                self.unreported_dropped_events,
                |count, group| count.saturating_add(group.dropped_events),
            ),
            unreported_dropped_events: self.unreported_dropped_events,
            dropped_events: self.dropped_events,
            published_records: self.published_records,
            publication_failures: self.publication_failures,
            queue_order_unverified: self.queue_order_unverified,
            last_error: self.last_error,
        }
    }

    /// Every process start invalidates older context, including starts with observers disabled.
    pub(crate) fn retain_startup(&mut self, context: &ObserverRetentionContext<'_>) {
        self.retain_boundary(context, STARTUP_GAP);
    }

    /// Joining the manager can consume an uninspected final tail. Its extent is explicitly unknown.
    pub(crate) fn retain_shutdown(&mut self, context: &ObserverRetentionContext<'_>) {
        self.retain_boundary(context, SHUTDOWN_GAP);
    }

    fn retain_boundary(&mut self, context: &ObserverRetentionContext<'_>, reason: &'static str) {
        let lost = self.unreported_dropped_events;
        let boundary = context.record(gap(None, reason, 0));
        let mut records = vec![boundary.clone()];
        if lost != 0 {
            records.push(context.record(gap(None, DROPPED_GAP, lost)));
        }
        if self.admit(records, lost, true) {
            self.unreported_dropped_events = 0;
        } else if lost == 0 || !self.admit(vec![boundary], 0, true) {
            self.note_loss(1);
        }
        // If known-loss detail overlaps an earlier frozen group, retain the standalone
        // process invalidation. The exact known count remains visibly unreported until
        // a distinct future group can admit it; an unknown-extent boundary is still honest.
    }

    /// Scalar-admission fixture entrypoint. Production always supplies its live epoch fence.
    #[cfg(test)]
    pub(crate) fn retain_drain(
        &mut self,
        context: &ObserverRetentionContext<'_>,
        events: Vec<ObserverSupervisorEvent>,
        manager_dropped: u64,
    ) {
        self.retain_drain_checked(context, events, manager_dropped, |_, _| true);
    }

    /// Retains one entire bounded drain after checking accepted beats at consumption.
    /// Lifecycle and accepted metadata stay in the same immutable group; a stale beat becomes
    /// a scoped gap without weakening the queue-order uncertainty or retry rules.
    pub(crate) fn retain_drain_checked(
        &mut self,
        context: &ObserverRetentionContext<'_>,
        events: Vec<ObserverSupervisorEvent>,
        manager_dropped: u64,
        mut beat_is_current: impl FnMut(&str, &ObserverInboundBeat) -> bool,
    ) {
        let newly_dropped = manager_dropped.saturating_sub(self.last_manager_dropped);
        self.last_manager_dropped = manager_dropped;
        self.note_loss(newly_dropped);

        let event_count = events.len();
        let admitted_count = event_count.min(MAX_OBSERVER_EVENTS_PER_TICK);
        self.note_loss(as_count(event_count.saturating_sub(admitted_count)));

        // Priority lifecycle events can overtake more than one normal drain. A full drain does
        // not establish that the old queue tail is exhausted. Keep an invalidating gap on every
        // affected group through the first short drain; conservative staleness is intentional.
        let uncertain = self.queue_order_unverified
            || newly_dropped != 0
            || event_count > MAX_OBSERVER_EVENTS_PER_TICK
            || events.iter().any(|event| {
                matches!(
                    event,
                    ObserverSupervisorEvent::CameraReset { .. }
                        | ObserverSupervisorEvent::ProviderSwitched { .. }
                )
            });
        self.queue_order_unverified =
            uncertain && event_count >= MAX_OBSERVER_EVENTS_PER_TICK;

        if event_count == 0 && self.unreported_dropped_events == 0 && !uncertain {
            return;
        }
        let mut records = Vec::with_capacity(admitted_count + 2);
        let mut malformed = 0_u64;
        for event in events.into_iter().take(MAX_OBSERVER_EVENTS_PER_TICK) {
            let (record, replaced) =
                if let ObserverSupervisorEvent::BeatAccepted { sensor_id, beat } = &event
                    && !beat_is_current(sensor_id, beat)
                {
                    let sensor = SensorId::parse(sensor_id.as_str()).ok();
                    (context.record(gap(sensor, CURRENTNESS_GAP, 1)), true)
                } else {
                    retain_event(context, event)
                };
            malformed = malformed.saturating_add(u64::from(replaced));
            records.push(record);
        }
        let lost = self.unreported_dropped_events;
        if lost != 0 {
            records.push(context.record(gap(None, DROPPED_GAP, lost)));
        }
        if uncertain {
            records.push(context.record(gap(None, ORDER_GAP, 0)));
        }

        if self.admit(records, lost.saturating_add(malformed), false) {
            self.unreported_dropped_events = 0;
            self.dropped_events = self.dropped_events.saturating_add(malformed);
        } else {
            // No member is published separately: the missing group may itself contain a reset.
            self.note_loss(as_count(admitted_count));
            self.queue_order_unverified = true;
        }
    }

    fn note_loss(&mut self, count: u64) {
        self.unreported_dropped_events = self.unreported_dropped_events.saturating_add(count);
        self.dropped_events = self.dropped_events.saturating_add(count);
    }

    fn admit(
        &mut self,
        records: Vec<RetainedObserverEvent>,
        dropped_events: u64,
        boundary: bool,
    ) -> bool {
        let records = coalesce_gaps(records);
        if records.is_empty() {
            return true;
        }
        let group_limit = if boundary { MAX_BOUNDARY_BYTES } else { MAX_GROUP_BYTES };
        let mut bytes = 0_usize;
        let mut identities = Vec::with_capacity(records.len());
        for record in &records {
            let Ok(encoded) = record.encode() else {
                self.last_error = Some("observer_retention.invalid_metadata");
                return false;
            };
            let identity = ContentDigest::sha256(&encoded);
            // An identical identity in another pending group would later form a mixed
            // committed/new set. Refuse this whole new group and report its known loss.
            // This also bounds behavior for callers that reuse a tick timestamp.
            if self.pending.iter().any(|group| group.identities.contains(&identity)) {
                self.last_error = Some("observer_retention.identity_overlap");
                return false;
            }
            identities.push(identity);
            bytes = bytes.saturating_add(encoded.len());
            if bytes > group_limit {
                self.last_error = Some("observer_retention.group_limit");
                return false;
            }
        }
        let (group_cap, byte_cap) = if boundary {
            (MAX_PENDING_OBSERVER_GROUPS, MAX_PENDING_BYTES)
        } else {
            (MAX_REGULAR_GROUPS, MAX_REGULAR_BYTES)
        };
        if self.pending.len() >= group_cap
            || self.pending_bytes.saturating_add(bytes) > byte_cap
        {
            self.last_error = Some("observer_retention.buffer_full");
            return false;
        }
        self.pending_bytes += bytes;
        self.pending.push_back(PendingGroup { records, identities, bytes, dropped_events });
        true
    }

    /// Attempts at most one native publication. Errors never release or rebase pending records.
    pub(crate) fn flush_one<E>(
        &mut self,
        publish: impl FnOnce(&[RetainedObserverEvent]) -> Result<(), E>,
    ) -> bool {
        let Some(group) = self.pending.front() else {
            return false;
        };
        if publish(&group.records).is_err() {
            self.publication_failures = self.publication_failures.saturating_add(1);
            self.last_error = Some("observer_retention.publication_failed");
            return false;
        }
        if let Some(group) = self.pending.pop_front() {
            self.pending_bytes = self.pending_bytes.saturating_sub(group.bytes);
            self.published_records = self.published_records.saturating_add(as_count(group.records.len()));
        }
        if self.pending.is_empty() && self.unreported_dropped_events == 0 {
            self.last_error = None;
        }
        true
    }
}

// Repeated malformed outcomes can produce identical gap records. Native publication deduplicates
// content identities, so combine their known counts before hashing instead of losing omissions.
fn coalesce_gaps(records: Vec<RetainedObserverEvent>) -> Vec<RetainedObserverEvent> {
    let mut output: Vec<RetainedObserverEvent> = Vec::with_capacity(records.len());
    for record in records {
        if let RetainedObserverEventKind::Gap { sensor_id, reason, dropped_count } = &record.event {
            let existing = output.iter_mut().find(|existing| {
                matches!(
                    &existing.event,
                    RetainedObserverEventKind::Gap { sensor_id: other_sensor, reason: other_reason, .. }
                        if sensor_id == other_sensor && reason == other_reason
                )
            });
            if let Some(existing) = existing
                && let RetainedObserverEventKind::Gap { dropped_count: other_count, .. } = &mut existing.event
            {
                *other_count = if *other_count == 0 || *dropped_count == 0 {
                    0
                } else {
                    other_count.saturating_add(*dropped_count)
                };
                continue;
            }
        }
        output.push(record);
    }
    output
}

fn as_count(value: usize) -> u64 {
    u64::try_from(value).unwrap_or(u64::MAX)
}

fn gap(sensor_id: Option<SensorId>, reason: &'static str, dropped_count: u64) -> RetainedObserverEventKind {
    RetainedObserverEventKind::Gap {
        sensor_id,
        reason: reason.to_owned(),
        dropped_count,
    }
}

fn retain_event(
    context: &ObserverRetentionContext<'_>,
    event: ObserverSupervisorEvent,
) -> (RetainedObserverEvent, bool) {
    let sensor_text = match &event {
        ObserverSupervisorEvent::SessionOpened { sensor_id, .. }
        | ObserverSupervisorEvent::CameraReset { sensor_id, .. }
        | ObserverSupervisorEvent::BeatAccepted { sensor_id, .. }
        | ObserverSupervisorEvent::StaleBeatDropped { sensor_id, .. }
        | ObserverSupervisorEvent::BudgetExceeded { sensor_id, .. }
        | ObserverSupervisorEvent::ProviderSwitched { sensor_id, .. }
        | ObserverSupervisorEvent::FrameRefused { sensor_id, .. } => sensor_id,
        ObserverSupervisorEvent::AdjudicationCompleted(result) => &result.sensor_id,
    };
    let Ok(sensor_id) = SensorId::parse(sensor_text.as_str()) else {
        return (context.record(gap(None, INVALID_SENSOR_GAP, 1)), true);
    };
    let (kind, replaced) = match event {
        ObserverSupervisorEvent::SessionOpened { provider_id, session_id, memory_epoch, .. } => (
            RetainedObserverEventKind::SessionOpened { sensor_id, provider_id, session_id, memory_epoch },
            false,
        ),
        ObserverSupervisorEvent::CameraReset { reason, memory_epoch, mask_epoch, .. } => (
            RetainedObserverEventKind::CameraReset { sensor_id, reason, memory_epoch, mask_epoch },
            false,
        ),
        ObserverSupervisorEvent::BeatAccepted { beat, .. } => {
            let Some(receipt) = beat.receipt else {
                return (context.record(gap(Some(sensor_id), MISSING_RECEIPT_GAP, 1)), true);
            };
            if receipt.sensor_id != sensor_id
                || receipt.session_id != beat.session_id
                || receipt.memory_epoch != beat.memory_epoch
                || receipt.mask_binding_digest != beat.mask_binding_digest
                || receipt.egress_extra_mask_digest != beat.egress_extra_mask_digest
                || receipt.osd_ignore_digest != beat.osd_ignore_digest
                // The worker may already have charged the admitted send estimate. The
                // envelope carries only the additional amount; metadata preserves total cost.
                || beat.billable_micro_usd > receipt.cost_micro_usd
                || receipt.input_tokens.saturating_add(receipt.output_tokens) != beat.billable_tokens
                || receipt.reasoning_tokens.unwrap_or(0) != beat.reasoning_tokens_unbilled
            {
                return (context.record(gap(Some(sensor_id), RECEIPT_MISMATCH_GAP, 1)), true);
            }
            match RetainedObserverBeatMetadata::from_receipt(&receipt) {
                Ok(metadata) => (RetainedObserverEventKind::BeatAccepted(metadata), false),
                Err(_) => return (context.record(gap(Some(sensor_id), INVALID_RECEIPT_GAP, 1)), true),
            }
        }
        ObserverSupervisorEvent::StaleBeatDropped {
            beat_session_id, beat_memory_epoch, expected_memory_epoch, ..
        } => (
            RetainedObserverEventKind::StaleBeatDropped {
                sensor_id, beat_session_id, beat_memory_epoch, expected_memory_epoch,
            },
            false,
        ),
        ObserverSupervisorEvent::BudgetExceeded { error_id, rung, .. } => (
            RetainedObserverEventKind::BudgetExceeded {
                sensor_id, error_id: error_id.to_owned(), rung,
            },
            false,
        ),
        ObserverSupervisorEvent::ProviderSwitched { provider_id, .. } => (
            RetainedObserverEventKind::ProviderSwitched { sensor_id, provider_id },
            false,
        ),
        ObserverSupervisorEvent::FrameRefused { error_id, .. } => (
            gap(Some(sensor_id), error_id, 1),
            true,
        ),
        ObserverSupervisorEvent::AdjudicationCompleted(result) => (
            // The live result has no witnessed recommendation receipt, even when accepted=true.
            RetainedObserverEventKind::AdjudicationRefused {
                sensor_id,
                request_id: result.request_id,
                reason: "observer_adjudication_witness_unavailable".to_owned(),
            },
            false,
        ),
    };
    let mut record = context.record(kind);
    if record.validate().is_err() {
        record.event = gap(record.sensor_id().cloned(), INVALID_EVENT_GAP, 1);
        return (record, true);
    }
    (record, replaced)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::observer_supervisor::{ObserverAdjudicationResult, ObserverInboundBeat};
    use fss_core::{
        BoundAnswer, CaptureInterval, ClockBasis, ContentDigest, KnowledgeState,
        ObserverAnswerValue, ObserverBeatReceipt, ObserverExecutionTier, ObserverLineage,
        ObserverPlaneLocks, ObserverResetReason, ProvenanceClass, ProviderRetentionClass,
    };
    use fss_reference::ingest::privacy_mask::binding_digest;

    type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
    const PRIVATE_ANSWER: &str = "provider-private-answer-never-return-this";

    fn sensor() -> TestResult<SensorId> {
        Ok(SensorId::parse("sensor:front")?)
    }

    fn context(sequence: u64, time: i128) -> ObserverRetentionContext<'static> {
        ObserverRetentionContext {
            site_id: "site:observer-retention",
            daemon_id: "daemon:observer-retention",
            evidence_basis: ProjectionAnchor {
                commit_sequence: sequence,
                authority_root: ContentDigest::sha256(b"authority"),
                history_root: ContentDigest::sha256(b"history"),
                high_water_digest: ContentDigest::sha256(b"batch"),
            },
            recorded_at_ns: TimestampNs(time),
        }
    }

    fn accepted(receipt: ObserverBeatReceipt) -> ObserverSupervisorEvent {
        ObserverSupervisorEvent::BeatAccepted {
            sensor_id: receipt.sensor_id.as_str().to_owned(),
            beat: ObserverInboundBeat {
                session_id: receipt.session_id.clone(),
                memory_epoch: receipt.memory_epoch,
                mask_binding_digest: receipt.mask_binding_digest,
                egress_extra_mask_digest: receipt.egress_extra_mask_digest,
                osd_ignore_digest: receipt.osd_ignore_digest,
                billable_micro_usd: receipt.cost_micro_usd,
                billable_tokens: receipt.input_tokens.saturating_add(receipt.output_tokens),
                reasoning_tokens_unbilled: receipt.reasoning_tokens.unwrap_or(0),
                receipt: Some(receipt),
                source_custody: None,
            },
        }
    }

    fn opened(index: usize) -> ObserverSupervisorEvent {
        ObserverSupervisorEvent::SessionOpened {
            sensor_id: "sensor:front".to_owned(),
            provider_id: "provider:fixture".to_owned(),
            session_id: format!("session:{index}"),
            memory_epoch: 1,
        }
    }

    fn contains_gap(records: &[RetainedObserverEvent], reason: &str, count: u64) -> bool {
        records.iter().any(|record| {
            matches!(&record.event, RetainedObserverEventKind::Gap {
                reason: actual, dropped_count, ..
            } if actual == reason && *dropped_count == count)
        })
    }

    fn encoded(records: &[RetainedObserverEvent]) -> TestResult<Vec<Vec<u8>>> {
        records.iter().map(|record| Ok(record.encode()?)).collect()
    }

    fn beat() -> TestResult<ObserverBeatReceipt> {
        Ok(ObserverBeatReceipt {
            session_id: "session:before-reset".to_owned(),
            memory_epoch: 1,
            question_epoch: 2,
            beat_seq: 3,
            sensor_id: sensor()?,
            frame_anchor_start: 10,
            frame_anchor_end: 11,
            source_frame_digest: ContentDigest::sha256(b"source-not-opened-by-metadata-reader"),
            redaction_receipt_digest: ContentDigest::sha256(b"lazy-firewall-proof-not-reconstructed"),
            mask_binding_digest: binding_digest(None),
            egress_extra_mask_digest: ContentDigest::sha256(b"extra-mask"),
            osd_ignore_digest: ContentDigest::sha256(b"osd"),
            question_contract_digest: ContentDigest::sha256(b"question-contract"),
            lineage: ObserverLineage {
                tier: ObserverExecutionTier::ExternalCloudApi,
                provider_id: "provider:fixture".to_owned(),
                requested_model: "model-v1".to_owned(),
                resolved_model: "model-v1".to_owned(),
                model_family: "family-v1".to_owned(),
                backbone_family: "backbone-v1".to_owned(),
                training_lineage: "training-v1".to_owned(),
                preprocess_id: "preprocess-v1".to_owned(),
                license_id: "fixture-terms".to_owned(),
                license_approved: true,
                commercial_use_allowed: true,
                terms_digest: ContentDigest::sha256(b"terms"),
                unpinned_lab_alias: false,
            },
            provenance: ProvenanceClass::VendorClaimed,
            knowledge_state: KnowledgeState::Estimated,
            stateful_memory_active: true,
            frames_in_memory_epoch: 11,
            capture: CaptureInterval::new(TimestampNs(10), TimestampNs(11))?,
            clock_basis: ClockBasis::Estimated,
            source_media_pts_ns: Some(10),
            capture_monotonic_ns: TimestampNs(10),
            answered_monotonic_ns: TimestampNs(15),
            observation_lag_ns: 5,
            reasoning_budget_ms: Some(20),
            provider_latency_ms: Some(2),
            provider_log_id: Some("provider-secret-log-id".to_owned()),
            provider_logging_opt_out_requested: true,
            provider_cache_opt_out_requested: true,
            provider_retention_contract: ProviderRetentionClass::ExternalOptOutRequestedNoZdr,
            cost_micro_usd: 123,
            input_tokens: 17,
            output_tokens: 5,
            reasoning_tokens: Some(9),
            answers: vec![BoundAnswer {
                question_id: "question:count".to_owned(),
                value: ObserverAnswerValue::number(None, PRIVATE_ANSWER, None)?,
            }],
            transcript_capsule_digest: Some(ContentDigest::sha256(b"transcript-not-opened")),
            plane_locks: ObserverPlaneLocks::all_locked(),
        })
    }

    #[test]
    fn accepted_metadata_omits_private_content_and_keeps_original_commitment() -> TestResult {
        let receipt = beat()?;
        let original_digest = receipt.receipt_digest();
        let transcript_digest = receipt.transcript_capsule_digest.ok_or("fixture transcript")?;
        let (retained, replaced) = retain_event(&context(7, 30), accepted(receipt));
        assert!(!replaced);
        let RetainedObserverEventKind::BeatAccepted(metadata) = &retained.event else {
            return Err("expected scalar accepted-beat metadata".into());
        };
        assert_eq!(metadata.original_receipt_digest, original_digest);
        assert_eq!(metadata.omitted_answer_count, 1);
        assert_eq!(metadata.cost_micro_usd, 123);
        let bytes = retained.encode()?;
        assert!(!bytes.windows(PRIVATE_ANSWER.len()).any(|part| part == PRIVATE_ANSWER.as_bytes()));
        assert!(!bytes.windows(b"provider-secret-log-id".len()).any(|part| part == b"provider-secret-log-id"));
        assert!(!bytes.windows(transcript_digest.bytes().len()).any(|part| part == transcript_digest.bytes().as_slice()));
        assert_eq!(RetainedObserverEvent::decode(&bytes)?, retained);
        Ok(())
    }

    #[test]
    fn missing_receipt_and_wrong_outer_sensor_become_explicit_scoped_gaps() -> TestResult {
        let mut missing = accepted(beat()?);
        if let ObserverSupervisorEvent::BeatAccepted { beat, .. } = &mut missing {
            beat.receipt = None;
        }
        let (record, replaced) = retain_event(&context(7, 30), missing);
        assert!(replaced);
        assert_eq!(record.sensor_id(), Some(&sensor()?));
        assert!(contains_gap(&[record], MISSING_RECEIPT_GAP, 1));

        let mut mismatch = accepted(beat()?);
        if let ObserverSupervisorEvent::BeatAccepted { sensor_id, .. } = &mut mismatch {
            *sensor_id = "sensor:other".to_owned();
        }
        let (record, replaced) = retain_event(&context(7, 30), mismatch);
        assert!(replaced);
        assert_eq!(record.sensor_id(), Some(&SensorId::parse("sensor:other")?));
        assert!(contains_gap(&[record], RECEIPT_MISMATCH_GAP, 1));
        Ok(())
    }

    #[test]
    fn unsupported_adjudication_never_invents_a_witness_or_retains_provider_error() -> TestResult {
        let event = ObserverSupervisorEvent::AdjudicationCompleted(ObserverAdjudicationResult {
            request_id: "request:review".to_owned(),
            sensor_id: "sensor:front".to_owned(),
            billable_micro_usd: 20,
            billable_tokens: 10,
            reasoning_tokens_unbilled: 3,
            accepted: true,
            error_id: Some("private-provider-response".to_owned()),
        });
        let (record, replaced) = retain_event(&context(7, 30), event);
        assert!(!replaced);
        assert!(matches!(&record.event, RetainedObserverEventKind::AdjudicationRefused {
            reason, ..
        } if reason == "observer_adjudication_witness_unavailable"));
        let bytes = record.encode()?;
        assert!(!bytes.windows(b"private-provider-response".len()).any(|part| part == b"private-provider-response"));
        Ok(())
    }

    #[test]
    fn failed_publication_retries_identical_bytes_without_rebasing_a_group() -> TestResult {
        let mut state = ObserverRetentionState::default();
        state.retain_drain(&context(7, 30), vec![opened(1), accepted(beat()?)], 0);
        let original = encoded(&state.pending.front().ok_or("pending group")?.records)?;
        assert!(!state.flush_one(|records| {
            assert_eq!(encoded(records).ok(), Some(original.clone()));
            Err("simulated storage failure")
        }));
        assert_eq!(state.status().pending_groups, 1);
        assert_eq!(state.status().publication_failures, 1);
        assert_eq!(state.status().last_error, Some("observer_retention.publication_failed"));

        state.retain_drain(&context(99, 900), vec![opened(2)], 0);
        assert!(state.flush_one(|records| {
            assert_eq!(encoded(records).ok(), Some(original.clone()));
            assert!(records.iter().all(|record| record.evidence_basis.commit_sequence == 7));
            assert!(records.iter().all(|record| record.recorded_at_ns == TimestampNs(30)));
            Ok::<(), ()>(())
        }));
        assert_eq!(state.status().pending_groups, 1);
        assert_eq!(state.status().published_records, 2);
        assert!(state.flush_one(|_| Ok::<(), ()>(())));
        assert_eq!(state.status().last_error, None);
        Ok(())
    }

    #[test]
    fn priority_reset_invalidates_accepted_beats_across_multiple_full_drains() -> TestResult {
        let mut state = ObserverRetentionState::default();
        let mut reset_group = vec![ObserverSupervisorEvent::CameraReset {
            sensor_id: "sensor:front".to_owned(),
            reason: ObserverResetReason::PrivacyMaskChanged,
            memory_epoch: 2,
            mask_epoch: 2,
        }];
        reset_group.extend((1..MAX_OBSERVER_EVENTS_PER_TICK).map(opened));
        state.retain_drain(&context(7, 30), reset_group, 0);
        assert!(state.status().queue_order_unverified);
        assert!(state.flush_one(|records| {
            assert!(contains_gap(records, ORDER_GAP, 0));
            Ok::<(), ()>(())
        }));

        let receipt = beat()?;
        state.retain_drain(
            &context(8, 40),
            (0..MAX_OBSERVER_EVENTS_PER_TICK).map(|_| accepted(receipt.clone())).collect(),
            0,
        );
        assert!(state.status().queue_order_unverified);
        assert!(state.flush_one(|records| {
            assert!(records.iter().any(|record| matches!(&record.event, RetainedObserverEventKind::BeatAccepted(_))));
            assert!(contains_gap(records, ORDER_GAP, 0));
            Ok::<(), ()>(())
        }));
        state.retain_drain(&context(9, 50), vec![accepted(receipt.clone())], 0);
        assert!(!state.status().queue_order_unverified);
        assert!(state.flush_one(|records| {
            assert!(contains_gap(records, ORDER_GAP, 0));
            Ok::<(), ()>(())
        }));

        state.retain_drain(&context(10, 60), vec![accepted(receipt)], 0);
        assert!(state.flush_one(|records| {
            assert!(!contains_gap(records, ORDER_GAP, 0));
            Ok::<(), ()>(())
        }));
        Ok(())
    }

    #[test]
    fn saturation_preserves_failed_front_and_reports_every_known_omission() -> TestResult {
        let mut state = ObserverRetentionState::default();
        for index in 0..MAX_REGULAR_GROUPS {
            state.retain_drain(&context(as_count(index), 30), vec![opened(index)], 0);
        }
        let original = encoded(&state.pending.front().ok_or("pending group")?.records)?;
        state.retain_drain(&context(50, 50), vec![opened(50)], 3);
        let saturated = state.status();
        assert_eq!(saturated.pending_groups, MAX_REGULAR_GROUPS);
        assert_eq!(saturated.unreported_dropped_events, 4);
        assert_eq!(saturated.dropped_events, 4);
        assert_eq!(saturated.last_error, Some("observer_retention.buffer_full"));
        assert!(saturated.pending_bytes <= MAX_PENDING_BYTES);
        assert!(!state.flush_one(|records| {
            assert_eq!(encoded(records).ok(), Some(original.clone()));
            Err("still unavailable")
        }));
        assert!(state.flush_one(|_| Ok::<(), ()>(())));
        state.retain_drain(&context(51, 60), Vec::new(), 3);
        assert_eq!(state.status().unreported_dropped_events, 0);
        assert_eq!(state.status().pending_dropped_events, 4);
        assert!(contains_gap(&state.pending.back().ok_or("loss group")?.records, DROPPED_GAP, 4));

        // Ordinary saturation cannot consume the reserved terminal-boundary capacity.
        state.retain_shutdown(&context(52, 70));
        assert!(contains_gap(&state.pending.back().ok_or("shutdown group")?.records, SHUTDOWN_GAP, 0));
        assert!(state.status().pending_groups <= MAX_PENDING_OBSERVER_GROUPS);
        for _ in 0..MAX_PENDING_OBSERVER_GROUPS {
            if !state.flush_one(|_| Ok::<(), ()>(())) {
                break;
            }
        }
        assert_eq!(state.status().pending_groups, 0);
        assert_eq!(state.status().pending_dropped_events, 0);
        assert_eq!(state.status().dropped_events, 4);
        assert_eq!(state.status().last_error, None);
        Ok(())
    }

    #[test]
    fn repeated_missing_receipts_keep_the_known_count_through_native_identity_dedup() -> TestResult {
        let mut events = Vec::new();
        for _ in 0..2 {
            let mut event = accepted(beat()?);
            if let ObserverSupervisorEvent::BeatAccepted { beat, .. } = &mut event {
                beat.receipt = None;
            }
            events.push(event);
        }
        let mut state = ObserverRetentionState::default();
        state.retain_drain(&context(7, 30), events, 0);
        assert_eq!(state.status().dropped_events, 2);
        assert_eq!(state.status().pending_records, 1);
        assert!(state.flush_one(|records| {
            assert!(contains_gap(records, MISSING_RECEIPT_GAP, 2));
            Ok::<(), ()>(())
        }));
        Ok(())
    }

    #[test]
    fn process_boundaries_are_site_scoped_and_never_claim_an_exact_unknown_tail() -> TestResult {
        let mut state = ObserverRetentionState::default();
        state.retain_startup(&context(7, 30));
        state.retain_shutdown(&context(8, 40));
        assert_eq!(state.status().pending_groups, 2);
        for expected in [STARTUP_GAP, SHUTDOWN_GAP] {
            assert!(state.flush_one(|records| {
                assert_eq!(records.len(), 1);
                assert!(matches!(&records[0].event, RetainedObserverEventKind::Gap {
                    sensor_id: None, reason, dropped_count: 0
                } if reason == expected));
                Ok::<(), ()>(())
            }));
        }
        let status = state.status();
        assert_eq!(status.published_records, 2);
        assert!(status.to_json().contains("\"durable\":false"));
        assert!(status.to_json().contains("\"retained_content\":\"scalar_metadata\""));
        Ok(())
    }

    #[test]
    fn repeated_context_never_queues_a_mixed_existing_and_new_publication_set() -> TestResult {
        let mut state = ObserverRetentionState::default();
        let mut first = vec![ObserverSupervisorEvent::CameraReset {
            sensor_id: "sensor:front".to_owned(),
            reason: ObserverResetReason::PrivacyMaskChanged,
            memory_epoch: 2,
            mask_epoch: 2,
        }];
        first.extend((1..MAX_OBSERVER_EVENTS_PER_TICK).map(opened));
        state.retain_drain(&context(7, 30), first, 0);
        let original = encoded(&state.pending.front().ok_or("pending group")?.records)?;
        assert!(!state.flush_one(|_| Err::<(), ()>(())));

        let receipt = beat()?;
        state.retain_drain(
            &context(7, 30),
            (0..MAX_OBSERVER_EVENTS_PER_TICK).map(|_| accepted(receipt.clone())).collect(),
            0,
        );
        assert_eq!(state.status().pending_groups, 1);
        assert_eq!(state.status().last_error, Some("observer_retention.identity_overlap"));
        assert_eq!(state.status().unreported_dropped_events, as_count(MAX_OBSERVER_EVENTS_PER_TICK));
        assert!(state.flush_one(|records| {
            assert_eq!(encoded(records).ok(), Some(original.clone()));
            Ok::<(), ()>(())
        }));

        state.retain_drain(&context(8, 40), Vec::new(), 0);
        assert!(state.flush_one(|records| {
            assert!(contains_gap(records, DROPPED_GAP, as_count(MAX_OBSERVER_EVENTS_PER_TICK)));
            assert!(contains_gap(records, ORDER_GAP, 0));
            Ok::<(), ()>(())
        }));
        assert_eq!(state.status().pending_dropped_events, 0);
        Ok(())
    }

    #[test]
    fn terminal_boundary_survives_known_loss_identity_overlap() -> TestResult {
        let mut state = ObserverRetentionState::default();
        state.retain_drain(&context(7, 30), Vec::new(), 3);
        // A second equal loss increment at the same basis/time overlaps the first gap.
        state.retain_drain(&context(7, 30), Vec::new(), 6);
        assert_eq!(state.status().unreported_dropped_events, 3);
        state.retain_shutdown(&context(7, 30));
        assert_eq!(state.status().pending_groups, 2);
        let terminal = &state.pending.back().ok_or("terminal group")?.records;
        assert_eq!(terminal.len(), 1);
        assert!(contains_gap(terminal, SHUTDOWN_GAP, 0));
        assert_eq!(state.status().pending_dropped_events, 6);
        assert_eq!(state.status().unreported_dropped_events, 3);

        assert!(state.flush_one(|_| Ok::<(), ()>(())));
        assert!(state.flush_one(|records| {
            assert!(contains_gap(records, SHUTDOWN_GAP, 0));
            Ok::<(), ()>(())
        }));
        assert_eq!(state.status().unreported_dropped_events, 3);
        state.retain_drain(&context(8, 40), Vec::new(), 6);
        assert!(state.flush_one(|records| {
            assert!(contains_gap(records, DROPPED_GAP, 3));
            Ok::<(), ()>(())
        }));
        assert_eq!(state.status().pending_dropped_events, 0);
        assert_eq!(state.status().dropped_events, 6);
        assert_eq!(state.status().last_error, None);
        Ok(())
    }

    #[test]
    fn invalid_identity_is_reported_without_rewriting_the_daemon_identity() -> TestResult {
        let mut state = ObserverRetentionState::default();
        let mut invalid = context(7, 30);
        invalid.daemon_id = "daemon:invalid\nidentity";
        state.retain_startup(&invalid);
        assert_eq!(state.status().pending_groups, 0);
        assert_eq!(state.status().unreported_dropped_events, 1);
        assert_eq!(state.status().last_error, Some("observer_retention.invalid_metadata"));
        assert!(!state.status().to_json().contains("invalid\nidentity"));
        Ok(())
    }
    #[test]
    fn checked_drain_keeps_refusals_and_current_beats_in_one_immutable_group() -> TestResult {
        let mut state = ObserverRetentionState::default();
        let stale = beat()?;
        let mut current = stale.clone();
        current.session_id = "session:current".to_owned();
        current.memory_epoch = 2;
        let current_digest = current.receipt_digest();
        let mut checks = 0_usize;
        state.retain_drain_checked(
            &context(7, 30),
            vec![
                ObserverSupervisorEvent::FrameRefused {
                    sensor_id: "sensor:front".to_owned(),
                    error_id: "local_fmpk_model_not_loaded",
                    memory_epoch: 1,
                    mask_epoch: 1,
                },
                accepted(stale),
                accepted(current),
            ],
            0,
            |sensor_id, inbound| {
                checks += 1;
                sensor_id == "sensor:front" && inbound.session_id == "session:current"
            },
        );
        assert_eq!(checks, 2);
        assert_eq!(state.status().pending_groups, 1);
        assert_eq!(state.status().dropped_events, 2);
        let records = &state.pending.front().ok_or("pending checked group")?.records;
        assert!(contains_gap(records, "local_fmpk_model_not_loaded", 1));
        assert!(contains_gap(records, CURRENTNESS_GAP, 1));
        assert_eq!(records.iter().filter_map(|record| record.event.receipt()).count(), 1);
        assert_eq!(
            records.iter().find_map(|record| record.event.receipt()).ok_or("current metadata")?.receipt_digest(),
            current_digest,
        );
        let original = encoded(records)?;
        assert!(!state.flush_one(|records| {
            assert_eq!(encoded(records).ok(), Some(original.clone()));
            Err("uncertain publication")
        }));
        assert!(state.flush_one(|records| {
            assert_eq!(encoded(records).ok(), Some(original.clone()));
            Ok::<(), ()>(())
        }));
        assert_eq!(state.status().published_records, 3);
        Ok(())
    }

    #[test]
    fn prepaid_envelope_keeps_total_receipt_cost_and_rejects_an_excess_charge() -> TestResult {
        let mut prepaid = accepted(beat()?);
        if let ObserverSupervisorEvent::BeatAccepted { beat, .. } = &mut prepaid {
            beat.billable_micro_usd = 23;
        }
        let (record, replaced) = retain_event(&context(7, 30), prepaid);
        assert!(!replaced);
        assert_eq!(record.event.receipt().ok_or("prepaid metadata")?.cost_micro_usd, 123);

        let mut excess = accepted(beat()?);
        if let ObserverSupervisorEvent::BeatAccepted { beat, .. } = &mut excess {
            beat.billable_micro_usd = 124;
        }
        let (record, replaced) = retain_event(&context(7, 30), excess);
        assert!(replaced);
        assert!(contains_gap(&[record], RECEIPT_MISMATCH_GAP, 1));
        Ok(())
    }

}
