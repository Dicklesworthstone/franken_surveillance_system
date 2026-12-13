#![forbid(unsafe_code)]
//! Incremental recovery of inert notification review work from canonical event history.
//!
//! Semantic plane: "authority".

use std::fs;
use std::io::Read;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use fss_core::{
    CanonicalEncoder, ContentDigest, DeltaPriority, EventHypothesis, EventId, EventKind,
    MeaningfulDeltaClass, TimestampNs,
};
use fss_projection_store::ProjectionStore;
use fss_reference::ingest::live_corroborate::LiveDecisionArtifacts;
use fss_reference::ingest::model_pool::StageDecision;
use fss_reference::notify::{DnsResolver, H3VisualAttachment, SystemDnsResolver};
use fss_reference::{
    DurableEffectJournal, ReferencePolicyAction, committed_reference_policy_action,
};
use fss_runtime::effect_journal::EffectPersistenceError;
use fss_vault::{
    EntropySource, LocalEncryptedVault, MAX_SECRET_BYTES, OsEntropy, SecretBytes, SecretError,
    SecretStore,
};

use crate::error::DaemonError;
use crate::notification_outbox::{NotificationCandidate, NotificationOutboxReport};
use crate::perception::PerceptionTickOutcome;
use crate::sensor::CameraFrame;
use crate::standing_alerts::{
    AlertPolicyBasis, StandingAlertDispatchReport, StandingAlertDispatcher, StandingAlertIntent,
    StandingDeliveryOutcome,
};
use crate::storage::StorageCommitReceipt;
use crate::supervisor::{DaemonShutdownReport, DaemonSupervisor};
use crate::telemetry::escape_json;

#[cfg(test)]
mod tests;

/// Base exponential backoff delay after a transient standing-alert vault unlock failure (`2s`).
const VAULT_UNLOCK_BACKOFF_BASE_NS: i128 = 2_000_000_000;
/// Maximum exponential backoff delay between transient standing-alert vault unlock retries (`60s`).
const VAULT_UNLOCK_BACKOFF_MAX_NS: i128 = 60_000_000_000;

/// Bounded exponential retry backoff and error-ID deduplication state for transient standing-alert
/// vault unlock failures so PBKDF2 is not re-run on every supervision tick.
#[derive(Debug, Default)]
struct VaultUnlockBackoff {
    vault_retry_after_ns: Option<TimestampNs>,
    vault_consecutive_failures: u32,
    last_vault_error_id: Option<String>,
}

impl VaultUnlockBackoff {
    fn is_backing_off(&self, now_ns: TimestampNs) -> bool {
        self.vault_retry_after_ns
            .is_some_and(|retry_after| now_ns.0 < retry_after.0)
    }

    fn record_success(&mut self) {
        self.vault_retry_after_ns = None;
        self.vault_consecutive_failures = 0;
        self.last_vault_error_id = None;
    }

    /// Records a transient unlock failure, updates the bounded `2s..=60s` exponential backoff
    /// schedule, and returns `true` iff `error_id` changed since the last emitted delta.
    fn record_failure(&mut self, now_ns: TimestampNs, error_id: &str) -> bool {
        let shift = self.vault_consecutive_failures.min(5);
        let multiplier = 1_i128 << shift;
        let delay_ns = VAULT_UNLOCK_BACKOFF_BASE_NS
            .saturating_mul(multiplier)
            .min(VAULT_UNLOCK_BACKOFF_MAX_NS);
        self.vault_consecutive_failures = self.vault_consecutive_failures.saturating_add(1);
        self.vault_retry_after_ns = Some(TimestampNs(now_ns.0.saturating_add(delay_ns)));
        let should_emit = self.last_vault_error_id.as_deref() != Some(error_id);
        if should_emit {
            self.last_vault_error_id = Some(error_id.to_owned());
        }
        should_emit
    }
}

/// Progress of a bounded event-ID sweep. This cursor is deliberately process-local: after
/// restart the canonical inventory is revisited and durable candidate commitments deduplicate.
#[derive(Debug, Default)]
pub(crate) struct NotificationScanState {
    pub(crate) cursor: Option<EventId>,
    pub(crate) completed_through: u64,
    pub(crate) sweep_started_at: Option<u64>,
    pub(crate) sweep_had_refusal: bool,
    pub(crate) refusal: Option<String>,
}

/// Inert review backlog and recovery progress, without notification effect authority.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NotificationOutboxStatus {
    /// `ready`, `poisoned` after a live custody failure, or `quarantined` after open failed.
    pub custody_state: &'static str,
    /// All retained incident identities, including withheld and terminal entries.
    /// Unknown while custody is quarantined or poisoned; never implies an empty backlog.
    pub retained_entries: Option<usize>,
    /// Entries whose last observed event was corroborated with a PrepareAlert decision.
    /// Unknown while custody is quarantined or poisoned.
    pub review_required_entries: Option<usize>,
    /// Canonical sequence at the start of the last fully completed inventory sweep.
    pub scanned_through_sequence: u64,
    /// Whether further event-ID pages remain in the current sweep.
    pub scan_in_progress: bool,
    /// Stable error identity preventing complete recovery or a durable observation.
    /// This is not a claim that canonical event publication failed.
    pub refusal: Option<String>,
}

impl NotificationOutboxStatus {
    /// Bounded secret-free diagnostic projection. Every count concerns retained observations.
    #[must_use]
    pub fn to_json(&self) -> String {
        let refusal = self.refusal.as_deref().map_or_else(
            || "null".to_owned(),
            |error| format!("\"{}\"", escape_json(error)),
        );
        let retained_entries = self
            .retained_entries
            .map_or_else(|| "null".to_owned(), |count| count.to_string());
        let review_required_entries = self
            .review_required_entries
            .map_or_else(|| "null".to_owned(), |count| count.to_string());
        format!(
            concat!(
                "{{\"custody_state\":\"{}\",\"retained_entries\":{},\"review_required_entries\":{},",
                "\"scanned_through_sequence\":{},\"scan_in_progress\":{},\"refusal\":{},",
                "\"dispatch_authority\":false,\"exact_current_event_revalidation_required\":true}}"
            ),
            self.custody_state,
            retained_entries,
            review_required_entries,
            self.scanned_through_sequence,
            self.scan_in_progress,
            refusal,
        )
    }
}

impl DaemonSupervisor {
    /// Inspects the live standing alert rule evaluator without stopping the daemon.
    #[must_use]
    pub fn standing_alerts(&self) -> &crate::standing_alerts::StandingAlertEngine {
        &self.standing_alerts
    }

    /// Drains admitted live standing alert intents queued since the previous drain without
    /// stopping the daemon.
    pub fn drain_pending_standing_alerts(
        &mut self,
    ) -> Vec<crate::standing_alerts::StandingAlertIntent> {
        self.standing_alerts.drain_pending()
    }

    /// Records the delivery outcome (`Delivered`, `Indeterminate`, or `FailedBeforeSend`) for a
    /// standing alert `(rule_id, event_id, revision)`, updating its circuit breaker while pinning
    /// `Indeterminate` keys permanently in the non-evictable set.
    pub fn record_standing_alert_outcome(
        &mut self,
        rule_id: &str,
        event_id: &str,
        revision: u64,
        outcome: StandingDeliveryOutcome,
    ) {
        self.standing_alerts
            .record_outcome(rule_id, event_id, revision, outcome, self.last_now_ns);
    }

    /// Executes one bounded standing-alert dispatch step (`<= MAX_DISPATCHES_PER_TICK`) using
    /// `dispatcher` and `journal`, recording secret-free diagnostics on delivery, indeterminate
    /// outcome, or fail-closed vault absence (`RC-06`).
    #[allow(clippy::too_many_arguments)]
    pub fn dispatch_standing_alerts_step(
        &mut self,
        dispatcher: &mut StandingAlertDispatcher,
        journal: &mut DurableEffectJournal,
        vault: Option<&dyn SecretStore>,
        dns: &dyn DnsResolver,
        entropy: &mut dyn EntropySource,
        now_ns: TimestampNs,
        is_cancelled: &(dyn Fn() -> bool + Sync),
        visual_provider: impl FnMut(&StandingAlertIntent) -> Option<H3VisualAttachment>,
    ) -> StandingAlertDispatchReport {
        let storage = &self.storage;
        let regions = &self.regions;
        let report = dispatcher.dispatch_batch_with_authority(
            &mut self.standing_alerts,
            journal,
            vault,
            dns,
            entropy,
            now_ns,
            is_cancelled,
            visual_provider,
            |intent, action| storage.with_standing_alert_authority(
                intent, regions.storage_ledger_cx(), regions.region_tree(), action,
            ),
        );
        if (report.delivered > 0
            || report.indeterminate > 0
            || report.skipped_no_vault > 0
            || report.skipped_trust_error > 0
            || report.skipped_revoked > 0
            || report.skipped_authority > 0)
            && let Ok(head) = self.storage.head_snapshot()
        {
            let summary = format!(
                "standing_alerts_step attempted={} delivered={} failed_pre_send={} retries={} indeterminate={} skipped_revoked={} skipped_no_vault={} skipped_trust={} skipped_authority={}",
                report.attempted,
                report.delivered,
                report.failed_before_send,
                report.retry_scheduled,
                report.indeterminate,
                report.skipped_revoked,
                report.skipped_no_vault,
                report.skipped_trust_error,
                report.skipped_authority,
            );
            let priority = if report.indeterminate > 0 || report.skipped_no_vault > 0
                || report.skipped_authority > 0
            {
                DeltaPriority::High
            } else {
                DeltaPriority::Normal
            };
            self.broadcast_delta(
                head.commit_sequence,
                ContentDigest::sha256(summary.as_bytes()),
                MeaningfulDeltaClass::MaterialState,
                priority,
                summary,
            );
        }
        report
    }

    /// Runs the supervision loop until stopped while automatically draining and dispatching
    /// admitted bounded standing alerts after each tick (`RC-06`).
    ///
    /// When enabled non-revoked `alert_rules` exist without an unlocked vault (`vault_dir` and
    /// `passphrase_file`), intents are skipped fail-closed with explicit non-secret diagnostics;
    /// unsigned webhooks are never transmitted.
    pub fn run_until_stopped_with_standing_alerts(
        mut self,
        max_ticks: Option<u64>,
        tick_interval: Duration,
        root_dir: &Path,
        vault_dir: Option<&Path>,
        passphrase_file: Option<&Path>,
    ) -> Result<DaemonShutdownReport, DaemonError> {
        let mut dispatcher = StandingAlertDispatcher::default();
        let mut journal: Option<DurableEffectJournal> = None;
        let has_active_rules = self
            .standing_alerts
            .rules()
            .iter()
            .any(|rule| rule.enabled && !rule.revoked);
        let vault_configured = vault_dir.is_some() && passphrase_file.is_some();
        if has_active_rules
            && !vault_configured
            && let Ok(head) = self.storage.head_snapshot()
        {
            let summary = format!(
                "standing_alerts_vault_unconfigured active_rules={} action=fail_closed_skip",
                self.standing_alerts
                    .rules()
                    .iter()
                    .filter(|r| r.enabled && !r.revoked)
                    .count()
            );
            self.broadcast_delta(
                head.commit_sequence,
                ContentDigest::sha256(summary.as_bytes()),
                MeaningfulDeltaClass::MaterialState,
                DeltaPriority::High,
                summary,
            );
        }

        let never_cancelled = AtomicBool::new(false);
        let mut entropy = OsEntropy::new();
        let mut vault_backoff = VaultUnlockBackoff::default();
        let run_result = loop {
            if self.is_shutdown_requested() || max_ticks.is_some_and(|lim| self.tick_count >= lim) {
                break Ok(());
            }
            let now_ns = current_wall_ns().max(self.last_now_ns.saturating_add(1_000_000));
            match self.step_tick(now_ns) {
                Ok(_) => {}
                Err(DaemonError::ShutdownRequested) => break Ok(()),
                Err(error) => break Err(error),
            }

            if dispatcher.has_due_work(&self.standing_alerts, now_ns) {
                let shutdown_shared = self.control_shared.clone();
                let is_cancelled = || {
                    shutdown_shared
                        .as_ref()
                        .is_some_and(|shared| shared.is_shutdown_requested())
                };
                if journal.is_none() {
                    match StandingAlertDispatcher::open_journal(root_dir) {
                        Ok(opened) => journal = Some(opened),
                        Err(err) => {
                            if let Ok(head) = self.storage.head_snapshot() {
                                let msg = format!(
                                    "standing_alert_journal_unavailable error_id={} pending={}",
                                    err.error_id(),
                                    self.standing_alerts.pending_count(),
                                );
                                self.broadcast_delta(
                                    head.commit_sequence,
                                    ContentDigest::sha256(msg.as_bytes()),
                                    MeaningfulDeltaClass::MaterialState,
                                    DeltaPriority::High,
                                    msg,
                                );
                            }
                        }
                    }
                }
                if let Some(ref mut effect_journal) = journal {
                    match (vault_dir, passphrase_file) {
                        (Some(vdir), Some(pfile)) => {
                            let ts_now = TimestampNs(now_ns);
                            if !vault_backoff.is_backing_off(ts_now) {
                                match read_standing_passphrase_0600(pfile).and_then(|pass| {
                                    let mut opened = LocalEncryptedVault::open(vdir);
                                    opened.unlock(&pass)?;
                                    Ok(opened)
                                }) {
                                    Ok(mut unlocked_vault) => {
                                        vault_backoff.record_success();
                                        let _ = self.dispatch_standing_alerts_step(
                                            &mut dispatcher,
                                            effect_journal,
                                            Some(&unlocked_vault),
                                            &SystemDnsResolver,
                                            &mut entropy,
                                            ts_now,
                                            &is_cancelled,
                                            |_| None,
                                        );
                                        unlocked_vault.lock();
                                    }
                                    Err(err) => {
                                        // Defer dispatch rather than calling with `vault: None`,
                                        // which would permanently drop queued alerts on transient
                                        // unlock errors. Back off exponentially (2s..=60s) to avoid
                                        // repeating PBKDF2 on every tick, and deduplicate repeated
                                        // identical failure deltas.
                                        let error_id = err.error_id();
                                        if vault_backoff.record_failure(ts_now, error_id)
                                            && let Ok(head) = self.storage.head_snapshot()
                                        {
                                            let msg = format!(
                                                "standing_alert_vault_unlock_failed error_id={} action=deferred pending={} retries={}",
                                                error_id,
                                                self.standing_alerts.pending_count(),
                                                dispatcher.pending_retry_count(),
                                            );
                                            self.broadcast_delta(
                                                head.commit_sequence,
                                                ContentDigest::sha256(msg.as_bytes()),
                                                MeaningfulDeltaClass::MaterialState,
                                                DeltaPriority::High,
                                                msg,
                                            );
                                        }
                                    }
                                }
                            }
                        }
                        _ => {
                            let _ = self.dispatch_standing_alerts_step(
                                &mut dispatcher,
                                effect_journal,
                                None,
                                &SystemDnsResolver,
                                &mut entropy,
                                TimestampNs(now_ns),
                                &is_cancelled,
                                |_| None,
                            );
                        }
                    }
                }
            }

            if self.is_shutdown_requested() || max_ticks.is_some_and(|lim| self.tick_count >= lim) {
                break Ok(());
            }
            if !tick_interval.is_zero() {
                let slice = Duration::from_millis(10);
                if let Some(shared) = &self.control_shared {
                    let _ = fss_runtime::asupersync_ops::CxTimerBoundary::sleep_cooperative_flag(
                        shared.shutdown_flag(),
                        tick_interval,
                        slice,
                    );
                } else {
                    let _ = fss_runtime::asupersync_ops::CxTimerBoundary::sleep_cooperative_flag(
                        &never_cancelled,
                        tick_interval,
                        slice,
                    );
                }
            }
        };
        drop(journal);
        let shutdown_result = self.shutdown_graceful();
        match (run_result, shutdown_result) {
            (Ok(()), result) => result,
            (Err(run), Ok(report)) => {
                if report
                    .control_disposition
                    .cancelled_before_execution
                    .is_empty()
                    && report.control_disposition.indeterminate.is_empty()
                {
                    Err(run)
                } else {
                    Err(DaemonError::RunWithControlDisposition {
                        run: Box::new(run),
                        shutdown: Box::new(report),
                    })
                }
            }
            (Err(run), Err(shutdown)) => Err(DaemonError::RunAndShutdown {
                run: Box::new(run),
                shutdown: Box::new(shutdown),
            }),
        }
    }

    /// Inspects retained notification references while this supervisor owns their custody.
    /// Unlike offline inspection this does not reopen files or compete for custody locks.
    pub fn notification_outbox(
        &self,
        maximum: usize,
    ) -> Result<NotificationOutboxReport, DaemonError> {
        self.notification_outbox
            .as_ref()
            .ok_or_else(|| unavailable_error(self.notification_outbox_open_error.as_ref()))?
            .inspect(maximum)
            .map_err(DaemonError::NotificationHistory)
    }

    /// Reports recovery progress separately from source capture and notification delivery.
    #[must_use]
    pub fn notification_outbox_status(&self) -> NotificationOutboxStatus {
        let (custody_state, retained_entries, review_required_entries) =
            match &self.notification_outbox {
                Some(outbox) if !outbox.is_poisoned() => (
                    "ready",
                    Some(outbox.len()),
                    Some(outbox.review_required_count()),
                ),
                Some(_) => ("poisoned", None, None),
                None => ("quarantined", None, None),
            };
        NotificationOutboxStatus {
            custody_state,
            retained_entries,
            review_required_entries,
            scanned_through_sequence: self.notification_scan.completed_through,
            scan_in_progress: self.notification_scan.sweep_started_at.is_some(),
            refusal: self.notification_scan.refusal.clone(),
        }
    }

    /// Evaluates opt-in single-sensor standing alert rules (`OperatorStandingSingleSensorRule`)
    /// for freshly screened single-camera detections when no cross-camera corroboration decision
    /// fired in the epoch (`RC-06`).
    ///
    /// Canonical `EventState::Corroborated` is NEVER fabricated or upgraded here; every derived
    /// single-sensor hypothesis uses `EventState::Witnessed` with a single sensor failure domain,
    /// ensuring outbound alerts carry `"corroboration":"none_single_sensor"` and the mandatory
    /// `[UNCORROBORATED · 1 camera] ` prefix.
    pub(crate) fn evaluate_single_sensor_standing_alerts(
        &mut self,
        perception_batch: &[Arc<CameraFrame>],
        outcome: &PerceptionTickOutcome,
    ) -> Result<(), DaemonError> {
        let has_single_sensor_rule = self.standing_alerts.rules().iter().any(|rule| {
            rule.enabled
                && !rule.revoked
                && !self
                    .standing_alerts
                    .is_commitment_revoked(rule.commitment_digest())
                && rule.policy_basis == AlertPolicyBasis::OperatorStandingSingleSensorRule
        });
        if !has_single_sensor_rule {
            return Ok(());
        }
        let mut committed_sensors: std::collections::BTreeSet<&str> =
            std::collections::BTreeSet::new();
        for decision in &outcome.decisions {
            if decision.outcome.event().is_some() {
                for cr in &decision.clock_receipts {
                    committed_sensors.insert(cr.sensor_id.as_str());
                }
            }
        }
        for frame_receipt in &outcome.batch_receipt.frames {
            if committed_sensors.contains(frame_receipt.sensor_id.as_str()) {
                continue;
            }
            let Some(frame) = perception_batch.iter().find(|f| {
                f.sensor_id == frame_receipt.sensor_id
                    && f.sequence == frame_receipt.frame_sequence
            }) else {
                continue;
            };
            let frame_visible_count = outcome
                .visible_detections_by_frame
                .get(&(frame_receipt.sensor_id.clone(), frame_receipt.frame_sequence))
                .copied()
                .unwrap_or(0);
            let (kind, zone_id) =
                if !frame_receipt.detections.is_empty() && frame_visible_count > 0 {
                    (EventKind::UnknownPresence, frame.zone_id.clone())
                } else if frame_receipt.stage_decision == StageDecision::MotionTriggered
                    && outcome.privacy_receipts.is_empty()
                    && let Some(hint) = frame.synthetic_detections.first()
                {
                    let mapped_kind = match hint.class_label.as_str() {
                        "perimeter_breach" => EventKind::PerimeterBreach,
                        "covert_approach" => EventKind::CovertApproach,
                        "sensor_tamper" => EventKind::SensorTamper,
                        _ => EventKind::UnknownPresence,
                    };
                    let z = hint
                        .zone_id
                        .clone()
                        .unwrap_or_else(|| frame.zone_id.clone());
                    (mapped_kind, z)
                } else {
                    continue;
                };

            let mut id_enc = CanonicalEncoder::new();
            id_enc.text("single_sensor_witness");
            id_enc.text(frame.sensor_id.as_str());
            id_enc.u64(frame.stream_generation);
            id_enc.u64(frame.sequence);
            id_enc.digest(frame.source_digest);
            id_enc.digest(frame_receipt.receipt_digest);
            id_enc.digest(outcome.receipt_digest);
            id_enc.i128(frame.host_receive_ns);
            id_enc.text(kind.as_str());
            id_enc.text(&zone_id);
            let witness_digest = ContentDigest::sha256(&id_enc.finish());
            let id_digest = witness_digest.to_text();
            let id_hex = id_digest.strip_prefix("sha256:").unwrap_or(&id_digest);
            let id_short = &id_hex[..id_hex.len().min(24)];
            let Ok(event_id) = EventId::parse(format!("evt:single:{id_short}")) else {
                continue;
            };
            if !self.standing_alerts.could_admit_single_sensor_witness(
                &event_id, kind, std::slice::from_ref(&zone_id), self.last_now_ns,
            ) {
                self.standing_alerts.record_single_sensor_preflight_suppression();
                continue;
            }
            let privacy = outcome.privacy_receipts.iter().find(|receipt| {
                receipt.sensor_id == frame.sensor_id && receipt.frame_sequence == frame.sequence
            });
            let source = match self.storage.prepare_standing_single_sensor_source(
                frame, privacy, witness_digest, self.regions.storage_ledger_cx(),
                self.regions.region_tree(),
            ) {
                Ok(source) => source,
                Err(error) => {
                    // Optional alert admission cannot discard an otherwise completed
                    // perception epoch. Pending GOP publication remains owned by storage;
                    // a future tick can retry it without admitting this unverified witness.
                    self.record_notification_refusal(&error);
                    continue;
                }
            };
            let head = match self.storage.head_snapshot() {
                Ok(head) => head,
                Err(error) => {
                    self.record_notification_refusal(&error);
                    continue;
                }
            };
            let decisions = self
                .standing_alerts
                .evaluate_single_sensor_witness_and_enqueue(
                    &event_id,
                    kind,
                    &[zone_id],
                    head.state_root,
                    witness_digest,
                    self.last_now_ns,
                );
            self.standing_alerts.bind_single_sensor_source(&event_id, witness_digest, source);
            if self.first_model_witness.is_none()
                && frame_visible_count > 0
                && !frame_receipt.detections.is_empty()
                && let Some(inference_digest) = frame_receipt.inference_output_digest
                && decisions.iter().any(|decision| matches!(
                    decision, crate::standing_alerts::StandingAlertDecision::Dispatch(_)
                ))
            {
                self.first_model_witness = Some(crate::supervisor_types::StandingModelWitness {
                    stream_generation: frame.stream_generation,
                    frame_sequence: frame.sequence,
                    received_ns: frame.host_receive_ns,
                    source_digest: frame.source_digest,
                    package_digest: frame_receipt.package_digest,
                    model_generation_digest: ContentDigest::sha256(frame_receipt.model_generation.as_bytes()),
                    inference_digest,
                    frame_receipt: frame_receipt.receipt_digest,
                    epoch_receipt: outcome.receipt_digest,
                    witness_digest,
                });
            }
        }
        Ok(())
    }

    /// Evaluates standing live alert rules strictly on newly committed, first-announced revisions
    /// (`receipt.commit_sequence > published_before && first_announcement`), never on restart replays.
    pub(crate) fn evaluate_standing_alerts_for_commit(
        &mut self,
        event: &EventHypothesis,
        receipt: &StorageCommitReceipt,
        retained_proof: Option<&LiveDecisionArtifacts>,
    ) {
        if !self.standing_alerts.rules().is_empty() {
            let Ok(snapshot) = self.storage.projection().try_snapshot_latest() else {
                return;
            };
            let Some(current) = snapshot.get_event(&event.event_id) else {
                return;
            };
            // An epoch can commit several revisions of one incident before this loop runs.
            // Bind admission to the current revision so an older row cannot consume cooldown
            // or rate budget and then be correctly refused by the dispatch-time guard.
            let _ = self.standing_alerts.evaluate_retained_and_enqueue(
                event,
                receipt.authority_root,
                current.event_root,
                retained_proof,
                self.last_now_ns,
            );
        }
    }

    /// Called only after canonical publication returns the exact event commit receipt.
    /// A second custody failure must not retract or misreport that successful publication.
    pub(crate) fn observe_committed_notification(
        &mut self,
        event: &EventHypothesis,
        receipt: &StorageCommitReceipt,
    ) {
        let Some(outbox) = self.notification_outbox.as_mut() else {
            let error = unavailable_error(self.notification_outbox_open_error.as_ref());
            self.record_notification_refusal(&error);
            return;
        };
        let candidate = NotificationCandidate {
            event_id: event.event_id.clone(),
            event_revision: event.revision,
            event_digest: event.revision_digest(),
            decision_fingerprint: event.decision_path.fingerprint,
            state: event.state,
            prepare_alert: committed_reference_policy_action(event)
                == ReferencePolicyAction::PrepareAlert,
            commit_sequence: receipt.commit_sequence,
            history_root: receipt.history_root,
            state_root: receipt.authority_root,
        };
        if !candidate.is_review_required() && outbox.entry_for_event(&event.event_id).is_none() {
            return;
        }
        if let Err(error) = outbox.observe(candidate) {
            // Revisit the whole unfinished suffix. An exact older publication retry can
            // expose a missing candidate below the last completed watermark as well.
            self.notification_scan.completed_through = self
                .notification_scan
                .completed_through
                .min(receipt.commit_sequence.saturating_sub(1));
            self.notification_scan.cursor = None;
            self.notification_scan.sweep_started_at = None;
            self.notification_scan.sweep_had_refusal = false;
            self.record_notification_refusal(&DaemonError::NotificationHistory(error));
        }
    }

    /// Reconciles at most one current event head. Expensive proof work is skipped for an
    /// exact already-retained observation; changed or unknown heads use canonical admission.
    /// Head-local failures allow later heads to recover, but withhold the completed watermark
    /// until a fully clean sweep. Shared failures leave the cursor/watermark in place.
    pub(crate) fn catch_up_notification_outbox(&mut self) -> Result<(), DaemonError> {
        let result = self.catch_up_notification_outbox_inner();
        if let Err(error) = &result {
            self.record_notification_refusal(error);
        }
        result
    }

    fn catch_up_notification_outbox_inner(&mut self) -> Result<(), DaemonError> {
        let outbox = self
            .notification_outbox
            .as_mut()
            .ok_or_else(|| unavailable_error(self.notification_outbox_open_error.as_ref()))?;
        if outbox.is_poisoned() {
            return Err(DaemonError::NotificationHistory(
                EffectPersistenceError::Poisoned,
            ));
        }
        if self.notification_scan.sweep_started_at.is_none() {
            let sequence = self.storage.head_snapshot()?.commit_sequence;
            if sequence <= self.notification_scan.completed_through {
                return Ok(());
            }
            self.notification_scan.sweep_started_at = Some(sequence);
            self.notification_scan.sweep_had_refusal = false;
        }
        let page = self.storage.verified_notification_candidates(
            self.notification_scan.cursor.as_ref(),
            self.notification_scan.completed_through,
            Some(outbox),
            1,
            self.regions.storage_ledger_cx(),
            self.regions.region_tree(),
        )?;
        if self
            .notification_scan
            .sweep_started_at
            .is_some_and(|start| page.anchor.commit_sequence < start)
        {
            return Err(DaemonError::InvalidConfig {
                detail: "notification recovery snapshot predates the active sweep".into(),
            });
        }
        for entry in page.entries {
            if entry.eligible_for_notification
                || outbox.entry_for_event(&entry.candidate.event_id).is_some()
            {
                outbox
                    .observe(entry.candidate)
                    .map_err(DaemonError::NotificationHistory)?;
            }
        }
        if let Some(refusal) = page.refusals.first() {
            self.notification_scan.sweep_had_refusal = true;
            self.notification_scan
                .refusal
                .get_or_insert_with(|| refusal.error_id.clone());
        }
        // Advance only after every selected observation is durable. A crash before this
        // process-local cursor update is harmless because observation replay is idempotent.
        self.notification_scan.cursor = page.next_cursor;
        if self.notification_scan.cursor.is_none() {
            // Do not use the final page's anchor: an earlier event ID can change while
            // later pages are being examined. Such updates belong to the next sweep.
            if let Some(start_sequence) = self.notification_scan.sweep_started_at.take()
                && !self.notification_scan.sweep_had_refusal
            {
                self.notification_scan.completed_through = start_sequence;
                self.notification_scan.refusal = None;
            }
            // A refused incident is retried from the unchanged watermark on the next
            // sweep; successfully retained references deduplicate without new proof reads.
            self.notification_scan.sweep_had_refusal = false;
        }
        Ok(())
    }

    fn record_notification_refusal(&mut self, error: &DaemonError) {
        // This failure does not commit canonical history. Keep it in telemetry rather
        // than attaching a synthetic delta to the latest head: event receipts from a
        // successfully published batch may still be awaiting ordered announcement.
        self.notification_scan.refusal = Some(error.error_id().to_owned());
    }
}

fn unavailable_error(error: Option<&EffectPersistenceError>) -> DaemonError {
    DaemonError::NotificationHistory(error.cloned().unwrap_or(
        EffectPersistenceError::InvalidHistory("notification outbox owner is unavailable"),
    ))
}

fn current_wall_ns() -> i128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i128::try_from(d.as_nanos()).unwrap_or(i128::MAX))
}

#[cfg(unix)]
struct ZeroizingBuf(Vec<u8>);

#[cfg(unix)]
impl ZeroizingBuf {
    fn zeroed(len: usize) -> Self {
        Self(vec![0_u8; len])
    }

    fn into_vec(mut self) -> Vec<u8> {
        std::mem::take(&mut self.0)
    }
}

#[cfg(unix)]
impl Drop for ZeroizingBuf {
    fn drop(&mut self) {
        let taken = std::mem::take(&mut self.0);
        if !taken.is_empty() {
            let _ = SecretBytes::new(taken);
        }
    }
}

fn read_standing_passphrase_0600(path: &Path) -> Result<SecretBytes, DaemonError> {
    #[cfg(not(unix))]
    {
        let _ = path;
        Err(DaemonError::Vault(SecretError::InsecurePermissions {
            detail: "cannot enforce owner-only 0600 passphrase file permissions on non-unix target"
                .to_owned(),
        }))
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        const MAX_RAW_PASSPHRASE_BYTES: u64 = (MAX_SECRET_BYTES as u64) + 2;

        let meta = fs::symlink_metadata(path)
            .map_err(|err| DaemonError::io("stat_vault_passphrase_file", err))?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(DaemonError::Vault(SecretError::InsecurePermissions {
                detail: "vault passphrase file must be a regular non-symlink file".to_owned(),
            }));
        }
        if (meta.permissions().mode() & 0o7177) != 0 {
            return Err(DaemonError::Vault(SecretError::InsecurePermissions {
                detail: "vault passphrase file must have owner-only 0600 permissions".to_owned(),
            }));
        }
        if meta.len() > MAX_RAW_PASSPHRASE_BYTES {
            return Err(DaemonError::Vault(SecretError::InvalidInput {
                detail: "vault passphrase file exceeds maximum allowed secret size".to_owned(),
            }));
        }
        let mut file = crate::standing_alerts::open_regular_nofollow(path)
            .map_err(|err| DaemonError::io("open_vault_passphrase_file", err))?;
        let opened = file
            .metadata()
            .map_err(|err| DaemonError::io("stat_opened_vault_passphrase_file", err))?;
        if !opened.file_type().is_file() {
            return Err(DaemonError::Vault(SecretError::InsecurePermissions {
                detail: "vault passphrase file must be a regular non-symlink file".to_owned(),
            }));
        }
        if opened.dev() != meta.dev() || opened.ino() != meta.ino() {
            return Err(DaemonError::Vault(SecretError::InsecurePermissions {
                detail: "vault passphrase file identity changed during open".to_owned(),
            }));
        }
        if (opened.permissions().mode() & 0o7177) != 0 {
            return Err(DaemonError::Vault(SecretError::InsecurePermissions {
                detail: "vault passphrase file must have owner-only 0600 permissions".to_owned(),
            }));
        }
        if opened.len() > MAX_RAW_PASSPHRASE_BYTES {
            return Err(DaemonError::Vault(SecretError::InvalidInput {
                detail: "vault passphrase file exceeds maximum allowed secret size".to_owned(),
            }));
        }
        // Pre-allocate exact fixed capacity (+1 EOF probe byte) inside a zeroizing drop guard so
        // reading never reallocates and leaves unzeroized copies of the passphrase on the heap.
        let cap = (opened.len().min(MAX_RAW_PASSPHRASE_BYTES) as usize).saturating_add(1);
        let mut buf = ZeroizingBuf::zeroed(cap);
        let mut filled = 0_usize;
        while filled < buf.0.len() {
            match file.read(&mut buf.0[filled..]) {
                Ok(0) => break,
                Ok(n) => filled = filled.saturating_add(n),
                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => {}
                Err(err) => return Err(DaemonError::io("read_vault_passphrase_file", err)),
            }
        }
        if filled as u64 > MAX_RAW_PASSPHRASE_BYTES {
            return Err(DaemonError::Vault(SecretError::InvalidInput {
                detail: "vault passphrase file exceeds maximum allowed secret size".to_owned(),
            }));
        }
        if filled == buf.0.len() {
            return Err(DaemonError::Vault(SecretError::InsecurePermissions {
                detail: "vault passphrase file size changed during read".to_owned(),
            }));
        }
        buf.0.truncate(filled);
        if buf.0.ends_with(b"\r\n") {
            let new_len = buf.0.len().saturating_sub(2);
            buf.0[new_len..].fill(0);
            buf.0.truncate(new_len);
        } else if buf.0.ends_with(b"\n") {
            let new_len = buf.0.len().saturating_sub(1);
            buf.0[new_len..].fill(0);
            buf.0.truncate(new_len);
        }
        Ok(SecretBytes::new(buf.into_vec())?)
    }
}

#[cfg(test)]
mod vault_backoff_tests {
    use super::*;

    #[test]
    fn vault_unlock_backoff_doubles_to_cap_dedups_and_resets_on_success() {
        let mut backoff = VaultUnlockBackoff::default();
        let t0 = 1_000_000_000_000_i128;
        assert!(!backoff.is_backing_off(TimestampNs(t0)));

        let expected_delays_s = [2_i128, 4, 8, 16, 32, 60, 60];
        let mut now = t0;
        for (idx, &delay_s) in expected_delays_s.iter().enumerate() {
            let emit = backoff.record_failure(TimestampNs(now), "ERR-SECRET-AUTH-FAILED-001");
            assert_eq!(emit, idx == 0, "idx={idx}");
            let expected_until = now + delay_s * 1_000_000_000;
            assert_eq!(backoff.vault_retry_after_ns, Some(TimestampNs(expected_until)));
            assert!(backoff.is_backing_off(TimestampNs(expected_until - 1)));
            assert!(!backoff.is_backing_off(TimestampNs(expected_until)));
            now = expected_until;
        }

        // Changing error_id emits once more while remaining capped at 60s.
        assert!(backoff.record_failure(TimestampNs(now), "ERR-SECRET-STORAGE-IO-001"));
        assert!(!backoff.record_failure(TimestampNs(now + 60_000_000_000), "ERR-SECRET-STORAGE-IO-001"));

        // Successful unlock clears backoff schedule, failure counter, and error-ID dedup memory.
        backoff.record_success();
        assert!(!backoff.is_backing_off(TimestampNs(now)));
        assert_eq!(backoff.vault_consecutive_failures, 0);
        assert_eq!(backoff.vault_retry_after_ns, None);
        assert_eq!(backoff.last_vault_error_id, None);
        assert!(backoff.record_failure(TimestampNs(now), "ERR-SECRET-STORAGE-IO-001"));
        assert_eq!(
            backoff.vault_retry_after_ns,
            Some(TimestampNs(now + VAULT_UNLOCK_BACKOFF_BASE_NS))
        );
    }
}
