#![forbid(unsafe_code)]
//! One explicitly approved, bounded page of retained incidents for one fixed destination.
//!
//! Membership comes from the held outbox owner; eligibility comes from current native storage.
//! Neither retained review state nor this immutable preview conveys dispatch authority. Effect
//! progress is deliberately outside the approval: an exact interrupted page can be resumed while
//! the caller skips every operation that has already crossed commitment.

#[cfg(all(test, unix))]
mod tests;

use fss_core::effect::EffectAuthority;
use fss_core::{
    CanonicalEncode, CanonicalEncoder, ContentDigest, EventId, RegionTree, RuntimeGrant,
    reference_contract_basis,
};
use fss_projection_store::{ProjectionAnchor, ProjectionStore};
use fss_runtime::authority::AuthorityCx;

use super::{
    ERR_NATIVE_NOTIFICATION_001, NativeNotificationDelivery, NativeNotificationError,
    NativeNotificationPlan, NativeWebhookRoute, TERMINAL_PREDICATE,
};
use crate::error::DaemonError;
use crate::notification_outbox::{
    NotificationCandidate, NotificationOutboxEntry, NotificationOutboxSelection,
};
use crate::storage::StorageEngine;
use crate::telemetry::escape_json;

/// Maximum examined incidents, including withheld entries and already attempted operations.
pub const MAX_NATIVE_NOTIFICATION_BATCH_ENTRIES: usize = 16;
const APPROVAL_DOMAIN: &str = "fss.daemon.native_notification_batch_approval.v1";

/// Secret-free explanation for retaining one selected incident without a dispatch plan.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum NativeNotificationBatchRefusal {
    /// The retained latest revision no longer requests a corroborated PrepareAlert review.
    RetainedPolicyWithheld,
    /// Fresh native evidence differs from the exact retained revision or policy decision.
    RetainedCandidateChanged,
    /// Current source, privacy, policy, history, or scoped authority could not be established.
    /// Only a stable error identity is retained; arbitrary filesystem or peer text is excluded.
    CurrentAuthorityRefused {
        /// Stable machine-readable storage/authority failure identity.
        error_id: String,
    },
}

impl NativeNotificationBatchRefusal {
    /// Stable reason suitable for bounded operator and machine output.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::RetainedPolicyWithheld => "retained_policy_withheld",
            Self::RetainedCandidateChanged => "retained_candidate_changed",
            Self::CurrentAuthorityRefused { .. } => "current_authority_refused",
        }
    }

    /// Underlying stable error identity without source paths or other unbounded details.
    #[must_use]
    pub fn error_id(&self) -> &str {
        match self {
            Self::CurrentAuthorityRefused { error_id } => error_id,
            Self::RetainedPolicyWithheld | Self::RetainedCandidateChanged => {
                ERR_NATIVE_NOTIFICATION_001
            }
        }
    }

    /// Bounded secret-free refusal projection.
    #[must_use]
    pub fn to_json(&self) -> String {
        format!(
            "{{\"reason\":\"{}\",\"error\":\"{}\"}}",
            self.as_str(),
            escape_json(self.error_id()),
        )
    }
}

/// One immutable selected incident, preserving refused members in their original order.
#[derive(Clone, Debug)]
pub struct NativeNotificationBatchEntry {
    candidate: NotificationOutboxEntry,
    plan: Option<NativeNotificationPlan>,
    refusal: Option<NativeNotificationBatchRefusal>,
}

impl NativeNotificationBatchEntry {
    /// Exact retained first/latest observations that were selected for review.
    #[must_use]
    pub const fn candidate(&self) -> &NotificationOutboxEntry {
        &self.candidate
    }

    /// Exact per-event plan, or none when current authority was refused.
    #[must_use]
    pub const fn plan(&self) -> Option<&NativeNotificationPlan> {
        self.plan.as_ref()
    }

    /// Why this selected incident has no dispatch plan; eligible entries have no refusal.
    #[must_use]
    pub const fn refusal(&self) -> Option<&NativeNotificationBatchRefusal> {
        self.refusal.as_ref()
    }

    /// Bounded review projection. Process-local recovery metadata is intentionally omitted.
    #[must_use]
    pub fn to_json(&self) -> String {
        format!(
            concat!(
                "{{\"candidate_id\":\"{}\",\"observed_revisions\":{},",
                "\"first\":{},\"latest\":{},\"plan\":{},\"refusal\":{}}}"
            ),
            self.candidate.candidate_id.to_text(),
            self.candidate.observed_revisions,
            candidate_json(&self.candidate.first),
            candidate_json(&self.candidate.latest),
            self.plan
                .as_ref()
                .map_or_else(|| "null".to_owned(), NativeNotificationPlan::to_json),
            self.refusal.as_ref().map_or_else(
                || "null".to_owned(),
                NativeNotificationBatchRefusal::to_json
            ),
        )
    }
}

/// An immutable exact approval over one selected page, one canonical cut, and one route.
///
/// The effect journal's physical identity is bound, but its mutable head and operation states
/// are not. Successful attempts may therefore be skipped without invalidating the remainder
/// of the same page. The outbox head, canonical head, selected membership and per-event proofs
/// remain exact. A refreshed page or changed source authority requires another approval.
#[derive(Clone, Debug)]
pub struct NativeNotificationBatchPlan {
    selection: NotificationOutboxSelection,
    route: NativeWebhookRoute,
    head: ProjectionAnchor,
    store_pin: ContentDigest,
    principal_id: String,
    entries: Vec<NativeNotificationBatchEntry>,
    approval_digest: ContentDigest,
}

impl NativeNotificationBatchPlan {
    /// Resolves at most sixteen retained incidents against current native evidence.
    ///
    /// No effect state is changed or inspected for eligibility, no vault is opened, and no
    /// transport work is performed. An eligible newer event is never substituted for the
    /// selected revision. Shared owner, scope, cancellation, and anchor failures reject the
    /// entire page; per-incident authority failures remain explicit refused entries.
    pub fn new(
        storage: &StorageEngine,
        delivery: &NativeNotificationDelivery<'_>,
        selection: NotificationOutboxSelection,
        route: NativeWebhookRoute,
        cx: &AuthorityCx,
        tree: &RegionTree,
    ) -> Result<Self, NativeNotificationError> {
        if selection.maximum() == 0
            || selection.maximum() > MAX_NATIVE_NOTIFICATION_BATCH_ENTRIES
            || selection.entries().len() > selection.maximum()
        {
            return Err(NativeNotificationError::Invalid(
                "native notification batch must examine at most sixteen retained incidents",
            ));
        }
        let (principal_id, head, store_pin) =
            current_scope(storage, delivery, &selection, cx, tree)?;
        let mut entries = Vec::with_capacity(selection.entries().len());
        for candidate in selection.entries() {
            // Even an entirely withheld page must retain a live, unchanged canonical cut.
            delivery.require_dispatch_custody()?;
            let (plan, refusal) = if !candidate.latest.is_review_required() {
                (
                    None,
                    Some(NativeNotificationBatchRefusal::RetainedPolicyWithheld),
                )
            } else {
                match storage.notification_authority(&candidate.latest.event_id, cx, tree) {
                    Ok(authority) => {
                        if authority.head() != head
                            || authority.deployment_id() != selection.deployment_id()
                            || authority.deployment_root_digest()
                                != selection.deployment_root_digest()
                            || authority.contract_basis_digest()
                                != selection.contract_basis_digest()
                            || authority.principal_id() != principal_id
                        {
                            return Err(NativeNotificationError::Invalid(
                                "canonical head or scope changed while reviewing native notification batch",
                            ));
                        }
                        if authority.event_id() != &candidate.latest.event_id
                            || authority.event_revision() != candidate.latest.event_revision
                            || authority.event_digest() != candidate.latest.event_digest
                            || authority.decision_fingerprint()
                                != candidate.latest.decision_fingerprint
                        {
                            (
                                None,
                                Some(NativeNotificationBatchRefusal::RetainedCandidateChanged),
                            )
                        } else {
                            (
                                Some(NativeNotificationPlan::new(authority, route.clone())?),
                                None,
                            )
                        }
                    }
                    Err(error) => (
                        None,
                        Some(NativeNotificationBatchRefusal::CurrentAuthorityRefused {
                            error_id: error.error_id().to_owned(),
                        }),
                    ),
                }
            };
            entries.push(NativeNotificationBatchEntry {
                candidate: candidate.clone(),
                plan,
                refusal,
            });
        }
        let mut batch = Self {
            selection,
            route,
            head,
            store_pin,
            principal_id,
            entries,
            approval_digest: ContentDigest::sha256(b"uncomputed native batch approval"),
        };
        batch.approval_digest = batch.compute_approval_digest();
        batch.validate_current(storage, delivery, batch.approval_digest, cx, tree)?;
        Ok(batch)
    }

    /// Exact digest the operator must approve before any selected incident may dispatch.
    #[must_use]
    pub const fn approval_digest(&self) -> ContentDigest {
        self.approval_digest
    }

    /// Exact immutable retained selection, including cursor, head and omission counts.
    #[must_use]
    pub const fn selection(&self) -> &NotificationOutboxSelection {
        &self.selection
    }

    /// Selected incidents in the outbox's deterministic event-ID order.
    #[must_use]
    pub fn entries(&self) -> &[NativeNotificationBatchEntry] {
        &self.entries
    }

    /// Single approved destination and transport bounds for the complete page.
    #[must_use]
    pub const fn route(&self) -> &NativeWebhookRoute {
        &self.route
    }

    /// Exact current canonical anchor, including when no selected incident is eligible.
    #[must_use]
    pub const fn head(&self) -> ProjectionAnchor {
        self.head
    }

    /// Stable physical identity of the exclusive effect journal, independent of appends.
    #[must_use]
    pub const fn store_pin(&self) -> ContentDigest {
        self.store_pin
    }

    /// Operator principal whose current native evidence authority produced this review.
    #[must_use]
    pub fn principal_id(&self) -> &str {
        &self.principal_id
    }

    /// Entries with exact current evidence proofs; previous attempts must still be skipped.
    #[must_use]
    pub fn eligible_count(&self) -> usize {
        self.entries
            .iter()
            .filter(|entry| entry.plan.is_some())
            .count()
    }

    /// Sum of approved per-attempt transport budgets, excluding storage verification time.
    #[must_use]
    pub fn maximum_transport_budget_ms(&self) -> u64 {
        // Routes cap one attempt at 30 seconds and this page at sixteen entries.
        self.route.timeout().as_millis() as u64 * self.eligible_count() as u64
    }

    /// Rechecks exact approval, active matching owners, physical effect identity and the
    /// complete canonical anchor. Mutable effect progress is intentionally not an invalidator.
    ///
    /// The caller must retain the exclusive outbox owner without changing its head, check its
    /// live clock/deadline, and use the ordinary native dispatcher for each eligible entry.
    /// This method does not grant transport authority or replace per-event revalidation.
    pub fn validate_current(
        &self,
        storage: &StorageEngine,
        delivery: &NativeNotificationDelivery<'_>,
        approval: ContentDigest,
        cx: &AuthorityCx,
        tree: &RegionTree,
    ) -> Result<(), NativeNotificationError> {
        if approval != self.approval_digest {
            return Err(NativeNotificationError::ApprovalMismatch);
        }
        let (principal, head, store_pin) =
            current_scope(storage, delivery, &self.selection, cx, tree)?;
        if principal != self.principal_id || head != self.head || store_pin != self.store_pin {
            return Err(NativeNotificationError::Invalid(
                "native notification batch authority, canonical head, or effect owner changed",
            ));
        }
        Ok(())
    }

    /// Bounded secret-free review with explicit refused members and continuation identity.
    #[must_use]
    pub fn to_json(&self) -> String {
        let entries = self
            .entries
            .iter()
            .map(NativeNotificationBatchEntry::to_json)
            .collect::<Vec<_>>()
            .join(",");
        format!(
            concat!(
                "{{\"schema\":\"fss.daemon_native_notification_batch_plan.v1\",",
                "\"approval_digest\":\"{}\",\"deployment_id\":\"{}\",",
                "\"deployment_root_digest\":\"{}\",\"contract_basis_digest\":\"{}\",",
                "\"principal_id\":\"{}\",\"canonical_head_sequence\":{},",
                "\"canonical_authority_root\":\"{}\",\"canonical_history_root\":\"{}\",",
                "\"canonical_high_water_digest\":\"{}\",\"effect_store_pin\":\"{}\",",
                "\"outbox_head_sequence\":{},\"outbox_head_root\":\"{}\",",
                "\"after_event_id\":{},\"max_entries\":{},\"total_entries\":{},",
                "\"review_required_entries\":{},\"examined_entries\":{},\"eligible_count\":{},",
                "\"next_cursor\":{},\"route_digest\":\"{}\",\"endpoint\":\"{}\",",
                "\"target_id\":\"{}\",\"secret_id\":\"{}\",\"pin_spki\":\"{}\",",
                "\"attempt_timeout_ms\":{},\"maximum_transport_budget_ms\":{},",
                "\"automatic_dispatch\":false,\"dispatch_authority\":false,",
                "\"exact_current_event_revalidation_required\":true,\"entries\":[{}]}}"
            ),
            self.approval_digest.to_text(),
            escape_json(self.selection.deployment_id()),
            self.selection.deployment_root_digest().to_text(),
            self.selection.contract_basis_digest().to_text(),
            escape_json(&self.principal_id),
            self.head.commit_sequence,
            self.head.authority_root.to_text(),
            self.head.history_root.to_text(),
            self.head.high_water_digest.to_text(),
            self.store_pin.to_text(),
            self.selection.head().sequence,
            self.selection.head().root.to_text(),
            event_id_json(self.selection.after_event_id()),
            self.selection.maximum(),
            self.selection.total_entries(),
            self.selection.review_required_entries(),
            self.entries.len(),
            self.eligible_count(),
            event_id_json(self.selection.next_cursor()),
            self.route.route_digest().to_text(),
            escape_json(&self.route.endpoint_url()),
            escape_json(&self.route.target().target_id),
            escape_json(self.route.secret_id().as_str()),
            self.route.pin_spki().to_text(),
            self.route.timeout().as_millis(),
            self.maximum_transport_budget_ms(),
            entries,
        )
    }

    fn compute_approval_digest(&self) -> ContentDigest {
        let mut encoder = CanonicalEncoder::new();
        encoder.text(APPROVAL_DOMAIN);
        encoder.text(self.selection.deployment_id());
        encoder.digest(self.selection.deployment_root_digest());
        encoder.digest(self.selection.contract_basis_digest());
        encoder.text(&self.principal_id);
        encoder.u64(self.head.commit_sequence);
        encoder.digest(self.head.authority_root);
        encoder.digest(self.head.history_root);
        encoder.digest(self.head.high_water_digest);
        encoder.digest(self.store_pin);
        encoder.u64(self.selection.head().sequence);
        encoder.digest(self.selection.head().root);
        encode_cursor(&mut encoder, self.selection.after_event_id());
        encoder.u64(self.selection.maximum() as u64);
        encoder.u64(self.selection.total_entries() as u64);
        encoder.u64(self.selection.review_required_entries() as u64);
        encode_cursor(&mut encoder, self.selection.next_cursor());
        encoder.digest(self.route.route_digest());
        encoder.u64(MAX_NATIVE_NOTIFICATION_BATCH_ENTRIES as u64);
        encoder.u64(self.maximum_transport_budget_ms());
        encoder.u64(self.entries.len() as u64);
        for entry in &self.entries {
            encoder.digest(entry.candidate.candidate_id);
            encoder.u64(entry.candidate.observed_revisions as u64);
            encode_candidate(&mut encoder, &entry.candidate.first);
            encode_candidate(&mut encoder, &entry.candidate.latest);
            // 'recovered' describes this process's opening, never approved incident identity.
            encoder.bool(entry.plan.is_some());
            if let Some(plan) = &entry.plan {
                encoder.digest(plan.approval_digest());
            }
            encoder.bool(entry.refusal.is_some());
            if let Some(refusal) = &entry.refusal {
                encoder.text(refusal.as_str());
                encoder.text(refusal.error_id());
            }
        }
        ContentDigest::sha256(&encoder.finish())
    }
}

impl NativeNotificationDelivery<'_> {
    /// Checks a pending batch entry against any immutable existing preparation before the
    /// caller opens the vault. This is read-only and never binds a location or appends intent.
    /// Existing committed/terminal operations are refused; callers should report and skip them.
    pub fn validate_batch_prepared(
        &self,
        plan: &NativeNotificationPlan,
    ) -> Result<(), NativeNotificationError> {
        self.require_dispatch_custody()?;
        if plan.authority().deployment_root_digest() != self.root_digest {
            return Err(NativeNotificationError::Invalid(
                "native batch preparation belongs to another deployment root",
            ));
        }
        if let Some(receipt) = self.journal.operation(plan.operation_id())
            && receipt.state != fss_core::EffectState::Prepared
        {
            return Err(NativeNotificationError::RedispatchRefused(receipt.state));
        }
        let authority = EffectAuthority::new(
            plan.authority().principal_id(),
            RuntimeGrant::AlertCommit.as_str(),
            None,
        )
        .map_err(|_| NativeNotificationError::Invalid("invalid native batch effect authority"))?;
        self.journal
            .effect_journal()
            .validate_prepare_with_authority(
                &plan.intent,
                &plan.obligation_id,
                TERMINAL_PREDICATE,
                &authority,
            )
            .map(|_| ())
            .map_err(fss_reference::DurableEffectError::from)?;
        Ok(())
    }
}

fn current_scope(
    storage: &StorageEngine,
    delivery: &NativeNotificationDelivery<'_>,
    selection: &NotificationOutboxSelection,
    cx: &AuthorityCx,
    tree: &RegionTree,
) -> Result<(String, ProjectionAnchor, ContentDigest), NativeNotificationError> {
    super::custody::require_active(cx, tree)?;
    delivery.require_dispatch_custody()?;
    if !std::ptr::eq(cx, delivery.authority) || !std::ptr::eq(tree, delivery.regions) {
        return Err(NativeNotificationError::Invalid(
            "native notification batch requires its exact active effect owner",
        ));
    }
    let root = std::fs::canonicalize(storage.root_dir()).map_err(|_| {
        NativeNotificationError::Custody("cannot identify native batch storage root")
    })?;
    if root != delivery.root
        || selection.deployment_root_digest() != delivery.root_digest
        || selection.deployment_id() != storage.site_id()
        || selection.contract_basis_digest() != reference_contract_basis().basis_digest()
    {
        return Err(NativeNotificationError::Invalid(
            "native notification batch outbox, storage, or contract scope differs",
        ));
    }
    let principal = tree
        .get(cx.region())
        .map_err(DaemonError::from)?
        .authority
        .principal
        .clone();
    if principal.is_empty() || principal.len() > 256 {
        return Err(NativeNotificationError::Invalid(
            "native notification batch principal is outside its bound",
        ));
    }
    let head = storage
        .projection()
        .try_snapshot_latest()
        .map_err(DaemonError::from)?
        .anchor();
    let pin = delivery
        .journal
        .store_pin()
        .ok_or(NativeNotificationError::Custody(
            "native batch effect journal lacks physical identity",
        ))?;
    Ok((principal, head, pin))
}

fn encode_cursor(encoder: &mut CanonicalEncoder, cursor: Option<&EventId>) {
    encoder.bool(cursor.is_some());
    if let Some(cursor) = cursor {
        cursor.encode_canonical(encoder);
    }
}

fn encode_candidate(encoder: &mut CanonicalEncoder, candidate: &NotificationCandidate) {
    candidate.event_id.encode_canonical(encoder);
    encoder.u64(candidate.event_revision);
    encoder.digest(candidate.event_digest);
    encoder.digest(candidate.decision_fingerprint);
    encoder.text(candidate.state.as_str());
    encoder.bool(candidate.prepare_alert);
    encoder.u64(candidate.commit_sequence);
    encoder.digest(candidate.history_root);
    encoder.digest(candidate.state_root);
}

fn event_id_json(event: Option<&EventId>) -> String {
    event.map_or_else(
        || "null".to_owned(),
        |event| format!("\"{}\"", escape_json(event.as_str())),
    )
}

fn candidate_json(candidate: &NotificationCandidate) -> String {
    format!(
        concat!(
            "{{\"event_id\":\"{}\",\"event_revision\":{},\"event_digest\":\"{}\",",
            "\"decision_fingerprint\":\"{}\",\"state\":\"{}\",\"prepare_alert\":{},",
            "\"commit_sequence\":{},\"history_root\":\"{}\",\"state_root\":\"{}\"}}"
        ),
        escape_json(candidate.event_id.as_str()),
        candidate.event_revision,
        candidate.event_digest.to_text(),
        candidate.decision_fingerprint.to_text(),
        candidate.state.as_str(),
        candidate.prepare_alert,
        candidate.commit_sequence,
        candidate.history_root.to_text(),
        candidate.state_root.to_text(),
    )
}
