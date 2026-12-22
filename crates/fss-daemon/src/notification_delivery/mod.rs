#![forbid(unsafe_code)]
//! Explicitly approved native event notifications with durable, at-most-once dispatch.
//!
//! A storage proof establishes current event eligibility; it never grants an effect. An exact
//! operator approval, live scoped runtime grants, and the existing exclusive deployment effect
//! journal are all required. A committed operation is never automatically sent again, including
//! after restart or a lost acknowledgement. Relay acceptance remains an unresolved obligation.

mod batch;
pub(crate) mod cancel;
mod custody;
mod location;
mod observation;
pub(crate) mod reconcile;
mod route;

#[cfg(all(test, unix))]
mod tests;

use std::fmt;
use std::path::{Path, PathBuf};
use std::time::Instant;

use fss_core::effect::EffectAuthority;
use fss_core::{
    CanonicalEncode, CanonicalEncoder, ContentDigest, EffectIntent, EffectState, IdempotencyKey,
    Obligation, ObligationId, ObligationState, OperationId, OperationReceipt, RegionTree,
    RuntimeGrant, TimestampNs,
};
use fss_reference::notify::escalation::compute_notification_request_digest;
use fss_reference::notify::webhook::dispatch_https_webhook;
use fss_reference::notify::{
    DeliveryReceipt, NotifyDeadlineCx, NotifyLimits, NotifyPayload, SystemDnsResolver,
};
use fss_reference::{DurableEffectError, DurableEffectJournal};
use fss_runtime::authority::AuthorityCx;
use fss_vault::{EntropySource, SecretAccessCx, SecretStore};

use crate::error::DaemonError;
use crate::storage::{NativeNotificationAuthority, StorageEngine};
use crate::telemetry::escape_json;

pub use batch::{
    MAX_NATIVE_NOTIFICATION_BATCH_ENTRIES, NativeNotificationBatchEntry,
    NativeNotificationBatchPlan, NativeNotificationBatchRefusal,
};
pub use cancel::{
    NativeNotificationCancellationDisposition, NativeNotificationCancellationPlan,
    NativeNotificationCancellationReport,
};
pub use observation::NativeNotificationObservation;
pub use reconcile::{
    NativeNotificationAttestation, NativeNotificationReconcileDisposition,
    NativeNotificationReconcileReport, NativeNotificationReconciliationEvidence,
    NativeNotificationReconciliationPlan,
};
pub use route::NativeWebhookRoute;

/// Native effect class. Legacy event manifests and generic caller-supplied payloads cannot
/// prepare this class through the native dispatcher.
pub const NATIVE_NOTIFICATION_EFFECT_CLASS: &str = "notify.native_event.https_webhook";
/// Approval domain for the complete current native proof, destination, trust, and bounds.
pub const NATIVE_NOTIFICATION_APPROVAL_DOMAIN: &str = "fss.daemon.native_notification_approval.v1";
/// Fixed existing journal. Callers cannot select a fresh path to bypass duplicate protection.
pub const NATIVE_NOTIFICATION_JOURNAL: &str = "effects/journal.fssj";
/// Complete replay bound; histories are refused rather than truncated or silently reset.
pub const MAX_NATIVE_NOTIFICATION_JOURNAL_BYTES: usize = 64 * 1024 * 1024;
/// References-only request wire bound, including HTTP headers.
pub const MAX_NATIVE_NOTIFICATION_REQUEST_BYTES: usize = 16 * 1024;
/// Maximum accepted HTTP response bytes.
pub const MAX_NATIVE_NOTIFICATION_RESPONSE_BYTES: usize = 16 * 1024;
/// Native request/approval/route configuration was refused.
pub const ERR_NATIVE_NOTIFICATION_001: &str = "ERR-NATIVE-NOTIFICATION-001";
/// The operator did not approve the exact current plan.
pub const ERR_NATIVE_NOTIFICATION_APPROVAL_001: &str = "ERR-NATIVE-NOTIFICATION-APPROVAL-001";
/// Retained effect or observation custody requires inspection before any continuation.
pub const ERR_NATIVE_NOTIFICATION_CUSTODY_001: &str = "ERR-NATIVE-NOTIFICATION-CUSTODY-001";

const TERMINAL_PREDICATE: &str =
    "native notification independently reconciled; HTTPS acceptance is not verified delivery";
const JOURNAL_APPEND_RESERVE: u64 = 32 * 1024;
const OPERATION_PREFIX: &str = "op:native-alert:";

/// Secret-free typed refusal. Any custody failure after commitment prohibits redispatch.
#[derive(Debug)]
pub enum NativeNotificationError {
    /// Invalid fixed-route configuration or inconsistent typed plan.
    Invalid(&'static str),
    /// Exact approval did not match the complete current plan.
    ApprovalMismatch,
    /// Current native source, policy, or runtime authority was refused.
    Authority(Box<DaemonError>),
    /// Durable journal validation or append failed.
    Journal(DurableEffectError),
    /// Immutable observation custody could not be established.
    Custody(&'static str),
    /// This operation crossed commitment already or reached a terminal state.
    RedispatchRefused(EffectState),
}

impl NativeNotificationError {
    /// Stable machine-readable error identity.
    #[must_use]
    pub fn error_id(&self) -> &str {
        match self {
            Self::Invalid(_) => ERR_NATIVE_NOTIFICATION_001,
            Self::ApprovalMismatch => ERR_NATIVE_NOTIFICATION_APPROVAL_001,
            Self::Authority(error) => error.error_id(),
            Self::Journal(_) | Self::Custody(_) => ERR_NATIVE_NOTIFICATION_CUSTODY_001,
            Self::RedispatchRefused(_) => fss_core::ERR_OP_RECONCILIATION_REQUIRED_001,
        }
    }
}

impl fmt::Display for NativeNotificationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid(detail) | Self::Custody(detail) => formatter.write_str(detail),
            Self::ApprovalMismatch => {
                formatter.write_str("approval does not match the exact current native alert plan")
            }
            Self::Authority(error) => write!(formatter, "native notification authority: {error}"),
            Self::Journal(_) => formatter.write_str(
                "native notification journal failed; reopen status and reconcile, never resend",
            ),
            Self::RedispatchRefused(state) => write!(
                formatter,
                "native notification is {}; redispatch is refused; inspect its retained obligation",
                state.as_str()
            ),
        }
    }
}

impl std::error::Error for NativeNotificationError {}

impl From<DaemonError> for NativeNotificationError {
    fn from(error: DaemonError) -> Self {
        Self::Authority(Box::new(error))
    }
}

impl From<DurableEffectError> for NativeNotificationError {
    fn from(error: DurableEffectError) -> Self {
        Self::Journal(error)
    }
}

/// Read-only preview produced from an opaque native storage proof and immutable route.
/// Neither the preview nor its approval is a dispatch permit on its own.
#[derive(Clone, Debug)]
pub struct NativeNotificationPlan {
    authority: NativeNotificationAuthority,
    route: NativeWebhookRoute,
    payload: NotifyPayload,
    intent: EffectIntent,
    obligation_id: ObligationId,
    approval_digest: ContentDigest,
}

impl NativeNotificationPlan {
    /// Binds a canonical native event proof to one approved HTTPS destination.
    pub fn new(
        authority: NativeNotificationAuthority,
        route: NativeWebhookRoute,
    ) -> Result<Self, NativeNotificationError> {
        if authority.principal_id().is_empty() || authority.principal_id().len() > 256 {
            return Err(NativeNotificationError::Invalid(
                "native notification principal must be within 1..=256 bytes",
            ));
        }
        if authority.source_digests().len() > 256
            || authority.sensor_ids().len() > fss_core::MAX_SENSOR_REGIONS
        {
            return Err(NativeNotificationError::Invalid(
                "native notification proof exceeds its bounded review handles",
            ));
        }
        // Exclude the operator, current head, pin, key and timeout from duplicate identity.
        // An updated approval or credential cannot silently create a second attempt for the
        // same immutable native event revision at the same destination.
        let mut identity = CanonicalEncoder::new();
        identity.text("fss.daemon.native_notification_operation.v1");
        identity.text(authority.deployment_id());
        identity.digest(authority.deployment_root_digest());
        authority.event_id().encode_canonical(&mut identity);
        identity.u64(authority.event_revision());
        identity.digest(authority.event_digest());
        identity.digest(route.destination_digest());
        let digest = ContentDigest::sha256(&identity.finish()).to_text();
        let suffix = digest
            .strip_prefix("sha256:")
            .ok_or(NativeNotificationError::Invalid(
                "native identity digest is not SHA-256",
            ))?;
        let operation_id = OperationId::parse(format!("{OPERATION_PREFIX}{suffix}"))
            .map_err(|_| NativeNotificationError::Invalid("invalid native operation identity"))?;
        let idempotency_key = IdempotencyKey::parse(format!("idempotency:native-alert:{suffix}"))
            .map_err(|_| {
            NativeNotificationError::Invalid("invalid native idempotency identity")
        })?;
        let obligation_id = ObligationId::parse(format!("obligation:native-alert:{suffix}"))
            .map_err(|_| NativeNotificationError::Invalid("invalid native obligation identity"))?;
        // The native event object is its content-addressed revision root. No synthetic v1
        // event manifest, metadata projection, or image is substituted for that object.
        let payload = NotifyPayload {
            operation_id,
            idempotency_key,
            event_root: authority.event_digest(),
            event_revision_digest: authority.event_digest(),
            channel: route.target().target_id.clone(),
            event_metadata: None,
            visual_attachment: None,
        };
        let intent = EffectIntent::new(
            payload.operation_id.clone(),
            payload.idempotency_key.clone(),
            NATIVE_NOTIFICATION_EFFECT_CLASS,
            compute_notification_request_digest(&payload, route.route_digest()),
            authority.proof_digest(),
        )
        .map_err(|_| NativeNotificationError::Invalid("invalid native notification intent"))?;
        let mut approval = CanonicalEncoder::new();
        approval.text(NATIVE_NOTIFICATION_APPROVAL_DOMAIN);
        intent.encode_canonical(&mut approval);
        obligation_id.encode_canonical(&mut approval);
        approval.text(TERMINAL_PREDICATE);
        approval.text(authority.principal_id());
        approval.digest(authority.proof_digest());
        approval.digest(route.route_digest());
        approval.text("retained-native-observation-v1");
        let approval_digest = ContentDigest::sha256(&approval.finish());
        Ok(Self {
            authority,
            route,
            payload,
            intent,
            obligation_id,
            approval_digest,
        })
    }

    /// Opaque eligibility proof; fresh storage verification is still required at dispatch.
    #[must_use]
    pub const fn authority(&self) -> &NativeNotificationAuthority {
        &self.authority
    }

    /// Immutable approved transport configuration.
    #[must_use]
    pub const fn route(&self) -> &NativeWebhookRoute {
        &self.route
    }

    /// Stable duplicate identity, independent of approval refreshes and operator changes.
    #[must_use]
    pub const fn operation_id(&self) -> &OperationId {
        &self.intent.operation_id
    }

    /// Exact external idempotency reference sent in the signed request.
    #[must_use]
    pub const fn idempotency_key(&self) -> &IdempotencyKey {
        &self.intent.idempotency_key
    }

    /// Durable obligation retained before any socket is opened.
    #[must_use]
    pub const fn obligation_id(&self) -> &ObligationId {
        &self.obligation_id
    }

    /// Exact explicit approval required by [`NativeNotificationDelivery::dispatch`].
    #[must_use]
    pub const fn approval_digest(&self) -> ContentDigest {
        self.approval_digest
    }

    /// Bounded review containing references and authority coordinates, without secrets.
    #[must_use]
    pub fn to_json(&self) -> String {
        let head = self.authority.head();
        let sources = self
            .authority
            .source_digests()
            .iter()
            .map(|digest| format!("\"{}\"", digest.to_text()))
            .collect::<Vec<_>>()
            .join(",");
        let sensors = self
            .authority
            .sensor_ids()
            .iter()
            .map(|sensor| format!("\"{}\"", escape_json(sensor.as_str())))
            .collect::<Vec<_>>()
            .join(",");
        format!(
            concat!(
                "{{\"schema\":\"fss.daemon_native_notification_plan.v1\",",
                "\"deployment_id\":\"{}\",\"deployment_root_digest\":\"{}\",",
                "\"principal_id\":\"{}\",\"event_id\":\"{}\",\"event_revision\":{},",
                "\"event_digest\":\"{}\",\"head_sequence\":{},\"history_root\":\"{}\",",
                "\"state_root\":\"{}\",\"authority_digest\":\"{}\",",
                "\"contract_basis_digest\":\"{}\",\"decision_fingerprint\":\"{}\",",
                "\"source_digests\":[{}],\"sensor_ids\":[{}],",
                "\"operation_id\":\"{}\",\"idempotency_key\":\"{}\",",
                "\"obligation_id\":\"{}\",\"route_digest\":\"{}\",",
                "\"target_id\":\"{}\",\"url\":\"{}\",\"secret_id\":\"{}\",",
                "\"pin_spki\":\"{}\",\"timeout_ms\":{},\"approval_digest\":\"{}\",",
                "\"disclosure_profile\":\"references-v1\",\"automatic_dispatch\":false,",
                "\"current_authority_revalidation_required\":true,\"verified_delivery\":false}}"
            ),
            escape_json(self.authority.deployment_id()),
            self.authority.deployment_root_digest().to_text(),
            escape_json(self.authority.principal_id()),
            escape_json(self.authority.event_id().as_str()),
            self.authority.event_revision(),
            self.authority.event_digest().to_text(),
            head.commit_sequence,
            head.history_root.to_text(),
            head.authority_root.to_text(),
            self.authority.proof_digest().to_text(),
            self.authority.contract_basis_digest().to_text(),
            self.authority.decision_fingerprint().to_text(),
            sources,
            sensors,
            escape_json(self.operation_id().as_str()),
            escape_json(self.idempotency_key().as_str()),
            escape_json(self.obligation_id().as_str()),
            self.route.route_digest().to_text(),
            escape_json(&self.route.target().target_id),
            escape_json(&self.route.endpoint_url()),
            escape_json(self.route.target().hmac_secret_id.as_str()),
            self.route.target().tls_trust.pinned_leaf_spki_sha256[0].to_text(),
            self.route.timeout().as_millis(),
            self.approval_digest.to_text(),
        )
    }
}

/// Retained operation and its unresolved or terminal obligation. Reading status never sends.
#[derive(Clone, Debug)]
pub struct NativeNotificationStatus {
    /// Exact replayed operation receipt.
    pub operation: OperationReceipt,
    /// Exact replayed obligation, including pending/indeterminate states.
    pub obligation: Obligation,
    /// Verified effect journal head.
    pub journal_root: ContentDigest,
    /// Physical identity of the fixed deployment journal.
    pub store_pin: ContentDigest,
    /// True for committed, accepted, observed, or indeterminate effects.
    pub reconciliation_required: bool,
    /// Verified retained secret-free acceptance observation, if one was committed.
    pub observation: Option<NativeNotificationObservation>,
    /// True only after complete native canonical history was checked for both statements and cancellation.
    /// A journal-only read cannot establish that an acknowledgement does not exist.
    pub canonical_status_checked: bool,
    /// Canonical independent delivery assertion, including an interrupted journal continuation.
    pub reconciliation: Option<NativeNotificationReconciliationEvidence>,
    /// Canonical operator acknowledgement; never discharges the delivery obligation.
    pub acknowledgement: Option<NativeNotificationReconciliationEvidence>,
    /// Canonical unsent-cancellation request, including an interrupted journal continuation.
    pub cancellation: Option<NativeNotificationCancellationPlan>,
}

impl NativeNotificationStatus {
    /// A terminal delivered result whose exact operator assertion is canonically retained.
    /// This never claims a provider-issued receipt or human acknowledgement.
    #[must_use]
    pub fn verified_delivery(&self) -> bool {
        self.canonical_status_checked
            && self.operation.state == EffectState::Verified
            && self.reconciliation.as_ref().is_some_and(|evidence| {
                evidence.attestation().as_str() == "delivered"
                    && self.operation.result_digest == Some(evidence.record_digest())
            })
    }

    /// Whether canonical history contains the distinct operator acknowledgement.
    /// False is authoritative absence only when `canonical_status_checked` is true.
    #[must_use]
    pub fn operator_acknowledged(&self) -> bool {
        self.canonical_status_checked && self.acknowledgement.is_some()
    }

    /// Renders a bounded durable status without upgrading relay acceptance to delivery.
    #[must_use]
    pub fn to_json(&self) -> String {
        let obligation_state = match self.obligation.state {
            ObligationState::Pending => "pending",
            ObligationState::Verified => "verified",
            ObligationState::Failed => "failed",
            ObligationState::Indeterminate => "indeterminate",
            ObligationState::Cancelled => "cancelled",
        };
        format!(
            concat!(
                "{{\"schema\":\"fss.daemon_native_notification_status.v1\",",
                "\"operation\":{},\"obligation_id\":\"{}\",\"obligation_state\":\"{}\",",
                "\"journal_root\":\"{}\",\"store_pin\":\"{}\",",
                "\"reconciliation_required\":{},\"automatic_retry\":false,",
                "\"canonical_status_checked\":{},\"verified_delivery\":{},",
                "\"operator_acknowledged\":{},\"provider_delivery_verified\":false,",
                "\"observation\":{},\"reconciliation\":{},\"acknowledgement\":{},\"cancellation\":{}}}"
            ),
            self.operation.to_canonical_json(),
            escape_json(self.obligation.obligation_id.as_str()),
            obligation_state,
            self.journal_root.to_text(),
            self.store_pin.to_text(),
            self.reconciliation_required,
            self.canonical_status_checked,
            if self.canonical_status_checked {
                self.verified_delivery().to_string()
            } else {
                "null".to_owned()
            },
            if self.canonical_status_checked {
                self.operator_acknowledged().to_string()
            } else {
                "null".to_owned()
            },
            self.observation
                .as_ref()
                .map_or_else(|| "null".to_owned(), NativeNotificationObservation::to_json),
            self.reconciliation.as_ref().map_or_else(
                || "null".to_owned(),
                NativeNotificationReconciliationEvidence::to_json
            ),
            self.acknowledgement.as_ref().map_or_else(
                || "null".to_owned(),
                NativeNotificationReconciliationEvidence::to_json
            ),
            self.cancellation.as_ref().map_or_else(
                || "null".to_owned(),
                NativeNotificationCancellationPlan::to_json
            ),
        )
    }
}

/// One bounded attempt, including a durably recorded known failure or uncertainty.
#[derive(Clone, Debug)]
pub struct NativeNotificationDispatch {
    /// Operation/obligation after the durable outcome transition.
    pub status: NativeNotificationStatus,
    /// Secret-free transport receipt, present only after relay acceptance.
    pub delivery_receipt: Option<DeliveryReceipt>,
    /// Stable transport error, excluding its potentially sensitive detail.
    pub transport_error: Option<&'static str>,
}

impl NativeNotificationDispatch {
    /// Renders the attempted delivery and its durable continuation state.
    #[must_use]
    pub fn to_json(&self) -> String {
        format!(
            "{{\"schema\":\"fss.daemon_native_notification_dispatch.v1\",\"status\":{},\"transport_error\":{}}}",
            self.status.to_json(),
            self.transport_error.map_or_else(
                || "null".to_owned(),
                |code| format!("\"{}\"", escape_json(code))
            ),
        )
    }
}

/// Explicit live authority, exact secret access, time, and entropy for one attempt.
pub struct NativeNotificationDispatchCx<'a> {
    /// Operator's live region authority.
    pub authority: &'a AuthorityCx,
    /// Canonical region tree owning that authority.
    pub regions: &'a RegionTree,
    /// Scoped secret store; the transport resolves exactly the route's secret handle.
    pub vault: &'a dyn SecretStore,
    /// Secret access context from the same principal and exact route scope.
    pub secret_cx: &'a SecretAccessCx,
    /// Explicit current wall-clock timestamp for request, certificate, and authority checks.
    pub now: TimestampNs,
    /// Explicit entropy for the first-party TLS handshake.
    pub entropy: &'a mut dyn EntropySource,
}

/// Exclusive fixed deployment effect owner. Recovery never restores a dispatch permit.
pub struct NativeNotificationDelivery<'a> {
    root: PathBuf,
    root_digest: ContentDigest,
    journal: DurableEffectJournal,
    authority: &'a AuthorityCx,
    regions: &'a RegionTree,
    poisoned: bool,
}

impl<'a> NativeNotificationDelivery<'a> {
    /// Checks existing regular bounded effect custody before a storage opener could initialize
    /// a missing journal. This does not create, repair, truncate, or dispatch anything.
    pub fn preflight(
        root: &Path,
        cx: &AuthorityCx,
        tree: &RegionTree,
    ) -> Result<(), NativeNotificationError> {
        custody::preflight(root, cx, tree).map(|_| ())
    }

    /// Exclusively opens only the already existing canonical deployment effect journal.
    pub fn open(
        root: &Path,
        cx: &'a AuthorityCx,
        tree: &'a RegionTree,
    ) -> Result<Self, NativeNotificationError> {
        let root = custody::preflight(root, cx, tree)?;
        let root_digest = fss_ipc::deployment_root_digest(&root);
        let journal = DurableEffectJournal::open_existing_exclusive_bounded(
            root.join(NATIVE_NOTIFICATION_JOURNAL),
            MAX_NATIVE_NOTIFICATION_JOURNAL_BYTES,
        )?;
        if !journal.store_pin_is_current()
            || journal.committed_len() > MAX_NATIVE_NOTIFICATION_JOURNAL_BYTES as u64
        {
            return Err(NativeNotificationError::Custody(
                "native notification journal identity or replay bound changed",
            ));
        }
        Ok(Self {
            root,
            root_digest,
            journal,
            authority: cx,
            regions: tree,
            poisoned: false,
        })
    }

    /// Reads exact retained state, even if its event is no longer eligible. Does not transition
    /// a recovered committed operation: that state itself prohibits every later dispatch.
    pub fn status(
        &self,
        operation_id: &OperationId,
    ) -> Result<Option<NativeNotificationStatus>, NativeNotificationError> {
        self.status_inner(operation_id, false)
    }

    fn status_inner(
        &self,
        operation_id: &OperationId,
        cleanup: bool,
    ) -> Result<Option<NativeNotificationStatus>, NativeNotificationError> {
        self.status_journal(operation_id, cleanup, false)
    }

    fn status_journal(
        &self,
        operation_id: &OperationId,
        cleanup: bool,
        canonical_reader: bool,
    ) -> Result<Option<NativeNotificationStatus>, NativeNotificationError> {
        let check = || {
            if cleanup {
                self.require_cleanup_custody()
            } else {
                self.require_custody()
            }
        };
        check()?;
        let Some(operation) = self.journal.operation(operation_id) else {
            return Ok(None);
        };
        if operation.intent.effect_class != NATIVE_NOTIFICATION_EFFECT_CLASS
            || !operation_id.as_str().starts_with(OPERATION_PREFIX)
        {
            return Err(NativeNotificationError::Invalid(
                "operation is not a native notification",
            ));
        }
        if !canonical_reader
            && (matches!(
                operation.state,
                EffectState::Observed | EffectState::Verified | EffectState::Cancelled
            ) || operation
                .error_code
                .as_deref()
                .is_some_and(|reason| reason.starts_with(reconcile::FAILED_REASON_PREFIX)))
        {
            return Err(NativeNotificationError::Custody(
                "native terminal outcome requires retained canonical evidence; generic proof digests are insufficient",
            ));
        }
        let obligation = self
            .journal
            .obligations()
            .find(|entry| &entry.operation_id == operation_id)
            .ok_or(NativeNotificationError::Custody(
                "native notification operation has no retained obligation",
            ))?
            .clone();
        let observation = if operation.state == EffectState::AdapterAccepted {
            let digest = operation
                .result_digest
                .ok_or(NativeNotificationError::Custody(
                    "accepted native notification has no observation reference",
                ))?;
            Some(observation::read(&self.root, digest, operation, check)?)
        } else {
            None
        };
        Ok(Some(NativeNotificationStatus {
            operation: operation.clone(),
            obligation,
            journal_root: self.journal.last_root(),
            store_pin: self
                .journal
                .store_pin()
                .ok_or(NativeNotificationError::Custody(
                    "native notification journal has no physical identity",
                ))?,
            reconciliation_required: matches!(
                operation.state,
                EffectState::Committed
                    | EffectState::AdapterAccepted
                    | EffectState::Observed
                    | EffectState::Indeterminate
            ),
            observation,
            canonical_status_checked: false,
            reconciliation: None,
            acknowledgement: None,
            cancellation: None,
        }))
    }

    /// Read-only preflight before vault access: a moved or copied effect owner cannot create
    /// another dispatch identity. Historical status and reconciliation remain available.
    pub fn require_dispatch_custody(&self) -> Result<(), NativeNotificationError> {
        self.require_custody()?;
        location::check(self)
    }

    /// Revalidates exact current native authority under the storage gate, retains the immutable
    /// preparation and commitment, then performs at most one signed HTTPS attempt.
    ///
    /// Every previously committed/accepted/indeterminate/terminal operation is refused before
    /// secret access, DNS, or a socket. A Prepared retry must match the full original intent,
    /// authority and obligation, including its exact native precondition digest.
    pub fn dispatch(
        &mut self,
        storage: &StorageEngine,
        plan: &NativeNotificationPlan,
        approval: ContentDigest,
        cx: NativeNotificationDispatchCx<'_>,
    ) -> Result<NativeNotificationDispatch, NativeNotificationError> {
        self.require_dispatch_custody()?;
        if approval != plan.approval_digest() {
            return Err(NativeNotificationError::ApprovalMismatch);
        }
        if self.root_digest != plan.authority.deployment_root_digest()
            || storage.site_id() != plan.authority.deployment_id()
            || !std::ptr::eq(cx.authority, self.authority)
            || !std::ptr::eq(cx.regions, self.regions)
        {
            return Err(NativeNotificationError::Invalid(
                "native notification plan, storage, or live owner does not match custody",
            ));
        }
        let storage_root = std::fs::canonicalize(storage.root_dir()).map_err(|_| {
            NativeNotificationError::Custody("cannot identify native notification storage root")
        })?;
        if storage_root != self.root {
            return Err(NativeNotificationError::Invalid(
                "native notification storage root differs from effect owner",
            ));
        }
        require_dispatch_authority(plan, cx.authority, cx.regions, cx.secret_cx, cx.now)?;
        if let Some(existing) = self.journal.operation(plan.operation_id())
            && existing.state != EffectState::Prepared
        {
            return Err(NativeNotificationError::RedispatchRefused(existing.state));
        }
        let started = Instant::now();
        storage.with_notification_authority(plan.authority(), cx.authority, cx.regions, |_| {
            self.dispatch_current(plan, cx, started)
        })
    }

    fn dispatch_current(
        &mut self,
        plan: &NativeNotificationPlan,
        cx: NativeNotificationDispatchCx<'_>,
        started: Instant,
    ) -> Result<NativeNotificationDispatch, NativeNotificationError> {
        self.require_custody()?;
        let checked_at = elapsed_now(cx.now, started).ok_or(NativeNotificationError::Invalid(
            "native notification clock exceeded its bound",
        ))?;
        require_dispatch_authority(plan, cx.authority, cx.regions, cx.secret_cx, checked_at)?;
        if plan
            .route
            .timeout()
            .checked_sub(started.elapsed())
            .is_none_or(|left| left.is_zero())
        {
            return Err(NativeNotificationError::Invalid(
                "native notification expired before binding its deployment owner",
            ));
        }
        if self
            .journal
            .committed_len()
            .saturating_add(JOURNAL_APPEND_RESERVE)
            > MAX_NATIVE_NOTIFICATION_JOURNAL_BYTES as u64
        {
            return Err(NativeNotificationError::Custody(
                "native notification history has insufficient bounded append capacity",
            ));
        }
        let effect_authority = EffectAuthority::new(
            plan.authority.principal_id(),
            RuntimeGrant::AlertCommit.as_str(),
            None,
        )
        .map_err(|_| NativeNotificationError::Invalid("invalid native effect authority"))?;
        // Refuse an incompatible existing preparation before even adding custody metadata.
        // The durable prepare below repeats this guard after the binding has been retained.
        self.journal
            .effect_journal()
            .validate_prepare_with_authority(
                &plan.intent,
                &plan.obligation_id,
                TERMINAL_PREDICATE,
                &effect_authority,
            )
            .map(|_| ())
            .map_err(DurableEffectError::from)?;
        // Exact re-prepare is intentional. Comparing only payload/route would allow a stale
        // Prepared record to retain authority from a different canonical head or operator.
        location::bind(self)?;
        // The immutable location record shares this journal's durable append boundary. Its
        // fsync may outlast the caller's deadline: retain the binding, but do not prepare an
        // effect until current authority and the remaining attempt budget are checked again.
        let prepared_at = elapsed_now(cx.now, started).ok_or(NativeNotificationError::Invalid(
            "native notification clock exceeded its bound while binding custody",
        ))?;
        self.require_custody()?;
        require_dispatch_authority(plan, cx.authority, cx.regions, cx.secret_cx, prepared_at)?;
        if plan
            .route
            .timeout()
            .checked_sub(started.elapsed())
            .is_none_or(|left| left.is_zero())
        {
            return Err(NativeNotificationError::Invalid(
                "native notification expired before preparation",
            ));
        }
        self.journal
            .prepare_with_authority(
                plan.intent.clone(),
                plan.obligation_id.clone(),
                TERMINAL_PREDICATE,
                effect_authority,
                prepared_at,
            )
            .map(|_| ())
            .map_err(|error| self.poison_journal(error))?;
        let remaining = plan.route.timeout().checked_sub(started.elapsed()).ok_or(
            NativeNotificationError::Invalid("native notification expired before commitment"),
        )?;
        let deadline = NotifyDeadlineCx::new(prepared_at, remaining).map_err(|_| {
            NativeNotificationError::Invalid("invalid native notification deadline")
        })?;
        deadline.remaining(false).map_err(|_| {
            NativeNotificationError::Invalid("native notification authority expired before commit")
        })?;
        self.require_custody()?;
        let current_time = elapsed_now(cx.now, started).ok_or(NativeNotificationError::Invalid(
            "native notification clock exceeded its bound before commitment",
        ))?;
        require_dispatch_authority(plan, cx.authority, cx.regions, cx.secret_cx, current_time)?;
        let committed_at = self
            .journal
            .operation(plan.operation_id())
            .map(|receipt| monotonic_next(receipt.updated_at, current_time))
            .ok_or(NativeNotificationError::Custody(
                "native preparation disappeared",
            ))?;
        self.journal
            .transition(
                plan.operation_id(),
                EffectState::Committed,
                committed_at,
                None,
                None,
            )
            .map(|_| ())
            .map_err(|error| self.poison_journal(error))?;
        let journal_path = self.journal.path().to_path_buf();
        let journal_pin = self.journal.store_pin();
        let cancelled = || {
            elapsed_now(cx.now, started).is_none_or(|now| {
                require_dispatch_authority(plan, cx.authority, cx.regions, cx.secret_cx, now)
                    .is_err()
                    || !fss_ledger::pin_is_current(
                        fss_ledger::STORE_ROLE_EFFECT_JOURNAL,
                        &journal_path,
                        journal_pin,
                    )
            })
        };
        let deadline = deadline.with_cancellation_probe(&cancelled);
        let delivered = dispatch_https_webhook(
            plan.route.target(),
            &plan.payload,
            cx.vault,
            cx.secret_cx,
            &BoundedHostResolver,
            &deadline,
            NotifyLimits {
                max_request_bytes: MAX_NATIVE_NOTIFICATION_REQUEST_BYTES,
                max_response_bytes: MAX_NATIVE_NOTIFICATION_RESPONSE_BYTES,
            },
            cx.entropy,
        );
        let observed_at = monotonic_next(
            committed_at,
            elapsed_now(cx.now, started).unwrap_or(committed_at),
        );
        let (delivery_receipt, transport_error) = match delivered {
            Ok(receipt) => {
                // Retain the complete secret-free observation before the accepted transition.
                // If custody fails, Committed remains authoritative and forbids every resend.
                let record = NativeNotificationObservation::from_receipt(plan, &receipt)?;
                let result_digest = match observation::retain(&self.root, &record, || {
                    self.require_cleanup_custody()
                }) {
                    Ok(digest) => digest,
                    Err(error) => {
                        self.poisoned = true;
                        return Err(error);
                    }
                };
                self.journal
                    .transition(
                        plan.operation_id(),
                        EffectState::AdapterAccepted,
                        observed_at,
                        Some(result_digest),
                        None,
                    )
                    .map(|_| ())
                    .map_err(|error| self.poison_journal(error))?;
                (Some(receipt), None)
            }
            Err(error) => {
                // The shared HTTP adapter also uses its generic transport/pre-send marker for
                // a 4xx response received after the request. That marker plus a DNS witness
                // cannot prove non-dispatch. Preserve uncertainty instead of closing an
                // obligation from that ambiguous legacy classification.
                let proven_pre_send = error.is_pre_send_failure()
                    && !(error.code == fss_reference::notify::ERR_NOTIFY_TRANSPORT_001
                        && error.dns_receipt.is_some());
                let (state, proof) = if proven_pre_send {
                    (
                        EffectState::Failed,
                        Some(plan.intent.failure_proof(error.code)),
                    )
                } else {
                    (EffectState::Indeterminate, None)
                };
                self.journal
                    .transition(
                        plan.operation_id(),
                        state,
                        observed_at,
                        proof,
                        Some(error.code.to_owned()),
                    )
                    .map(|_| ())
                    .map_err(|error| self.poison_journal(error))?;
                (None, Some(error.code))
            }
        };
        let status = self.status_inner(plan.operation_id(), true)?.ok_or(
            NativeNotificationError::Custody("native notification outcome disappeared"),
        )?;
        Ok(NativeNotificationDispatch {
            status,
            delivery_receipt,
            transport_error,
        })
    }

    fn require_custody(&self) -> Result<(), NativeNotificationError> {
        custody::require_observation_authority(self.authority, self.regions, self.root_digest)?;
        self.require_cleanup_custody()
    }

    fn require_cleanup_custody(&self) -> Result<(), NativeNotificationError> {
        // Completion is bounded cleanup owned by the already committed effect. A cancellation
        // or expired dispatch deadline must not discard its observation or durable uncertainty.
        let _ = self
            .authority
            .is_cancel_requested(self.regions)
            .map_err(DaemonError::from)?;
        let node = self
            .regions
            .get(self.authority.region())
            .map_err(DaemonError::from)?;
        if node.state == fss_core::RegionState::Closed {
            return Err(NativeNotificationError::Custody(
                "native notification owner is closed",
            ));
        }
        self.authority
            .require_grant_for(RuntimeGrant::ObserveStatus, &self.root_digest.to_text())
            .map_err(|_| {
                NativeNotificationError::Invalid("native observation cleanup is not scoped")
            })?;
        if self.poisoned || !self.journal.store_pin_is_current() {
            return Err(NativeNotificationError::Custody(
                "native notification custody requires reopen and reconciliation",
            ));
        }
        Ok(())
    }

    fn poison_journal(&mut self, error: DurableEffectError) -> NativeNotificationError {
        self.poisoned = true;
        NativeNotificationError::Journal(error)
    }
}

fn elapsed_now(start: TimestampNs, began: Instant) -> Option<TimestampNs> {
    let elapsed = i128::try_from(began.elapsed().as_nanos()).ok()?;
    start.0.checked_add(elapsed).map(TimestampNs)
}

fn monotonic_next(previous: TimestampNs, candidate: TimestampNs) -> TimestampNs {
    candidate.max(TimestampNs(previous.0.saturating_add(1)))
}

fn require_dispatch_authority(
    plan: &NativeNotificationPlan,
    authority: &AuthorityCx,
    regions: &RegionTree,
    secret_cx: &SecretAccessCx,
    now: TimestampNs,
) -> Result<(), NativeNotificationError> {
    custody::require_active(authority, regions)?;
    let node = regions.get(authority.region()).map_err(DaemonError::from)?;
    if node.authority.principal != plan.authority.principal_id()
        || node
            .authority
            .deadline
            .is_some_and(|deadline| now >= deadline)
        || now.0 < 0
        || now.0 > i128::MAX - 60_000_000_000
    {
        return Err(NativeNotificationError::Invalid(
            "native notification principal or current authority deadline is invalid",
        ));
    }
    for grant in [RuntimeGrant::AlertPrepare, RuntimeGrant::AlertCommit] {
        authority
            .require_grant_for(grant, plan.authority.event_id().as_str())
            .map_err(|_| NativeNotificationError::Invalid("missing scoped native alert grant"))?;
    }
    for grant in [RuntimeGrant::AdapterAuth, RuntimeGrant::AdapterNet] {
        authority
            .require_grant_for(grant, plan.route.scope_resource())
            .map_err(|_| {
                NativeNotificationError::Invalid("missing scoped native transport grant")
            })?;
    }
    if secret_cx.authority().principal != node.authority.principal
        || secret_cx.scope() != &plan.route.target().secret_scope
        || secret_cx
            .authority()
            .deadline
            .is_some_and(|deadline| now >= deadline)
    {
        return Err(NativeNotificationError::Invalid(
            "native notification secret authority differs from its operator or route",
        ));
    }
    Ok(())
}

struct BoundedHostResolver;

impl fss_reference::notify::DnsResolver for BoundedHostResolver {
    fn resolve(
        &self,
        hostname: &str,
        port: u16,
        now: TimestampNs,
    ) -> Result<fss_reference::notify::DnsResolutionReceipt, fss_reference::notify::NotifyError>
    {
        use fss_reference::notify::{ERR_NOTIFY_TRANSPORT_001, NotifyError};
        let resolution = SystemDnsResolver.resolve(hostname, port, now)?;
        if resolution.resolved_addrs.len() > 64 {
            return Err(NotifyError::pre_send(
                ERR_NOTIFY_TRANSPORT_001,
                "native notification DNS result exceeds its address witness budget",
            ));
        }
        Ok(resolution)
    }
}
