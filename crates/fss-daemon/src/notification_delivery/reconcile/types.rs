#![forbid(unsafe_code)]
//! Public review and result types. Assertions never impersonate provider receipts.

use fss_core::{ContentDigest, OperationId, OperationReceipt, PreparedEffect};
use fss_projection_store::ProjectionAnchor;
use fss_reference::alert_reconcile::{AlertAttestation, MAX_RECONCILE_STATEMENT_BYTES};

use super::{NativeNotificationReconciliationRecord, NativeNotificationReconciliationSlot};
use crate::notification_delivery::{NativeNotificationError, NativeNotificationStatus};
use crate::storage::NativeNotificationReconciliationBasis;
use crate::telemetry::escape_json;

/// Independent delivery assertion or separate acknowledgement by an identified operator.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum NativeNotificationAttestation {
    /// The operator states that the recipient did, or did not, receive the notification.
    Delivery(AlertAttestation),
    /// The operator acknowledged the operation; this says nothing about delivery.
    Acknowledged {
        /// Digest of the operator's cited evidence; its bytes are not retained here.
        evidence: ContentDigest,
        /// Bounded operator statement, retained verbatim.
        statement: String,
    },
}

impl NativeNotificationAttestation {
    /// Stable action spelling, distinct from transport acceptance.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Delivery(attestation) => attestation.outcome.as_str(),
            Self::Acknowledged { .. } => "acknowledged",
        }
    }

    /// The external evidence handle cited by the operator.
    #[must_use]
    pub const fn evidence_digest(&self) -> ContentDigest {
        match self {
            Self::Delivery(attestation) => attestation.evidence,
            Self::Acknowledged { evidence, .. } => *evidence,
        }
    }

    /// Operator's exact statement; approval covers all its bytes.
    #[must_use]
    pub fn statement(&self) -> &str {
        match self {
            Self::Delivery(attestation) => &attestation.statement,
            Self::Acknowledged { statement, .. } => statement,
        }
    }

    pub(super) const fn slot(&self) -> NativeNotificationReconciliationSlot {
        match self {
            Self::Delivery(_) => NativeNotificationReconciliationSlot::Delivery,
            Self::Acknowledged { .. } => NativeNotificationReconciliationSlot::Acknowledgement,
        }
    }

    pub(super) fn validate(&self) -> Result<(), NativeNotificationError> {
        let statement = self.statement();
        if statement.trim().is_empty()
            || statement.len() > MAX_RECONCILE_STATEMENT_BYTES
            || statement.chars().any(char::is_control)
            || !super::record::valid_digest(self.evidence_digest())
        {
            return Err(NativeNotificationError::Invalid(
                "native attestation requires a nonempty bounded statement and nonlaboratory evidence digest",
            ));
        }
        Ok(())
    }

    /// Machine-readable explicit provenance and exactly the text being approved.
    #[must_use]
    pub fn to_json(&self) -> String {
        format!(
            "{{\"outcome\":\"{}\",\"provenance\":\"operator_asserted\",\"evidence_digest\":\"{}\",\"statement\":\"{}\"}}",
            self.as_str(),
            self.evidence_digest().to_text(),
            escape_json(self.statement()),
        )
    }
}

/// Exact immutable approval of one historical operation, its owner, and an operator statement.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NativeNotificationReconciliationPlan {
    pub(super) record: NativeNotificationReconciliationRecord,
}

impl NativeNotificationReconciliationPlan {
    /// Historical operation; no current event or route is needed.
    #[must_use]
    pub const fn operation_id(&self) -> &OperationId {
        self.record.operation_id()
    }

    /// Independent delivery assertion or acknowledgement being approved.
    #[must_use]
    pub const fn attestation(&self) -> &NativeNotificationAttestation {
        self.record.attestation()
    }

    /// Principal whose explicit scoped authority will publish this statement.
    #[must_use]
    pub fn principal_id(&self) -> &str {
        self.record.basis().principal_id()
    }

    /// Whole original immutable preparation, including its terminal obligation.
    #[must_use]
    pub const fn prepared(&self) -> &PreparedEffect {
        self.record.prepared()
    }

    /// Exact receipt against which this assertion was first prepared.
    #[must_use]
    pub const fn observed_operation(&self) -> &OperationReceipt {
        self.record.observed_operation()
    }

    /// Exact approval; identical publication can resume after interruption.
    #[must_use]
    pub fn approval_digest(&self) -> ContentDigest {
        self.record.approval_digest()
    }

    /// Canonical assertion digest used as terminal proof only after publication.
    #[must_use]
    pub const fn record_digest(&self) -> ContentDigest {
        self.record.record_digest()
    }

    /// Opaque native publication basis, binding site, principal, head and physical owner.
    #[must_use]
    pub const fn basis(&self) -> &NativeNotificationReconciliationBasis {
        self.record.basis()
    }

    /// Complete bounded review, with both retained physical owners and original receipt.
    #[must_use]
    pub fn to_json(&self) -> String {
        let basis = self.basis();
        format!(
            concat!(
                "{{\"schema\":\"fss.daemon_native_notification_reconciliation_plan.v1\",",
                "\"operation_id\":\"{}\",\"deployment_id\":\"{}\",\"deployment_root_digest\":\"{}\",",
                "\"contract_basis_digest\":\"{}\",\"principal_id\":\"{}\",\"basis_head\":{},",
                "\"publication_store_pin\":\"{}\",\"effect_store_pin\":\"{}\",",
                "\"prepared\":{},\"observed_operation\":{},\"observed_receipt_digest\":\"{}\",",
                "\"attestation\":{},\"record_digest\":\"{}\",\"approval_digest\":\"{}\",",
                "\"network_dispatch\":false,\"provider_delivery_verified\":false}}"
            ),
            escape_json(self.operation_id().as_str()),
            escape_json(basis.deployment_id()),
            basis.deployment_root_digest().to_text(),
            basis.contract_basis_digest().to_text(),
            escape_json(self.principal_id()),
            head_json(basis.head()),
            basis.publication_store_pin().to_text(),
            self.record.effect_store_pin().to_text(),
            self.prepared().to_canonical_json(),
            self.observed_operation().to_canonical_json(),
            self.observed_operation().receipt_digest().to_text(),
            self.attestation().to_json(),
            self.record_digest().to_text(),
            self.approval_digest().to_text(),
        )
    }
}

/// A canonical statement whose publication was verified against complete retained native history.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NativeNotificationReconciliationEvidence {
    pub(super) record: NativeNotificationReconciliationRecord,
    pub(super) head: ProjectionAnchor,
}

impl NativeNotificationReconciliationEvidence {
    /// The actual assertion. Acknowledgement never asserts receipt.
    #[must_use]
    pub const fn attestation(&self) -> &NativeNotificationAttestation {
        self.record.attestation()
    }

    /// Original asserting principal; may differ from the current status reader.
    #[must_use]
    pub fn principal_id(&self) -> &str {
        self.record.basis().principal_id()
    }

    /// Exact retained canonical assertion.
    #[must_use]
    pub const fn record_digest(&self) -> ContentDigest {
        self.record.record_digest()
    }

    /// Original canonical publication head, not a later unrelated head.
    #[must_use]
    pub const fn published_head(&self) -> ProjectionAnchor {
        self.head
    }

    /// Durable assertion metadata with explicit provenance.
    #[must_use]
    pub fn to_json(&self) -> String {
        format!(
            "{{\"attestation\":{},\"principal_id\":\"{}\",\"record_digest\":\"{}\",\"published_head\":{},\"observed_receipt_digest\":\"{}\",\"provider_delivery_verified\":false}}",
            self.attestation().to_json(),
            escape_json(self.principal_id()),
            self.record_digest().to_text(),
            head_json(self.head),
            self.record.observed_operation().receipt_digest().to_text(),
        )
    }
}

/// Whether this invocation completed journal reconciliation or recorded only acknowledgement.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NativeNotificationReconcileDisposition {
    /// The effect reached the approved delivery result now.
    Reconciled,
    /// The effect was already terminal under exactly this canonical statement.
    AlreadyReconciled,
    /// A distinct acknowledgement was published; the effect state was unchanged.
    Acknowledged,
    /// The exact acknowledgement was already retained; the effect state was unchanged.
    AlreadyAcknowledged,
}

impl NativeNotificationReconcileDisposition {
    /// Stable machine-readable result.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Reconciled => "reconciled",
            Self::AlreadyReconciled => "already_reconciled",
            Self::Acknowledged => "acknowledged",
            Self::AlreadyAcknowledged => "already_acknowledged",
        }
    }
}

/// Completed, nonnetwork action and canonical status after releasing the publication gate.
#[derive(Clone, Debug)]
pub struct NativeNotificationReconcileReport {
    /// Verified retained canonical and effect state.
    pub status: NativeNotificationStatus,
    /// The exact original approved statement, retained across retries.
    pub plan: NativeNotificationReconciliationPlan,
    /// Whether this call added a result or observed its identical prior completion.
    pub disposition: NativeNotificationReconcileDisposition,
}

impl NativeNotificationReconcileReport {
    /// Machine-readable result, without inventing a provider proof or a new delivery.
    #[must_use]
    pub fn to_json(&self) -> String {
        format!(
            "{{\"schema\":\"fss.daemon_native_notification_reconciliation.v1\",\"disposition\":\"{}\",\"plan\":{},\"status\":{},\"network_dispatch\":false}}",
            self.disposition.as_str(),
            self.plan.to_json(),
            self.status.to_json(),
        )
    }
}

fn head_json(head: ProjectionAnchor) -> String {
    format!(
        "{{\"commit_sequence\":{},\"authority_root\":\"{}\",\"history_root\":\"{}\",\"high_water_digest\":\"{}\"}}",
        head.commit_sequence,
        head.authority_root.to_text(),
        head.history_root.to_text(),
        head.high_water_digest.to_text(),
    )
}
