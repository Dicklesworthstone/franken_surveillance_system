#![forbid(unsafe_code)]
//! Owner-approved termination of an unsent preparation. The retained request is published
//! before the proof-bound journal cancellation; it never authorizes a send or proves delivery.

#[cfg(all(test, unix))]
mod tests;

use std::time::Instant;

use fss_core::effect::{EffectAuthority, EffectRecordVersion};
use fss_core::{
    CanonicalDecode, CanonicalDecoder, CanonicalEncode, CanonicalEncoder, ContentDigest,
    DigestAlgorithm, EffectCancellationRecord, EffectState, ObligationState, OperationId,
    PreparedEffect, RuntimeGrant, TimestampNs,
};

use super::{
    JOURNAL_APPEND_RESERVE, MAX_NATIVE_NOTIFICATION_JOURNAL_BYTES,
    NATIVE_NOTIFICATION_EFFECT_CLASS, NativeNotificationDelivery, NativeNotificationError,
    NativeNotificationStatus, OPERATION_PREFIX, TERMINAL_PREDICATE, custody, elapsed_now, location,
};
use crate::error::DaemonError;
use crate::storage::StorageEngine;
use crate::storage::notification_cancellation::NativeNotificationCancellationOwner;
use crate::telemetry::escape_json;

const RECORD_DOMAIN: &str = "fss.daemon.native_notification_cancel_request.v1";
const APPROVAL_DOMAIN: &str = "fss.daemon.native_notification_cancel_approval.v1";
pub(super) const REASON_PREFIX: &str = "native_operator_cancel:";
pub(crate) const MAX_RECORD_BYTES: usize = 16 * 1024;

/// Immutable owner request. Unrelated canonical heads, current event policy and wall time
/// are excluded so a stale, unsent alert remains cancellable and exact restart retries work.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NativeNotificationCancellationPlan {
    owner: NativeNotificationCancellationOwner,
    prepared: PreparedEffect,
    effect_authority: EffectAuthority,
    effect_store_pin: ContentDigest,
    bytes: Vec<u8>,
    evidence: ContentDigest,
    proof: ContentDigest,
    approval: ContentDigest,
}

impl NativeNotificationCancellationPlan {
    pub(crate) fn new(
        owner: NativeNotificationCancellationOwner,
        prepared: PreparedEffect,
        effect_authority: EffectAuthority,
        effect_store_pin: ContentDigest,
    ) -> Result<Self, NativeNotificationError> {
        owner.validate()?;
        let suffix = prepared
            .intent
            .operation_id
            .as_str()
            .strip_prefix(OPERATION_PREFIX)
            .ok_or_else(|| invalid("cancellation requires a native notification identity"))?;
        let identity = ContentDigest::parse(format!("sha256:{suffix}"))
            .map_err(|_| invalid("native cancellation operation suffix is invalid"))?;
        if !valid_digest(identity)
            || prepared.intent.effect_class != NATIVE_NOTIFICATION_EFFECT_CLASS
            || prepared.terminal_predicate != TERMINAL_PREDICATE
            || prepared.obligation_id.as_str() != format!("obligation:native-alert:{suffix}")
            || prepared.intent.idempotency_key.as_str()
                != format!("idempotency:native-alert:{suffix}")
            || prepared.prepared_at.0 < 0
            || !valid_digest(prepared.intent.request_digest)
            || !valid_digest(prepared.intent.precondition_digest)
            || !valid_digest(effect_store_pin)
            || effect_authority.capability != RuntimeGrant::AlertCommit.as_str()
            || effect_authority.lease_fence.is_some()
            || effect_authority.principal.is_empty()
            || effect_authority.principal.len() > 256
            || effect_authority.principal.chars().any(char::is_control)
        {
            return Err(invalid(
                "native cancellation preparation or original authority is invalid",
            ));
        }
        let mut encoder = CanonicalEncoder::new();
        encoder.text(RECORD_DOMAIN);
        owner.encode_canonical(&mut encoder);
        prepared.encode_canonical(&mut encoder);
        effect_authority.encode_canonical(&mut encoder);
        encoder.digest(effect_store_pin);
        let bytes = encoder
            .finish_checked()
            .map_err(|_| invalid("native cancellation request exceeds canonical bounds"))?;
        if bytes.len() > MAX_RECORD_BYTES {
            return Err(invalid(
                "native cancellation request exceeds its byte bound",
            ));
        }
        let evidence = ContentDigest::sha256(&bytes);
        let proof = EffectCancellationRecord::for_prepared(&prepared, evidence).proof_digest();
        let mut approval = CanonicalEncoder::new();
        approval.text(APPROVAL_DOMAIN);
        approval.digest(evidence);
        approval.digest(proof);
        let approval = ContentDigest::sha256(&approval.finish());
        Ok(Self {
            owner,
            prepared,
            effect_authority,
            effect_store_pin,
            bytes,
            evidence,
            proof,
            approval,
        })
    }

    pub(crate) fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, NativeNotificationError> {
        if bytes.len() > MAX_RECORD_BYTES {
            return Err(invalid(
                "native cancellation request exceeds its byte bound",
            ));
        }
        let mut decoder = CanonicalDecoder::new(bytes);
        let parsed = (|| -> Result<_, fss_core::ContractError> {
            if decoder.text()? != RECORD_DOMAIN {
                return Err(fss_core::ContractError::InvalidIdentifier);
            }
            let owner = NativeNotificationCancellationOwner::decode_canonical(&mut decoder)?;
            let prepared = PreparedEffect::decode_canonical(&mut decoder)?;
            let authority = EffectAuthority::decode_canonical(&mut decoder)?;
            let pin = decoder.digest()?;
            decoder.ensure_finished()?;
            Ok((owner, prepared, authority, pin))
        })()
        .map_err(|_| invalid("native cancellation request canonical bytes are invalid"))?;
        let plan = Self::new(parsed.0, parsed.1, parsed.2, parsed.3)?;
        if plan.canonical_bytes() != bytes {
            return Err(invalid(
                "native cancellation request has no exact canonical encoding",
            ));
        }
        Ok(plan)
    }

    /// Historical operation which must still be uncommitted at cancellation.
    #[must_use]
    pub const fn operation_id(&self) -> &OperationId {
        &self.prepared.intent.operation_id
    }
    /// Owner or explicitly delegated supervisor approving this cancellation.
    #[must_use]
    pub fn principal_id(&self) -> &str {
        &self.owner.principal_id
    }
    /// Complete immutable preparation being retired, including its pending obligation.
    #[must_use]
    pub const fn prepared(&self) -> &PreparedEffect {
        &self.prepared
    }
    /// Exact approval for this request and both physical deployment owners.
    #[must_use]
    pub const fn approval_digest(&self) -> ContentDigest {
        self.approval
    }
    /// Canonically retained cancellation request; its presence alone is not a completed cancel.
    #[must_use]
    pub const fn evidence_digest(&self) -> ContentDigest {
        self.evidence
    }
    /// Expected proof installed atomically on the terminal operation and obligation.
    #[must_use]
    pub const fn proof_digest(&self) -> ContentDigest {
        self.proof
    }
    pub(crate) const fn owner(&self) -> &NativeNotificationCancellationOwner {
        &self.owner
    }
    pub(crate) fn canonical_bytes(&self) -> &[u8] {
        &self.bytes
    }
    pub(crate) fn reason(&self) -> String {
        format!("{REASON_PREFIX}{}", self.principal_id())
    }

    /// Secret-free bounded review projection. Cancellation never claims recipient delivery.
    #[must_use]
    pub fn to_json(&self) -> String {
        format!(
            concat!(
                "{{\"schema\":\"fss.daemon_native_notification_cancellation_plan.v1\",",
                "\"operation_id\":\"{}\",\"obligation_id\":\"{}\",\"principal_id\":\"{}\",",
                "\"deployment_id\":\"{}\",\"deployment_root_digest\":\"{}\",",
                "\"contract_basis_digest\":\"{}\",\"prepared_record_digest\":\"{}\",",
                "\"effect_store_pin\":\"{}\",\"publication_store_pin\":\"{}\",",
                "\"request_evidence_digest\":\"{}\",\"cancellation_proof_digest\":\"{}\",",
                "\"approval_digest\":\"{}\",\"prepared_only\":true,",
                "\"dispatch_performed\":false,\"verified_delivery\":false}}"
            ),
            escape_json(self.operation_id().as_str()),
            escape_json(self.prepared.obligation_id.as_str()),
            escape_json(self.principal_id()),
            escape_json(&self.owner.deployment_id),
            self.owner.deployment_root_digest.to_text(),
            self.owner.contract_basis_digest.to_text(),
            self.prepared.prepared_record_digest().to_text(),
            self.effect_store_pin.to_text(),
            self.owner.publication_store_pin.to_text(),
            self.evidence.to_text(),
            self.proof.to_text(),
            self.approval.to_text()
        )
    }

    /// Validates the native lifecycle against this retained request without granting mutation
    /// authority. Read-only status may inspect a moved copy or use another principal.
    pub(crate) fn check_status(
        &self,
        status: &NativeNotificationStatus,
    ) -> Result<(), NativeNotificationError> {
        let op = &status.operation;
        let obligation = &status.obligation;
        if op.intent != self.prepared.intent
            || op.prepared_at != self.prepared.prepared_at
            || op.authority != self.effect_authority
            || op.record_version() != EffectRecordVersion::V3
            || op.committed_at.is_some()
            || op.indeterminate_reason.is_some()
            || obligation.operation_id != *self.operation_id()
            || obligation.obligation_id != self.prepared.obligation_id
            || obligation.terminal_predicate != self.prepared.terminal_predicate
        {
            return Err(invalid(
                "native cancellation differs from its immutable preparation",
            ));
        }
        let valid = match op.state {
            EffectState::Prepared => {
                op.updated_at == op.prepared_at
                    && op.result_digest.is_none()
                    && op.error_code.is_none()
                    && obligation.state == ObligationState::Pending
                    && obligation.proof_digest.is_none()
            }
            EffectState::Cancelled => {
                op.updated_at > op.prepared_at
                    && op.result_digest == Some(self.proof)
                    && op.error_code.as_deref() == Some(self.reason().as_str())
                    && obligation.state == ObligationState::Cancelled
                    && obligation.proof_digest == Some(self.proof)
            }
            _ => false,
        };
        if !valid {
            return Err(invalid(
                "native cancellation requires an unsent preparation or this exact completed cancellation",
            ));
        }
        Ok(())
    }
}

/// Whether this call appended the cancellation or observed its exact prior durable result.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NativeNotificationCancellationDisposition {
    /// The prepared operation and its obligation were durably cancelled.
    Cancelled,
    /// The same request was already completed; no journal or canonical append was performed.
    AlreadyCancelled,
}

impl NativeNotificationCancellationDisposition {
    /// Stable machine-readable outcome.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Cancelled => "cancelled",
            Self::AlreadyCancelled => "already_cancelled",
        }
    }
}

/// Canonical request and terminal operation/obligation proof for one unsent alert.
#[derive(Clone, Debug)]
pub struct NativeNotificationCancellationReport {
    /// Immutable, exactly approved cancellation request.
    pub plan: NativeNotificationCancellationPlan,
    /// Verified retained native lifecycle, including canonical cancellation evidence.
    pub status: NativeNotificationStatus,
    /// Fresh terminal append or an exact retry.
    pub disposition: NativeNotificationCancellationDisposition,
}

impl NativeNotificationCancellationReport {
    /// Bounded machine-readable cancellation result.
    #[must_use]
    pub fn to_json(&self) -> String {
        format!(
            "{{\"schema\":\"fss.daemon_native_notification_cancellation_report.v1\",\"disposition\":\"{}\",\"plan\":{},\"status\":{}}}",
            self.disposition.as_str(),
            self.plan.to_json(),
            self.status.to_json()
        )
    }
}

impl NativeNotificationDelivery<'_> {
    /// Previews cancellation from exact retained intent and current owner authority, without
    /// requiring a still-eligible event, retained media, transport credentials or provider access.
    pub fn preview_cancellation(
        &self,
        storage: &StorageEngine,
        operation: &OperationId,
        now: TimestampNs,
    ) -> Result<NativeNotificationCancellationPlan, NativeNotificationError> {
        let began = Instant::now();
        self.require_cancellation_authority(operation, false, now)?;
        let owner =
            storage.notification_cancellation_owner(operation, self.authority, self.regions)?;
        if owner.deployment_root_digest != self.root_digest {
            return Err(invalid(
                "native cancellation storage differs from its effect owner",
            ));
        }
        let status = self
            .status_with_storage(storage, operation)?
            .ok_or_else(|| invalid("native cancellation operation is absent"))?;
        if !matches!(
            status.operation.state,
            EffectState::Prepared | EffectState::Cancelled
        ) {
            return Err(invalid(
                "native cancellation requires an unsent prepared operation; reconcile a committed attempt",
            ));
        }
        let prepared = self
            .journal
            .effect_journal()
            .prepared_record(operation)
            .map_err(fss_reference::DurableEffectError::from)?;
        let plan = NativeNotificationCancellationPlan::new(
            owner,
            prepared,
            status.operation.authority.clone(),
            status.store_pin,
        )?;
        plan.check_status(&status)?;
        if status
            .cancellation
            .as_ref()
            .is_some_and(|retained| retained != &plan)
        {
            return Err(invalid(
                "native cancellation slot retains a different request, principal or owner",
            ));
        }
        let current = elapsed_now(now, began)
            .ok_or_else(|| invalid("native cancellation preview clock exceeded its bound"))?;
        self.require_cancellation_authority(operation, false, current)?;
        Ok(plan)
    }

    /// Revalidates exact authority and the still-unsent state, publishes the owner request
    /// root-last, then atomically cancels the operation and obligation in the existing journal.
    pub fn cancel(
        &mut self,
        storage: &mut StorageEngine,
        plan: &NativeNotificationCancellationPlan,
        approval: ContentDigest,
        now: TimestampNs,
    ) -> Result<NativeNotificationCancellationReport, NativeNotificationError> {
        let began = Instant::now();
        self.require_cancellation_authority(plan.operation_id(), true, now)?;
        if approval != plan.approval_digest() {
            return Err(NativeNotificationError::ApprovalMismatch);
        }
        if self.preview_cancellation(storage, plan.operation_id(), now)? != *plan {
            return Err(NativeNotificationError::ApprovalMismatch);
        }
        let status = self
            .status_with_storage(storage, plan.operation_id())?
            .ok_or_else(|| invalid("native cancellation operation disappeared"))?;
        if status.operation.state == EffectState::Cancelled {
            return Ok(NativeNotificationCancellationReport {
                plan: plan.clone(),
                status,
                disposition: NativeNotificationCancellationDisposition::AlreadyCancelled,
            });
        }
        if self
            .journal
            .committed_len()
            .saturating_add(JOURNAL_APPEND_RESERVE)
            > MAX_NATIVE_NOTIFICATION_JOURNAL_BYTES as u64
        {
            return Err(NativeNotificationError::Custody(
                "native cancellation lacks bounded journal append capacity",
            ));
        }
        let next = self.cancellation_checkpoint(plan, now, began)?;
        self.journal
            .effect_journal()
            .validate_cancel(
                plan.operation_id(),
                next,
                plan.evidence_digest(),
                Some(&plan.reason()),
            )
            .map_err(fss_reference::DurableEffectError::from)?;
        let authority = self.authority;
        let regions = self.regions;
        storage.with_notification_cancellation(plan, authority, regions, now, began, || {
            // Publication may consume the whole deadline. The durable request remains pending,
            // and exact retry may finish it, but expired authority cannot write the terminal state.
            location::bind(self)?;
            let next = self.cancellation_checkpoint(plan, now, began)?;
            self.journal
                .cancel(
                    plan.operation_id(),
                    next,
                    plan.evidence_digest(),
                    Some(plan.reason()),
                )
                .map(|_| ())
                .map_err(|error| self.poison_journal(error))
        })?;
        let status = self
            .status_with_storage(storage, plan.operation_id())?
            .ok_or_else(|| invalid("native cancellation result disappeared"))?;
        Ok(NativeNotificationCancellationReport {
            plan: plan.clone(),
            status,
            disposition: NativeNotificationCancellationDisposition::Cancelled,
        })
    }

    fn cancellation_checkpoint(
        &self,
        plan: &NativeNotificationCancellationPlan,
        now: TimestampNs,
        began: Instant,
    ) -> Result<TimestampNs, NativeNotificationError> {
        let current = elapsed_now(now, began)
            .ok_or_else(|| invalid("native cancellation clock exceeded its bound"))?;
        self.require_cancellation_authority(plan.operation_id(), true, current)?;
        let status = self
            .status_journal(plan.operation_id(), false, true)?
            .ok_or_else(|| invalid("native cancellation operation disappeared"))?;
        plan.check_status(&status)?;
        if status.store_pin != plan.effect_store_pin
            || status.operation.state != EffectState::Prepared
        {
            return Err(invalid(
                "native cancellation owner or operation changed before commit",
            ));
        }
        let next = status
            .operation
            .updated_at
            .0
            .checked_add(1)
            .map(TimestampNs)
            .ok_or_else(|| invalid("native cancellation timestamp cannot advance"))?
            .max(current);
        self.require_cancellation_authority(plan.operation_id(), true, next)?;
        Ok(next)
    }

    fn require_cancellation_authority(
        &self,
        operation: &OperationId,
        commit: bool,
        now: TimestampNs,
    ) -> Result<(), NativeNotificationError> {
        self.require_dispatch_custody()?;
        custody::require_active(self.authority, self.regions)?;
        let node = self
            .regions
            .get(self.authority.region())
            .map_err(DaemonError::from)?;
        if now.0 < 0
            || now.0 > i128::MAX - 60_000_000_000
            || node
                .authority
                .deadline
                .is_some_and(|deadline| now >= deadline)
        {
            return Err(invalid("native cancellation authority deadline is invalid"));
        }
        for grant in [RuntimeGrant::ObserveStatus, RuntimeGrant::AgentCancel] {
            self.authority
                .require_grant_for(grant, operation.as_str())
                .map_err(|_| invalid("missing scoped native cancellation authority"))?;
        }
        if commit {
            for grant in [
                RuntimeGrant::LedgerAppend,
                RuntimeGrant::ObjectStage,
                RuntimeGrant::ObjectPublish,
            ] {
                self.authority
                    .require_grant_for(grant, operation.as_str())
                    .map_err(|_| {
                        invalid("missing scoped native cancellation publication authority")
                    })?;
            }
        }
        Ok(())
    }
}

pub(crate) fn valid_digest(digest: ContentDigest) -> bool {
    digest.algorithm() == DigestAlgorithm::Sha256
        && !digest.is_laboratory()
        && digest.bytes() != [0; 32]
}

fn invalid(detail: &'static str) -> NativeNotificationError {
    NativeNotificationError::Invalid(detail)
}
