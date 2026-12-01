#![forbid(unsafe_code)]
//! Bounded immutable operator statements, including the exact historical effect they explain.

use fss_core::effect::EffectRecordVersion;
use fss_core::{
    CanonicalDecode, CanonicalDecoder, CanonicalEncode, CanonicalEncoder, ContentDigest,
    EffectState, OperationId, OperationReceipt, PreparedEffect, RuntimeGrant,
};
use fss_reference::alert_reconcile::{AlertAttestation, AlertReconciliationOutcome};

use super::{NativeNotificationAttestation, NativeNotificationReconciliationSlot};
use crate::notification_delivery::{
    NATIVE_NOTIFICATION_EFFECT_CLASS, NativeNotificationError, OPERATION_PREFIX, TERMINAL_PREDICATE,
};
use crate::storage::NativeNotificationReconciliationBasis;

const RECORD_DOMAIN: &str = "fss.daemon.native_notification_operator_attestation.v1";
pub(super) const APPROVAL_DOMAIN: &str =
    "fss.daemon.native_notification_operator_attestation_approval.v1";
const MAX_RECORD_BYTES: usize = 16 * 1024;

/// Checked immutable bytes are the only object the native publication boundary accepts.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct NativeNotificationReconciliationRecord {
    basis: NativeNotificationReconciliationBasis,
    prepared: PreparedEffect,
    observed: OperationReceipt,
    effect_store_pin: ContentDigest,
    attestation: NativeNotificationAttestation,
    bytes: Vec<u8>,
    digest: ContentDigest,
}

impl NativeNotificationReconciliationRecord {
    pub(crate) fn new(
        basis: NativeNotificationReconciliationBasis,
        prepared: PreparedEffect,
        observed: OperationReceipt,
        effect_store_pin: ContentDigest,
        attestation: NativeNotificationAttestation,
    ) -> Result<Self, NativeNotificationError> {
        attestation.validate()?;
        validate_preparation(&prepared, &observed)?;
        if basis.operation_id() != &prepared.intent.operation_id
            || !valid_digest(effect_store_pin)
            || !valid_digest(basis.deployment_root_digest())
            || !valid_digest(basis.contract_basis_digest())
            || !valid_digest(basis.publication_store_pin())
        {
            return Err(invalid(
                "native reconciliation basis or physical owner is invalid",
            ));
        }
        match &attestation {
            NativeNotificationAttestation::Delivery(_) => {
                if !matches!(
                    observed.state,
                    EffectState::Committed
                        | EffectState::AdapterAccepted
                        | EffectState::Indeterminate
                ) {
                    return Err(invalid(
                        "delivery attestation requires an unresolved committed attempt",
                    ));
                }
            }
            NativeNotificationAttestation::Acknowledged { .. } => {
                if matches!(
                    observed.state,
                    EffectState::Prepared | EffectState::Cancelled
                ) {
                    return Err(invalid(
                        "acknowledgement requires a historical committed attempt",
                    ));
                }
            }
        }
        let mut encoder = CanonicalEncoder::new();
        encoder.text(RECORD_DOMAIN);
        encoder.text("operator_asserted");
        basis.encode_canonical(&mut encoder);
        prepared.encode_canonical(&mut encoder);
        observed.encode_canonical(&mut encoder);
        encoder.digest(effect_store_pin);
        encoder.text(attestation.as_str());
        encoder.digest(attestation.evidence_digest());
        encoder.text(attestation.statement());
        let bytes = encoder
            .finish_checked()
            .map_err(|_| invalid("native attestation exceeds canonical bounds"))?;
        if bytes.len() > MAX_RECORD_BYTES {
            return Err(invalid(
                "native attestation exceeds its immutable record bound",
            ));
        }
        let digest = ContentDigest::sha256(&bytes);
        Ok(Self {
            basis,
            prepared,
            observed,
            effect_store_pin,
            attestation,
            bytes,
            digest,
        })
    }

    pub(crate) fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, NativeNotificationError> {
        if bytes.len() > MAX_RECORD_BYTES {
            return Err(invalid(
                "native attestation exceeds its immutable record bound",
            ));
        }
        let mut decoder = CanonicalDecoder::new(bytes);
        let parsed = (|| -> Result<_, fss_core::ContractError> {
            if decoder.text()? != RECORD_DOMAIN || decoder.text()? != "operator_asserted" {
                return Err(fss_core::ContractError::InvalidIdentifier);
            }
            let basis = NativeNotificationReconciliationBasis::decode_canonical(&mut decoder)?;
            let prepared = PreparedEffect::decode_canonical(&mut decoder)?;
            let observed = OperationReceipt::decode_canonical(&mut decoder)?;
            let effect_store_pin = decoder.digest()?;
            let outcome = decoder.text()?;
            let evidence = decoder.digest()?;
            let statement = decoder.text()?.to_owned();
            let attestation = match outcome {
                "delivered" => NativeNotificationAttestation::Delivery(AlertAttestation {
                    outcome: AlertReconciliationOutcome::Delivered,
                    evidence,
                    statement,
                }),
                "not_delivered" => NativeNotificationAttestation::Delivery(AlertAttestation {
                    outcome: AlertReconciliationOutcome::NotDelivered,
                    evidence,
                    statement,
                }),
                "acknowledged" => NativeNotificationAttestation::Acknowledged {
                    evidence,
                    statement,
                },
                _ => return Err(fss_core::ContractError::InvalidIdentifier),
            };
            decoder.ensure_finished()?;
            Ok((basis, prepared, observed, effect_store_pin, attestation))
        })()
        .map_err(|_| invalid("native attestation canonical bytes are invalid"))?;
        let record = Self::new(parsed.0, parsed.1, parsed.2, parsed.3, parsed.4)?;
        if record.bytes != bytes {
            return Err(invalid(
                "native attestation does not have one exact canonical encoding",
            ));
        }
        Ok(record)
    }

    pub(crate) const fn basis(&self) -> &NativeNotificationReconciliationBasis {
        &self.basis
    }

    pub(crate) const fn operation_id(&self) -> &OperationId {
        &self.prepared.intent.operation_id
    }

    pub(crate) const fn prepared(&self) -> &PreparedEffect {
        &self.prepared
    }

    pub(crate) const fn observed_operation(&self) -> &OperationReceipt {
        &self.observed
    }

    pub(crate) const fn effect_store_pin(&self) -> ContentDigest {
        self.effect_store_pin
    }

    pub(crate) const fn attestation(&self) -> &NativeNotificationAttestation {
        &self.attestation
    }

    pub(crate) const fn slot(&self) -> NativeNotificationReconciliationSlot {
        self.attestation.slot()
    }

    pub(crate) const fn record_digest(&self) -> ContentDigest {
        self.digest
    }

    pub(crate) fn canonical_bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub(super) fn approval_digest(&self) -> ContentDigest {
        let mut encoder = CanonicalEncoder::new();
        encoder.text(APPROVAL_DOMAIN);
        encoder.digest(self.digest);
        ContentDigest::sha256(&encoder.finish())
    }
}

pub(super) fn validate_preparation(
    prepared: &PreparedEffect,
    observed: &OperationReceipt,
) -> Result<(), NativeNotificationError> {
    let operation = &prepared.intent.operation_id;
    let suffix = operation
        .as_str()
        .strip_prefix(OPERATION_PREFIX)
        .ok_or_else(|| invalid("operation is not a native notification"))?;
    if ContentDigest::parse(format!("sha256:{suffix}")).is_err()
        || prepared.intent.effect_class != NATIVE_NOTIFICATION_EFFECT_CLASS
        || prepared.terminal_predicate != TERMINAL_PREDICATE
        || prepared.obligation_id.as_str() != format!("obligation:native-alert:{suffix}")
        || prepared.intent.idempotency_key.as_str() != format!("idempotency:native-alert:{suffix}")
        || prepared.intent != observed.intent
        || prepared.prepared_at != observed.prepared_at
        || observed.record_version() != EffectRecordVersion::V3
        || observed.authority.capability != RuntimeGrant::AlertCommit.as_str()
        || observed.authority.lease_fence.is_some()
        || observed.authority.principal.is_empty()
        || observed.authority.principal.len() > 256
        || observed.authority.principal.chars().any(char::is_control)
        || !valid_digest(prepared.intent.request_digest)
        || !valid_digest(prepared.intent.precondition_digest)
        || prepared.prepared_at.0 < 0
        || observed.committed_at.is_none_or(|committed| {
            committed <= prepared.prepared_at || observed.updated_at < committed
        })
    {
        return Err(invalid(
            "native reconciliation preparation and receipt are inconsistent",
        ));
    }
    Ok(())
}

pub(super) fn valid_digest(digest: ContentDigest) -> bool {
    !digest.is_laboratory() && digest.bytes() != [0; 32]
}

fn invalid(detail: &'static str) -> NativeNotificationError {
    NativeNotificationError::Invalid(detail)
}
