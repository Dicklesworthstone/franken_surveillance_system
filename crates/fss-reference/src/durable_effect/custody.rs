#![forbid(unsafe_code)]
//! One immutable native dispatch-location binding in the actual effect journal hash chain.
//!
//! External sidecars do not travel with a moved or hard-linked journal. This typed metadata
//! does, while leaving every effect receipt, state transition and obligation unchanged. Old
//! readers reject the new record kind; new readers continue to replay all legacy transitions.

#[cfg(test)]
mod tests;

use fss_core::{CanonicalDecoder, CanonicalEncoder, ContentDigest, ContractError};

use super::{DurableEffectError, DurableEffectJournal};

/// Distinct effect-journal record kind for immutable custody metadata, never a transition.
pub const EFFECT_CUSTODY_BINDING_RECORD_KIND: u16 = 5;
/// Fixed semantic purpose of the one supported immutable custody slot.
pub const NATIVE_NOTIFICATION_CUSTODY_NAMESPACE: &str = "native_notification_dispatch";
/// Maximum canonical payload bytes of one custody record, excluding journal framing.
pub const MAX_EFFECT_CUSTODY_BINDING_BYTES: usize = 512;
const DOMAIN: &str = "fss.effect_journal_custody_binding.v1";

/// Physical effect owner and canonical location originally bound for native dispatch.
/// Reading this historical statement grants no effect authority and need not match the
/// reader's current path; a new dispatch must independently enforce both bindings.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EffectJournalCustodyBinding {
    deployment_root_digest: ContentDigest,
    effect_store_pin: ContentDigest,
}

impl EffectJournalCustodyBinding {
    /// Constructs the one supported typed custody statement, without performing I/O.
    pub fn new(
        deployment_root_digest: ContentDigest,
        effect_store_pin: ContentDigest,
    ) -> Result<Self, ContractError> {
        for digest in [deployment_root_digest, effect_store_pin] {
            if digest.is_laboratory() || digest.bytes() == [0; 32] {
                return Err(ContractError::InvalidDigest);
            }
        }
        Ok(Self {
            deployment_root_digest,
            effect_store_pin,
        })
    }

    /// Canonical deployment-root digest admitted before the first native preparation.
    #[must_use]
    pub const fn deployment_root_digest(self) -> ContentDigest {
        self.deployment_root_digest
    }

    /// Pin of the actual journal descriptor that durably retained the binding.
    #[must_use]
    pub const fn effect_store_pin(self) -> ContentDigest {
        self.effect_store_pin
    }

    fn canonical_bytes(self) -> Result<Vec<u8>, ContractError> {
        let mut encoder = CanonicalEncoder::new();
        encoder.text(DOMAIN);
        encoder.text(NATIVE_NOTIFICATION_CUSTODY_NAMESPACE);
        encoder.digest(self.deployment_root_digest);
        encoder.digest(self.effect_store_pin);
        let bytes = encoder.finish_checked()?;
        if bytes.len() > MAX_EFFECT_CUSTODY_BINDING_BYTES {
            return Err(ContractError::InvalidIdentifier);
        }
        Ok(bytes)
    }

    pub(super) fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, ContractError> {
        if bytes.len() > MAX_EFFECT_CUSTODY_BINDING_BYTES {
            return Err(ContractError::InvalidIdentifier);
        }
        let mut decoder = CanonicalDecoder::new(bytes);
        if decoder.text()? != DOMAIN || decoder.text()? != NATIVE_NOTIFICATION_CUSTODY_NAMESPACE {
            return Err(ContractError::InvalidIdentifier);
        }
        let binding = Self::new(decoder.digest()?, decoder.digest()?)?;
        decoder.ensure_finished()?;
        if binding.canonical_bytes()? != bytes {
            return Err(ContractError::NonCanonicalOrdering);
        }
        Ok(binding)
    }
}

impl DurableEffectJournal {
    /// Historical immutable dispatch custody, including when inspected from a different path.
    /// This value never changes effect/obligation counts or grants permission to dispatch.
    #[must_use]
    pub const fn custody_binding(&self) -> Option<EffectJournalCustodyBinding> {
        self.custody_binding
    }

    /// Durably binds the native dispatch location once, before owner-approved preparation.
    ///
    /// The caller owns the explicit live grant gate and legacy-history bootstrap policy.
    /// Exact retries append nothing; a different binding, displaced physical owner, or pending
    /// append refuses before mutation. Ambiguous append failures leave memory unchanged and the
    /// underlying writer fenced; cold reopen can recover the one committed binding.
    pub fn bind_custody(
        &mut self,
        binding: EffectJournalCustodyBinding,
    ) -> Result<(), DurableEffectError> {
        if let Some(sequence) = self.journal.pending_sequence() {
            return Err(fss_ledger::JournalError::ReconciliationRequired { sequence }.into());
        }
        self.require_custody_binding_owner(binding)?;
        // Even the no-op path must verify the retained writer's current tail; a stale
        // metadata cache is not sufficient authority after external journal replacement.
        self.journal.verify_committed_tail()?;
        if let Some(existing) = self.custody_binding {
            return if existing == binding {
                self.require_custody_binding_owner(binding)?;
                Ok(())
            } else {
                Err(ContractError::IdempotencyConflict.into())
            };
        }
        let bytes = binding.canonical_bytes()?;
        let _ = self
            .journal
            .append(EFFECT_CUSTODY_BINDING_RECORD_KIND, &bytes)?;
        self.custody_binding = Some(binding);
        self.require_custody_binding_owner(binding)
    }

    fn require_custody_binding_owner(
        &self,
        binding: EffectJournalCustodyBinding,
    ) -> Result<(), DurableEffectError> {
        let metadata = std::fs::symlink_metadata(self.path())?;
        if !metadata.file_type().is_file()
            || metadata.file_type().is_symlink()
            || !self.store_pin_is_current()
        {
            return Err(DurableEffectError::InvalidLayout {
                path: self.path().to_path_buf(),
            });
        }
        if self.store_pin() != Some(binding.effect_store_pin) {
            return Err(ContractError::InvalidDigest.into());
        }
        Ok(())
    }
}
