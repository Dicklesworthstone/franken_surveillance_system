#![forbid(unsafe_code)]
//! Live exact-tuple adapter compatibility registry bridging `SCHEMA-ADAPTER-CERT-001`
//! (`fss_core::AdapterCompatibilityCertificateV1`) with registered `fss-reference` adapters,
//! [`fss_core::DeviceIdentity`], and [`fss_core::SensorCapsuleV1`] (`INV-024`, `GATE-020`).
//!
//! Enforces fail-closed admission:
//! - Only an exact 8-coordinate tuple match (`adapterId`, `deviceManufacturer`, `deviceModel`,
//!   `hardwareRevision`, `firmwareVersion`, `applicationVersion`, `protocolProfile`, `platform`)
//!   with `status == qualified` and retained `liveEvidenceRoot` passes production admission.
//! - Declared invalidators atomically transition an active certificate to `degraded` or `revoked`
//!   at a new immutable `certificateId`; `revoked` is terminal and certificate IDs are never reused.
//! - A compatibility certificate NEVER grants credentials, device control, or effect authority.

use std::collections::{BTreeMap, BTreeSet};

use fss_core::{
    AdapterCertValidFromV1, AdapterCompatibilityCertificateError,
    AdapterCompatibilityCertificateV1, AdapterCompatibilityStatusV1, AdapterCompatibilityTupleV1,
    AdapterIdentity, ContractError, DeviceIdentity, SensorCapsuleV1,
};

/// Maximum distinct exact-tuple certificates retained by one [`AdapterCompatibilityRegistry`].
pub const MAX_ADAPTER_COMPAT_REGISTRY_ENTRIES: usize = 1024;

/// Maximum historical `certificateId` entries retained to prevent ID reuse without unbounded growth.
pub const MAX_ADAPTER_COMPAT_SEEN_IDS: usize = 4096;

/// Bounded deterministic registry of active [`AdapterCompatibilityCertificateV1`] records indexed
/// by exact [`AdapterCompatibilityTupleV1`].
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct AdapterCompatibilityRegistry {
    active_by_tuple: BTreeMap<AdapterCompatibilityTupleV1, AdapterCompatibilityCertificateV1>,
    seen_certificate_ids: BTreeSet<String>,
}

impl AdapterCompatibilityRegistry {
    /// Creates an empty adapter compatibility registry.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of distinct exact tuples currently tracked.
    #[must_use]
    pub fn len(&self) -> usize {
        self.active_by_tuple.len()
    }

    /// Returns `true` when no certificates are registered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.active_by_tuple.is_empty()
    }

    /// Looks up the active certificate for an exact 8-coordinate tuple.
    #[must_use]
    pub fn lookup_tuple(
        &self,
        tuple: &AdapterCompatibilityTupleV1,
    ) -> Option<&AdapterCompatibilityCertificateV1> {
        self.active_by_tuple.get(tuple)
    }

    /// Looks up the active certificate (regardless of `qualified` / `lab_only` / `degraded` /
    /// `revoked` status) matching live [`AdapterIdentity`], [`DeviceIdentity`], and `platform`.
    pub fn lookup_identities(
        &self,
        adapter: &AdapterIdentity,
        device: &DeviceIdentity,
        platform: &str,
    ) -> Result<Option<&AdapterCompatibilityCertificateV1>, AdapterCompatibilityCertificateError>
    {
        let observed = AdapterCompatibilityTupleV1::from_identities(adapter, device, platform)?;
        Ok(self.active_by_tuple.get(&observed))
    }

    /// Iterates over all active certificates in canonical tuple order.
    pub fn certificates(&self) -> impl Iterator<Item = &AdapterCompatibilityCertificateV1> {
        self.active_by_tuple.values()
    }

    /// Registers a new certificate or lawful successor transition for its exact tuple.
    ///
    /// Fails closed if:
    /// - `cert.validate()` fails,
    /// - `cert.certificate_id` was already registered (stable IDs are never reused),
    /// - a prior certificate exists for the same tuple and `cert.verify_transition_from(prior)`
    ///   fails (e.g. attempting to resurrect `revoked` or promote without a new receipt), or
    /// - inserting a new tuple would exceed [`MAX_ADAPTER_COMPAT_REGISTRY_ENTRIES`].
    pub fn register(
        &mut self,
        cert: AdapterCompatibilityCertificateV1,
    ) -> Result<(), AdapterCompatibilityCertificateError> {
        cert.validate()?;
        if self.seen_certificate_ids.contains(&cert.certificate_id) {
            return Err(
                AdapterCompatibilityCertificateError::CompatibilityViolation(format!(
                    "certificateId '{}' was already registered (stable IDs cannot be reused)",
                    cert.certificate_id
                )),
            );
        }
        if self.seen_certificate_ids.len() >= MAX_ADAPTER_COMPAT_SEEN_IDS {
            return Err(AdapterCompatibilityCertificateError::Contract(
                ContractError::CountBoundExceeded,
            ));
        }
        let tuple = cert.tuple();
        if let Some(prior) = self.active_by_tuple.get(&tuple) {
            cert.verify_transition_from(prior)?;
        } else if self.active_by_tuple.len() >= MAX_ADAPTER_COMPAT_REGISTRY_ENTRIES {
            return Err(AdapterCompatibilityCertificateError::Contract(
                ContractError::CountBoundExceeded,
            ));
        }
        self.seen_certificate_ids
            .insert(cert.certificate_id.clone());
        self.active_by_tuple.insert(tuple, cert);
        Ok(())
    }

    /// Applies a declared invalidator transition (`degraded` or `revoked`) to the active
    /// certificate for `tuple`, atomically replacing it with the immutable successor certificate.
    pub fn apply_invalidator(
        &mut self,
        tuple: &AdapterCompatibilityTupleV1,
        triggered_invalidator: &str,
        target_status: AdapterCompatibilityStatusV1,
        new_certificate_id: impl Into<String>,
        new_qualification_receipt_root: impl Into<String>,
        valid_from: AdapterCertValidFromV1,
    ) -> Result<AdapterCompatibilityCertificateV1, AdapterCompatibilityCertificateError> {
        tuple.validate()?;
        let Some(current) = self.active_by_tuple.get(tuple) else {
            return Err(AdapterCompatibilityCertificateError::TupleMismatch {
                field: "tuple",
                expected: "<registered exact tuple>".to_owned(),
                observed: format!(
                    "{}/{}/{}/{}/{}",
                    tuple.adapter_id,
                    tuple.device_manufacturer,
                    tuple.device_model,
                    tuple.firmware_version,
                    tuple.platform
                ),
            });
        };
        let next = current.transition_on_invalidator(
            triggered_invalidator,
            target_status,
            new_certificate_id,
            new_qualification_receipt_root,
            valid_from,
        )?;
        self.register(next.clone())?;
        Ok(next)
    }

    /// Fail-closed `INV-024` production admission gate for live [`AdapterIdentity`] +
    /// [`DeviceIdentity`] + `platform`.
    ///
    /// Returns the matching `qualified` certificate iff:
    /// - `adapter` passes `verify()` and `NEG-002` `verify_standards_compliance()`,
    /// - `device` passes `verify()`,
    /// - an active certificate exists for the exact 8-coordinate tuple,
    /// - every capability on the certificate is declared by `adapter.capabilities`, and
    /// - the certificate status is `qualified` (with retained `liveEvidenceRoot`).
    pub fn admit_identities_qualified(
        &self,
        adapter: &AdapterIdentity,
        device: &DeviceIdentity,
        platform: &str,
    ) -> Result<&AdapterCompatibilityCertificateV1, AdapterCompatibilityCertificateError> {
        let observed = AdapterCompatibilityTupleV1::from_identities(adapter, device, platform)?;
        let Some(cert) = self.active_by_tuple.get(&observed) else {
            return Err(AdapterCompatibilityCertificateError::TupleMismatch {
                field: "tuple",
                expected: "<registered compatibility tuple>".to_owned(),
                observed: format!(
                    "{}/{}/{}/{}/{}/{}",
                    observed.adapter_id,
                    observed.device_manufacturer,
                    observed.device_model,
                    observed.hardware_revision,
                    observed.firmware_version,
                    observed.platform
                ),
            });
        };
        cert.verify_qualified_for_identities(adapter, device, platform)?;
        Ok(cert)
    }

    /// Fail-closed `INV-024` production admission gate for an ingested [`SensorCapsuleV1`] on
    /// `platform`.
    pub fn admit_sensor_capsule_qualified(
        &self,
        capsule: &SensorCapsuleV1,
        platform: &str,
    ) -> Result<&AdapterCompatibilityCertificateV1, AdapterCompatibilityCertificateError> {
        capsule.verify().map_err(|err| {
            AdapterCompatibilityCertificateError::MalformedPayload(format!(
                "sensor capsule verification failed: {err}"
            ))
        })?;
        self.admit_identities_qualified(
            &capsule.adapter_identity,
            &capsule.device_identity,
            platform,
        )
    }
}
