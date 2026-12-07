#![forbid(unsafe_code)]
//! Versioned configuration generations, dry-run migrations, atomic rollback,
//! non-secret vault references, owner-authorized device enrollment with
//! cryptographic ownership proofs, capability grant/revocation, profile
//! selection, and zero-secret generated examples (`DOC-018`, bead `fss-x4a.5.18`).
//!
//! # Architectural Integration
//!
//! Wires together three existing authoritative subsystems with zero parallel
//! vocabulary:
//! * **Network zone policy (`crate::network_zone::NetworkZonePolicy`, `DOC-007`):**
//!   every [`ConfigGenerationManifest`] embeds a validated network-zone allowlist
//!   pinned to the exact same `config_generation`.
//! * **Deployment profiles (`crate::semantic_subject::DeploymentProfile`, `DOC-050`):**
//!   selects canonical site-scale postures (`EdgeMinimal`, `HomeSingleHost`,
//!   `MultiSiteHub`, `LabDeterministic`) with explicit device, grant, privacy,
//!   and network bounds.
//! * **Fail-closed audit & redaction (`crate::observability`, `DOC-044`):**
//!   every enrollment, capability grant/revoke, migration, and rollback preflights
//!   [`AppendOnlyAuditLog::preflight_consequential`] before mutating state and
//!   sanitizes all config surfaces and diagnostics through [`PrivacyRedactionGate`].
//!   Raw secret bytes or embedded credentials are strictly rejected fail-closed.

use core::fmt;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr};

use fss_core::{
    CanonicalDecoder, CanonicalEncoder, ContentDigest, ContractError, IdempotencyKey,
    KnowledgeState, ProvenanceClass, RecoveryClass, RegionTree, ResourcePressure, RuntimeGrant,
    TimestampNs, validate_id,
};

use crate::authority::{AuthorityCx, AuthorityError};
use crate::grant::GrantError;
use crate::network_zone::{
    AllowedDestinationRule, DestinationTarget, NetworkProtocol, NetworkZone, NetworkZoneError,
    NetworkZonePolicy,
};
use crate::observability::{
    AppendOnlyAuditLog, AuditActionKind, AuditAppendOutcome, AuditAppendRequest, AuditChainReceipt,
    AuditConsequence, AuditSinkFault, CorrelationContext, GenerationKind, ObservabilityError,
    ObservabilityIdRegistry, OperationOutcomeClass, PrivacyClassification, PrivacyRedactionGate,
    RetentionClass, SPAN_POLICY_DECIDE_001, SpanCriticality, SpanSubmission, TraceRecorder,
    validate_subsystem_generation,
};
use crate::semantic_subject::DeploymentProfile;

// Internal computation tags (non-`fss.*.v1`).
const CONFIG_WIRE_MAGIC: &[u8; 8] = b"FSSCFG01";
const CONFIG_MANIFEST_TAG: &str = "fss-internal-config-manifest-v1";
const OWNERSHIP_CHALLENGE_TAG: &str = "fss-internal-device-ownership-challenge-v1";
const OWNERSHIP_PROOF_TAG: &str = "fss-internal-device-ownership-proof-v1";
const DRY_RUN_REPORT_TAG: &str = "fss-internal-config-dryrun-report-v1";
const CONFIG_RECEIPT_TAG: &str = "fss-internal-config-lifecycle-receipt-v1";
const EXAMPLE_CONFIG_TAG: &str = "fss-internal-config-example-v1";

/// Supported versioned configuration schemas (`v1` initial, `v2` extended).
pub const CONFIG_SCHEMA_V1: u32 = 1;
/// Extended schema version supporting dry-run upgrade verification.
pub const CONFIG_SCHEMA_V2: u32 = 2;
/// Maximum canonical byte size of a serialized [`ConfigGenerationManifest`].
pub const MAX_CONFIG_WIRE_BYTES: usize = 4 * 1024 * 1024;
/// Maximum secret references in one config manifest.
pub const MAX_SECRET_REFS: usize = 1024;
/// Maximum enrolled devices in one config manifest (hard ceiling above profile caps).
pub const MAX_ENROLLED_DEVICES: usize = 512;
/// Maximum capability bindings in one config manifest.
pub const MAX_CAPABILITY_BINDINGS: usize = 2048;
/// Maximum ownership-challenge finite TTL (15 minutes in nanoseconds).
pub const MAX_OWNERSHIP_CHALLENGE_TTL_NS: u64 = 15 * 60 * 1_000_000_000;
/// Minimum ownership-challenge finite TTL (1 millisecond in nanoseconds).
pub const MIN_OWNERSHIP_CHALLENGE_TTL_NS: u64 = 1_000_000;
/// Maximum retained idempotency receipts per [`ConfigLifecycleManager`].
pub const MAX_RETAINED_CONFIG_IDEMPOTENCY: usize = 2048;

/// Stable machine-readable `ERR-*` identities for versioned configuration and enrollment.
pub const ERR_CFG_INVALID_SCHEMA_001: &str = "ERR-CFG-INVALID-SCHEMA-001";
/// Stale, duplicate, or prohibited `"latest"` config generation.
pub const ERR_CFG_STALE_GENERATION_001: &str = "ERR-CFG-STALE-GENERATION-001";
/// Embedded raw secret or canary detected in config surface.
pub const ERR_CFG_SECRET_LEAK_BLOCKED_001: &str = "ERR-CFG-SECRET-LEAK-BLOCKED-001";
/// Device ownership challenge expired, mismatched, or cryptographic proof invalid.
pub const ERR_CFG_OWNERSHIP_PROOF_INVALID_001: &str = "ERR-CFG-OWNERSHIP-PROOF-INVALID-001";
/// Attempted to delete, renumber, or resurrect a tombstoned/revoked device, secret, or grant ID.
pub const ERR_CFG_TOMBSTONE_VIOLATION_001: &str = "ERR-CFG-TOMBSTONE-VIOLATION-001";
/// Migration alters authority/privacy/retention/network posture without explicit approval.
pub const ERR_CFG_MIGRATION_APPROVAL_REQUIRED_001: &str = "ERR-CFG-MIGRATION-APPROVAL-REQUIRED-001";
/// Caller lacks required [`RuntimeGrant`] or bound `AuthorityCx` authority.
pub const ERR_CFG_UNAUTHORIZED_001: &str = "ERR-CFG-UNAUTHORIZED-001";
/// Prohibited cognition grant or illegal capability elevation attempted.
pub const ERR_CFG_PROHIBITED_GRANT_001: &str = "ERR-CFG-PROHIBITED-GRANT-001";
/// Non-essential config mutation shed under `ResourcePressure::Critical`.
pub const ERR_CFG_PRESSURE_SHED_001: &str = "ERR-CFG-PRESSURE-SHED-001";
/// Mutation refused because runtime region cancellation was requested.
pub const ERR_CFG_CANCELLED_001: &str = "ERR-CFG-CANCELLED-001";
/// Consequential config transition refused fail-closed on audit failure.
pub const ERR_CFG_AUDIT_FAIL_CLOSED_001: &str = "ERR-CFG-AUDIT-FAIL-CLOSED-001";
/// Idempotency key reused with conflicting operation or payload semantics.
pub const ERR_CFG_IDEMPOTENCY_CONFLICT_001: &str = "ERR-CFG-IDEMPOTENCY-CONFLICT-001";
/// Serialized config manifest tampered or corrupt on crash/restart recovery.
pub const ERR_CFG_MANIFEST_TAMPERED_001: &str = "ERR-CFG-MANIFEST-TAMPERED-001";
/// Deployment profile capacity or posture bound exceeded.
pub const ERR_CFG_PROFILE_BOUND_001: &str = "ERR-CFG-PROFILE-BOUND-001";

/// Explicit resource, privacy, and enrollment posture derived from a [`DeploymentProfile`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProfilePosture {
    /// Selected canonical deployment profile.
    pub profile: DeploymentProfile,
    /// Maximum active enrolled devices allowed under this profile.
    pub max_active_devices: usize,
    /// Maximum active capability bindings allowed under this profile.
    pub max_active_bindings: usize,
    /// Default privacy classification floor (`OperationalInterior` or stricter).
    pub default_privacy: PrivacyClassification,
    /// Default retention class (`AuditImmutable` / `OperationalRing`).
    pub default_retention: RetentionClass,
    /// Whether remote non-loopback model inference is enabled by default (always `false` per `RISK-026`!).
    pub remote_model_default_enabled: bool,
}

impl ProfilePosture {
    /// Returns the deterministic canonical posture for `profile`.
    #[must_use]
    pub const fn for_profile(profile: DeploymentProfile) -> Self {
        match profile {
            DeploymentProfile::EdgeMinimal => Self {
                profile,
                max_active_devices: 8,
                max_active_bindings: 64,
                default_privacy: PrivacyClassification::ProtectedMedia,
                default_retention: RetentionClass::OperationalRing,
                remote_model_default_enabled: false,
            },
            DeploymentProfile::HomeSingleHost => Self {
                profile,
                max_active_devices: 32,
                max_active_bindings: 256,
                default_privacy: PrivacyClassification::ProtectedMedia,
                default_retention: RetentionClass::AuditImmutable,
                remote_model_default_enabled: false,
            },
            DeploymentProfile::MultiSiteHub => Self {
                profile,
                max_active_devices: 256,
                max_active_bindings: 1024,
                default_privacy: PrivacyClassification::ProtectedMedia,
                default_retention: RetentionClass::AuditImmutable,
                remote_model_default_enabled: false,
            },
            DeploymentProfile::LabDeterministic => Self {
                profile,
                max_active_devices: 16,
                max_active_bindings: 128,
                default_privacy: PrivacyClassification::OperationalInterior,
                default_retention: RetentionClass::OperationalRing,
                remote_model_default_enabled: false,
            },
        }
    }
}

/// Non-secret reference to a credential stored in a platform vault (`DOC-006`).
///
/// Strictly forbids raw secret bytes, passwords, bearer tokens, or URL userinfo.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SecretReference {
    /// Stable reference ID (never renumbered; tombstoned via `revoked = true`).
    pub ref_id: String,
    /// Non-secret vault audit handle (`vault-handle:sha256:<hex16>`).
    pub audit_handle_id: String,
    /// Canonical scope digest binding adapter family, target, and endpoint.
    pub scope_digest: ContentDigest,
    /// Adapter family label (e.g., `"rtsp"`, `"onvif"`, `"alert_webhook"`, `"archive_s3"`).
    pub adapter_family: String,
    /// Target sensor or endpoint resource ID (non-secret).
    pub target_resource: String,
    /// Pinned secret generation (`>= 1`).
    pub pinned_secret_generation: u64,
    /// Whether this secret reference has been permanently revoked/tombstoned.
    pub revoked: bool,
}

impl SecretReference {
    /// Validates structural bounds, opaque `vault-handle:sha256:` format, and absence of secrets.
    pub fn validate(&self, gate: &PrivacyRedactionGate) -> Result<(), ConfigLifecycleError> {
        validate_id(&self.ref_id).map_err(|err| ConfigLifecycleError::InvalidSchema {
            detail: format!("invalid secret ref_id '{}': {err}", self.ref_id),
        })?;
        if !is_valid_vault_audit_handle(&self.audit_handle_id) {
            return Err(ConfigLifecycleError::SecretLeakBlocked {
                detail: format!(
                    "secret reference '{}' must use opaque 'vault-handle:sha256:<16hex>' handle",
                    self.ref_id
                ),
            });
        }
        validate_id(&self.adapter_family).map_err(|err| ConfigLifecycleError::InvalidSchema {
            detail: format!("invalid adapter_family: {err}"),
        })?;
        validate_id(&self.target_resource).map_err(|err| ConfigLifecycleError::InvalidSchema {
            detail: format!("invalid target_resource: {err}"),
        })?;
        if self.pinned_secret_generation == 0 {
            return Err(ConfigLifecycleError::InvalidSchema {
                detail: "pinned_secret_generation must be >= 1".to_string(),
            });
        }
        for (field, text) in [
            ("ref_id", self.ref_id.as_str()),
            ("audit_handle_id", self.audit_handle_id.as_str()),
            ("adapter_family", self.adapter_family.as_str()),
            ("target_resource", self.target_resource.as_str()),
        ] {
            if text.contains('@') || text.contains("://") {
                return Err(ConfigLifecycleError::SecretLeakBlocked {
                    detail: format!("secret reference field '{field}' contains URL/userinfo token"),
                });
            }
            gate.assert_surface_clean(field, text.as_bytes())
                .map_err(|e| ConfigLifecycleError::SecretLeakBlocked {
                    detail: e.to_string(),
                })?;
        }
        Ok(())
    }

    fn encode_canonical(&self, enc: &mut CanonicalEncoder) {
        enc.text(&self.ref_id);
        enc.text(&self.audit_handle_id);
        enc.digest(self.scope_digest);
        enc.text(&self.adapter_family);
        enc.text(&self.target_resource);
        enc.u64(self.pinned_secret_generation);
        enc.bool(self.revoked);
    }

    fn decode_canonical(dec: &mut CanonicalDecoder<'_>) -> Result<Self, ConfigLifecycleError> {
        Ok(Self {
            ref_id: dec.text()?.to_string(),
            audit_handle_id: dec.text()?.to_string(),
            scope_digest: dec.digest()?,
            adapter_family: dec.text()?.to_string(),
            target_resource: dec.text()?.to_string(),
            pinned_secret_generation: dec.u64()?,
            revoked: dec.bool()?,
        })
    }
}

/// Lifecycle state of an enrolled physical sensor or adapter device.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum DeviceLifecycleState {
    /// Enrolled with verified owner-authorization proof and active.
    Active,
    /// Temporarily suspended by operator; retains identity and ownership proof.
    Suspended,
    /// Permanently revoked and tombstoned; ID may never be re-enrolled or renumbered.
    Revoked,
}

impl DeviceLifecycleState {
    /// Canonical stable string name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Suspended => "suspended",
            Self::Revoked => "revoked",
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::Active => 1,
            Self::Suspended => 2,
            Self::Revoked => 3,
        }
    }

    const fn from_tag(tag: u8) -> Result<Self, ContractError> {
        match tag {
            1 => Ok(Self::Active),
            2 => Ok(Self::Suspended),
            3 => Ok(Self::Revoked),
            _ => Err(ContractError::InvalidIdentifier),
        }
    }
}

/// Deterministic challenge issued to prove owner authorization of a physical device before enrollment.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OwnershipChallenge {
    /// Stable device ID to enroll (`sensor:*` or `device:*`).
    pub device_id: String,
    /// Authorizing owner principal (`principal:*`).
    pub owner_principal: String,
    /// Target site identifier (`site:*`).
    pub site_id: String,
    /// Caller-supplied deterministic challenge nonce digest (no ambient RNG).
    pub nonce_digest: ContentDigest,
    /// Explicit challenge issue timestamp.
    pub issued_at: TimestampNs,
    /// Explicit finite challenge expiration timestamp.
    pub expires_at: TimestampNs,
    /// Canonical SHA-256 commitment binding all challenge fields.
    pub challenge_digest: ContentDigest,
}

impl OwnershipChallenge {
    /// Issues a finite, owner-scoped cryptographic enrollment challenge.
    pub fn issue(
        device_id: impl Into<String>,
        owner_principal: impl Into<String>,
        site_id: impl Into<String>,
        nonce_bytes: &[u8],
        issued_at: TimestampNs,
        ttl_ns: u64,
    ) -> Result<Self, ConfigLifecycleError> {
        let device_id = device_id.into();
        let owner_principal = owner_principal.into();
        let site_id = site_id.into();
        validate_id(&device_id).map_err(|e| ConfigLifecycleError::InvalidSchema {
            detail: format!("invalid device_id: {e}"),
        })?;
        validate_id(&owner_principal).map_err(|e| ConfigLifecycleError::InvalidSchema {
            detail: format!("invalid owner_principal: {e}"),
        })?;
        validate_id(&site_id).map_err(|e| ConfigLifecycleError::InvalidSchema {
            detail: format!("invalid site_id: {e}"),
        })?;
        if nonce_bytes.len() < 16 || nonce_bytes.len() > 256 {
            return Err(ConfigLifecycleError::OwnershipProofInvalid {
                detail: "challenge nonce must be 16..=256 bytes".to_string(),
            });
        }
        if !(MIN_OWNERSHIP_CHALLENGE_TTL_NS..=MAX_OWNERSHIP_CHALLENGE_TTL_NS).contains(&ttl_ns) {
            return Err(ConfigLifecycleError::OwnershipProofInvalid {
                detail: format!(
                    "challenge TTL {ttl_ns}ns outside allowed {MIN_OWNERSHIP_CHALLENGE_TTL_NS}..={MAX_OWNERSHIP_CHALLENGE_TTL_NS}"
                ),
            });
        }
        let expires_ns = issued_at.0.checked_add(i128::from(ttl_ns)).ok_or_else(|| {
            ConfigLifecycleError::OwnershipProofInvalid {
                detail: "challenge expiry timestamp overflow".to_string(),
            }
        })?;
        let expires_at = TimestampNs(expires_ns);
        let nonce_digest = ContentDigest::sha256(nonce_bytes);
        let mut enc = CanonicalEncoder::new();
        enc.text(OWNERSHIP_CHALLENGE_TAG);
        enc.text(&device_id);
        enc.text(&owner_principal);
        enc.text(&site_id);
        enc.digest(nonce_digest);
        enc.i128(issued_at.0);
        enc.i128(expires_at.0);
        let challenge_digest = ContentDigest::sha256(&enc.finish());
        Ok(Self {
            device_id,
            owner_principal,
            site_id,
            nonce_digest,
            issued_at,
            expires_at,
            challenge_digest,
        })
    }
}

/// Cryptographic ownership proof committing an owner-authorized device attestation to a challenge.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OwnershipProof {
    /// Challenge digest being answered.
    pub challenge_digest: ContentDigest,
    /// Non-secret SHA-256 commitment of the owner-authorized device attestation token/key.
    pub attestation_commitment: ContentDigest,
    /// Domain-separated proof response digest binding challenge + owner + device + attestation.
    pub response_digest: ContentDigest,
}

impl OwnershipProof {
    /// Derives the non-secret attestation commitment from raw owner-authorized device proof material.
    #[must_use]
    pub fn attestation_commitment_for(attestation_secret_bytes: &[u8]) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text(OWNERSHIP_PROOF_TAG);
        enc.text("attestation_commitment");
        enc.bytes(attestation_secret_bytes);
        ContentDigest::sha256(&enc.finish())
    }

    /// Computes a deterministic ownership proof answering `challenge` with owner-authorized material.
    #[must_use]
    pub fn compute(challenge: &OwnershipChallenge, attestation_secret_bytes: &[u8]) -> Self {
        let attestation_commitment = Self::attestation_commitment_for(attestation_secret_bytes);
        let response_digest = compute_ownership_response(challenge, attestation_commitment);
        Self {
            challenge_digest: challenge.challenge_digest,
            attestation_commitment,
            response_digest,
        }
    }

    /// Verifies that this proof answers `challenge`, matches `expected_commitment`, and is unexpired at `now`.
    pub fn verify(
        &self,
        challenge: &OwnershipChallenge,
        expected_commitment: ContentDigest,
        now: TimestampNs,
    ) -> Result<(), ConfigLifecycleError> {
        if now < challenge.issued_at {
            return Err(ConfigLifecycleError::OwnershipProofInvalid {
                detail: "verification timestamp precedes challenge issue time".to_string(),
            });
        }
        if now > challenge.expires_at {
            return Err(ConfigLifecycleError::OwnershipProofInvalid {
                detail: "device ownership challenge expired before enrollment".to_string(),
            });
        }
        if self.challenge_digest != challenge.challenge_digest {
            return Err(ConfigLifecycleError::OwnershipProofInvalid {
                detail: "proof challenge_digest mismatch".to_string(),
            });
        }
        if self.attestation_commitment != expected_commitment {
            return Err(ConfigLifecycleError::OwnershipProofInvalid {
                detail: "device attestation commitment mismatch (unauthorized device)".to_string(),
            });
        }
        let expected_resp = compute_ownership_response(challenge, expected_commitment);
        if self.response_digest != expected_resp {
            return Err(ConfigLifecycleError::OwnershipProofInvalid {
                detail: "device ownership proof response_digest verification failed".to_string(),
            });
        }
        Ok(())
    }
}

fn compute_ownership_response(
    challenge: &OwnershipChallenge,
    attestation_commitment: ContentDigest,
) -> ContentDigest {
    let mut enc = CanonicalEncoder::new();
    enc.text(OWNERSHIP_PROOF_TAG);
    enc.digest(challenge.challenge_digest);
    enc.text(&challenge.device_id);
    enc.text(&challenge.owner_principal);
    enc.text(&challenge.site_id);
    enc.digest(attestation_commitment);
    ContentDigest::sha256(&enc.finish())
}

/// Enrolled device record persisted inside a [`ConfigGenerationManifest`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EnrolledDeviceRecord {
    /// Stable device ID (never renumbered; tombstoned on revocation).
    pub device_id: String,
    /// Authorizing owner principal.
    pub owner_principal: String,
    /// Network zone assigned to this device (must be `Source` or `VendorLab`).
    pub network_zone: NetworkZone,
    /// Pinned immutable adapter/device firmware generation (never `"latest"`).
    pub device_generation: String,
    /// Associated non-secret [`SecretReference::ref_id`] in the same manifest.
    pub secret_ref_id: String,
    /// Verified cryptographic ownership proof digest.
    pub ownership_proof_digest: ContentDigest,
    /// Lifecycle state (`Active`, `Suspended`, or permanently `Revoked`).
    pub state: DeviceLifecycleState,
    /// Timestamp when enrolled.
    pub enrolled_at: TimestampNs,
    /// Optional revocation timestamp and reason when `state == Revoked`.
    pub revoked_at: Option<TimestampNs>,
    /// Optional non-secret revocation reason.
    pub revocation_reason: Option<String>,
}

impl EnrolledDeviceRecord {
    fn validate(
        &self,
        secret_refs: &BTreeMap<String, SecretReference>,
        gate: &PrivacyRedactionGate,
    ) -> Result<(), ConfigLifecycleError> {
        validate_id(&self.device_id).map_err(|e| ConfigLifecycleError::InvalidSchema {
            detail: format!("invalid device_id: {e}"),
        })?;
        validate_id(&self.owner_principal).map_err(|e| ConfigLifecycleError::InvalidSchema {
            detail: format!("invalid owner_principal: {e}"),
        })?;
        if !matches!(
            self.network_zone,
            NetworkZone::Source | NetworkZone::VendorLab
        ) {
            return Err(ConfigLifecycleError::InvalidSchema {
                detail: format!(
                    "enrolled device '{}' may only reside in 'source' or 'vendor-lab' zone, not '{}'",
                    self.device_id, self.network_zone
                ),
            });
        }
        validate_subsystem_generation(&self.device_generation).map_err(|e| {
            ConfigLifecycleError::StaleGeneration {
                expected: "immutable_device_generation".to_string(),
                observed: format!("{} ({e})", self.device_generation),
            }
        })?;
        let Some(sref) = secret_refs.get(&self.secret_ref_id) else {
            return Err(ConfigLifecycleError::InvalidSchema {
                detail: format!(
                    "device '{}' references unknown secret_ref_id '{}'",
                    self.device_id, self.secret_ref_id
                ),
            });
        };
        if sref.target_resource != self.device_id {
            return Err(ConfigLifecycleError::InvalidSchema {
                detail: format!(
                    "device '{}' secret_ref '{}' targets '{}' instead of '{}'",
                    self.device_id, self.secret_ref_id, sref.target_resource, self.device_id
                ),
            });
        }
        if self.state == DeviceLifecycleState::Active && sref.revoked {
            return Err(ConfigLifecycleError::TombstoneViolation {
                detail: format!(
                    "active device '{}' cannot reference revoked secret_ref_id '{}'",
                    self.device_id, self.secret_ref_id
                ),
            });
        }
        if self.state == DeviceLifecycleState::Revoked {
            let Some(rev_ts) = self.revoked_at else {
                return Err(ConfigLifecycleError::InvalidSchema {
                    detail: format!("revoked device '{}' must record revoked_at", self.device_id),
                });
            };
            if rev_ts < self.enrolled_at {
                return Err(ConfigLifecycleError::InvalidSchema {
                    detail: format!(
                        "revoked device '{}' revoked_at precedes enrolled_at",
                        self.device_id
                    ),
                });
            }
            if self.revocation_reason.is_none() {
                return Err(ConfigLifecycleError::InvalidSchema {
                    detail: format!(
                        "revoked device '{}' must record revocation_reason",
                        self.device_id
                    ),
                });
            }
        } else if self.revoked_at.is_some() || self.revocation_reason.is_some() {
            return Err(ConfigLifecycleError::InvalidSchema {
                detail: format!(
                    "non-revoked device '{}' must not carry revocation metadata",
                    self.device_id
                ),
            });
        }
        if let Some(reason) = &self.revocation_reason {
            if reason.is_empty() || reason.len() > 256 {
                return Err(ConfigLifecycleError::InvalidSchema {
                    detail: "device revocation_reason length must be 1..=256".to_string(),
                });
            }
            gate.assert_surface_clean("device_revocation_reason", reason.as_bytes())
                .map_err(|e| ConfigLifecycleError::SecretLeakBlocked {
                    detail: e.to_string(),
                })?;
        }
        Ok(())
    }

    fn encode_canonical(&self, enc: &mut CanonicalEncoder) {
        enc.text(&self.device_id);
        enc.text(&self.owner_principal);
        enc.tag(self.network_zone.tag());
        enc.text(&self.device_generation);
        enc.text(&self.secret_ref_id);
        enc.digest(self.ownership_proof_digest);
        enc.tag(self.state.tag());
        enc.i128(self.enrolled_at.0);
        match self.revoked_at {
            Some(ts) => {
                enc.bool(true);
                enc.i128(ts.0);
            }
            None => enc.bool(false),
        }
        encode_opt_text(enc, self.revocation_reason.as_deref());
    }

    fn decode_canonical(dec: &mut CanonicalDecoder<'_>) -> Result<Self, ConfigLifecycleError> {
        let device_id = dec.text()?.to_string();
        let owner_principal = dec.text()?.to_string();
        let network_zone = NetworkZone::from_tag(dec.tag()?)?;
        let device_generation = dec.text()?.to_string();
        let secret_ref_id = dec.text()?.to_string();
        let ownership_proof_digest = dec.digest()?;
        let state = DeviceLifecycleState::from_tag(dec.tag()?)?;
        let enrolled_at = TimestampNs(dec.i128()?);
        let revoked_at = if dec.bool()? {
            Some(TimestampNs(dec.i128()?))
        } else {
            None
        };
        let revocation_reason = decode_opt_text(dec)?;
        Ok(Self {
            device_id,
            owner_principal,
            network_zone,
            device_generation,
            secret_ref_id,
            ownership_proof_digest,
            state,
            enrolled_at,
            revoked_at,
            revocation_reason,
        })
    }
}

/// Explicit capability grant/revocation binding persisted in a [`ConfigGenerationManifest`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CapabilityBindingRecord {
    /// Stable binding ID (never renumbered; permanently tombstoned on revocation).
    pub binding_id: String,
    /// Principal receiving the capability (`principal:*`).
    pub principal: String,
    /// Typed [`RuntimeGrant`] (prohibited cognition grants strictly refused!).
    pub grant: RuntimeGrant,
    /// Optional narrowed resource scope (e.g., `"sensor:cam-front"`).
    pub resource_scope: Option<String>,
    /// Optional finite grant expiration timestamp.
    pub expires_at: Option<TimestampNs>,
    /// Whether this binding has been permanently revoked/tombstoned.
    pub revoked: bool,
    /// Optional non-secret revocation reason.
    pub revocation_reason: Option<String>,
}

impl CapabilityBindingRecord {
    fn validate(&self, gate: &PrivacyRedactionGate) -> Result<(), ConfigLifecycleError> {
        validate_id(&self.binding_id).map_err(|e| ConfigLifecycleError::InvalidSchema {
            detail: format!("invalid binding_id: {e}"),
        })?;
        validate_id(&self.principal).map_err(|e| ConfigLifecycleError::InvalidSchema {
            detail: format!("invalid principal: {e}"),
        })?;
        if matches!(
            self.grant,
            RuntimeGrant::InferMissionMeaning | RuntimeGrant::InferPhysicalTruth
        ) {
            return Err(ConfigLifecycleError::ProhibitedGrant {
                grant: self.grant,
                detail: "prohibited cognition variant may never be granted in config".to_string(),
            });
        }
        if let Some(scope) = &self.resource_scope {
            validate_id(scope).map_err(|e| ConfigLifecycleError::InvalidSchema {
                detail: format!("invalid resource_scope: {e}"),
            })?;
        }
        if self.revoked && self.revocation_reason.is_none() {
            return Err(ConfigLifecycleError::InvalidSchema {
                detail: "revoked capability binding must carry revocation_reason".to_string(),
            });
        }
        if !self.revoked && self.revocation_reason.is_some() {
            return Err(ConfigLifecycleError::InvalidSchema {
                detail: "active capability binding must not carry revocation_reason".to_string(),
            });
        }
        if let Some(reason) = &self.revocation_reason {
            if reason.is_empty() || reason.len() > 256 {
                return Err(ConfigLifecycleError::InvalidSchema {
                    detail: "capability revocation_reason length must be 1..=256".to_string(),
                });
            }
            gate.assert_surface_clean("capability_revocation_reason", reason.as_bytes())
                .map_err(|e| ConfigLifecycleError::SecretLeakBlocked {
                    detail: e.to_string(),
                })?;
        }
        Ok(())
    }

    fn encode_canonical(&self, enc: &mut CanonicalEncoder) {
        enc.text(&self.binding_id);
        enc.text(&self.principal);
        enc.text(self.grant.as_str());
        encode_opt_text(enc, self.resource_scope.as_deref());
        match self.expires_at {
            Some(ts) => {
                enc.bool(true);
                enc.i128(ts.0);
            }
            None => enc.bool(false),
        }
        enc.bool(self.revoked);
        encode_opt_text(enc, self.revocation_reason.as_deref());
    }

    fn decode_canonical(dec: &mut CanonicalDecoder<'_>) -> Result<Self, ConfigLifecycleError> {
        let binding_id = dec.text()?.to_string();
        let principal = dec.text()?.to_string();
        let grant_str = dec.text()?;
        let grant = RuntimeGrant::from_id(grant_str).map_err(|_| {
            ConfigLifecycleError::ManifestTampered {
                detail: format!("unknown RuntimeGrant '{grant_str}'"),
            }
        })?;
        let resource_scope = decode_opt_text(dec)?;
        let expires_at = if dec.bool()? {
            Some(TimestampNs(dec.i128()?))
        } else {
            None
        };
        let revoked = dec.bool()?;
        let revocation_reason = decode_opt_text(dec)?;
        Ok(Self {
            binding_id,
            principal,
            grant,
            resource_scope,
            expires_at,
            revoked,
            revocation_reason,
        })
    }
}

/// Schema-validated, immutable deployment configuration generation manifest (`DOC-018`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConfigGenerationManifest {
    schema_version: u32,
    config_generation: String,
    site_id: String,
    profile: DeploymentProfile,
    privacy_default: PrivacyClassification,
    retention_default: RetentionClass,
    network_policy: NetworkZonePolicy,
    secret_refs: BTreeMap<String, SecretReference>,
    devices: BTreeMap<String, EnrolledDeviceRecord>,
    capability_bindings: BTreeMap<String, CapabilityBindingRecord>,
    manifest_digest: ContentDigest,
}

impl ConfigGenerationManifest {
    /// Constructs and fully validates an immutable [`ConfigGenerationManifest`].
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        schema_version: u32,
        config_generation: impl Into<String>,
        site_id: impl Into<String>,
        profile: DeploymentProfile,
        privacy_default: PrivacyClassification,
        retention_default: RetentionClass,
        network_policy: NetworkZonePolicy,
        secret_refs: Vec<SecretReference>,
        devices: Vec<EnrolledDeviceRecord>,
        capability_bindings: Vec<CapabilityBindingRecord>,
        gate: &PrivacyRedactionGate,
    ) -> Result<Self, ConfigLifecycleError> {
        if !matches!(schema_version, CONFIG_SCHEMA_V1 | CONFIG_SCHEMA_V2) {
            return Err(ConfigLifecycleError::InvalidSchema {
                detail: format!(
                    "unsupported config schema_version {schema_version} (supported: {CONFIG_SCHEMA_V1}, {CONFIG_SCHEMA_V2})"
                ),
            });
        }
        let config_generation = config_generation.into();
        let site_id = site_id.into();
        validate_subsystem_generation(&config_generation).map_err(|e| {
            ConfigLifecycleError::StaleGeneration {
                expected: "immutable_config_generation".to_string(),
                observed: format!("{config_generation} ({e})"),
            }
        })?;
        validate_id(&site_id).map_err(|e| ConfigLifecycleError::InvalidSchema {
            detail: format!("invalid site_id: {e}"),
        })?;
        if network_policy.config_generation() != config_generation {
            return Err(ConfigLifecycleError::InvalidSchema {
                detail: format!(
                    "embedded NetworkZonePolicy config_generation '{}' disagrees with manifest config_generation '{}'",
                    network_policy.config_generation(),
                    config_generation
                ),
            });
        }
        if matches!(
            privacy_default,
            PrivacyClassification::SecretMaterial | PrivacyClassification::RawPromptInput
        ) {
            return Err(ConfigLifecycleError::InvalidSchema {
                detail:
                    "privacy_default must be PublicMetadata, OperationalInterior, or ProtectedMedia"
                        .to_string(),
            });
        }
        if retention_default == RetentionClass::ZeroRetainDrop {
            return Err(ConfigLifecycleError::InvalidSchema {
                detail: "retention_default may not be ZeroRetainDrop".to_string(),
            });
        }
        if secret_refs.len() > MAX_SECRET_REFS {
            return Err(ConfigLifecycleError::ProfileBoundExceeded {
                detail: format!("secret_refs {} exceeds MAX_SECRET_REFS", secret_refs.len()),
            });
        }
        if devices.len() > MAX_ENROLLED_DEVICES {
            return Err(ConfigLifecycleError::ProfileBoundExceeded {
                detail: format!("devices {} exceeds MAX_ENROLLED_DEVICES", devices.len()),
            });
        }
        if capability_bindings.len() > MAX_CAPABILITY_BINDINGS {
            return Err(ConfigLifecycleError::ProfileBoundExceeded {
                detail: format!(
                    "capability_bindings {} exceeds MAX_CAPABILITY_BINDINGS",
                    capability_bindings.len()
                ),
            });
        }

        let mut sref_map = BTreeMap::new();
        for sref in secret_refs {
            sref.validate(gate)?;
            if sref_map.contains_key(&sref.ref_id) {
                return Err(ConfigLifecycleError::InvalidSchema {
                    detail: format!("duplicate secret ref_id '{}'", sref.ref_id),
                });
            }
            sref_map.insert(sref.ref_id.clone(), sref);
        }

        let posture = ProfilePosture::for_profile(profile);
        let mut dev_map = BTreeMap::new();
        let mut claimed_srefs = BTreeSet::new();
        let mut active_devices = 0usize;
        for dev in devices {
            dev.validate(&sref_map, gate)?;
            if dev_map.contains_key(&dev.device_id) {
                return Err(ConfigLifecycleError::InvalidSchema {
                    detail: format!("duplicate device_id '{}'", dev.device_id),
                });
            }
            if !claimed_srefs.insert(dev.secret_ref_id.clone()) {
                return Err(ConfigLifecycleError::InvalidSchema {
                    detail: format!(
                        "secret_ref_id '{}' is shared across multiple devices (per-device credential isolation violated)",
                        dev.secret_ref_id
                    ),
                });
            }
            if dev.state == DeviceLifecycleState::Active {
                active_devices += 1;
            }
            dev_map.insert(dev.device_id.clone(), dev);
        }
        if active_devices > posture.max_active_devices {
            return Err(ConfigLifecycleError::ProfileBoundExceeded {
                detail: format!(
                    "active devices {active_devices} exceed profile '{}' limit {}",
                    profile.as_str(),
                    posture.max_active_devices
                ),
            });
        }

        let mut cap_map = BTreeMap::new();
        let mut active_bindings = 0usize;
        for binding in capability_bindings {
            binding.validate(gate)?;
            if cap_map.contains_key(&binding.binding_id) {
                return Err(ConfigLifecycleError::InvalidSchema {
                    detail: format!("duplicate binding_id '{}'", binding.binding_id),
                });
            }
            if !binding.revoked {
                active_bindings += 1;
            }
            cap_map.insert(binding.binding_id.clone(), binding);
        }
        if active_bindings > posture.max_active_bindings {
            return Err(ConfigLifecycleError::ProfileBoundExceeded {
                detail: format!(
                    "active capability bindings {active_bindings} exceed profile '{}' limit {}",
                    profile.as_str(),
                    posture.max_active_bindings
                ),
            });
        }

        let manifest_digest = compute_manifest_digest(
            schema_version,
            &config_generation,
            &site_id,
            profile,
            privacy_default,
            retention_default,
            &network_policy,
            &sref_map,
            &dev_map,
            &cap_map,
        );
        Ok(Self {
            schema_version,
            config_generation,
            site_id,
            profile,
            privacy_default,
            retention_default,
            network_policy,
            secret_refs: sref_map,
            devices: dev_map,
            capability_bindings: cap_map,
            manifest_digest,
        })
    }

    /// Schema version (`CONFIG_SCHEMA_V1` or `CONFIG_SCHEMA_V2`).
    #[must_use]
    pub const fn schema_version(&self) -> u32 {
        self.schema_version
    }

    /// Pinned immutable config generation ID.
    #[must_use]
    pub fn config_generation(&self) -> &str {
        &self.config_generation
    }

    /// Site identifier.
    #[must_use]
    pub fn site_id(&self) -> &str {
        &self.site_id
    }

    /// Selected deployment profile.
    #[must_use]
    pub const fn profile(&self) -> DeploymentProfile {
        self.profile
    }

    /// Default site privacy classification.
    #[must_use]
    pub const fn privacy_default(&self) -> PrivacyClassification {
        self.privacy_default
    }

    /// Default site retention class.
    #[must_use]
    pub const fn retention_default(&self) -> RetentionClass {
        self.retention_default
    }

    /// Embedded validated network zone policy.
    #[must_use]
    pub const fn network_policy(&self) -> &NetworkZonePolicy {
        &self.network_policy
    }

    /// Non-secret vault references in canonical order.
    #[must_use]
    pub const fn secret_refs(&self) -> &BTreeMap<String, SecretReference> {
        &self.secret_refs
    }

    /// Enrolled and tombstoned device records in canonical order.
    #[must_use]
    pub const fn devices(&self) -> &BTreeMap<String, EnrolledDeviceRecord> {
        &self.devices
    }

    /// Capability grant and tombstone bindings in canonical order.
    #[must_use]
    pub const fn capability_bindings(&self) -> &BTreeMap<String, CapabilityBindingRecord> {
        &self.capability_bindings
    }

    /// Canonical SHA-256 commitment digest of this manifest.
    #[must_use]
    pub const fn manifest_digest(&self) -> ContentDigest {
        self.manifest_digest
    }

    /// Serializes this manifest into self-verifying canonical binary bytes for crash/restart durability.
    pub fn to_canonical_bytes(&self) -> Result<Vec<u8>, ConfigLifecycleError> {
        let net_bytes = self.network_policy.to_canonical_bytes()?;
        let mut enc = CanonicalEncoder::new();
        enc.bytes(CONFIG_WIRE_MAGIC);
        enc.u64(u64::from(self.schema_version));
        enc.text(&self.config_generation);
        enc.text(&self.site_id);
        enc.tag(profile_tag(self.profile));
        enc.tag(privacy_tag(self.privacy_default));
        enc.tag(retention_tag(self.retention_default));
        enc.bytes(&net_bytes);
        enc.u64(self.secret_refs.len() as u64);
        for sref in self.secret_refs.values() {
            sref.encode_canonical(&mut enc);
        }
        enc.u64(self.devices.len() as u64);
        for dev in self.devices.values() {
            dev.encode_canonical(&mut enc);
        }
        enc.u64(self.capability_bindings.len() as u64);
        for binding in self.capability_bindings.values() {
            binding.encode_canonical(&mut enc);
        }
        enc.digest(self.manifest_digest);
        let out = enc
            .finish_checked()
            .map_err(|e| ConfigLifecycleError::InvalidSchema {
                detail: e.to_string(),
            })?;
        if out.len() > MAX_CONFIG_WIRE_BYTES {
            return Err(ConfigLifecycleError::InvalidSchema {
                detail: "serialized config manifest exceeds MAX_CONFIG_WIRE_BYTES".to_string(),
            });
        }
        Ok(out)
    }

    /// Restores and cryptographically verifies a [`ConfigGenerationManifest`] from canonical wire bytes.
    ///
    /// Any 1-byte mutation, truncation, trailing bytes, or tampered digest fails closed with
    /// [`ConfigLifecycleError::ManifestTampered`].
    pub fn from_canonical_bytes(
        bytes: &[u8],
        gate: &PrivacyRedactionGate,
    ) -> Result<Self, ConfigLifecycleError> {
        if bytes.len() > MAX_CONFIG_WIRE_BYTES {
            return Err(ConfigLifecycleError::ManifestTampered {
                detail: "config wire snapshot exceeds MAX_CONFIG_WIRE_BYTES".to_string(),
            });
        }
        let mut dec = CanonicalDecoder::new(bytes);
        let magic = dec.bytes()?;
        if magic != CONFIG_WIRE_MAGIC {
            return Err(ConfigLifecycleError::ManifestTampered {
                detail: "invalid config manifest wire magic".to_string(),
            });
        }
        let schema_version =
            u32::try_from(dec.u64()?).map_err(|_| ConfigLifecycleError::ManifestTampered {
                detail: "schema_version out of u32 range".to_string(),
            })?;
        let config_generation = dec.text()?.to_string();
        let site_id = dec.text()?.to_string();
        let profile = profile_from_tag(dec.tag()?)?;
        let privacy_default = privacy_from_tag(dec.tag()?)?;
        let retention_default = retention_from_tag(dec.tag()?)?;
        let net_bytes = dec.bytes()?;
        let network_policy = NetworkZonePolicy::from_canonical_bytes(net_bytes).map_err(|e| {
            ConfigLifecycleError::ManifestTampered {
                detail: format!("embedded network policy tampered/invalid: {e}"),
            }
        })?;

        let sref_count = dec.u64()? as usize;
        if sref_count > MAX_SECRET_REFS {
            return Err(ConfigLifecycleError::ManifestTampered {
                detail: "secret_refs count exceeds bound".to_string(),
            });
        }
        let mut secret_refs = Vec::with_capacity(sref_count);
        for _ in 0..sref_count {
            secret_refs.push(SecretReference::decode_canonical(&mut dec)?);
        }

        let dev_count = dec.u64()? as usize;
        if dev_count > MAX_ENROLLED_DEVICES {
            return Err(ConfigLifecycleError::ManifestTampered {
                detail: "devices count exceeds bound".to_string(),
            });
        }
        let mut devices = Vec::with_capacity(dev_count);
        for _ in 0..dev_count {
            devices.push(EnrolledDeviceRecord::decode_canonical(&mut dec)?);
        }

        let cap_count = dec.u64()? as usize;
        if cap_count > MAX_CAPABILITY_BINDINGS {
            return Err(ConfigLifecycleError::ManifestTampered {
                detail: "capability_bindings count exceeds bound".to_string(),
            });
        }
        let mut capability_bindings = Vec::with_capacity(cap_count);
        for _ in 0..cap_count {
            capability_bindings.push(CapabilityBindingRecord::decode_canonical(&mut dec)?);
        }

        let stored_digest = dec.digest()?;
        dec.ensure_finished()?;

        let rebuilt = Self::new(
            schema_version,
            config_generation,
            site_id,
            profile,
            privacy_default,
            retention_default,
            network_policy,
            secret_refs,
            devices,
            capability_bindings,
            gate,
        )?;
        if rebuilt.manifest_digest != stored_digest {
            return Err(ConfigLifecycleError::ManifestTampered {
                detail: "config manifest commitment digest mismatch".to_string(),
            });
        }
        Ok(rebuilt)
    }
}

/// Pure zero-side-effect dry-run report analyzing a proposed configuration migration.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MigrationDryRunReport {
    /// Current active config generation.
    pub from_generation: String,
    /// Candidate next config generation.
    pub to_generation: String,
    /// Schema version transition (`from`, `to`).
    pub schema_transition: (u32, u32),
    /// Whether schema version upgrades (e.g., `1 -> 2`).
    pub schema_upgraded: bool,
    /// Whether capability bindings changed.
    pub authority_impact_changed: bool,
    /// Whether default privacy posture changed.
    pub privacy_impact_changed: bool,
    /// Whether default privacy posture became weaker (requires explicit acknowledgment!).
    pub privacy_weakened: bool,
    /// Whether default retention posture changed.
    pub retention_impact_changed: bool,
    /// Whether default retention posture became weaker (e.g., AuditImmutable -> EphemeralDiagnostic).
    pub retention_weakened: bool,
    /// Whether deployment profile changed.
    pub profile_changed: bool,
    /// Whether embedded network zone policy rules changed.
    pub network_zone_impact_changed: bool,
    /// Newly added device IDs.
    pub added_devices: Vec<String>,
    /// Newly revoked device IDs.
    pub revoked_devices: Vec<String>,
    /// Newly added capability binding IDs.
    pub added_grants: Vec<String>,
    /// Newly revoked capability binding IDs.
    pub revoked_grants: Vec<String>,
    /// Blocking safety/tombstone/schema errors preventing migration.
    pub blocking_errors: Vec<String>,
    /// True only when `blocking_errors` is empty.
    pub safe_to_apply: bool,
    /// True if `apply_migration` requires explicit `acknowledge_posture_change == true`.
    pub requires_explicit_posture_acknowledgment: bool,
    /// Canonical SHA-256 commitment digest of this dry-run report.
    pub report_digest: ContentDigest,
}

/// Explicit operator acknowledgment for applying a witnessed configuration migration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MigrationApproval {
    /// Must be `true` whenever authority, privacy, retention, or network-zone posture changes!
    pub acknowledge_posture_change: bool,
}

/// Lifecycle operation recorded on a [`ConfigLifecycleReceipt`].
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum ConfigLifecycleOp {
    /// Applied a dry-run-verified versioned configuration migration.
    ApplyMigration,
    /// Atomically rolled back to the previous configuration generation.
    RollbackConfig,
    /// Enrolled an owner-authorized device with verified ownership proof.
    EnrollDevice,
    /// Permanently revoked and tombstoned an enrolled device + its secret reference.
    RevokeDevice,
    /// Granted an explicit typed capability binding.
    GrantCapability,
    /// Permanently revoked and tombstoned a capability binding.
    RevokeCapability,
}

impl ConfigLifecycleOp {
    /// Stable canonical spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ApplyMigration => "apply_migration",
            Self::RollbackConfig => "rollback_config",
            Self::EnrollDevice => "enroll_device",
            Self::RevokeDevice => "revoke_device",
            Self::GrantCapability => "grant_capability",
            Self::RevokeCapability => "revoke_capability",
        }
    }
}

/// Canonical authority-plane receipt emitted for every audited configuration, enrollment,
/// capability grant/revoke, migration, or rollback transition (registered in
/// `architecture/semantic_plane_registry.json` under `plane: "authority"`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConfigLifecycleReceipt {
    /// Lifecycle operation performed.
    pub operation: ConfigLifecycleOp,
    /// Previous config generation before this transition.
    pub previous_config_generation: String,
    /// Newly active config generation after this transition.
    pub active_config_generation: String,
    /// Active schema version.
    pub schema_version: u32,
    /// Active deployment profile.
    pub profile: DeploymentProfile,
    /// Canonical SHA-256 digest of the active [`ConfigGenerationManifest`].
    pub manifest_digest: ContentDigest,
    /// Optional affected entity ID (`device_id` or `binding_id`).
    pub subject_entity_id: Option<String>,
    /// Sequence number of the committed append-only audit entry.
    pub audit_sequence: u64,
    /// Cryptographic digest of the committed append-only audit entry.
    pub audit_entry_digest: ContentDigest,
    /// Orthogonal epistemic knowledge state (`Known`).
    pub knowledge_state: KnowledgeState,
    /// Orthogonal provenance class (`Policy`).
    pub provenance: ProvenanceClass,
    /// Orthogonal outcome class (`Succeeded`).
    pub outcome_class: OperationOutcomeClass,
    /// Whether this receipt was returned via idempotent deduplication.
    pub deduplicated: bool,
    /// Structural invariant: receipts NEVER carry secret bytes (`false`).
    pub contains_secret_bytes: bool,
    /// Structural invariant: receipts NEVER grant ambient authority (`false`).
    pub grants_ambient_authority: bool,
    /// Deterministic SHA-256 commitment digest across all receipt fields.
    pub receipt_digest: ContentDigest,
}

impl ConfigLifecycleReceipt {
    #[allow(clippy::too_many_arguments)]
    fn build(
        operation: ConfigLifecycleOp,
        previous_config_generation: String,
        manifest: &ConfigGenerationManifest,
        subject_entity_id: Option<String>,
        audit_sequence: u64,
        audit_entry_digest: ContentDigest,
        deduplicated: bool,
    ) -> Self {
        let mut enc = CanonicalEncoder::new();
        enc.text(CONFIG_RECEIPT_TAG);
        enc.text(operation.as_str());
        enc.text(&previous_config_generation);
        enc.text(manifest.config_generation());
        enc.u64(u64::from(manifest.schema_version()));
        enc.text(manifest.profile().as_str());
        enc.digest(manifest.manifest_digest());
        encode_opt_text(&mut enc, subject_entity_id.as_deref());
        enc.u64(audit_sequence);
        enc.digest(audit_entry_digest);
        enc.text(KnowledgeState::Known.as_str());
        enc.text(ProvenanceClass::Policy.as_str());
        enc.text(OperationOutcomeClass::Succeeded.as_str());
        enc.bool(false); // contains_secret_bytes == false
        enc.bool(false); // grants_ambient_authority == false
        let receipt_digest = ContentDigest::sha256(&enc.finish());
        Self {
            operation,
            previous_config_generation,
            active_config_generation: manifest.config_generation().to_string(),
            schema_version: manifest.schema_version(),
            profile: manifest.profile(),
            manifest_digest: manifest.manifest_digest(),
            subject_entity_id,
            audit_sequence,
            audit_entry_digest,
            knowledge_state: KnowledgeState::Known,
            provenance: ProvenanceClass::Policy,
            outcome_class: OperationOutcomeClass::Succeeded,
            deduplicated,
            contains_secret_bytes: false,
            grants_ambient_authority: false,
            receipt_digest,
        }
    }
}

/// Typed, redaction-safe error surface for versioned configuration and enrollment.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ConfigLifecycleError {
    /// Schema, identifier, or structural validation error.
    InvalidSchema {
        /// Non-secret explanation.
        detail: String,
    },
    /// Stale, replayed, or `"latest"` generation identifier.
    StaleGeneration {
        /// Expected generation constraint.
        expected: String,
        /// Observed generation value.
        observed: String,
    },
    /// Raw secret, credential, URL userinfo, or canary blocked from config surface.
    SecretLeakBlocked {
        /// Non-secret explanation.
        detail: String,
    },
    /// Device ownership challenge expired or cryptographic proof failed.
    OwnershipProofInvalid {
        /// Non-secret explanation.
        detail: String,
    },
    /// Attempted to delete, renumber, or resurrect a tombstoned/revoked stable ID.
    TombstoneViolation {
        /// Non-secret explanation.
        detail: String,
    },
    /// Migration alters authority/privacy/retention/network posture without explicit approval.
    MigrationApprovalRequired {
        /// Non-secret explanation.
        detail: String,
    },
    /// Missing [`RuntimeGrant`] or unbound `AuthorityCx`.
    AuthorityDenied {
        /// Non-secret explanation.
        detail: String,
    },
    /// Attempted to bind a prohibited cognition grant (`InferMissionMeaning`/`InferPhysicalTruth`).
    ProhibitedGrant {
        /// Prohibited grant.
        grant: RuntimeGrant,
        /// Non-secret explanation.
        detail: String,
    },
    /// Non-essential mutation shed under `ResourcePressure::Critical`.
    PressureShed {
        /// Active pressure tier.
        pressure: ResourcePressure,
        /// Operation shed.
        operation: &'static str,
    },
    /// Mutation refused because runtime region cancellation was requested.
    Cancelled {
        /// Non-secret reason.
        reason: String,
    },
    /// Consequential config transition refused fail-closed on audit failure.
    AuditFailClosed {
        /// Underlying failure detail.
        detail: String,
    },
    /// Idempotency key reused with conflicting request semantics.
    IdempotencyConflict {
        /// Conflicting idempotency key.
        key: String,
    },
    /// Serialized config manifest failed canonical decode or digest verification.
    ManifestTampered {
        /// Non-secret explanation.
        detail: String,
    },
    /// Deployment profile capacity or posture limit exceeded.
    ProfileBoundExceeded {
        /// Non-secret explanation.
        detail: String,
    },
    /// Underlying network-zone policy error.
    NetworkZone(NetworkZoneError),
    /// Underlying observability/audit subsystem error.
    Observability(ObservabilityError),
}

impl ConfigLifecycleError {
    /// Stable machine-readable `ERR-*` error identity.
    #[must_use]
    pub const fn error_id(&self) -> &'static str {
        match self {
            Self::InvalidSchema { .. } => ERR_CFG_INVALID_SCHEMA_001,
            Self::StaleGeneration { .. } => ERR_CFG_STALE_GENERATION_001,
            Self::SecretLeakBlocked { .. } => ERR_CFG_SECRET_LEAK_BLOCKED_001,
            Self::OwnershipProofInvalid { .. } => ERR_CFG_OWNERSHIP_PROOF_INVALID_001,
            Self::TombstoneViolation { .. } => ERR_CFG_TOMBSTONE_VIOLATION_001,
            Self::MigrationApprovalRequired { .. } => ERR_CFG_MIGRATION_APPROVAL_REQUIRED_001,
            Self::AuthorityDenied { .. } => ERR_CFG_UNAUTHORIZED_001,
            Self::ProhibitedGrant { .. } => ERR_CFG_PROHIBITED_GRANT_001,
            Self::PressureShed { .. } => ERR_CFG_PRESSURE_SHED_001,
            Self::Cancelled { .. } => ERR_CFG_CANCELLED_001,
            Self::AuditFailClosed { .. } => ERR_CFG_AUDIT_FAIL_CLOSED_001,
            Self::IdempotencyConflict { .. } => ERR_CFG_IDEMPOTENCY_CONFLICT_001,
            Self::ManifestTampered { .. } => ERR_CFG_MANIFEST_TAMPERED_001,
            Self::ProfileBoundExceeded { .. } => ERR_CFG_PROFILE_BOUND_001,
            Self::NetworkZone(err) => err.error_id(),
            Self::Observability(err) => err.error_id(),
        }
    }

    /// Actionable recovery guidance class.
    #[must_use]
    pub const fn recovery_class(&self) -> RecoveryClass {
        match self {
            Self::InvalidSchema { .. }
            | Self::SecretLeakBlocked { .. }
            | Self::OwnershipProofInvalid { .. }
            | Self::TombstoneViolation { .. }
            | Self::AuthorityDenied { .. }
            | Self::ProhibitedGrant { .. }
            | Self::Cancelled { .. }
            | Self::IdempotencyConflict { .. }
            | Self::ProfileBoundExceeded { .. } => RecoveryClass::NeverUnchanged,
            Self::StaleGeneration { .. } => RecoveryClass::RefreshAndRetry,
            Self::PressureShed { .. } => RecoveryClass::Backoff,
            Self::MigrationApprovalRequired { .. }
            | Self::AuditFailClosed { .. }
            | Self::ManifestTampered { .. } => RecoveryClass::OperatorActionRequired,
            Self::NetworkZone(err) => err.recovery_class(),
            Self::Observability(err) => err.recovery_class(),
        }
    }

    /// Formats a diagnostic string sanitized through [`PrivacyRedactionGate`].
    pub fn redacted_diagnostic(&self, gate: &mut PrivacyRedactionGate) -> String {
        let raw = format!("[{}] {}", self.error_id(), self);
        gate.sanitize_text(
            PrivacyClassification::OperationalInterior,
            RetentionClass::OperationalRing,
            &raw,
        )
        .text
    }
}

impl fmt::Display for ConfigLifecycleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSchema { detail } => write!(f, "invalid config schema: {detail}"),
            Self::StaleGeneration { expected, observed } => write!(
                f,
                "stale config generation: expected '{expected}', observed '{observed}'"
            ),
            Self::SecretLeakBlocked { detail } => {
                write!(f, "secret/credential blocked from config surface: {detail}")
            }
            Self::OwnershipProofInvalid { detail } => {
                write!(f, "device ownership proof rejected: {detail}")
            }
            Self::TombstoneViolation { detail } => {
                write!(f, "stable-ID tombstone violation: {detail}")
            }
            Self::MigrationApprovalRequired { detail } => {
                write!(f, "explicit migration approval required: {detail}")
            }
            Self::AuthorityDenied { detail } => write!(f, "authority denied: {detail}"),
            Self::ProhibitedGrant { grant, detail } => {
                write!(f, "prohibited grant '{}': {detail}", grant.as_str())
            }
            Self::PressureShed {
                pressure,
                operation,
            } => write!(
                f,
                "config operation '{operation}' shed under {} resource pressure",
                pressure.as_str()
            ),
            Self::Cancelled { reason } => write!(f, "config operation cancelled: {reason}"),
            Self::AuditFailClosed { detail } => {
                write!(f, "config operation refused fail-closed on audit: {detail}")
            }
            Self::IdempotencyConflict { key } => {
                write!(
                    f,
                    "idempotency key '{key}' reused with conflicting config operation"
                )
            }
            Self::ManifestTampered { detail } => {
                write!(f, "config manifest tampered/corrupt: {detail}")
            }
            Self::ProfileBoundExceeded { detail } => {
                write!(f, "deployment profile bound exceeded: {detail}")
            }
            Self::NetworkZone(err) => write!(f, "{err}"),
            Self::Observability(err) => write!(f, "{err}"),
        }
    }
}

impl std::error::Error for ConfigLifecycleError {}

impl From<AuthorityError> for ConfigLifecycleError {
    fn from(value: AuthorityError) -> Self {
        Self::AuthorityDenied {
            detail: value.to_string(),
        }
    }
}

impl From<GrantError> for ConfigLifecycleError {
    fn from(value: GrantError) -> Self {
        Self::AuthorityDenied {
            detail: value.to_string(),
        }
    }
}

impl From<ContractError> for ConfigLifecycleError {
    fn from(value: ContractError) -> Self {
        Self::ManifestTampered {
            detail: value.to_string(),
        }
    }
}

impl From<NetworkZoneError> for ConfigLifecycleError {
    fn from(value: NetworkZoneError) -> Self {
        Self::NetworkZone(value)
    }
}

impl From<ObservabilityError> for ConfigLifecycleError {
    fn from(value: ObservabilityError) -> Self {
        match value {
            ObservabilityError::AuditFailClosed { fault, guidance } => Self::AuditFailClosed {
                detail: format!("{fault}: {guidance}"),
            },
            other => Self::Observability(other),
        }
    }
}

/// Optional tracing sink for emitting `SPAN-POLICY-DECIDE-001` spans on config transitions.
pub struct ConfigTraceSink<'a> {
    /// Active trace recorder.
    pub recorder: &'a mut TraceRecorder,
    /// Registered observability ID registry.
    pub registry: &'a ObservabilityIdRegistry,
}

/// Enrollment request submitted to [`ConfigLifecycleManager::enroll_device`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeviceEnrollmentRequest {
    /// Target next immutable config generation ID.
    pub next_config_generation: String,
    /// Target next immutable network-policy generation ID (pinned to `next_config_generation`).
    pub next_policy_generation: String,
    /// Issued finite ownership challenge.
    pub challenge: OwnershipChallenge,
    /// Cryptographic proof answering `challenge`.
    pub proof: OwnershipProof,
    /// Expected non-secret attestation commitment registered by owner-authorized device setup.
    pub expected_attestation_commitment: ContentDigest,
    /// Assigned sensor network zone (`Source` or `VendorLab`).
    pub network_zone: NetworkZone,
    /// Pinned immutable adapter/device generation (never `"latest"`).
    pub device_generation: String,
    /// Non-secret vault reference for this device's credentials.
    pub secret_ref: SecretReference,
    /// Caller-supplied explicit timestamp.
    pub requested_at: TimestampNs,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct RetainedConfigReceipt {
    fingerprint: ContentDigest,
    receipt: ConfigLifecycleReceipt,
}

/// Caller-owned authoritative manager for versioned configuration generations,
/// dry-run migrations, rollback, device enrollment, and capability grant/revocation.
pub struct ConfigLifecycleManager {
    active: ConfigGenerationManifest,
    previous: Option<ConfigGenerationManifest>,
    seen_generations: BTreeSet<String>,
    consumed_challenges: BTreeSet<ContentDigest>,
    audit: AppendOnlyAuditLog,
    gate: PrivacyRedactionGate,
    idempotency: BTreeMap<String, RetainedConfigReceipt>,
    idempotency_order: VecDeque<String>,
}

impl ConfigLifecycleManager {
    /// Opens a configuration lifecycle manager with an initial validated manifest.
    pub fn open(
        initial: ConfigGenerationManifest,
        audit_log_id: impl Into<String>,
        max_audit_entries: usize,
    ) -> Result<Self, ConfigLifecycleError> {
        let audit = AppendOnlyAuditLog::open(audit_log_id, max_audit_entries)?;
        let mut seen = BTreeSet::new();
        seen.insert(initial.config_generation().to_string());
        Ok(Self {
            active: initial,
            previous: None,
            seen_generations: seen,
            consumed_challenges: BTreeSet::new(),
            audit,
            gate: PrivacyRedactionGate::new(),
            idempotency: BTreeMap::new(),
            idempotency_order: VecDeque::new(),
        })
    }

    /// Borrows the active immutable [`ConfigGenerationManifest`].
    #[must_use]
    pub const fn active(&self) -> &ConfigGenerationManifest {
        &self.active
    }

    /// Borrows the append-only cryptographic audit log.
    #[must_use]
    pub const fn audit_log(&self) -> &AppendOnlyAuditLog {
        &self.audit
    }

    /// Borrows the append-only cryptographic audit log mutably.
    pub fn audit_log_mut(&mut self) -> &mut AppendOnlyAuditLog {
        &mut self.audit
    }

    /// Borrows the redaction gate mutably (e.g., to register secret canaries).
    pub fn redaction_gate_mut(&mut self) -> &mut PrivacyRedactionGate {
        &mut self.gate
    }

    /// Injects or clears an audit sink fault for deterministic fail-closed fault testing.
    pub fn set_audit_sink_fault(&mut self, fault: Option<AuditSinkFault>) {
        self.audit.set_sink_fault(fault);
    }

    /// Verifies the complete cryptographic audit hash chain.
    pub fn verify_audit_chain(&self) -> Result<AuditChainReceipt, ConfigLifecycleError> {
        Ok(self.audit.verify_chain()?)
    }

    /// Pure zero-side-effect dry-run migration evaluator analyzing a candidate [`ConfigGenerationManifest`].
    #[must_use]
    pub fn dry_run_migration(&self, candidate: &ConfigGenerationManifest) -> MigrationDryRunReport {
        let mut blocking_errors = Vec::new();
        if self
            .seen_generations
            .contains(candidate.config_generation())
        {
            blocking_errors.push(format!(
                "candidate config_generation '{}' was already activated (must advance to strictly unseen generation)",
                candidate.config_generation()
            ));
        }
        if candidate.site_id() != self.active.site_id() {
            blocking_errors.push(format!(
                "site_id mismatch: active '{}', candidate '{}'",
                self.active.site_id(),
                candidate.site_id()
            ));
        }
        if candidate.schema_version() < self.active.schema_version() {
            blocking_errors.push(format!(
                "schema downgrade {} -> {} is prohibited via forward migration (use rollback_config)",
                self.active.schema_version(),
                candidate.schema_version()
            ));
        }

        // Enforce tombstone monotonicity across secret_refs, devices, capability_bindings, and network_policy!
        for (id, prev) in self.active.secret_refs() {
            if prev.revoked {
                match candidate.secret_refs().get(id) {
                    None => blocking_errors
                        .push(format!("migration dropped tombstoned secret_ref_id '{id}'")),
                    Some(next) if !next.revoked => blocking_errors.push(format!(
                        "migration attempted to resurrect tombstoned secret_ref_id '{id}'"
                    )),
                    Some(_) => {}
                }
            }
        }
        for (id, prev) in self.active.devices() {
            if prev.state == DeviceLifecycleState::Revoked {
                match candidate.devices().get(id) {
                    None => blocking_errors
                        .push(format!("migration dropped tombstoned device_id '{id}'")),
                    Some(next) if next.state != DeviceLifecycleState::Revoked => blocking_errors
                        .push(format!(
                            "migration attempted to resurrect tombstoned device_id '{id}'"
                        )),
                    Some(_) => {}
                }
            }
        }
        for (id, prev) in self.active.capability_bindings() {
            if prev.revoked {
                match candidate.capability_bindings().get(id) {
                    None => blocking_errors
                        .push(format!("migration dropped tombstoned binding_id '{id}'")),
                    Some(next) if !next.revoked => blocking_errors.push(format!(
                        "migration attempted to resurrect tombstoned binding_id '{id}'"
                    )),
                    Some(_) => {}
                }
            }
        }
        for (id, prev_rule) in self.active.network_policy().rules() {
            if prev_rule.tombstoned {
                match candidate.network_policy().rules().get(id) {
                    None => blocking_errors.push(format!(
                        "migration dropped tombstoned network rule_id '{id}'"
                    )),
                    Some(next) if !next.tombstoned => blocking_errors.push(format!(
                        "migration attempted to resurrect tombstoned network rule_id '{id}'"
                    )),
                    Some(_) => {}
                }
            }
        }

        // Enforce immutable provenance on all previously enrolled devices!
        for (id, prev) in self.active.devices() {
            if let Some(next) = candidate.devices().get(id)
                && (next.owner_principal != prev.owner_principal
                    || next.ownership_proof_digest != prev.ownership_proof_digest
                    || next.enrolled_at != prev.enrolled_at)
            {
                blocking_errors.push(format!(
                    "migration illegally mutated immutable provenance of enrolled device '{id}'"
                ));
            }
        }

        let added_devices: Vec<String> = candidate
            .devices()
            .keys()
            .filter(|id| !self.active.devices().contains_key(*id))
            .cloned()
            .collect();
        let revoked_devices: Vec<String> = candidate
            .devices()
            .iter()
            .filter(|(id, next)| {
                next.state == DeviceLifecycleState::Revoked
                    && self
                        .active
                        .devices()
                        .get(*id)
                        .is_none_or(|p| p.state != DeviceLifecycleState::Revoked)
            })
            .map(|(id, _)| id.clone())
            .collect();

        let added_grants: Vec<String> = candidate
            .capability_bindings()
            .keys()
            .filter(|id| !self.active.capability_bindings().contains_key(*id))
            .cloned()
            .collect();
        let revoked_grants: Vec<String> = candidate
            .capability_bindings()
            .iter()
            .filter(|(id, next)| {
                next.revoked
                    && self
                        .active
                        .capability_bindings()
                        .get(*id)
                        .is_none_or(|p| !p.revoked)
            })
            .map(|(id, _)| id.clone())
            .collect();

        let authority_impact_changed =
            self.active.capability_bindings() != candidate.capability_bindings();
        let privacy_impact_changed = self.active.privacy_default() != candidate.privacy_default();
        let privacy_weakened = privacy_strictness(candidate.privacy_default())
            < privacy_strictness(self.active.privacy_default());
        let retention_impact_changed =
            self.active.retention_default() != candidate.retention_default();
        let retention_weakened = retention_strictness(candidate.retention_default())
            < retention_strictness(self.active.retention_default());
        let profile_changed = self.active.profile() != candidate.profile();
        let network_zone_impact_changed =
            self.active.network_policy().rules() != candidate.network_policy().rules();
        let schema_upgraded = candidate.schema_version() > self.active.schema_version();
        let safe_to_apply = blocking_errors.is_empty();
        let requires_explicit_posture_acknowledgment = authority_impact_changed
            || privacy_impact_changed
            || retention_impact_changed
            || profile_changed
            || network_zone_impact_changed;

        let mut enc = CanonicalEncoder::new();
        enc.text(DRY_RUN_REPORT_TAG);
        enc.text(self.active.config_generation());
        enc.text(candidate.config_generation());
        enc.u64(u64::from(self.active.schema_version()));
        enc.u64(u64::from(candidate.schema_version()));
        enc.bool(authority_impact_changed);
        enc.bool(privacy_impact_changed);
        enc.bool(privacy_weakened);
        enc.bool(retention_impact_changed);
        enc.bool(retention_weakened);
        enc.bool(profile_changed);
        enc.bool(network_zone_impact_changed);
        enc.bool(safe_to_apply);
        enc.u64(blocking_errors.len() as u64);
        for err in &blocking_errors {
            enc.text(err);
        }
        let report_digest = ContentDigest::sha256(&enc.finish());

        MigrationDryRunReport {
            from_generation: self.active.config_generation().to_string(),
            to_generation: candidate.config_generation().to_string(),
            schema_transition: (self.active.schema_version(), candidate.schema_version()),
            schema_upgraded,
            authority_impact_changed,
            privacy_impact_changed,
            privacy_weakened,
            retention_impact_changed,
            retention_weakened,
            profile_changed,
            network_zone_impact_changed,
            added_devices,
            revoked_devices,
            added_grants,
            revoked_grants,
            blocking_errors,
            safe_to_apply,
            requires_explicit_posture_acknowledgment,
            report_digest,
        }
    }

    /// Applies a dry-run-verified versioned configuration migration under explicit authority,
    /// enforcing `RuntimeGrant::RepairCommit`, posture-change approval, fail-closed auditing,
    /// and retaining the prior generation for atomic rollback.
    #[allow(clippy::too_many_arguments)]
    pub fn apply_migration(
        &mut self,
        authority: &AuthorityCx,
        tree: &RegionTree,
        candidate: ConfigGenerationManifest,
        approval: MigrationApproval,
        correlation: CorrelationContext,
        idempotency_key: Option<&IdempotencyKey>,
        pressure: ResourcePressure,
        recorded_at: TimestampNs,
        mut trace_sink: Option<ConfigTraceSink<'_>>,
    ) -> Result<ConfigLifecycleReceipt, ConfigLifecycleError> {
        authority.require_bound(tree)?;
        if authority.is_cancel_requested(tree)? {
            return Err(ConfigLifecycleError::Cancelled {
                reason: "cannot apply config migration during cancellation".to_string(),
            });
        }
        authority.require_grant(RuntimeGrant::RepairCommit)?;

        let fingerprint = compute_config_op_fingerprint(
            authority.region().as_str(),
            ConfigLifecycleOp::ApplyMigration,
            candidate.config_generation(),
            candidate.manifest_digest(),
        );
        if let Some(existing) = self.check_idempotency(idempotency_key, fingerprint)? {
            return Ok(existing);
        }

        if pressure == ResourcePressure::Critical {
            return Err(ConfigLifecycleError::PressureShed {
                pressure,
                operation: ConfigLifecycleOp::ApplyMigration.as_str(),
            });
        }

        // Re-scan every string surface against current canary gate before activation!
        self.scan_manifest_clean(&candidate)?;

        let report = self.dry_run_migration(&candidate);
        if !report.safe_to_apply {
            let joined = report.blocking_errors.join("; ");
            if joined.contains("tombstoned") {
                return Err(ConfigLifecycleError::TombstoneViolation { detail: joined });
            }
            if joined.contains("already activated") {
                return Err(ConfigLifecycleError::StaleGeneration {
                    expected: "strictly_new_unseen_config_generation".to_string(),
                    observed: candidate.config_generation().to_string(),
                });
            }
            return Err(ConfigLifecycleError::InvalidSchema { detail: joined });
        }
        if report.requires_explicit_posture_acknowledgment && !approval.acknowledge_posture_change {
            return Err(ConfigLifecycleError::MigrationApprovalRequired {
                detail: format!(
                    "migration '{}' -> '{}' alters authority/privacy/retention/network posture; explicit approval required",
                    report.from_generation, report.to_generation
                ),
            });
        }

        self.preflight_audit_and_trace(
            authority,
            tree,
            &correlation,
            recorded_at,
            trace_sink.as_ref(),
        )?;

        let prev_gen = self.active.config_generation().to_string();
        let next_gen = candidate.config_generation().to_string();
        let next_digest = candidate.manifest_digest();

        let (audit_seq, audit_digest) = self.commit_generation_audit(
            authority,
            tree,
            correlation.clone(),
            GenerationKind::Config,
            Some(prev_gen.clone()),
            next_gen.clone(),
            next_digest,
            recorded_at,
            format!("applied_config_migration {prev_gen} -> {next_gen}"),
        )?;

        if let Some(sink) = trace_sink.as_mut() {
            self.record_config_span(
                sink,
                correlation,
                ConfigLifecycleOp::ApplyMigration,
                &next_gen,
                recorded_at,
            )?;
        }

        self.seen_generations.insert(next_gen);
        let old = std::mem::replace(&mut self.active, candidate);
        self.previous = Some(old);

        let receipt = ConfigLifecycleReceipt::build(
            ConfigLifecycleOp::ApplyMigration,
            prev_gen,
            &self.active,
            None,
            audit_seq,
            audit_digest,
            false,
        );
        self.record_idempotency(idempotency_key, fingerprint, receipt.clone());
        Ok(receipt)
    }

    /// Atomically rolls back to the immediately preceding retained [`ConfigGenerationManifest`].
    ///
    /// Rollback remains permitted even under `ResourcePressure::Critical` for rapid recovery,
    /// EXCEPT that permanent security revocations (tombstoned devices, secret references,
    /// capability bindings, or network rules) can NEVER be resurrected via rollback!
    pub fn rollback_config(
        &mut self,
        authority: &AuthorityCx,
        tree: &RegionTree,
        correlation: CorrelationContext,
        recorded_at: TimestampNs,
    ) -> Result<ConfigLifecycleReceipt, ConfigLifecycleError> {
        authority.require_bound(tree)?;
        authority.require_grant(RuntimeGrant::RepairCommit)?;
        let Some(prev) = self.previous.clone() else {
            return Err(ConfigLifecycleError::InvalidSchema {
                detail: "no prior config generation snapshot available for rollback".to_string(),
            });
        };
        // Security invariant: rollback must NEVER resurrect any permanently tombstoned entity!
        if let Some(violation) = find_rollback_tombstone_resurrection(&self.active, &prev) {
            return Err(ConfigLifecycleError::TombstoneViolation { detail: violation });
        }
        self.audit
            .preflight_consequential(authority, tree, &correlation, recorded_at)?;

        let current_gen = self.active.config_generation().to_string();
        let restored_gen = prev.config_generation().to_string();
        let restored_digest = prev.manifest_digest();

        let (audit_seq, audit_digest) = self.commit_generation_audit(
            authority,
            tree,
            correlation,
            GenerationKind::Config,
            Some(current_gen.clone()),
            restored_gen.clone(),
            restored_digest,
            recorded_at,
            format!("rolled_back_config {current_gen} -> {restored_gen}"),
        )?;

        self.active = prev;
        self.previous = None;
        self.idempotency.clear();
        self.idempotency_order.clear();

        Ok(ConfigLifecycleReceipt::build(
            ConfigLifecycleOp::RollbackConfig,
            current_gen,
            &self.active,
            None,
            audit_seq,
            audit_digest,
            false,
        ))
    }

    /// Enrolls an owner-authorized physical device after verifying its cryptographic
    /// [`OwnershipProof`], non-secret [`SecretReference`], profile device cap, and
    /// fail-closed audit commitment.
    #[allow(clippy::too_many_arguments)]
    pub fn enroll_device(
        &mut self,
        authority: &AuthorityCx,
        tree: &RegionTree,
        request: DeviceEnrollmentRequest,
        correlation: CorrelationContext,
        idempotency_key: Option<&IdempotencyKey>,
        pressure: ResourcePressure,
    ) -> Result<ConfigLifecycleReceipt, ConfigLifecycleError> {
        authority.require_bound(tree)?;
        if authority.is_cancel_requested(tree)? {
            return Err(ConfigLifecycleError::Cancelled {
                reason: "cannot enroll device during cancellation".to_string(),
            });
        }
        authority.require_grant(RuntimeGrant::CameraManagementCommit)?;

        let payload_digest = {
            let mut enc = CanonicalEncoder::new();
            enc.text(&request.next_policy_generation);
            enc.digest(request.challenge.challenge_digest);
            enc.digest(request.proof.response_digest);
            enc.tag(request.network_zone.tag());
            enc.text(&request.device_generation);
            request.secret_ref.encode_canonical(&mut enc);
            ContentDigest::sha256(&enc.finish())
        };
        let fingerprint = compute_config_op_fingerprint(
            authority.region().as_str(),
            ConfigLifecycleOp::EnrollDevice,
            &request.next_config_generation,
            payload_digest,
        );
        if let Some(existing) = self.check_idempotency(idempotency_key, fingerprint)? {
            return Ok(existing);
        }

        if pressure == ResourcePressure::Critical {
            return Err(ConfigLifecycleError::PressureShed {
                pressure,
                operation: ConfigLifecycleOp::EnrollDevice.as_str(),
            });
        }
        if self
            .consumed_challenges
            .contains(&request.challenge.challenge_digest)
        {
            return Err(ConfigLifecycleError::OwnershipProofInvalid {
                detail: "ownership challenge was already consumed (replay prohibited)".to_string(),
            });
        }
        if request.challenge.site_id != self.active.site_id() {
            return Err(ConfigLifecycleError::OwnershipProofInvalid {
                detail: "ownership challenge site_id does not match active site".to_string(),
            });
        }
        let node =
            tree.get(authority.region())
                .map_err(|e| ConfigLifecycleError::AuthorityDenied {
                    detail: format!("region lookup failed: {e}"),
                })?;
        if request.challenge.owner_principal != node.authority.principal {
            return Err(ConfigLifecycleError::OwnershipProofInvalid {
                detail:
                    "ownership challenge owner_principal disagrees with bound AuthorityCx principal"
                        .to_string(),
            });
        }

        // Verify cryptographic ownership proof + finite expiry!
        request.proof.verify(
            &request.challenge,
            request.expected_attestation_commitment,
            request.requested_at,
        )?;

        if let Some(existing) = self.active.devices().get(&request.challenge.device_id) {
            if existing.state == DeviceLifecycleState::Revoked {
                return Err(ConfigLifecycleError::TombstoneViolation {
                    detail: format!(
                        "device_id '{}' was permanently revoked and may never be re-enrolled",
                        request.challenge.device_id
                    ),
                });
            }
            return Err(ConfigLifecycleError::InvalidSchema {
                detail: format!(
                    "device_id '{}' is already enrolled",
                    request.challenge.device_id
                ),
            });
        }
        if self
            .seen_generations
            .contains(&request.next_config_generation)
        {
            return Err(ConfigLifecycleError::StaleGeneration {
                expected: "strictly_new_unseen_config_generation".to_string(),
                observed: request.next_config_generation,
            });
        }

        let mut next_srefs: Vec<SecretReference> =
            self.active.secret_refs().values().cloned().collect();
        if self
            .active
            .secret_refs()
            .contains_key(&request.secret_ref.ref_id)
        {
            return Err(ConfigLifecycleError::InvalidSchema {
                detail: format!(
                    "secret_ref_id '{}' already exists",
                    request.secret_ref.ref_id
                ),
            });
        }
        next_srefs.push(request.secret_ref.clone());

        let mut next_devices: Vec<EnrolledDeviceRecord> =
            self.active.devices().values().cloned().collect();
        let dev_id = request.challenge.device_id.clone();
        next_devices.push(EnrolledDeviceRecord {
            device_id: dev_id.clone(),
            owner_principal: request.challenge.owner_principal.clone(),
            network_zone: request.network_zone,
            device_generation: request.device_generation,
            secret_ref_id: request.secret_ref.ref_id,
            ownership_proof_digest: request.proof.response_digest,
            state: DeviceLifecycleState::Active,
            enrolled_at: request.requested_at,
            revoked_at: None,
            revocation_reason: None,
        });

        let next_net = self.active.network_policy().build_migration(
            request.next_policy_generation,
            request.next_config_generation.clone(),
            self.active
                .network_policy()
                .rules()
                .values()
                .cloned()
                .collect(),
        )?;
        let candidate = ConfigGenerationManifest::new(
            self.active.schema_version(),
            request.next_config_generation,
            self.active.site_id().to_string(),
            self.active.profile(),
            self.active.privacy_default(),
            self.active.retention_default(),
            next_net,
            next_srefs,
            next_devices,
            self.active
                .capability_bindings()
                .values()
                .cloned()
                .collect(),
            &self.gate,
        )?;

        self.audit
            .preflight_consequential(authority, tree, &correlation, request.requested_at)?;

        let prev_gen = self.active.config_generation().to_string();
        let next_gen = candidate.config_generation().to_string();
        let next_digest = candidate.manifest_digest();
        let (audit_seq, audit_digest) = self.commit_generation_audit(
            authority,
            tree,
            correlation,
            GenerationKind::Device,
            Some(prev_gen.clone()),
            next_gen.clone(),
            next_digest,
            request.requested_at,
            format!("enrolled_owner_authorized_device {dev_id}"),
        )?;

        self.consumed_challenges
            .insert(request.challenge.challenge_digest);
        self.seen_generations.insert(next_gen);
        let old = std::mem::replace(&mut self.active, candidate);
        self.previous = Some(old);

        let receipt = ConfigLifecycleReceipt::build(
            ConfigLifecycleOp::EnrollDevice,
            prev_gen,
            &self.active,
            Some(dev_id),
            audit_seq,
            audit_digest,
            false,
        );
        self.record_idempotency(idempotency_key, fingerprint, receipt.clone());
        Ok(receipt)
    }

    /// Permanently revokes and tombstones an enrolled device, cascade-revoking its secret
    /// reference AND any device-scoped capability bindings.
    ///
    /// Security revocations remain permitted even under `ResourcePressure::Critical` and
    /// during cooperative region cancellation drain!
    #[allow(clippy::too_many_arguments)]
    pub fn revoke_device(
        &mut self,
        authority: &AuthorityCx,
        tree: &RegionTree,
        device_id: &str,
        reason: impl Into<String>,
        next_config_generation: impl Into<String>,
        next_policy_generation: impl Into<String>,
        correlation: CorrelationContext,
        idempotency_key: Option<&IdempotencyKey>,
        recorded_at: TimestampNs,
    ) -> Result<ConfigLifecycleReceipt, ConfigLifecycleError> {
        authority.require_bound(tree)?;
        authority.require_grant(RuntimeGrant::CameraManagementCommit)?;

        let next_cgen = next_config_generation.into();
        let next_pgen = next_policy_generation.into();
        let reason = reason.into();
        let payload_digest = {
            let mut enc = CanonicalEncoder::new();
            enc.text(device_id);
            enc.text(&next_pgen);
            enc.text(&reason);
            ContentDigest::sha256(&enc.finish())
        };
        let fingerprint = compute_config_op_fingerprint(
            authority.region().as_str(),
            ConfigLifecycleOp::RevokeDevice,
            &next_cgen,
            payload_digest,
        );
        if let Some(existing) = self.check_idempotency(idempotency_key, fingerprint)? {
            return Ok(existing);
        }

        let Some(existing_dev) = self.active.devices().get(device_id) else {
            return Err(ConfigLifecycleError::InvalidSchema {
                detail: format!("cannot revoke unknown device_id '{device_id}'"),
            });
        };
        if existing_dev.state == DeviceLifecycleState::Revoked {
            return Err(ConfigLifecycleError::TombstoneViolation {
                detail: format!("device_id '{device_id}' is already permanently revoked"),
            });
        }
        if self.seen_generations.contains(&next_cgen) {
            return Err(ConfigLifecycleError::StaleGeneration {
                expected: "strictly_new_unseen_config_generation".to_string(),
                observed: next_cgen,
            });
        }
        let target_sref_id = existing_dev.secret_ref_id.clone();

        let mut next_srefs: Vec<SecretReference> =
            self.active.secret_refs().values().cloned().collect();
        for sref in &mut next_srefs {
            if sref.ref_id == target_sref_id {
                sref.revoked = true;
            }
        }
        let mut next_devices: Vec<EnrolledDeviceRecord> =
            self.active.devices().values().cloned().collect();
        for dev in &mut next_devices {
            if dev.device_id == device_id {
                dev.state = DeviceLifecycleState::Revoked;
                dev.revoked_at = Some(recorded_at);
                dev.revocation_reason = Some(reason.clone());
            }
        }
        let mut next_caps: Vec<CapabilityBindingRecord> = self
            .active
            .capability_bindings()
            .values()
            .cloned()
            .collect();
        for cap in &mut next_caps {
            if !cap.revoked && cap.resource_scope.as_deref() == Some(device_id) {
                cap.revoked = true;
                cap.revocation_reason = Some(format!("cascade_revoked_with_device:{device_id}"));
            }
        }

        let next_net = self.active.network_policy().build_migration(
            next_pgen,
            next_cgen.clone(),
            self.active
                .network_policy()
                .rules()
                .values()
                .cloned()
                .collect(),
        )?;
        let candidate = ConfigGenerationManifest::new(
            self.active.schema_version(),
            next_cgen,
            self.active.site_id().to_string(),
            self.active.profile(),
            self.active.privacy_default(),
            self.active.retention_default(),
            next_net,
            next_srefs,
            next_devices,
            next_caps,
            &self.gate,
        )?;

        self.audit
            .preflight_consequential(authority, tree, &correlation, recorded_at)?;

        let prev_gen = self.active.config_generation().to_string();
        let next_gen = candidate.config_generation().to_string();
        let next_digest = candidate.manifest_digest();
        let (audit_seq, audit_digest) = self.commit_generation_audit(
            authority,
            tree,
            correlation,
            GenerationKind::Device,
            Some(prev_gen.clone()),
            next_gen.clone(),
            next_digest,
            recorded_at,
            format!("revoked_device_tombstoned {device_id}"),
        )?;

        self.seen_generations.insert(next_gen);
        let old = std::mem::replace(&mut self.active, candidate);
        self.previous = Some(old);

        let receipt = ConfigLifecycleReceipt::build(
            ConfigLifecycleOp::RevokeDevice,
            prev_gen,
            &self.active,
            Some(device_id.to_string()),
            audit_seq,
            audit_digest,
            false,
        );
        self.record_idempotency(idempotency_key, fingerprint, receipt.clone());
        Ok(receipt)
    }

    /// Grants an explicit typed [`CapabilityBindingRecord`] under `RuntimeGrant::RepairCommit`.
    #[allow(clippy::too_many_arguments)]
    pub fn grant_capability(
        &mut self,
        authority: &AuthorityCx,
        tree: &RegionTree,
        binding: CapabilityBindingRecord,
        next_config_generation: impl Into<String>,
        next_policy_generation: impl Into<String>,
        correlation: CorrelationContext,
        idempotency_key: Option<&IdempotencyKey>,
        pressure: ResourcePressure,
        recorded_at: TimestampNs,
    ) -> Result<ConfigLifecycleReceipt, ConfigLifecycleError> {
        authority.require_bound(tree)?;
        if authority.is_cancel_requested(tree)? {
            return Err(ConfigLifecycleError::Cancelled {
                reason: "cannot grant capability during cancellation".to_string(),
            });
        }
        authority.require_grant(RuntimeGrant::RepairCommit)?;

        let next_cgen = next_config_generation.into();
        let next_pgen = next_policy_generation.into();
        let payload_digest = {
            let mut enc = CanonicalEncoder::new();
            enc.text(&next_pgen);
            binding.encode_canonical(&mut enc);
            ContentDigest::sha256(&enc.finish())
        };
        let fingerprint = compute_config_op_fingerprint(
            authority.region().as_str(),
            ConfigLifecycleOp::GrantCapability,
            &next_cgen,
            payload_digest,
        );
        if let Some(existing) = self.check_idempotency(idempotency_key, fingerprint)? {
            return Ok(existing);
        }

        if pressure == ResourcePressure::Critical {
            return Err(ConfigLifecycleError::PressureShed {
                pressure,
                operation: ConfigLifecycleOp::GrantCapability.as_str(),
            });
        }
        if binding.revoked {
            return Err(ConfigLifecycleError::InvalidSchema {
                detail: "grant_capability requires revoked=false".to_string(),
            });
        }
        if let Some(existing) = self.active.capability_bindings().get(&binding.binding_id) {
            if existing.revoked {
                return Err(ConfigLifecycleError::TombstoneViolation {
                    detail: format!(
                        "binding_id '{}' was revoked and cannot be resurrected",
                        binding.binding_id
                    ),
                });
            }
            return Err(ConfigLifecycleError::InvalidSchema {
                detail: format!("binding_id '{}' already exists", binding.binding_id),
            });
        }
        if self.seen_generations.contains(&next_cgen) {
            return Err(ConfigLifecycleError::StaleGeneration {
                expected: "strictly_new_unseen_config_generation".to_string(),
                observed: next_cgen,
            });
        }

        let binding_id = binding.binding_id.clone();
        let mut next_caps: Vec<CapabilityBindingRecord> = self
            .active
            .capability_bindings()
            .values()
            .cloned()
            .collect();
        next_caps.push(binding);

        let next_net = self.active.network_policy().build_migration(
            next_pgen,
            next_cgen.clone(),
            self.active
                .network_policy()
                .rules()
                .values()
                .cloned()
                .collect(),
        )?;
        let candidate = ConfigGenerationManifest::new(
            self.active.schema_version(),
            next_cgen,
            self.active.site_id().to_string(),
            self.active.profile(),
            self.active.privacy_default(),
            self.active.retention_default(),
            next_net,
            self.active.secret_refs().values().cloned().collect(),
            self.active.devices().values().cloned().collect(),
            next_caps,
            &self.gate,
        )?;

        self.audit
            .preflight_consequential(authority, tree, &correlation, recorded_at)?;

        let prev_gen = self.active.config_generation().to_string();
        let next_gen = candidate.config_generation().to_string();
        let next_digest = candidate.manifest_digest();
        let (audit_seq, audit_digest) = self.commit_generation_audit(
            authority,
            tree,
            correlation,
            GenerationKind::Config,
            Some(prev_gen.clone()),
            next_gen.clone(),
            next_digest,
            recorded_at,
            format!("granted_capability_binding {binding_id}"),
        )?;

        self.seen_generations.insert(next_gen);
        let old = std::mem::replace(&mut self.active, candidate);
        self.previous = Some(old);

        let receipt = ConfigLifecycleReceipt::build(
            ConfigLifecycleOp::GrantCapability,
            prev_gen,
            &self.active,
            Some(binding_id),
            audit_seq,
            audit_digest,
            false,
        );
        self.record_idempotency(idempotency_key, fingerprint, receipt.clone());
        Ok(receipt)
    }

    /// Permanently revokes and tombstones a [`CapabilityBindingRecord`].
    ///
    /// Security revocations remain permitted even under `ResourcePressure::Critical` and
    /// during cooperative region cancellation drain!
    #[allow(clippy::too_many_arguments)]
    pub fn revoke_capability(
        &mut self,
        authority: &AuthorityCx,
        tree: &RegionTree,
        binding_id: &str,
        reason: impl Into<String>,
        next_config_generation: impl Into<String>,
        next_policy_generation: impl Into<String>,
        correlation: CorrelationContext,
        idempotency_key: Option<&IdempotencyKey>,
        recorded_at: TimestampNs,
    ) -> Result<ConfigLifecycleReceipt, ConfigLifecycleError> {
        authority.require_bound(tree)?;
        authority.require_grant(RuntimeGrant::RepairCommit)?;

        let next_cgen = next_config_generation.into();
        let next_pgen = next_policy_generation.into();
        let reason = reason.into();
        let payload_digest = {
            let mut enc = CanonicalEncoder::new();
            enc.text(binding_id);
            enc.text(&next_pgen);
            enc.text(&reason);
            ContentDigest::sha256(&enc.finish())
        };
        let fingerprint = compute_config_op_fingerprint(
            authority.region().as_str(),
            ConfigLifecycleOp::RevokeCapability,
            &next_cgen,
            payload_digest,
        );
        if let Some(existing) = self.check_idempotency(idempotency_key, fingerprint)? {
            return Ok(existing);
        }

        let Some(existing) = self.active.capability_bindings().get(binding_id) else {
            return Err(ConfigLifecycleError::InvalidSchema {
                detail: format!("cannot revoke unknown binding_id '{binding_id}'"),
            });
        };
        if existing.revoked {
            return Err(ConfigLifecycleError::TombstoneViolation {
                detail: format!("binding_id '{binding_id}' is already revoked"),
            });
        }
        if self.seen_generations.contains(&next_cgen) {
            return Err(ConfigLifecycleError::StaleGeneration {
                expected: "strictly_new_unseen_config_generation".to_string(),
                observed: next_cgen,
            });
        }

        let mut next_caps: Vec<CapabilityBindingRecord> = self
            .active
            .capability_bindings()
            .values()
            .cloned()
            .collect();
        for cap in &mut next_caps {
            if cap.binding_id == binding_id {
                cap.revoked = true;
                cap.revocation_reason = Some(reason.clone());
            }
        }

        let next_net = self.active.network_policy().build_migration(
            next_pgen,
            next_cgen.clone(),
            self.active
                .network_policy()
                .rules()
                .values()
                .cloned()
                .collect(),
        )?;
        let candidate = ConfigGenerationManifest::new(
            self.active.schema_version(),
            next_cgen,
            self.active.site_id().to_string(),
            self.active.profile(),
            self.active.privacy_default(),
            self.active.retention_default(),
            next_net,
            self.active.secret_refs().values().cloned().collect(),
            self.active.devices().values().cloned().collect(),
            next_caps,
            &self.gate,
        )?;

        self.audit
            .preflight_consequential(authority, tree, &correlation, recorded_at)?;

        let prev_gen = self.active.config_generation().to_string();
        let next_gen = candidate.config_generation().to_string();
        let next_digest = candidate.manifest_digest();
        let (audit_seq, audit_digest) = self.commit_generation_audit(
            authority,
            tree,
            correlation,
            GenerationKind::Config,
            Some(prev_gen.clone()),
            next_gen.clone(),
            next_digest,
            recorded_at,
            format!("revoked_capability_binding {binding_id}"),
        )?;

        self.seen_generations.insert(next_gen);
        let old = std::mem::replace(&mut self.active, candidate);
        self.previous = Some(old);

        let receipt = ConfigLifecycleReceipt::build(
            ConfigLifecycleOp::RevokeCapability,
            prev_gen,
            &self.active,
            Some(binding_id.to_string()),
            audit_seq,
            audit_digest,
            false,
        );
        self.record_idempotency(idempotency_key, fingerprint, receipt.clone());
        Ok(receipt)
    }

    fn scan_manifest_clean(
        &self,
        manifest: &ConfigGenerationManifest,
    ) -> Result<(), ConfigLifecycleError> {
        for sref in manifest.secret_refs().values() {
            sref.validate(&self.gate)?;
        }
        for dev in manifest.devices().values() {
            dev.validate(manifest.secret_refs(), &self.gate)?;
        }
        for cap in manifest.capability_bindings().values() {
            cap.validate(&self.gate)?;
        }
        Ok(())
    }

    fn preflight_audit_and_trace(
        &self,
        authority: &AuthorityCx,
        tree: &RegionTree,
        correlation: &CorrelationContext,
        recorded_at: TimestampNs,
        trace_sink: Option<&ConfigTraceSink<'_>>,
    ) -> Result<(), ConfigLifecycleError> {
        self.audit
            .preflight_consequential(authority, tree, correlation, recorded_at)?;
        if let Some(sink) = trace_sink {
            let _ = sink.registry.resolve_active_span(SPAN_POLICY_DECIDE_001)?;
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn commit_generation_audit(
        &mut self,
        authority: &AuthorityCx,
        tree: &RegionTree,
        correlation: CorrelationContext,
        kind: GenerationKind,
        previous_generation: Option<String>,
        activated_generation: String,
        artifact_digest: ContentDigest,
        recorded_at: TimestampNs,
        raw_note: String,
    ) -> Result<(u64, ContentDigest), ConfigLifecycleError> {
        let outcome = self.audit.append(
            authority,
            tree,
            &mut self.gate,
            AuditAppendRequest {
                correlation,
                action: AuditActionKind::GenerationActivation {
                    kind,
                    previous_generation,
                    activated_generation,
                    artifact_digest,
                },
                consequence: AuditConsequence::Consequential,
                retention: RetentionClass::AuditImmutable,
                recorded_at,
                raw_note,
            },
        )?;
        match outcome {
            AuditAppendOutcome::Committed(entry) => Ok((entry.sequence, entry.entry_digest)),
            AuditAppendOutcome::DegradedReadOnly { fault, .. } => {
                Err(ConfigLifecycleError::AuditFailClosed {
                    detail: format!("consequential config operation degraded on {fault}"),
                })
            }
        }
    }

    fn record_config_span(
        &mut self,
        sink: &mut ConfigTraceSink<'_>,
        correlation: CorrelationContext,
        op: ConfigLifecycleOp,
        config_generation: &str,
        recorded_at: TimestampNs,
    ) -> Result<(), ConfigLifecycleError> {
        let _ = sink.recorder.record_span(
            sink.registry,
            &mut self.gate,
            SpanSubmission {
                registered_span_id: SPAN_POLICY_DECIDE_001.to_string(),
                parent: None,
                correlation,
                criticality: SpanCriticality::SecurityDecision,
                started_at: recorded_at,
                ended_at: recorded_at,
                outcome: OperationOutcomeClass::Succeeded,
                error_id: None,
                retention: RetentionClass::AuditImmutable,
                attributes: vec![
                    (
                        "config_op".to_string(),
                        PrivacyClassification::PublicMetadata,
                        op.as_str().to_string(),
                    ),
                    (
                        "config_generation".to_string(),
                        PrivacyClassification::PublicMetadata,
                        config_generation.to_string(),
                    ),
                ],
                protected_handles: Vec::new(),
            },
        )?;
        Ok(())
    }

    fn check_idempotency(
        &self,
        key: Option<&IdempotencyKey>,
        fingerprint: ContentDigest,
    ) -> Result<Option<ConfigLifecycleReceipt>, ConfigLifecycleError> {
        let Some(k) = key else {
            return Ok(None);
        };
        if let Some(retained) = self.idempotency.get(k.as_str()) {
            if retained.fingerprint != fingerprint {
                return Err(ConfigLifecycleError::IdempotencyConflict {
                    key: k.as_str().to_string(),
                });
            }
            let mut dedup = retained.receipt.clone();
            dedup.deduplicated = true;
            return Ok(Some(dedup));
        }
        Ok(None)
    }

    fn record_idempotency(
        &mut self,
        key: Option<&IdempotencyKey>,
        fingerprint: ContentDigest,
        receipt: ConfigLifecycleReceipt,
    ) {
        let Some(k) = key else {
            return;
        };
        let key_str = k.as_str().to_string();
        if !self.idempotency.contains_key(&key_str) {
            if self.idempotency_order.len() >= MAX_RETAINED_CONFIG_IDEMPOTENCY
                && let Some(oldest) = self.idempotency_order.pop_front()
            {
                self.idempotency.remove(&oldest);
            }
            self.idempotency_order.push_back(key_str.clone());
        }
        self.idempotency.insert(
            key_str,
            RetainedConfigReceipt {
                fingerprint,
                receipt,
            },
        );
    }
}

/// Deterministic, schema-valid, zero-secret configuration example generated for a [`DeploymentProfile`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GeneratedConfigExample {
    /// Target profile.
    pub profile: DeploymentProfile,
    /// Validated canonical manifest containing zero raw secrets.
    pub manifest: ConfigGenerationManifest,
    /// Deterministic human-readable TOML-like sanitized configuration example.
    pub rendered_example: String,
    /// Verified zero-secret invariant (`true`).
    pub zero_secret_verified: bool,
    /// SHA-256 commitment digest across manifest and rendered example.
    pub example_digest: ContentDigest,
}

impl GeneratedConfigExample {
    /// Generates and validates a deterministic, zero-secret configuration example for `profile`.
    pub fn generate(
        profile: DeploymentProfile,
        site_id: impl Into<String>,
        gate: &PrivacyRedactionGate,
    ) -> Result<Self, ConfigLifecycleError> {
        let site_id = site_id.into();
        let posture = ProfilePosture::for_profile(profile);
        let cfg_gen = format!("config:example:{}:v1", profile.as_str().replace('_', "-"));
        let pol_gen = format!("policy:example:{}:v1", profile.as_str().replace('_', "-"));

        let rules = vec![
            AllowedDestinationRule {
                rule_id: "rule:operator:local-uds".to_string(),
                zone: NetworkZone::Operator,
                protocol: NetworkProtocol::LocalUnixSocket,
                target: DestinationTarget::UnixSocketPath("/run/fss/operator.sock".to_string()),
                port_start: 0,
                port_end: 0,
                required_grant: RuntimeGrant::ObserveStatus,
                required_resource_scope: None,
                required_adapter_generation: None,
                pinned_ips: BTreeSet::new(),
                allow_private_ip: true,
                remote_model_egress_approved: false,
                tombstoned: false,
                tombstone_reason: None,
            },
            AllowedDestinationRule {
                rule_id: "rule:model:local-loopback".to_string(),
                zone: NetworkZone::Model,
                protocol: NetworkProtocol::LocalLoopbackControl,
                target: DestinationTarget::ExactIp(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                port_start: 9100,
                port_end: 9100,
                required_grant: RuntimeGrant::ModelInfer,
                required_resource_scope: None,
                required_adapter_generation: None,
                pinned_ips: BTreeSet::new(),
                allow_private_ip: true,
                remote_model_egress_approved: false,
                tombstoned: false,
                tombstone_reason: None,
            },
        ];
        let network_policy = NetworkZonePolicy::new(pol_gen, cfg_gen.clone(), rules)?;
        let scope_digest = ContentDigest::sha256(format!("example-scope:{site_id}").as_bytes());
        let handle_id = format!(
            "vault-handle:sha256:{}",
            hex_prefix(&scope_digest.bytes(), 8)
        );
        let sref = SecretReference {
            ref_id: "sref:example:cam-01".to_string(),
            audit_handle_id: handle_id,
            scope_digest,
            adapter_family: "rtsp".to_string(),
            target_resource: "sensor:example-cam-01".to_string(),
            pinned_secret_generation: 1,
            revoked: false,
        };
        let cap = CapabilityBindingRecord {
            binding_id: "cap:example:owner-observe".to_string(),
            principal: "principal:owner-example".to_string(),
            grant: RuntimeGrant::ObserveStatus,
            resource_scope: None,
            expires_at: None,
            revoked: false,
            revocation_reason: None,
        };
        let manifest = ConfigGenerationManifest::new(
            CONFIG_SCHEMA_V2,
            cfg_gen,
            site_id,
            profile,
            posture.default_privacy,
            posture.default_retention,
            network_policy,
            vec![sref],
            Vec::new(),
            vec![cap],
            gate,
        )?;
        let rendered_example = format!(
            "# FSS Generated Example Configuration (zero-secret verified)\n\
             schema_version = {}\n\
             config_generation = \"{}\"\n\
             site_id = \"{}\"\n\
             profile = \"{}\"\n\
             privacy_default = \"{}\"\n\
             retention_default = \"{}\"\n\
             remote_model_default_enabled = {}\n\
             max_active_devices = {}\n\
             network_policy_generation = \"{}\"\n",
            manifest.schema_version(),
            manifest.config_generation(),
            manifest.site_id(),
            manifest.profile().as_str(),
            manifest.privacy_default().as_str(),
            manifest.retention_default().as_str(),
            posture.remote_model_default_enabled,
            posture.max_active_devices,
            manifest.network_policy().policy_generation(),
        );
        gate.assert_surface_clean("generated_config_example_text", rendered_example.as_bytes())
            .map_err(|e| ConfigLifecycleError::SecretLeakBlocked {
                detail: e.to_string(),
            })?;
        let wire = manifest.to_canonical_bytes()?;
        gate.assert_binary_surface_clean("generated_config_example_wire", &wire)
            .map_err(|e| ConfigLifecycleError::SecretLeakBlocked {
                detail: e.to_string(),
            })?;

        let mut enc = CanonicalEncoder::new();
        enc.text(EXAMPLE_CONFIG_TAG);
        enc.digest(manifest.manifest_digest());
        enc.text(&rendered_example);
        let example_digest = ContentDigest::sha256(&enc.finish());
        Ok(Self {
            profile,
            manifest,
            rendered_example,
            zero_secret_verified: true,
            example_digest,
        })
    }
}

fn is_valid_vault_audit_handle(handle: &str) -> bool {
    let Some(hex) = handle.strip_prefix("vault-handle:sha256:") else {
        return false;
    };
    hex.len() == 16 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

const fn privacy_strictness(class: PrivacyClassification) -> u8 {
    match class {
        PrivacyClassification::PublicMetadata => 1,
        PrivacyClassification::OperationalInterior => 2,
        PrivacyClassification::ProtectedMedia => 3,
        PrivacyClassification::SecretMaterial => 4,
        PrivacyClassification::RawPromptInput => 4,
    }
}

const fn retention_strictness(class: RetentionClass) -> u8 {
    match class {
        RetentionClass::ZeroRetainDrop => 0,
        RetentionClass::EphemeralDiagnostic => 1,
        RetentionClass::OperationalRing => 2,
        RetentionClass::AuditImmutable => 3,
        RetentionClass::LegalHoldPinned => 4,
    }
}

fn find_rollback_tombstone_resurrection(
    active: &ConfigGenerationManifest,
    previous: &ConfigGenerationManifest,
) -> Option<String> {
    for (id, dev) in active.devices() {
        if dev.state == DeviceLifecycleState::Revoked
            && previous
                .devices()
                .get(id)
                .is_none_or(|p| p.state != DeviceLifecycleState::Revoked)
        {
            return Some(format!(
                "rollback cannot resurrect permanently revoked device_id '{id}'"
            ));
        }
    }
    for (id, sref) in active.secret_refs() {
        if sref.revoked && previous.secret_refs().get(id).is_none_or(|p| !p.revoked) {
            return Some(format!(
                "rollback cannot resurrect permanently revoked secret_ref_id '{id}'"
            ));
        }
    }
    for (id, cap) in active.capability_bindings() {
        if cap.revoked
            && previous
                .capability_bindings()
                .get(id)
                .is_none_or(|p| !p.revoked)
        {
            return Some(format!(
                "rollback cannot resurrect permanently revoked binding_id '{id}'"
            ));
        }
    }
    for (id, rule) in active.network_policy().rules() {
        if rule.tombstoned
            && previous
                .network_policy()
                .rules()
                .get(id)
                .is_none_or(|p| !p.tombstoned)
        {
            return Some(format!(
                "rollback cannot resurrect permanently tombstoned network rule_id '{id}'"
            ));
        }
    }
    None
}

const fn profile_tag(p: DeploymentProfile) -> u8 {
    match p {
        DeploymentProfile::EdgeMinimal => 1,
        DeploymentProfile::HomeSingleHost => 2,
        DeploymentProfile::MultiSiteHub => 3,
        DeploymentProfile::LabDeterministic => 4,
    }
}

const fn profile_from_tag(tag: u8) -> Result<DeploymentProfile, ContractError> {
    match tag {
        1 => Ok(DeploymentProfile::EdgeMinimal),
        2 => Ok(DeploymentProfile::HomeSingleHost),
        3 => Ok(DeploymentProfile::MultiSiteHub),
        4 => Ok(DeploymentProfile::LabDeterministic),
        _ => Err(ContractError::InvalidIdentifier),
    }
}

const fn privacy_tag(p: PrivacyClassification) -> u8 {
    match p {
        PrivacyClassification::PublicMetadata => 1,
        PrivacyClassification::OperationalInterior => 2,
        PrivacyClassification::ProtectedMedia => 3,
        PrivacyClassification::SecretMaterial => 4,
        PrivacyClassification::RawPromptInput => 5,
    }
}

const fn privacy_from_tag(tag: u8) -> Result<PrivacyClassification, ContractError> {
    match tag {
        1 => Ok(PrivacyClassification::PublicMetadata),
        2 => Ok(PrivacyClassification::OperationalInterior),
        3 => Ok(PrivacyClassification::ProtectedMedia),
        4 => Ok(PrivacyClassification::SecretMaterial),
        5 => Ok(PrivacyClassification::RawPromptInput),
        _ => Err(ContractError::InvalidIdentifier),
    }
}

const fn retention_tag(r: RetentionClass) -> u8 {
    match r {
        RetentionClass::EphemeralDiagnostic => 1,
        RetentionClass::OperationalRing => 2,
        RetentionClass::AuditImmutable => 3,
        RetentionClass::LegalHoldPinned => 4,
        RetentionClass::ZeroRetainDrop => 5,
    }
}

const fn retention_from_tag(tag: u8) -> Result<RetentionClass, ContractError> {
    match tag {
        1 => Ok(RetentionClass::EphemeralDiagnostic),
        2 => Ok(RetentionClass::OperationalRing),
        3 => Ok(RetentionClass::AuditImmutable),
        4 => Ok(RetentionClass::LegalHoldPinned),
        5 => Ok(RetentionClass::ZeroRetainDrop),
        _ => Err(ContractError::InvalidIdentifier),
    }
}

#[allow(clippy::too_many_arguments)]
fn compute_manifest_digest(
    schema_version: u32,
    config_generation: &str,
    site_id: &str,
    profile: DeploymentProfile,
    privacy_default: PrivacyClassification,
    retention_default: RetentionClass,
    network_policy: &NetworkZonePolicy,
    secret_refs: &BTreeMap<String, SecretReference>,
    devices: &BTreeMap<String, EnrolledDeviceRecord>,
    capability_bindings: &BTreeMap<String, CapabilityBindingRecord>,
) -> ContentDigest {
    let mut enc = CanonicalEncoder::new();
    enc.text(CONFIG_MANIFEST_TAG);
    enc.u64(u64::from(schema_version));
    enc.text(config_generation);
    enc.text(site_id);
    enc.tag(profile_tag(profile));
    enc.tag(privacy_tag(privacy_default));
    enc.tag(retention_tag(retention_default));
    enc.digest(network_policy.policy_digest());
    enc.u64(secret_refs.len() as u64);
    for sref in secret_refs.values() {
        sref.encode_canonical(&mut enc);
    }
    enc.u64(devices.len() as u64);
    for dev in devices.values() {
        dev.encode_canonical(&mut enc);
    }
    enc.u64(capability_bindings.len() as u64);
    for cap in capability_bindings.values() {
        cap.encode_canonical(&mut enc);
    }
    ContentDigest::sha256(&enc.finish())
}

fn compute_config_op_fingerprint(
    actor_region: &str,
    op: ConfigLifecycleOp,
    next_generation: &str,
    payload_digest: ContentDigest,
) -> ContentDigest {
    let mut enc = CanonicalEncoder::new();
    enc.text(CONFIG_RECEIPT_TAG);
    enc.text("idempotency");
    enc.text(actor_region);
    enc.text(op.as_str());
    enc.text(next_generation);
    enc.digest(payload_digest);
    ContentDigest::sha256(&enc.finish())
}

fn encode_opt_text(enc: &mut CanonicalEncoder, value: Option<&str>) {
    match value {
        Some(s) => {
            enc.bool(true);
            enc.text(s);
        }
        None => enc.bool(false),
    }
}

fn decode_opt_text(dec: &mut CanonicalDecoder<'_>) -> Result<Option<String>, ConfigLifecycleError> {
    if dec.bool()? {
        Ok(Some(dec.text()?.to_string()))
    } else {
        Ok(None)
    }
}

fn hex_prefix(bytes: &[u8], take_bytes: usize) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let n = bytes.len().min(take_bytes);
    let mut out = String::with_capacity(n * 2);
    for &b in &bytes[..n] {
        out.push(DIGITS[usize::from(b >> 4)] as char);
        out.push(DIGITS[usize::from(b & 0x0f)] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_examples_across_all_four_profiles_are_deterministic_and_zero_secret()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut gate = PrivacyRedactionGate::new();
        gate.register_canary("prod_key", b"RealProductionVaultKey_9981!")?;
        for profile in [
            DeploymentProfile::EdgeMinimal,
            DeploymentProfile::HomeSingleHost,
            DeploymentProfile::MultiSiteHub,
            DeploymentProfile::LabDeterministic,
        ] {
            let ex1 = GeneratedConfigExample::generate(profile, "site:example-home", &gate)?;
            let ex2 = GeneratedConfigExample::generate(profile, "site:example-home", &gate)?;
            assert!(ex1.zero_secret_verified);
            assert_eq!(ex1.example_digest, ex2.example_digest);
            assert!(!ProfilePosture::for_profile(profile).remote_model_default_enabled);
        }
        Ok(())
    }

    #[test]
    fn ownership_proof_rejects_wrong_secret_and_expired_challenge()
    -> Result<(), Box<dyn std::error::Error>> {
        let challenge = OwnershipChallenge::issue(
            "sensor:cam-front",
            "principal:owner-alice",
            "site:home-01",
            b"deterministic-nonce-0123456789",
            TimestampNs(10_000),
            5_000_000,
        )?;
        let expected_commit = OwnershipProof::attestation_commitment_for(b"owner-device-key-01");
        let valid = OwnershipProof::compute(&challenge, b"owner-device-key-01");
        valid.verify(&challenge, expected_commit, TimestampNs(20_000))?;

        let wrong = OwnershipProof::compute(&challenge, b"attacker-fake-key-99");
        assert!(matches!(
            wrong.verify(&challenge, expected_commit, TimestampNs(20_000)),
            Err(ConfigLifecycleError::OwnershipProofInvalid { .. })
        ));
        assert!(matches!(
            valid.verify(&challenge, expected_commit, TimestampNs(9_000_000)),
            Err(ConfigLifecycleError::OwnershipProofInvalid { .. })
        ));
        Ok(())
    }
}
