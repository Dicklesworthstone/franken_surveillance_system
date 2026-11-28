#![forbid(unsafe_code)]
//! Typed secret handles, platform-appropriate secret-provider boundary, capability-scoped
//! leased borrows, versioned rotation, tombstoned revocation, zero-secret fixture verification,
//! and fail-closed non-secret audit receipts (`DOC-006` / `fss-x4a.5.6`).
//!
//! ## Architectural invariants
//!
//! - **Zero ambient credentials:** secret material is never stored in config, logs, traces,
//!   evidence, prompts, or agent context; callers hold typed [`SecretHandle`] descriptors only.
//! - **Exact adapter & capability binding (`SEC-003`):** every secret slot binds both an exact
//!   required capability (e.g. `CAP-ADAPTER-RTSP-CRED-001`) and an exact `allowed_adapter_id`;
//!   one vendor's cloud or device credential can NEVER be borrowed by another adapter.
//! - **Bounded zeroizing borrows:** [`SecretLease`] holds a bounded TTL (`<= MAX_SECRET_LEASE_TTL_NS`),
//!   exposes material only through [`SecretLease::use_material`] while `now < expires_at` and
//!   the slot version remains live, renders `"[REDACTED]"` in `Debug`/`Display`, and overwrites
//!   its in-memory byte buffer on `Drop`.
//! - **Monotone rotation & permanent revocation tombstones:** rotation creates strictly
//!   monotone `version + 1` and invalidates superseded leases; revocation permanently tombstones
//!   a version so it can never be resurrected or re-borrowed.
//! - **Fail-closed audit:** every borrow, rotation, revocation, and denial appends a
//!   non-secret, handle-only record to [`AppendOnlyAuditLog`]; if the audit sink is unavailable,
//!   consequential secret operations fail closed without disclosing material.

use core::sync::atomic::{Ordering, compiler_fence};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Arc;

use crate::config_lifecycle::{DeploymentProfile, SecretRef};
use crate::effect::EffectAuthority;
use crate::telemetry::{
    AppendOnlyAuditLog, AuditActionKind, AuditAppendParams, AuditOutcome, CorrelationContext,
    TelemetryError, TelemetryPrivacyClass, validate_privacy_safe_text,
};
use crate::{CanonicalEncoder, ContentDigest, ResourcePressure, TimestampNs};

/// Registered digest domain for secret-access receipts (`SCHEMA-DOMAIN-SECRET-ACCESS-RECEIPT-001`).
pub const SECRET_ACCESS_RECEIPT_DOMAIN: &str = "fss.secret.access_receipt.v1";

/// Registered digest domain for secret-rotation and revocation receipts
/// (`SCHEMA-DOMAIN-SECRET-ROTATION-RECEIPT-001`).
pub const SECRET_ROTATION_RECEIPT_DOMAIN: &str = "fss.secret.rotation_receipt.v1";

/// Capability required to register or rotate a secret version.
pub const CAP_SECRET_ROTATE: &str = "CAP-SECRET-ROTATE-001";

/// Capability required to permanently revoke a secret version.
pub const CAP_SECRET_REVOKE: &str = "CAP-SECRET-REVOKE-001";

/// Hard upper bound on secret slots managed by one vault instance.
pub const MAX_VAULT_SLOTS: usize = 512;

/// Hard upper bound on retained versions (including tombstones) per slot.
pub const MAX_VERSIONS_PER_SLOT: usize = 64;

/// Hard upper bound on concurrently tracked live leases per vault instance.
pub const MAX_LIVE_LEASES: usize = 4096;

/// Hard upper bound on a single secret payload size in bytes (16 KiB).
pub const MAX_SECRET_MATERIAL_BYTES: usize = 16 * 1024;

/// Hard upper bound on one secret borrow lease TTL (15 minutes in nanoseconds).
pub const MAX_SECRET_LEASE_TTL_NS: i128 = 900_000_000_000;

/// Maximum UTF-8 bytes for vault namespaces, key IDs, and adapter IDs.
pub const MAX_SECRET_LABEL_BYTES: usize = 128;

/// Platform-appropriate secret storage provider class.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum SecretProviderKind {
    /// OS-native keyring (macOS Keychain, Linux Secret Service / kernel keyctl).
    OsKeyring,
    /// Hardware-backed security module (TPM 2.0, PKCS#11, Secure Enclave).
    HardwareSecurityModule,
    /// Owner-keyed offline encrypted local vault file.
    EncryptedLocalVault,
    /// Deterministic in-memory reference provider (strictly for tests/lab qualification;
    /// refused in `HardenedAirGapped` and production owner sites).
    MemoryReferenceTestProvider,
}

impl SecretProviderKind {
    /// Stable canonical identifier.
    #[must_use]
    pub const fn stable_id(self) -> &'static str {
        match self {
            Self::OsKeyring => "provider.os_keyring",
            Self::HardwareSecurityModule => "provider.hardware_security_module",
            Self::EncryptedLocalVault => "provider.encrypted_local_vault",
            Self::MemoryReferenceTestProvider => "provider.memory_reference_test",
        }
    }

    /// True iff this provider class is admitted for the given [`DeploymentProfile`].
    #[must_use]
    pub const fn admitted_for_profile(self, profile: DeploymentProfile) -> bool {
        match (self, profile) {
            (Self::HardwareSecurityModule | Self::EncryptedLocalVault, _) => true,
            (Self::OsKeyring, DeploymentProfile::HardenedAirGapped) => false,
            (Self::OsKeyring, _) => true,
            (Self::MemoryReferenceTestProvider, DeploymentProfile::LaboratoryQualification) => true,
            (Self::MemoryReferenceTestProvider, _) => false,
        }
    }
}

/// Lifecycle status of one immutable secret version.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum SecretVersionState {
    /// Currently active version eligible for capability-scoped leased borrows.
    Active,
    /// Superseded by a newer rotation version (cannot be newly borrowed).
    Superseded,
    /// Permanently revoked and tombstoned (never resurrectable or borrowable).
    RevokedTombstone,
}

impl SecretVersionState {
    /// Stable canonical tag.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Superseded => "superseded",
            Self::RevokedTombstone => "revoked_tombstone",
        }
    }
}

/// Non-echoing, self-zeroizing secret material container (`#![forbid(unsafe_code)]`).
///
/// `Debug` and `Display` always emit `"[REDACTED]"` without revealing bytes or length.
#[derive(Clone, Eq, PartialEq)]
pub struct ZeroizingSecretMaterial {
    bytes: Vec<u8>,
}

impl ZeroizingSecretMaterial {
    /// Wraps bounded non-empty secret bytes.
    pub fn new(bytes: Vec<u8>) -> Result<Self, SecretVaultError> {
        if bytes.is_empty() || bytes.len() > MAX_SECRET_MATERIAL_BYTES {
            return Err(SecretVaultError::InvalidMaterialBounds);
        }
        Ok(Self { bytes })
    }

    /// Exposes the raw byte slice ONLY inside an explicit scoped closure.
    pub fn with_bytes<R>(&self, f: impl FnOnce(&[u8]) -> R) -> R {
        f(&self.bytes)
    }

    /// Content digest of the material (used internally for rotation non-reuse checks, never
    /// as a raw credential substitute).
    #[must_use]
    pub fn material_digest(&self) -> ContentDigest {
        ContentDigest::sha256(&self.bytes)
    }
}

impl Drop for ZeroizingSecretMaterial {
    fn drop(&mut self) {
        self.bytes.fill(0);
        compiler_fence(Ordering::SeqCst);
        self.bytes.clear();
    }
}

impl fmt::Debug for ZeroizingSecretMaterial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl fmt::Display for ZeroizingSecretMaterial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// Typed, non-secret handle naming one exact secret version and its capability/adapter scope.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SecretHandle {
    /// Vault namespace (e.g. `"vault:site-local"`).
    pub vault_namespace: String,
    /// Opaque key slot ID (e.g. `"cam-front-rtsp"`).
    pub key_id: String,
    /// Exact immutable version pin (`>= 1`).
    pub version: u64,
    /// Backing provider class.
    pub provider_kind: SecretProviderKind,
    /// Exact capability required to borrow this secret.
    pub required_capability: String,
    /// Exact adapter identity allowed to use this secret (prevents cross-adapter reuse).
    pub allowed_adapter_id: String,
    /// Access policy digest.
    pub policy_digest: ContentDigest,
    /// Registration or rotation timestamp.
    pub created_at: TimestampNs,
    /// Current lifecycle state.
    pub state: SecretVersionState,
}

impl SecretHandle {
    /// Converts to a config-safe [`SecretRef`] carrying ZERO plaintext material.
    #[must_use]
    pub fn to_secret_ref(&self) -> SecretRef {
        SecretRef {
            vault_namespace: self.vault_namespace.clone(),
            key_id: self.key_id.clone(),
            version_pin: self.version,
            policy_digest: self.policy_digest,
            rotated_at: self.created_at,
            revoked: self.state == SecretVersionState::RevokedTombstone,
        }
    }

    /// Stable non-secret handle digest used as an opaque audit target.
    #[must_use]
    pub fn handle_digest(&self) -> ContentDigest {
        let mut e = CanonicalEncoder::new();
        e.text("fss.secret.access_receipt.v1");
        e.text(&self.vault_namespace);
        e.text(&self.key_id);
        e.u64(self.version);
        e.text(self.provider_kind.stable_id());
        e.text(&self.required_capability);
        e.text(&self.allowed_adapter_id);
        e.digest(self.policy_digest);
        ContentDigest::sha256(&e.finish())
    }
}

/// Time-bounded, adapter-scoped, self-zeroizing secret borrow lease.
pub struct SecretLease {
    /// Non-secret handle metadata for the borrowed version.
    pub handle: SecretHandle,
    /// Monotone lease identifier.
    pub lease_id: u64,
    /// Lease issue timestamp.
    pub issued_at: TimestampNs,
    /// Hard lease expiry timestamp (strictly bounded by `MAX_SECRET_LEASE_TTL_NS`).
    pub expires_at: TimestampNs,
    /// Principal that was authorized for this lease.
    pub principal: String,
    /// Audit receipt sealing this borrow event.
    pub access_receipt: SecretAccessReceipt,
    vault_binding: Arc<()>,
    material: ZeroizingSecretMaterial,
}

impl SecretLease {
    /// Borrows the secret bytes ONLY if `issued_at <= now < expires_at` and the exact owning vault
    /// confirms the lease ID, vault instance binding, handle digest, and active slot version
    /// remain live.
    pub fn use_material<R>(
        &self,
        vault: &SecretProviderVault,
        now: TimestampNs,
        f: impl FnOnce(&[u8]) -> R,
    ) -> Result<R, SecretVaultError> {
        if now < self.issued_at || now >= self.expires_at {
            return Err(SecretVaultError::LeaseExpired {
                lease_id: self.lease_id,
                expires_at: self.expires_at,
                observed_at: now,
            });
        }
        vault.verify_lease_live(self.lease_id, &self.vault_binding, &self.handle)?;
        Ok(self.material.with_bytes(f))
    }
}

impl fmt::Debug for SecretLease {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretLease")
            .field("lease_id", &self.lease_id)
            .field("handle", &self.handle)
            .field("issued_at", &self.issued_at)
            .field("expires_at", &self.expires_at)
            .field("material", &"[REDACTED]")
            .finish()
    }
}

/// Tamper-evident, non-secret audit receipt for one secret access evaluation
/// (`SCHEMA-DOMAIN-SECRET-ACCESS-RECEIPT-001`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SecretAccessReceipt {
    /// Handle digest of the requested secret slot+version (NEVER plaintext!).
    pub handle_digest: ContentDigest,
    /// Vault namespace.
    pub vault_namespace: String,
    /// Opaque key slot ID.
    pub key_id: String,
    /// Requested version pin.
    pub version: u64,
    /// Acting principal.
    pub principal: String,
    /// Evaluated capability.
    pub capability: String,
    /// Requesting adapter ID.
    pub adapter_id: String,
    /// Explicit outcome (`Allowed | Denied | Cancelled | Failed`).
    pub outcome: AuditOutcome,
    /// Evaluation timestamp.
    pub evaluated_at: TimestampNs,
    /// Optional lease ID (present iff `Allowed`).
    pub lease_id: Option<u64>,
    /// Canonical receipt digest under [`SECRET_ACCESS_RECEIPT_DOMAIN`].
    pub receipt_digest: ContentDigest,
}

impl SecretAccessReceipt {
    /// Independently verifies receipt digest integrity.
    pub fn verify(&self) -> Result<(), SecretVaultError> {
        if compute_access_receipt_digest(self) != self.receipt_digest {
            return Err(SecretVaultError::ReceiptTampered);
        }
        Ok(())
    }
}

fn compute_access_receipt_digest(r: &SecretAccessReceipt) -> ContentDigest {
    let mut e = CanonicalEncoder::new();
    e.text(SECRET_ACCESS_RECEIPT_DOMAIN);
    e.digest(r.handle_digest);
    e.text(&r.vault_namespace);
    e.text(&r.key_id);
    e.u64(r.version);
    e.text(&r.principal);
    e.text(&r.capability);
    e.text(&r.adapter_id);
    e.u8(r.outcome.tag());
    e.i128(r.evaluated_at.0);
    match r.lease_id {
        Some(id) => {
            e.bool(true);
            e.u64(id);
        }
        None => e.bool(false),
    }
    ContentDigest::sha256(&e.finish())
}

/// Lifecycle transition kind recorded in [`SecretRotationReceipt`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SecretLifecycleTransition {
    /// Initial version 1 creation.
    Registered,
    /// Monotone rotation to `new_version = prior_version + 1`.
    Rotated,
    /// Permanent tombstone revocation of an existing version.
    Revoked,
}

impl SecretLifecycleTransition {
    /// Stable canonical tag.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Registered => "registered",
            Self::Rotated => "rotated",
            Self::Revoked => "revoked",
        }
    }
}

/// Tamper-evident, non-secret receipt for secret registration, rotation, or revocation
/// (`SCHEMA-DOMAIN-SECRET-ROTATION-RECEIPT-001`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SecretRotationReceipt {
    /// Vault namespace.
    pub vault_namespace: String,
    /// Opaque key slot ID.
    pub key_id: String,
    /// Transition kind.
    pub transition: SecretLifecycleTransition,
    /// Prior version (none on initial registration).
    pub prior_version: Option<u64>,
    /// Affected/new version.
    pub target_version: u64,
    /// Acting principal.
    pub principal: String,
    /// Timestamp of transition.
    pub transitioned_at: TimestampNs,
    /// Number of active leases invalidated by this rotation/revocation.
    pub invalidated_lease_count: usize,
    /// Canonical receipt digest under [`SECRET_ROTATION_RECEIPT_DOMAIN`].
    pub receipt_digest: ContentDigest,
}

impl SecretRotationReceipt {
    /// Independently verifies receipt digest integrity.
    pub fn verify(&self) -> Result<(), SecretVaultError> {
        if compute_rotation_receipt_digest(self) != self.receipt_digest {
            return Err(SecretVaultError::ReceiptTampered);
        }
        Ok(())
    }
}

fn compute_rotation_receipt_digest(r: &SecretRotationReceipt) -> ContentDigest {
    let mut e = CanonicalEncoder::new();
    e.text(SECRET_ROTATION_RECEIPT_DOMAIN);
    e.text(&r.vault_namespace);
    e.text(&r.key_id);
    e.text(r.transition.as_str());
    match r.prior_version {
        Some(v) => {
            e.bool(true);
            e.u64(v);
        }
        None => e.bool(false),
    }
    e.u64(r.target_version);
    e.text(&r.principal);
    e.i128(r.transitioned_at.0);
    e.u64(r.invalidated_lease_count as u64);
    ContentDigest::sha256(&e.finish())
}

/// Non-echoing, structured errors for secret-provider operations.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SecretVaultError {
    /// Provider class is prohibited for the active deployment profile.
    ProviderProhibitedForProfile {
        /// Rejected provider class.
        provider: SecretProviderKind,
        /// Active deployment profile.
        profile: DeploymentProfile,
    },
    /// Invalid or disallowed label (empty, oversized, `"latest"` alias, or leaked credential syntax).
    InvalidLabel(&'static str),
    /// Secret bytes empty or exceeded `MAX_SECRET_MATERIAL_BYTES`.
    InvalidMaterialBounds,
    /// Slot capacity or per-slot version capacity exceeded.
    CapacityExceeded(&'static str),
    /// Secret key slot already registered.
    DuplicateSlot(String),
    /// Secret key slot or version does not exist.
    NotFound(String),
    /// Requested version pin is stale (superseded by a newer rotation).
    StaleVersion {
        /// Requested version pin.
        requested: u64,
        /// Current active version.
        active: u64,
    },
    /// Requested secret version is permanently revoked (tombstoned).
    Revoked {
        /// Revoked version number.
        version: u64,
    },
    /// Caller lacked exact required capability or adapter binding.
    Unauthorized {
        /// Required capability or binding reason (never raw credentials).
        reason: &'static str,
    },
    /// Lease TTL zero, negative, or exceeds `MAX_SECRET_LEASE_TTL_NS`.
    InvalidLeaseTtl,
    /// Lease expired at use time.
    LeaseExpired {
        /// Expired lease ID.
        lease_id: u64,
        /// Expiry timestamp.
        expires_at: TimestampNs,
        /// Observed caller timestamp.
        observed_at: TimestampNs,
    },
    /// Lease was invalidated by rotation or revocation.
    LeaseInvalidated {
        /// Invalidated lease ID.
        lease_id: u64,
    },
    /// Rotation attempted to reuse identical secret material from an existing version.
    MaterialReuseRefused,
    /// Cooperative cancellation was requested before borrow/mutation.
    Cancelled,
    /// Critical host resource pressure refused non-emergency secret issuance.
    ResourcePressureRefused,
    /// Mandatory audit write failed; consequential operation failed closed.
    AuditFailClosed(TelemetryError),
    /// Fixture or bundle contained raw credential material.
    FixtureContainsSecretMaterial,
    /// Sealed receipt digest verification failed.
    ReceiptTampered,
}

impl SecretVaultError {
    /// Registered stable error identity.
    #[must_use]
    pub const fn stable_id(&self) -> &'static str {
        match self {
            Self::ProviderProhibitedForProfile { .. }
            | Self::Unauthorized { .. }
            | Self::Revoked { .. }
            | Self::FixtureContainsSecretMaterial => "ERR-AUTH-DENIED-001",
            Self::StaleVersion { .. } | Self::LeaseInvalidated { .. } => "ERR-LEASE-STALE-001",
            Self::LeaseExpired { .. } => "ERR-OP-TIMEOUT-001",
            Self::CapacityExceeded(_) | Self::ResourcePressureRefused => "ERR-BUDGET-EXHAUSTED-001",
            Self::Cancelled => "ERR-QUIESCENCE-001",
            Self::InvalidLabel(_)
            | Self::InvalidMaterialBounds
            | Self::DuplicateSlot(_)
            | Self::NotFound(_)
            | Self::InvalidLeaseTtl
            | Self::MaterialReuseRefused
            | Self::AuditFailClosed(_)
            | Self::ReceiptTampered => "ERR-OP-EXECUTION-FAILED-001",
        }
    }
}

impl fmt::Display for SecretVaultError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {:?}", self.stable_id(), self)
    }
}

impl std::error::Error for SecretVaultError {}

fn validate_vault_label(field: &'static str, text: &str) -> Result<(), SecretVaultError> {
    if text.is_empty() || text.len() > MAX_SECRET_LABEL_BYTES {
        return Err(SecretVaultError::InvalidLabel(field));
    }
    let lower = text.to_ascii_lowercase();
    if lower == "latest" || lower.ends_with(":latest") || lower.ends_with("/latest") {
        return Err(SecretVaultError::InvalidLabel(field));
    }
    validate_privacy_safe_text(field, text, MAX_SECRET_LABEL_BYTES)
        .map_err(|_| SecretVaultError::InvalidLabel(field))
}

struct StoredVersion {
    handle: SecretHandle,
    material: Option<ZeroizingSecretMaterial>,
    material_digest: ContentDigest,
}

struct SecretSlot {
    active_version: u64,
    versions: BTreeMap<u64, StoredVersion>,
}

/// Parameters for registering a new secret slot (version 1).
pub struct RegisterSecretParams {
    /// Opaque key slot ID.
    pub key_id: String,
    /// Exact capability required to borrow this secret.
    pub required_capability: String,
    /// Exact adapter ID permitted to borrow this secret.
    pub allowed_adapter_id: String,
    /// Policy digest governing this slot.
    pub policy_digest: ContentDigest,
    /// Secret bytes (wrapped and zeroized on drop).
    pub material: ZeroizingSecretMaterial,
}

/// Parameters for borrowing a capability-scoped, time-limited [`SecretLease`].
#[derive(Clone, Debug)]
pub struct BorrowSecretParams {
    /// Opaque key slot ID.
    pub key_id: String,
    /// Exact immutable version pin (`>= 1`, never `"latest"`).
    pub version_pin: u64,
    /// Requesting adapter ID (must match slot's `allowed_adapter_id`).
    pub adapter_id: String,
    /// Requested lease TTL in nanoseconds (`1..=MAX_SECRET_LEASE_TTL_NS`).
    pub lease_ttl_ns: i128,
    /// Explicit caller timestamp.
    pub now: TimestampNs,
    /// Current host resource pressure.
    pub pressure: ResourcePressure,
    /// Cooperative cancellation flag.
    pub cancelled: bool,
}

/// Deterministic, fail-closed, audit-enforcing secret provider vault (`DOC-006`).
pub struct SecretProviderVault {
    vault_binding: Arc<()>,
    vault_namespace: String,
    provider_kind: SecretProviderKind,
    profile: DeploymentProfile,
    slots: BTreeMap<String, SecretSlot>,
    next_lease_id: u64,
    live_leases: BTreeMap<u64, (String, u64, TimestampNs)>,
}

impl SecretProviderVault {
    /// Creates a vault bound to an immutable namespace, provider class, and deployment profile.
    pub fn new(
        vault_namespace: impl Into<String>,
        provider_kind: SecretProviderKind,
        profile: DeploymentProfile,
    ) -> Result<Self, SecretVaultError> {
        let vault_namespace = vault_namespace.into();
        validate_vault_label("vault_namespace", &vault_namespace)?;
        if !provider_kind.admitted_for_profile(profile) {
            return Err(SecretVaultError::ProviderProhibitedForProfile {
                provider: provider_kind,
                profile,
            });
        }
        Ok(Self {
            vault_binding: Arc::new(()),
            vault_namespace,
            provider_kind,
            profile,
            slots: BTreeMap::new(),
            next_lease_id: 1,
            live_leases: BTreeMap::new(),
        })
    }

    /// Backing provider class.
    #[must_use]
    pub const fn provider_kind(&self) -> SecretProviderKind {
        self.provider_kind
    }

    /// Deployment profile bound to this vault.
    #[must_use]
    pub const fn profile(&self) -> DeploymentProfile {
        self.profile
    }

    /// Registers a new secret slot at version 1 under `CAP_SECRET_ROTATE` with fail-closed audit.
    pub fn register_secret(
        &mut self,
        params: RegisterSecretParams,
        authority: &EffectAuthority,
        correlation: &CorrelationContext,
        audit: &mut AppendOnlyAuditLog,
        now: TimestampNs,
    ) -> Result<(SecretHandle, SecretRotationReceipt), SecretVaultError> {
        validate_vault_label("key_id", &params.key_id)?;
        validate_vault_label("required_capability", &params.required_capability)?;
        validate_vault_label("allowed_adapter_id", &params.allowed_adapter_id)?;
        if authority.capability != CAP_SECRET_ROTATE {
            self.record_audit(
                audit,
                AuditEvent {
                    now,
                    correlation,
                    authority,
                    action: AuditActionKind::AccessDenial,
                    outcome: AuditOutcome::Denied,
                    target_digest: ContentDigest::sha256(params.key_id.as_bytes()),
                    detail: "secret registration refused: missing CAP-SECRET-ROTATE-001",
                },
            )?;
            return Err(SecretVaultError::Unauthorized {
                reason: "requires CAP-SECRET-ROTATE-001",
            });
        }
        if self.slots.contains_key(&params.key_id) {
            return Err(SecretVaultError::DuplicateSlot(params.key_id));
        }
        if self.slots.len() >= MAX_VAULT_SLOTS {
            return Err(SecretVaultError::CapacityExceeded("vault_slots"));
        }

        let handle = SecretHandle {
            vault_namespace: self.vault_namespace.clone(),
            key_id: params.key_id.clone(),
            version: 1,
            provider_kind: self.provider_kind,
            required_capability: params.required_capability,
            allowed_adapter_id: params.allowed_adapter_id,
            policy_digest: params.policy_digest,
            created_at: now,
            state: SecretVersionState::Active,
        };
        let handle_digest = handle.handle_digest();
        // Fail-closed audit BEFORE activating the secret slot.
        self.record_audit(
            audit,
            AuditEvent {
                now,
                correlation,
                authority,
                action: AuditActionKind::SecretAccessMetadata,
                outcome: AuditOutcome::Allowed,
                target_digest: handle_digest,
                detail: &format!("registered secret handle {} v1", params.key_id),
            },
        )?;

        let material_digest = params.material.material_digest();
        let mut versions = BTreeMap::new();
        versions.insert(
            1,
            StoredVersion {
                handle: handle.clone(),
                material: Some(params.material),
                material_digest,
            },
        );
        self.slots.insert(
            params.key_id.clone(),
            SecretSlot {
                active_version: 1,
                versions,
            },
        );

        let receipt = seal_rotation_receipt(SecretRotationReceipt {
            vault_namespace: self.vault_namespace.clone(),
            key_id: params.key_id,
            transition: SecretLifecycleTransition::Registered,
            prior_version: None,
            target_version: 1,
            principal: authority.principal.clone(),
            transitioned_at: now,
            invalidated_lease_count: 0,
            receipt_digest: ContentDigest::sha256(b""),
        });
        Ok((handle, receipt))
    }

    /// Borrows a time-bounded, capability- and adapter-scoped [`SecretLease`].
    ///
    /// Never reveals plaintext on any error, never reuses credentials across adapters,
    /// refuses stale/revoked versions, and fails closed if audit logging fails.
    pub fn borrow_for_capability(
        &mut self,
        params: &BorrowSecretParams,
        authority: &EffectAuthority,
        correlation: &CorrelationContext,
        audit: &mut AppendOnlyAuditLog,
    ) -> Result<SecretLease, SecretVaultError> {
        if params.cancelled {
            return Err(SecretVaultError::Cancelled);
        }
        if params.pressure == ResourcePressure::Critical {
            return Err(SecretVaultError::ResourcePressureRefused);
        }
        if params.lease_ttl_ns <= 0 || params.lease_ttl_ns > MAX_SECRET_LEASE_TTL_NS {
            return Err(SecretVaultError::InvalidLeaseTtl);
        }
        let expires_at = params
            .now
            .0
            .checked_add(params.lease_ttl_ns)
            .map(TimestampNs)
            .ok_or(SecretVaultError::InvalidLeaseTtl)?;
        let slot = self
            .slots
            .get(&params.key_id)
            .ok_or_else(|| SecretVaultError::NotFound(params.key_id.clone()))?;
        let stored = slot
            .versions
            .get(&params.version_pin)
            .ok_or_else(|| SecretVaultError::NotFound(params.key_id.clone()))?;
        let handle = stored.handle.clone();
        let handle_digest = handle.handle_digest();

        if handle.state == SecretVersionState::RevokedTombstone {
            self.record_audit(
                audit,
                AuditEvent {
                    now: params.now,
                    correlation,
                    authority,
                    action: AuditActionKind::AccessDenial,
                    outcome: AuditOutcome::Denied,
                    target_digest: handle_digest,
                    detail: &format!(
                        "borrow refused: {} v{} revoked",
                        params.key_id, params.version_pin
                    ),
                },
            )?;
            return Err(SecretVaultError::Revoked {
                version: params.version_pin,
            });
        }
        if params.version_pin != slot.active_version || handle.state != SecretVersionState::Active {
            self.record_audit(
                audit,
                AuditEvent {
                    now: params.now,
                    correlation,
                    authority,
                    action: AuditActionKind::AccessDenial,
                    outcome: AuditOutcome::Denied,
                    target_digest: handle_digest,
                    detail: &format!(
                        "borrow refused: {} v{} stale",
                        params.key_id, params.version_pin
                    ),
                },
            )?;
            return Err(SecretVaultError::StaleVersion {
                requested: params.version_pin,
                active: slot.active_version,
            });
        }
        if authority.capability != handle.required_capability {
            self.record_audit(
                audit,
                AuditEvent {
                    now: params.now,
                    correlation,
                    authority,
                    action: AuditActionKind::AccessDenial,
                    outcome: AuditOutcome::Denied,
                    target_digest: handle_digest,
                    detail: &format!("borrow refused: capability mismatch for {}", params.key_id),
                },
            )?;
            return Err(SecretVaultError::Unauthorized {
                reason: "capability does not match secret slot scope",
            });
        }
        if params.adapter_id != handle.allowed_adapter_id {
            self.record_audit(
                audit,
                AuditEvent {
                    now: params.now,
                    correlation,
                    authority,
                    action: AuditActionKind::AccessDenial,
                    outcome: AuditOutcome::Denied,
                    target_digest: handle_digest,
                    detail: &format!(
                        "borrow refused: cross-adapter reuse blocked for {}",
                        params.key_id
                    ),
                },
            )?;
            return Err(SecretVaultError::Unauthorized {
                reason: "adapter_id does not match secret slot binding",
            });
        }

        let material = stored.material.clone().ok_or(SecretVaultError::Revoked {
            version: params.version_pin,
        })?;

        self.prune_expired_leases(params.now);
        if self.live_leases.len() >= MAX_LIVE_LEASES {
            return Err(SecretVaultError::CapacityExceeded("live_leases"));
        }

        let lease_id = self.next_lease_id;
        let next_lease_id = lease_id
            .checked_add(1)
            .ok_or(SecretVaultError::CapacityExceeded("lease_id_u64"))?;
        // Fail-closed audit BEFORE issuing material lease!
        self.record_audit(
            audit,
            AuditEvent {
                now: params.now,
                correlation,
                authority,
                action: AuditActionKind::SecretAccessMetadata,
                outcome: AuditOutcome::Allowed,
                target_digest: handle_digest,
                detail: &format!(
                    "issued lease {lease_id} for {} v{} to adapter {}",
                    params.key_id, params.version_pin, params.adapter_id
                ),
            },
        )?;

        self.next_lease_id = next_lease_id;
        self.live_leases.insert(
            lease_id,
            (params.key_id.clone(), params.version_pin, expires_at),
        );

        let access_receipt = seal_access_receipt(SecretAccessReceipt {
            handle_digest,
            vault_namespace: self.vault_namespace.clone(),
            key_id: params.key_id.clone(),
            version: params.version_pin,
            principal: authority.principal.clone(),
            capability: authority.capability.clone(),
            adapter_id: params.adapter_id.clone(),
            outcome: AuditOutcome::Allowed,
            evaluated_at: params.now,
            lease_id: Some(lease_id),
            receipt_digest: ContentDigest::sha256(b""),
        });

        Ok(SecretLease {
            handle,
            lease_id,
            issued_at: params.now,
            expires_at,
            principal: authority.principal.clone(),
            access_receipt,
            vault_binding: Arc::clone(&self.vault_binding),
            material,
        })
    }

    /// Rotates an existing slot to strictly monotone `version + 1`, invalidating all active
    /// leases on the superseded version and refusing identical material reuse.
    pub fn rotate_secret(
        &mut self,
        key_id: &str,
        new_material: ZeroizingSecretMaterial,
        authority: &EffectAuthority,
        correlation: &CorrelationContext,
        audit: &mut AppendOnlyAuditLog,
        now: TimestampNs,
    ) -> Result<(SecretHandle, SecretRotationReceipt), SecretVaultError> {
        if authority.capability != CAP_SECRET_ROTATE {
            self.record_audit(
                audit,
                AuditEvent {
                    now,
                    correlation,
                    authority,
                    action: AuditActionKind::AccessDenial,
                    outcome: AuditOutcome::Denied,
                    target_digest: ContentDigest::sha256(key_id.as_bytes()),
                    detail: "secret rotation refused: missing CAP-SECRET-ROTATE-001",
                },
            )?;
            return Err(SecretVaultError::Unauthorized {
                reason: "requires CAP-SECRET-ROTATE-001",
            });
        }
        let slot = self
            .slots
            .get(key_id)
            .ok_or_else(|| SecretVaultError::NotFound(key_id.to_owned()))?;
        if slot.versions.len() >= MAX_VERSIONS_PER_SLOT {
            return Err(SecretVaultError::CapacityExceeded("versions_per_slot"));
        }
        let new_digest = new_material.material_digest();
        if slot
            .versions
            .values()
            .any(|v| v.material_digest == new_digest)
        {
            return Err(SecretVaultError::MaterialReuseRefused);
        }
        let prior_ver = slot.active_version;
        let prior = slot
            .versions
            .get(&prior_ver)
            .ok_or_else(|| SecretVaultError::NotFound(key_id.to_owned()))?;
        let next_ver = prior_ver
            .checked_add(1)
            .ok_or(SecretVaultError::CapacityExceeded("version_u64"))?;
        let next_handle = SecretHandle {
            version: next_ver,
            created_at: now,
            state: SecretVersionState::Active,
            ..prior.handle.clone()
        };

        // Fail-closed audit BEFORE rotating active version.
        self.record_audit(
            audit,
            AuditEvent {
                now,
                correlation,
                authority,
                action: AuditActionKind::SecretAccessMetadata,
                outcome: AuditOutcome::Allowed,
                target_digest: next_handle.handle_digest(),
                detail: &format!("rotated secret handle {key_id} v{prior_ver} -> v{next_ver}"),
            },
        )?;

        let slot_mut = self
            .slots
            .get_mut(key_id)
            .ok_or_else(|| SecretVaultError::NotFound(key_id.to_owned()))?;
        if let Some(old) = slot_mut.versions.get_mut(&prior_ver)
            && old.handle.state == SecretVersionState::Active
        {
            old.handle.state = SecretVersionState::Superseded;
            old.material = None; // Zeroizes old material on drop!
        }
        slot_mut.versions.insert(
            next_ver,
            StoredVersion {
                handle: next_handle.clone(),
                material: Some(new_material),
                material_digest: new_digest,
            },
        );
        slot_mut.active_version = next_ver;

        let invalidated = self.invalidate_leases_for(key_id, prior_ver, now);
        let receipt = seal_rotation_receipt(SecretRotationReceipt {
            vault_namespace: self.vault_namespace.clone(),
            key_id: key_id.to_owned(),
            transition: SecretLifecycleTransition::Rotated,
            prior_version: Some(prior_ver),
            target_version: next_ver,
            principal: authority.principal.clone(),
            transitioned_at: now,
            invalidated_lease_count: invalidated,
            receipt_digest: ContentDigest::sha256(b""),
        });
        Ok((next_handle, receipt))
    }

    /// Permanently revokes and tombstones a secret version, zeroizing its stored material and
    /// immediately invalidating every active lease on that version.
    pub fn revoke_secret(
        &mut self,
        key_id: &str,
        version: u64,
        authority: &EffectAuthority,
        correlation: &CorrelationContext,
        audit: &mut AppendOnlyAuditLog,
        now: TimestampNs,
    ) -> Result<SecretRotationReceipt, SecretVaultError> {
        if authority.capability != CAP_SECRET_REVOKE {
            self.record_audit(
                audit,
                AuditEvent {
                    now,
                    correlation,
                    authority,
                    action: AuditActionKind::AccessDenial,
                    outcome: AuditOutcome::Denied,
                    target_digest: ContentDigest::sha256(key_id.as_bytes()),
                    detail: "secret revocation refused: missing CAP-SECRET-REVOKE-001",
                },
            )?;
            return Err(SecretVaultError::Unauthorized {
                reason: "requires CAP-SECRET-REVOKE-001",
            });
        }
        let slot = self
            .slots
            .get(key_id)
            .ok_or_else(|| SecretVaultError::NotFound(key_id.to_owned()))?;
        let target = slot
            .versions
            .get(&version)
            .ok_or_else(|| SecretVaultError::NotFound(key_id.to_owned()))?;
        let target_digest = target.handle.handle_digest();

        // Fail-closed audit BEFORE tombstoning.
        self.record_audit(
            audit,
            AuditEvent {
                now,
                correlation,
                authority,
                action: AuditActionKind::CapabilityGrantOrRevoke,
                outcome: AuditOutcome::Allowed,
                target_digest,
                detail: &format!("permanently revoked secret handle {key_id} v{version}"),
            },
        )?;

        if let Some(slot_mut) = self.slots.get_mut(key_id)
            && let Some(ver) = slot_mut.versions.get_mut(&version)
        {
            ver.handle.state = SecretVersionState::RevokedTombstone;
            ver.material = None; // Zeroizes bytes immediately on Drop.
        }
        let invalidated = self.invalidate_leases_for(key_id, version, now);
        let receipt = seal_rotation_receipt(SecretRotationReceipt {
            vault_namespace: self.vault_namespace.clone(),
            key_id: key_id.to_owned(),
            transition: SecretLifecycleTransition::Revoked,
            prior_version: Some(version),
            target_version: version,
            principal: authority.principal.clone(),
            transitioned_at: now,
            invalidated_lease_count: invalidated,
            receipt_digest: ContentDigest::sha256(b""),
        });
        Ok(receipt)
    }

    /// Returns the non-secret handle metadata for `(key_id, version)`, if present.
    #[must_use]
    pub fn handle(&self, key_id: &str, version: u64) -> Option<&SecretHandle> {
        self.slots
            .get(key_id)
            .and_then(|s| s.versions.get(&version))
            .map(|v| &v.handle)
    }

    /// Exports only non-secret [`SecretRef`] descriptors (safe for config/fixtures/handoffs).
    #[must_use]
    pub fn export_secret_refs(&self) -> Vec<SecretRef> {
        let mut refs = Vec::new();
        for slot in self.slots.values() {
            if let Some(active) = slot.versions.get(&slot.active_version) {
                refs.push(active.handle.to_secret_ref());
            }
        }
        refs
    }

    fn verify_lease_live(
        &self,
        lease_id: u64,
        vault_binding: &Arc<()>,
        handle: &SecretHandle,
    ) -> Result<(), SecretVaultError> {
        if !Arc::ptr_eq(&self.vault_binding, vault_binding)
            || self.vault_namespace != handle.vault_namespace
        {
            return Err(SecretVaultError::LeaseInvalidated { lease_id });
        }
        let Some((leased_key, leased_version, _)) = self.live_leases.get(&lease_id) else {
            return Err(SecretVaultError::LeaseInvalidated { lease_id });
        };
        if leased_key != &handle.key_id || *leased_version != handle.version {
            return Err(SecretVaultError::LeaseInvalidated { lease_id });
        }
        let slot = self
            .slots
            .get(&handle.key_id)
            .ok_or(SecretVaultError::LeaseInvalidated { lease_id })?;
        let stored = slot
            .versions
            .get(&handle.version)
            .ok_or(SecretVaultError::LeaseInvalidated { lease_id })?;
        if stored.handle.state != SecretVersionState::Active
            || slot.active_version != handle.version
            || stored.handle.handle_digest() != handle.handle_digest()
        {
            return Err(SecretVaultError::LeaseInvalidated { lease_id });
        }
        Ok(())
    }

    fn prune_expired_leases(&mut self, now: TimestampNs) {
        self.live_leases
            .retain(|_, (_, _, expires_at)| *expires_at > now);
    }

    fn invalidate_leases_for(&mut self, key_id: &str, version: u64, now: TimestampNs) -> usize {
        self.prune_expired_leases(now);
        let to_remove: Vec<u64> = self
            .live_leases
            .iter()
            .filter(|(_, (k, v, _))| k == key_id && *v == version)
            .map(|(id, _)| *id)
            .collect();
        let count = to_remove.len();
        for id in to_remove {
            self.live_leases.remove(&id);
        }
        count
    }

    fn record_audit(
        &self,
        audit: &mut AppendOnlyAuditLog,
        event: AuditEvent<'_>,
    ) -> Result<(), SecretVaultError> {
        audit
            .append_consequential(AuditAppendParams {
                recorded_at: event.now,
                correlation: event.correlation.clone(),
                principal: event.authority.principal.clone(),
                capability: event.authority.capability.clone(),
                action: event.action,
                outcome: event.outcome,
                target_digest: event.target_digest,
                privacy_class: TelemetryPrivacyClass::RestrictedAudit,
                detail: event.detail.to_owned(),
            })
            .map(|_| ())
            .map_err(SecretVaultError::AuditFailClosed)
    }
}

struct AuditEvent<'a> {
    now: TimestampNs,
    correlation: &'a CorrelationContext,
    authority: &'a EffectAuthority,
    action: AuditActionKind,
    outcome: AuditOutcome,
    target_digest: ContentDigest,
    detail: &'a str,
}

/// Verifies that a test fixture, config snapshot, or support bundle contains ZERO raw secrets
/// or live credential material (`DOC-006` zero-secret fixture rule).
pub fn verify_zero_secret_fixture(
    fixture_text: &str,
    known_sensitive_tokens: &BTreeSet<&str>,
) -> Result<(), SecretVaultError> {
    if validate_privacy_safe_text("fixture", fixture_text, 1024 * 1024).is_err() {
        return Err(SecretVaultError::FixtureContainsSecretMaterial);
    }
    for tok in known_sensitive_tokens {
        if !tok.is_empty() && fixture_text.contains(tok) {
            return Err(SecretVaultError::FixtureContainsSecretMaterial);
        }
    }
    Ok(())
}

fn seal_access_receipt(mut r: SecretAccessReceipt) -> SecretAccessReceipt {
    r.receipt_digest = compute_access_receipt_digest(&r);
    r
}

fn seal_rotation_receipt(mut r: SecretRotationReceipt) -> SecretRotationReceipt {
    r.receipt_digest = compute_rotation_receipt_digest(&r);
    r
}
