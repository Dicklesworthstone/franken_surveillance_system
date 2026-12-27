#![forbid(unsafe_code)]
//! Audited, lease-fenced, capability-scoped secret lifecycle orchestration
//! (`DOC-006`, bead `fss-x4a.5.6`).
//!
//! Wires `fss-vault`'s platform-appropriate encrypted [`SecretStore`] backends
//! ([`crate::LocalEncryptedVault`], [`crate::VaultManager`],
//! [`crate::MacOsKeychainBackend`], [`crate::LinuxKeyringBackend`]) directly to:
//!
//! * **Runtime explicit authority (`AuthorityCx` + `RegionTree`):** enforces both
//!   adapter-family [`RuntimeGrant`] requirements and `CAP-SECRET-*` vault grants,
//!   live region cancellation checks, and [`ResourcePressure`] admission rules.
//! * **Fenced secret borrow leases (`LeaseRegistry`):** every revealed secret is
//!   bound to an exclusive finite TTL lease (`1..=MAX_SECRET_LEASE_TTL_NS`) with
//!   a monotone fence token. Lease expiry, cooperative release, rotation, or
//!   revocation immediately invalidates further use.
//! * **Fail-closed append-only cryptographic audit (`AppendOnlyAuditLog`):** every
//!   store, reveal/borrow, renew, release, rotate, revoke, migration, and denial
//!   commits a non-secret [`AuditActionKind::SecretAccessMetadata`] entry using a
//!   content-addressed handle (`vault-handle:sha256:...`). If the audit sink
//!   cannot commit, consequential operations fail closed without revealing secret
//!   bytes or mutating state.
//! * **Redacted diagnostics & zero-secret fixtures (`PrivacyRedactionGate` +
//!   `CanaryLeakScanner`):** error formatting passes through redaction, receipts
//!   carry `contains_secret_bytes == false`, and [`ZeroSecretFixture`] generates
//!   canonical synthetic fixtures verified free of credentials.

use core::fmt;
use std::collections::{BTreeMap, VecDeque};

use fss_core::{
    CanonicalEncoder, ContentDigest, IdempotencyKey, KnowledgeState, ProvenanceClass,
    RecoveryClass, RegionId, RegionTree, ResourcePressure, RuntimeGrant, TimestampNs, validate_id,
};
use fss_runtime::authority::{AuthorityCx, AuthorityError};
use fss_runtime::grant::GrantError;
use fss_runtime::lease::{LeaseError, LeaseRegistry};
use fss_runtime::observability::{
    AppendOnlyAuditLog, AuditActionKind, AuditAppendOutcome, AuditAppendRequest, AuditChainReceipt,
    AuditConsequence, AuditSinkFault, CorrelationContext, ObservabilityError,
    PrivacyClassification, PrivacyRedactionGate, RetentionClass, SecretAccessOp,
};

use crate::error::SecretError;
use crate::scope::{AdapterFamily, SecretAccessCx, SecretBackendKind, SecretHandle, SecretScope};
use crate::secret::{REDACTED_SECRET_DISPLAY, SecretBytes, SecretId};
use crate::store::{FetchedSecret, SecretStore};
use crate::taint::CanaryLeakScanner;

// Internal computation tags (non-`fss.*.v1`).
const AUDIT_HANDLE_TAG: &str = "fss-internal-vault-audit-handle-v1";
const LIFECYCLE_RECEIPT_TAG: &str = "fss-internal-vault-lifecycle-receipt-v1";
const MIGRATION_RECEIPT_TAG: &str = "fss-internal-vault-migration-receipt-v1";
const ZERO_SECRET_FIXTURE_TAG: &str = "fss-internal-vault-zero-secret-fixture-v1";

/// Maximum permitted finite TTL for a leased secret borrow (15 minutes in nanoseconds).
pub const MAX_SECRET_LEASE_TTL_NS: u64 = 15 * 60 * 1_000_000_000;
/// Minimum permitted finite TTL for a leased secret borrow (1 millisecond in nanoseconds).
pub const MIN_SECRET_LEASE_TTL_NS: u64 = 1_000_000;
/// Maximum retained idempotency receipts per [`AuditedSecretProvider`].
pub const MAX_RETAINED_SECRET_IDEMPOTENCY: usize = 2048;

/// Stable error IDs for lifecycle-layer lease, pressure, idempotency, and audit failures.
pub const ERR_SECRET_LEASE_INVALID_001: &str = "ERR-SECRET-LEASE-INVALID-001";
/// Consequential secret operation refused fail-closed because audit commit failed.
pub const ERR_SECRET_AUDIT_FAIL_CLOSED_001: &str = "ERR-SECRET-AUDIT-FAIL-CLOSED-001";
/// Idempotency key was reused with conflicting operation, secret, or generation semantics.
pub const ERR_SECRET_IDEMPOTENCY_CONFLICT_001: &str = "ERR-SECRET-IDEMPOTENCY-CONFLICT-001";
/// Non-essential secret mutation refused under critical resource pressure.
pub const ERR_SECRET_PRESSURE_SHED_001: &str = "ERR-SECRET-PRESSURE-SHED-001";
/// Presented secret generation is stale or superseded.
pub const ERR_SECRET_STALE_GENERATION_001: &str = "ERR-SECRET-STALE-GENERATION-001";
/// Semantic observer credential borrow lease expired, exceeded `MAX_SECRET_LEASE_TTL_NS` (`900s`),
/// or was fenced by secret rotation or revocation (`ADR-0017`, `SSO-03`).
pub const ERR_OBSERVER_LEASE_EXPIRED_001: &str = "ERR-OBSERVER-LEASE-EXPIRED-001";

/// Returns the prerequisite runtime [`RuntimeGrant`] required to authorize secret operations
/// for the given [`AdapterFamily`].
#[must_use]
pub const fn required_runtime_grant(family: AdapterFamily) -> RuntimeGrant {
    match family {
        AdapterFamily::Rtsp
        | AdapterFamily::Tutk
        | AdapterFamily::Onvif
        | AdapterFamily::UniFiProtect => RuntimeGrant::AdapterAuth,
        AdapterFamily::SemanticObserver => RuntimeGrant::OBSERVER_AUTH_GRANT,
        AdapterFamily::AlertWebhook | AdapterFamily::AlertRelay => RuntimeGrant::AlertCommit,
        AdapterFamily::ArchiveS3 => RuntimeGrant::ObjectPublish,
        AdapterFamily::StorageKek => RuntimeGrant::RepairCommit,
        AdapterFamily::OperatorSession => RuntimeGrant::ObserveStatus,
    }
}

/// Evaluates the strict deterministic fence for a borrowed secret lease (`ADR-0017`, `SSO-03`).
///
/// Returns `true` only when:
/// - `revoked` is `false`;
/// - `leased_generation >= 1` and equals `current_generation` (rotation immediately fences prior leases);
/// - `expires_at_ns > issued_at_ns` with `(expires_at_ns - issued_at_ns) <= MAX_SECRET_LEASE_TTL_NS` (`900s`);
/// - `issued_at_ns <= now_ns < expires_at_ns` (strict half-open expiry window).
#[must_use]
pub const fn is_secret_lease_valid(
    leased_generation: u64,
    issued_at_ns: TimestampNs,
    expires_at_ns: TimestampNs,
    current_generation: u64,
    revoked: bool,
    now_ns: TimestampNs,
) -> bool {
    if revoked || leased_generation == 0 || leased_generation != current_generation {
        return false;
    }
    let Some(ttl_ns) = expires_at_ns.0.checked_sub(issued_at_ns.0) else {
        return false;
    };
    if ttl_ns <= 0 || ttl_ns > MAX_SECRET_LEASE_TTL_NS as i128 {
        return false;
    }
    now_ns.0 >= issued_at_ns.0 && now_ns.0 < expires_at_ns.0
}

/// Derives a deterministic, non-secret audit handle (`vault-handle:sha256:<hex16>`)
/// from a [`SecretId`] and [`SecretScope`] without ever embedding raw `secret:` text
/// or credential material.
#[must_use]
pub fn audit_handle_for_secret(secret_id: &SecretId, scope: &SecretScope) -> String {
    let mut enc = CanonicalEncoder::new();
    enc.text(AUDIT_HANDLE_TAG);
    enc.text(secret_id.as_str());
    enc.digest(scope.scope_digest());
    let digest = ContentDigest::sha256(&enc.finish());
    let short = hex_prefix(&digest.bytes(), 8);
    format!("vault-handle:sha256:{short}")
}

/// Lifecycle operation recorded on a [`SecretLifecycleReceipt`].
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum SecretLifecycleOp {
    /// Stored a new secret at generation 1.
    Store,
    /// Borrowed/revealed a secret under an exclusive finite fenced lease.
    BorrowLeased,
    /// Extended an active finite borrow lease.
    RenewLease,
    /// Cooperatively released an active borrow lease.
    ReleaseLease,
    /// Rotated an active secret to `generation + 1` and fenced prior leases.
    Rotate,
    /// Permanently revoked and tombstoned a secret and fenced prior leases.
    Revoke,
    /// Migrated an active secret across platform providers.
    Migrate,
}

impl SecretLifecycleOp {
    /// Stable canonical spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Store => "store",
            Self::BorrowLeased => "borrow_leased",
            Self::RenewLease => "renew_lease",
            Self::ReleaseLease => "release_lease",
            Self::Rotate => "rotate",
            Self::Revoke => "revoke",
            Self::Migrate => "migrate",
        }
    }

    const fn to_audit_op(self) -> SecretAccessOp {
        match self {
            Self::Store | Self::BorrowLeased | Self::RenewLease | Self::ReleaseLease => {
                SecretAccessOp::ScopedBorrow
            }
            Self::Rotate | Self::Migrate => SecretAccessOp::Rotate,
            Self::Revoke => SecretAccessOp::Revoke,
        }
    }
}

/// Typed, redaction-safe error for audited leased secret lifecycle operations.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SecretLifecycleError {
    /// Underlying vault store or cryptographic error.
    Vault(SecretError),
    /// Runtime authority binding or grant refusal.
    AuthorityDenied {
        /// Non-secret explanation.
        detail: String,
    },
    /// Lease acquisition, renewal, fence check, or expiry refusal.
    Lease(LeaseError),
    /// Lease TTL fell outside `MIN_SECRET_LEASE_TTL_NS..=MAX_SECRET_LEASE_TTL_NS`.
    InvalidLeaseTtl {
        /// Requested TTL in nanoseconds.
        ttl_ns: u64,
    },
    /// Consequential operation refused fail-closed because audit sink failed.
    AuditFailClosed {
        /// Underlying audit failure detail.
        detail: String,
    },
    /// Idempotency key reused with conflicting target/operation fingerprint.
    IdempotencyConflict {
        /// Conflicting idempotency key string.
        key: String,
    },
    /// Operation shed under `ResourcePressure::Critical`.
    PressureShed {
        /// Active pressure tier.
        pressure: ResourcePressure,
        /// Operation shed.
        operation: &'static str,
    },
    /// Secret generation did not match caller's pinned expectation or was superseded.
    StaleGeneration {
        /// Non-secret audit handle.
        audit_handle_id: String,
        /// Expected generation.
        expected: u64,
        /// Current active generation.
        actual: u64,
    },
    /// Region holder mismatch when attempting to use or release another region's lease.
    LeaseHolderMismatch {
        /// Expected holding region.
        expected_holder: String,
        /// Presenting region.
        presented_holder: String,
    },
    /// Observability/audit subsystem error.
    Observability(ObservabilityError),
}

impl SecretLifecycleError {
    /// Returns the stable machine-readable `ERR-*` identity for this failure.
    #[must_use]
    pub const fn error_id(&self) -> &'static str {
        match self {
            Self::Vault(err) => err.error_id(),
            Self::AuthorityDenied { .. } | Self::LeaseHolderMismatch { .. } => {
                crate::error::ERR_SECRET_UNAUTHORIZED_001
            }
            Self::Lease(_) | Self::InvalidLeaseTtl { .. } => ERR_SECRET_LEASE_INVALID_001,
            Self::AuditFailClosed { .. } => ERR_SECRET_AUDIT_FAIL_CLOSED_001,
            Self::IdempotencyConflict { .. } => ERR_SECRET_IDEMPOTENCY_CONFLICT_001,
            Self::PressureShed { .. } => ERR_SECRET_PRESSURE_SHED_001,
            Self::StaleGeneration { .. } => ERR_SECRET_STALE_GENERATION_001,
            Self::Observability(err) => err.error_id(),
        }
    }

    /// Returns safe recovery guidance class.
    #[must_use]
    pub const fn recovery_class(&self) -> RecoveryClass {
        match self {
            Self::Vault(err) => err.recovery_class(),
            Self::AuthorityDenied { .. }
            | Self::InvalidLeaseTtl { .. }
            | Self::IdempotencyConflict { .. }
            | Self::LeaseHolderMismatch { .. } => RecoveryClass::NeverUnchanged,
            Self::Lease(_) | Self::StaleGeneration { .. } => RecoveryClass::RefreshAndRetry,
            Self::PressureShed { .. } => RecoveryClass::Backoff,
            Self::AuditFailClosed { .. } => RecoveryClass::OperatorActionRequired,
            Self::Observability(err) => err.recovery_class(),
        }
    }

    /// Formats a redacted diagnostic string through [`PrivacyRedactionGate`] guaranteeing
    /// zero secrets, credentials, or registered canaries appear in diagnostic output.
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

impl fmt::Display for SecretLifecycleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Vault(err) => write!(f, "{err}"),
            Self::AuthorityDenied { detail } => write!(f, "authority denied: {detail}"),
            Self::Lease(err) => write!(f, "secret lease refused: {err}"),
            Self::InvalidLeaseTtl { ttl_ns } => write!(
                f,
                "invalid secret lease TTL {ttl_ns}ns (allowed {MIN_SECRET_LEASE_TTL_NS}..={MAX_SECRET_LEASE_TTL_NS})"
            ),
            Self::AuditFailClosed { detail } => {
                write!(
                    f,
                    "secret operation refused fail-closed on audit failure: {detail}"
                )
            }
            Self::IdempotencyConflict { key } => {
                write!(
                    f,
                    "idempotency key '{key}' reused with conflicting secret operation"
                )
            }
            Self::PressureShed {
                pressure,
                operation,
            } => write!(
                f,
                "secret operation '{operation}' shed under {} resource pressure",
                pressure.as_str()
            ),
            Self::StaleGeneration {
                audit_handle_id,
                expected,
                actual,
            } => write!(
                f,
                "stale generation for '{audit_handle_id}': expected {expected}, active {actual}"
            ),
            Self::LeaseHolderMismatch {
                expected_holder,
                presented_holder,
            } => write!(
                f,
                "secret lease held by '{expected_holder}', refused use by '{presented_holder}'"
            ),
            Self::Observability(err) => write!(f, "{err}"),
        }
    }
}

impl std::error::Error for SecretLifecycleError {}

impl From<SecretError> for SecretLifecycleError {
    fn from(value: SecretError) -> Self {
        Self::Vault(value)
    }
}

impl From<AuthorityError> for SecretLifecycleError {
    fn from(value: AuthorityError) -> Self {
        Self::AuthorityDenied {
            detail: value.to_string(),
        }
    }
}

impl From<GrantError> for SecretLifecycleError {
    fn from(value: GrantError) -> Self {
        Self::AuthorityDenied {
            detail: value.to_string(),
        }
    }
}

impl From<LeaseError> for SecretLifecycleError {
    fn from(value: LeaseError) -> Self {
        Self::Lease(value)
    }
}

impl From<ObservabilityError> for SecretLifecycleError {
    fn from(value: ObservabilityError) -> Self {
        match value {
            ObservabilityError::AuditFailClosed { fault, guidance } => Self::AuditFailClosed {
                detail: format!("{fault}: {guidance}"),
            },
            other => Self::Observability(other),
        }
    }
}

/// Canonical authority-plane non-secret receipt emitted for every audited secret lifecycle
/// transition (registered in `architecture/semantic_plane_registry.json` under `plane: "authority"`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SecretLifecycleReceipt {
    /// Lifecycle transition performed.
    pub operation: SecretLifecycleOp,
    /// Backing platform secret store kind.
    pub backend_kind: SecretBackendKind,
    /// Non-secret SHA-256 audit handle (`vault-handle:sha256:...`).
    pub audit_handle_id: String,
    /// Canonical scope digest binding adapter, sensor/target, and endpoint.
    pub scope_digest: ContentDigest,
    /// Secret generation observed/created.
    pub generation: u64,
    /// Whether the secret is permanently revoked.
    pub revoked: bool,
    /// Active lease fence token if a borrow lease was acquired/renewed/released.
    pub lease_fence: Option<u64>,
    /// Lease expiry instant if leased.
    pub lease_expires_at: Option<TimestampNs>,
    /// Sequence number of the committed append-only audit entry.
    pub audit_sequence: u64,
    /// Cryptographic digest of the committed append-only audit entry.
    pub audit_entry_digest: ContentDigest,
    /// Orthogonal epistemic knowledge state (`Known`).
    pub knowledge_state: KnowledgeState,
    /// Orthogonal provenance class (`Policy`).
    pub provenance: ProvenanceClass,
    /// Whether this receipt was returned via idempotent deduplication.
    pub deduplicated: bool,
    /// Structural invariant: receipts NEVER carry secret bytes (`false`).
    pub contains_secret_bytes: bool,
    /// Deterministic SHA-256 digest committing all receipt fields.
    pub receipt_digest: ContentDigest,
}

impl SecretLifecycleReceipt {
    #[allow(clippy::too_many_arguments)]
    fn build(
        operation: SecretLifecycleOp,
        backend_kind: SecretBackendKind,
        audit_handle_id: String,
        scope_digest: ContentDigest,
        generation: u64,
        revoked: bool,
        lease_fence: Option<u64>,
        lease_expires_at: Option<TimestampNs>,
        audit_sequence: u64,
        audit_entry_digest: ContentDigest,
        deduplicated: bool,
    ) -> Self {
        let mut enc = CanonicalEncoder::new();
        enc.text(LIFECYCLE_RECEIPT_TAG);
        enc.text(operation.as_str());
        enc.text(backend_kind.as_str());
        enc.text(&audit_handle_id);
        enc.digest(scope_digest);
        enc.u64(generation);
        enc.bool(revoked);
        match lease_fence {
            Some(f) => {
                enc.bool(true);
                enc.u64(f);
            }
            None => enc.bool(false),
        }
        match lease_expires_at {
            Some(ts) => {
                enc.bool(true);
                enc.i128(ts.0);
            }
            None => enc.bool(false),
        }
        enc.u64(audit_sequence);
        enc.digest(audit_entry_digest);
        enc.text(KnowledgeState::Known.as_str());
        enc.text(ProvenanceClass::Policy.as_str());
        enc.bool(false); // contains_secret_bytes == false
        let receipt_digest = ContentDigest::sha256(&enc.finish());
        Self {
            operation,
            backend_kind,
            audit_handle_id,
            scope_digest,
            generation,
            revoked,
            lease_fence,
            lease_expires_at,
            audit_sequence,
            audit_entry_digest,
            knowledge_state: KnowledgeState::Known,
            provenance: ProvenanceClass::Policy,
            deduplicated,
            contains_secret_bytes: false,
            receipt_digest,
        }
    }
}

/// Capability-scoped, lease-fenced ephemeral secret borrow.
///
/// Secret bytes cannot be extracted directly without presenting a live bound
/// [`AuthorityCx`], [`RegionTree`], and unexpired fence check through
/// [`AuditedSecretProvider::use_leased_secret`]. Both `Debug` and `Display`
/// unconditionally emit `"[REDACTED]"` for the secret payload.
pub struct LeasedSecret {
    secret_id: SecretId,
    audit_handle_id: String,
    lease_id: String,
    lease_resource: String,
    holder_region: RegionId,
    fence: u64,
    issued_at: TimestampNs,
    expires_at: TimestampNs,
    borrowed_generation: u64,
    fetched: FetchedSecret,
}

impl LeasedSecret {
    /// Non-secret metadata handle for the borrowed secret.
    #[must_use]
    pub const fn handle(&self) -> &SecretHandle {
        self.fetched.handle()
    }

    /// Non-secret audit handle identifier.
    #[must_use]
    pub fn audit_handle_id(&self) -> &str {
        &self.audit_handle_id
    }

    /// Stable lease identity (`lease:<resource>:<fence>`).
    #[must_use]
    pub fn lease_id(&self) -> &str {
        &self.lease_id
    }

    /// Monotone fence token protecting this borrow.
    #[must_use]
    pub const fn fence(&self) -> u64 {
        self.fence
    }

    /// Timestamp at which the active borrow (or most recent expiry-extending renewal) was issued.
    #[must_use]
    pub const fn issued_at(&self) -> TimestampNs {
        self.issued_at
    }

    /// Finite expiration timestamp for this borrow.
    #[must_use]
    pub const fn expires_at(&self) -> TimestampNs {
        self.expires_at
    }

    /// Region holding this lease.
    #[must_use]
    pub const fn holder_region(&self) -> &RegionId {
        &self.holder_region
    }

    /// Secret generation pinned at borrow time.
    #[must_use]
    pub const fn borrowed_generation(&self) -> u64 {
        self.borrowed_generation
    }

    /// Returns `true` when this borrowed lease passes [`is_secret_lease_valid`] against
    /// `(current_generation, revoked, now_ns)`.
    #[must_use]
    pub const fn is_lease_valid_at(
        &self,
        current_generation: u64,
        revoked: bool,
        now_ns: TimestampNs,
    ) -> bool {
        is_secret_lease_valid(
            self.borrowed_generation,
            self.issued_at,
            self.expires_at,
            current_generation,
            revoked,
            now_ns,
        )
    }

    /// Validates this borrowed lease against `(current_generation, revoked, now_ns)` and fails
    /// closed with a typed, redaction-safe [`SecretError`] when revoked, superseded, or expired.
    pub fn check_lease_valid(
        &self,
        current_generation: u64,
        revoked: bool,
        now_ns: TimestampNs,
    ) -> Result<(), SecretError> {
        if revoked {
            return Err(SecretError::Revoked {
                secret_id: self.secret_id.as_str().to_string(),
                generation: current_generation,
            });
        }
        if !self.is_lease_valid_at(current_generation, revoked, now_ns) {
            let code = if self.handle().scope.adapter_family() == AdapterFamily::SemanticObserver {
                ERR_OBSERVER_LEASE_EXPIRED_001
            } else {
                ERR_SECRET_LEASE_INVALID_001
            };
            return Err(SecretError::LeaseInvalid {
                code,
                reason: "secret lease expired, exceeded TTL bound, or superseded".to_owned(),
            });
        }
        Ok(())
    }
}

impl fmt::Debug for LeasedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LeasedSecret")
            .field("audit_handle_id", &self.audit_handle_id)
            .field("lease_id", &self.lease_id)
            .field("holder_region", &self.holder_region)
            .field("fence", &self.fence)
            .field("issued_at", &self.issued_at)
            .field("expires_at", &self.expires_at)
            .field("borrowed_generation", &self.borrowed_generation)
            .field("secret", &REDACTED_SECRET_DISPLAY)
            .finish()
    }
}

impl fmt::Display for LeasedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "leased {} (gen={}, fence={}, holder={}) -> {}",
            self.audit_handle_id,
            self.borrowed_generation,
            self.fence,
            self.holder_region,
            REDACTED_SECRET_DISPLAY
        )
    }
}

/// Non-secret receipt proving migration of an active secret between two platform providers.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SecretMigrationReceipt {
    /// Source provider backend kind.
    pub source_backend: SecretBackendKind,
    /// Destination provider backend kind.
    pub destination_backend: SecretBackendKind,
    /// Non-secret SHA-256 audit handle.
    pub audit_handle_id: String,
    /// Bound scope digest preserved across migration.
    pub scope_digest: ContentDigest,
    /// Source generation read.
    pub source_generation: u64,
    /// Destination generation created.
    pub destination_generation: u64,
    /// Audit receipt from source provider.
    pub source_audit_sequence: u64,
    /// Audit receipt from destination provider.
    pub destination_audit_sequence: u64,
    /// Structural invariant: never contains secret bytes (`false`).
    pub contains_secret_bytes: bool,
    /// Canonical SHA-256 commitment digest.
    pub migration_digest: ContentDigest,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct RetainedIdempotency {
    fingerprint: ContentDigest,
    receipt: SecretLifecycleReceipt,
}

/// Caller-owned audited, lease-fenced secret provider wrapping any platform [`SecretStore`].
///
/// Enforces runtime authority (`AuthorityCx` + `RegionTree`), adapter-family grants,
/// vault capability/scope checks, bounded finite borrow leases via [`LeaseRegistry`],
/// idempotency deduplication, pressure shedding, and fail-closed append-only cryptographic
/// audit via [`AppendOnlyAuditLog`].
pub struct AuditedSecretProvider<S: SecretStore> {
    store: S,
    leases: LeaseRegistry,
    audit: AppendOnlyAuditLog,
    gate: PrivacyRedactionGate,
    /// Active lease ID per lease resource (`secret-lease:<audit_handle>` -> `lease_id`).
    active_leases: BTreeMap<String, String>,
    /// Bounded idempotency journal keyed by `IdempotencyKey` string.
    idempotency: BTreeMap<String, RetainedIdempotency>,
    idempotency_order: VecDeque<String>,
}

impl<S: SecretStore> AuditedSecretProvider<S> {
    /// Opens an audited secret provider wrapping `store` with a fresh lease registry,
    /// append-only hash-chained audit log, and redaction gate.
    pub fn open(
        store: S,
        audit_log_id: impl Into<String>,
        max_audit_entries: usize,
    ) -> Result<Self, SecretLifecycleError> {
        let audit = AppendOnlyAuditLog::open(audit_log_id, max_audit_entries)?;
        Ok(Self {
            store,
            leases: LeaseRegistry::new(),
            audit,
            gate: PrivacyRedactionGate::new(),
            active_leases: BTreeMap::new(),
            idempotency: BTreeMap::new(),
            idempotency_order: VecDeque::new(),
        })
    }

    /// Borrows the underlying store immutably.
    #[must_use]
    pub const fn store(&self) -> &S {
        &self.store
    }

    /// Borrows the underlying store mutably (e.g., to lock/unlock or inspect backend state).
    pub fn store_mut(&mut self) -> &mut S {
        &mut self.store
    }

    /// Borrows the append-only cryptographic audit log.
    #[must_use]
    pub const fn audit_log(&self) -> &AppendOnlyAuditLog {
        &self.audit
    }

    /// Borrows the append-only audit log mutably (e.g., to rotate epochs or inject faults in tests).
    pub fn audit_log_mut(&mut self) -> &mut AppendOnlyAuditLog {
        &mut self.audit
    }

    /// Borrows the redaction gate mutably (e.g., to register secret canaries).
    pub fn redaction_gate_mut(&mut self) -> &mut PrivacyRedactionGate {
        &mut self.gate
    }

    /// Verifies the complete cryptographic audit hash chain and returns an [`AuditChainReceipt`].
    pub fn verify_audit_chain(&self) -> Result<AuditChainReceipt, SecretLifecycleError> {
        Ok(self.audit.verify_chain()?)
    }

    /// Stores a new secret at generation `1` with fail-closed consequential auditing and
    /// optional idempotency deduplication.
    #[allow(clippy::too_many_arguments)]
    pub fn store_audited(
        &mut self,
        authority: &AuthorityCx,
        tree: &RegionTree,
        cx: &SecretAccessCx,
        secret_id: &SecretId,
        value: SecretBytes,
        correlation: CorrelationContext,
        idempotency_key: Option<&IdempotencyKey>,
        pressure: ResourcePressure,
    ) -> Result<SecretLifecycleReceipt, SecretLifecycleError> {
        let audit_handle = audit_handle_for_secret(secret_id, cx.scope());
        // Always enforce runtime authority BEFORE probing the idempotency cache so
        // unauthorized callers can neither replay receipts nor probe key existence.
        if let Err(err) = self.verify_runtime_authority(authority, tree, cx, false) {
            let _ = self.record_denial_best_effort(
                authority,
                tree,
                &audit_handle,
                cx.scope().scope_digest(),
                correlation,
                cx.now(),
                "runtime_authority_denied_on_store",
            );
            return Err(err);
        }

        let fingerprint = compute_op_fingerprint(
            SecretLifecycleOp::Store,
            &audit_handle,
            cx.scope().scope_digest(),
            None,
        );
        if let Some(existing) = self.check_idempotency(idempotency_key, fingerprint)? {
            return Ok(existing);
        }

        if pressure == ResourcePressure::Critical {
            let _ = self.record_denial_best_effort(
                authority,
                tree,
                &audit_handle,
                cx.scope().scope_digest(),
                correlation,
                cx.now(),
                "store_shed_under_critical_pressure",
            );
            return Err(SecretLifecycleError::PressureShed {
                pressure,
                operation: SecretLifecycleOp::Store.as_str(),
            });
        }

        // Full audit preflight (binding, correlation, region, clock, chain, sink, capacity)
        // BEFORE mutating vault state so fail-closed audit never leaves an unaudited write!
        self.preflight_audit(authority, tree, &correlation, cx.now())?;

        let handle = match self.store.store(cx, secret_id, value) {
            Ok(h) => h,
            Err(err) => {
                let _ = self.record_denial_best_effort(
                    authority,
                    tree,
                    &audit_handle,
                    cx.scope().scope_digest(),
                    correlation,
                    cx.now(),
                    err.error_id(),
                );
                return Err(SecretLifecycleError::Vault(err));
            }
        };

        let (audit_seq, audit_digest) = self.commit_audit(
            authority,
            tree,
            correlation,
            &audit_handle,
            handle.scope.scope_digest(),
            SecretLifecycleOp::Store.to_audit_op(),
            true,
            cx.now(),
            "stored_secret_gen_1",
        )?;

        let receipt = SecretLifecycleReceipt::build(
            SecretLifecycleOp::Store,
            self.store.backend_kind(),
            audit_handle,
            handle.scope.scope_digest(),
            handle.generation,
            handle.revoked,
            None,
            None,
            audit_seq,
            audit_digest,
            false,
        );
        self.record_idempotency(idempotency_key, fingerprint, receipt.clone());
        Ok(receipt)
    }

    /// Borrows a secret under an exclusive finite fenced lease (`MIN_SECRET_LEASE_TTL_NS..=MAX_SECRET_LEASE_TTL_NS`)
    /// after verifying runtime authority, full audit writability, optional pinned `expected_generation`,
    /// and committing a fail-closed consequential audit entry BEFORE returning the borrowed secret.
    #[allow(clippy::too_many_arguments)]
    pub fn borrow_leased(
        &mut self,
        authority: &AuthorityCx,
        tree: &RegionTree,
        cx: &SecretAccessCx,
        secret_id: &SecretId,
        expected_generation: Option<u64>,
        ttl_ns: u64,
        correlation: CorrelationContext,
    ) -> Result<(LeasedSecret, SecretLifecycleReceipt), SecretLifecycleError> {
        let audit_handle = audit_handle_for_secret(secret_id, cx.scope());
        if !(MIN_SECRET_LEASE_TTL_NS..=MAX_SECRET_LEASE_TTL_NS).contains(&ttl_ns) {
            return Err(SecretLifecycleError::InvalidLeaseTtl { ttl_ns });
        }
        if let Err(err) = self.verify_runtime_authority(authority, tree, cx, false) {
            let _ = self.record_denial_best_effort(
                authority,
                tree,
                &audit_handle,
                cx.scope().scope_digest(),
                correlation,
                cx.now(),
                "runtime_authority_denied_on_borrow",
            );
            return Err(err);
        }

        // Preflight audit writability BEFORE decrypting plaintext secret bytes into RAM!
        self.preflight_audit(authority, tree, &correlation, cx.now())?;

        let fetched = match self.store.fetch(cx, secret_id) {
            Ok(f) => f,
            Err(err) => {
                let _ = self.record_denial_best_effort(
                    authority,
                    tree,
                    &audit_handle,
                    cx.scope().scope_digest(),
                    correlation,
                    cx.now(),
                    err.error_id(),
                );
                return Err(SecretLifecycleError::Vault(err));
            }
        };

        if let Some(expected) = expected_generation
            && fetched.handle().generation != expected
        {
            let actual = fetched.handle().generation;
            let _ = self.record_denial_best_effort(
                authority,
                tree,
                &audit_handle,
                fetched.handle().scope.scope_digest(),
                correlation,
                cx.now(),
                ERR_SECRET_STALE_GENERATION_001,
            );
            return Err(SecretLifecycleError::StaleGeneration {
                audit_handle_id: audit_handle,
                expected,
                actual,
            });
        }

        let lease_resource = format!("secret-lease:{audit_handle}");
        let lease = self.leases.acquire(
            &lease_resource,
            authority.region().as_str(),
            Some(ttl_ns),
            cx.now(),
        )?;
        let expires_at = lease.expires_at.unwrap_or(cx.now());

        // Commit fail-closed audit BEFORE revealing secret bytes; release lease on audit failure!
        let (audit_seq, audit_digest) = match self.commit_audit(
            authority,
            tree,
            correlation,
            &audit_handle,
            fetched.handle().scope.scope_digest(),
            SecretLifecycleOp::BorrowLeased.to_audit_op(),
            true,
            cx.now(),
            "leased_secret_borrow",
        ) {
            Ok(pair) => pair,
            Err(err) => {
                let _ = self.leases.release(&lease.id);
                return Err(err);
            }
        };

        self.active_leases
            .insert(lease_resource.clone(), lease.id.clone());

        let receipt = SecretLifecycleReceipt::build(
            SecretLifecycleOp::BorrowLeased,
            self.store.backend_kind(),
            audit_handle.clone(),
            fetched.handle().scope.scope_digest(),
            fetched.handle().generation,
            fetched.handle().revoked,
            Some(lease.fence),
            Some(expires_at),
            audit_seq,
            audit_digest,
            false,
        );
        let leased = LeasedSecret {
            secret_id: secret_id.clone(),
            audit_handle_id: audit_handle,
            lease_id: lease.id,
            lease_resource,
            holder_region: authority.region().clone(),
            fence: lease.fence,
            issued_at: cx.now(),
            expires_at,
            borrowed_generation: fetched.handle().generation,
            fetched,
        };
        Ok((leased, receipt))
    }

    /// Executes a scoped ephemeral closure `f(&SecretBytes)` ONLY after re-verifying:
    /// 1) bound non-cancelled `AuthorityCx` + `RegionTree` + adapter grant,
    /// 2) exact lease holder region and [`SecretScope`] match,
    /// 3) live unexpired fence in `LeaseRegistry`, and
    /// 4) underlying store handle is still active at `leased.borrowed_generation` (not rotated/revoked).
    pub fn use_leased_secret<T>(
        &mut self,
        leased: &LeasedSecret,
        authority: &AuthorityCx,
        tree: &RegionTree,
        cx: &SecretAccessCx,
        f: impl FnOnce(&SecretBytes) -> T,
    ) -> Result<T, SecretLifecycleError> {
        self.verify_runtime_authority(authority, tree, cx, false)?;
        if *authority.region() != leased.holder_region {
            return Err(SecretLifecycleError::LeaseHolderMismatch {
                expected_holder: leased.holder_region.as_str().to_string(),
                presented_holder: authority.region().as_str().to_string(),
            });
        }
        if cx.scope() != &leased.handle().scope {
            return Err(SecretLifecycleError::Vault(SecretError::ScopeMismatch {
                secret_id: leased.secret_id.as_str().to_string(),
                expected_scope_digest: leased.handle().scope.scope_digest(),
                requested_scope_digest: cx.scope().scope_digest(),
            }));
        }
        self.verify_leased_fence(leased, cx)?;
        self.verify_leased_secret_active(leased, cx)?;

        Ok(f(leased.fetched.secret()))
    }

    /// Extends an active finite lease within `MIN_SECRET_LEASE_TTL_NS..=MAX_SECRET_LEASE_TTL_NS`
    /// only if scope, holder region, fence, underlying store generation, and audit preflight all pass.
    pub fn renew_lease(
        &mut self,
        leased: &mut LeasedSecret,
        authority: &AuthorityCx,
        tree: &RegionTree,
        cx: &SecretAccessCx,
        ttl_ns: u64,
        correlation: CorrelationContext,
    ) -> Result<SecretLifecycleReceipt, SecretLifecycleError> {
        if !(MIN_SECRET_LEASE_TTL_NS..=MAX_SECRET_LEASE_TTL_NS).contains(&ttl_ns) {
            return Err(SecretLifecycleError::InvalidLeaseTtl { ttl_ns });
        }
        self.verify_runtime_authority(authority, tree, cx, false)?;
        if *authority.region() != leased.holder_region {
            return Err(SecretLifecycleError::LeaseHolderMismatch {
                expected_holder: leased.holder_region.as_str().to_string(),
                presented_holder: authority.region().as_str().to_string(),
            });
        }
        if cx.scope() != &leased.handle().scope {
            return Err(SecretLifecycleError::Vault(SecretError::ScopeMismatch {
                secret_id: leased.secret_id.as_str().to_string(),
                expected_scope_digest: leased.handle().scope.scope_digest(),
                requested_scope_digest: cx.scope().scope_digest(),
            }));
        }
        self.verify_leased_fence(leased, cx)?;
        self.verify_leased_secret_active(leased, cx)?;
        self.preflight_audit(authority, tree, &correlation, cx.now())?;
        if let Err(err) = self.leases.renew(&leased.lease_id, ttl_ns, cx.now()) {
            return Err(map_lease_fence_error(leased, err));
        }
        if let Some(updated) = self.leases.get(&leased.lease_id)
            && let Some(exp) = updated.expires_at
            && exp > leased.expires_at
        {
            leased.issued_at = cx.now();
            leased.expires_at = exp;
        }
        let (audit_seq, audit_digest) = self.commit_audit(
            authority,
            tree,
            correlation,
            &leased.audit_handle_id,
            leased.handle().scope.scope_digest(),
            SecretLifecycleOp::RenewLease.to_audit_op(),
            true,
            cx.now(),
            "renewed_secret_lease",
        )?;
        Ok(SecretLifecycleReceipt::build(
            SecretLifecycleOp::RenewLease,
            self.store.backend_kind(),
            leased.audit_handle_id.clone(),
            leased.handle().scope.scope_digest(),
            leased.borrowed_generation,
            false,
            Some(leased.fence),
            Some(leased.expires_at),
            audit_seq,
            audit_digest,
            false,
        ))
    }

    /// Cooperatively releases an active borrow lease (allowed even during cancellation drain!).
    pub fn release_lease(
        &mut self,
        leased: LeasedSecret,
        authority: &AuthorityCx,
        tree: &RegionTree,
        now: TimestampNs,
        correlation: CorrelationContext,
    ) -> Result<SecretLifecycleReceipt, SecretLifecycleError> {
        // Validates live tree binding without refusing cooperative cleanup on a cancelled region.
        let _ = authority.is_cancel_requested(tree)?;
        if *authority.region() != leased.holder_region {
            return Err(SecretLifecycleError::LeaseHolderMismatch {
                expected_holder: leased.holder_region.as_str().to_string(),
                presented_holder: authority.region().as_str().to_string(),
            });
        }
        // Full audit preflight BEFORE releasing lease so no unaudited release occurs!
        self.preflight_audit(authority, tree, &correlation, now)?;
        self.leases.release(&leased.lease_id)?;
        if self
            .active_leases
            .get(&leased.lease_resource)
            .is_some_and(|id| id == &leased.lease_id)
        {
            self.active_leases.remove(&leased.lease_resource);
        }
        let (audit_seq, audit_digest) = self.commit_audit(
            authority,
            tree,
            correlation,
            &leased.audit_handle_id,
            leased.handle().scope.scope_digest(),
            SecretLifecycleOp::ReleaseLease.to_audit_op(),
            true,
            now,
            "released_secret_lease",
        )?;
        Ok(SecretLifecycleReceipt::build(
            SecretLifecycleOp::ReleaseLease,
            self.store.backend_kind(),
            leased.audit_handle_id.clone(),
            leased.handle().scope.scope_digest(),
            leased.borrowed_generation,
            false,
            Some(leased.fence),
            Some(leased.expires_at),
            audit_seq,
            audit_digest,
            false,
        ))
    }

    /// Rotates an active secret to `generation + 1`, forcibly revokes any active borrow lease
    /// on the superseded generation, and commits a fail-closed consequential audit entry.
    #[allow(clippy::too_many_arguments)]
    pub fn rotate_audited(
        &mut self,
        authority: &AuthorityCx,
        tree: &RegionTree,
        cx: &SecretAccessCx,
        secret_id: &SecretId,
        expected_current_generation: Option<u64>,
        new_value: SecretBytes,
        correlation: CorrelationContext,
        idempotency_key: Option<&IdempotencyKey>,
        pressure: ResourcePressure,
    ) -> Result<SecretLifecycleReceipt, SecretLifecycleError> {
        let audit_handle = audit_handle_for_secret(secret_id, cx.scope());
        // Always enforce runtime authority BEFORE probing the idempotency cache.
        if let Err(err) = self.verify_runtime_authority(authority, tree, cx, false) {
            let _ = self.record_denial_best_effort(
                authority,
                tree,
                &audit_handle,
                cx.scope().scope_digest(),
                correlation,
                cx.now(),
                "runtime_authority_denied_on_rotate",
            );
            return Err(err);
        }

        let fingerprint = compute_op_fingerprint(
            SecretLifecycleOp::Rotate,
            &audit_handle,
            cx.scope().scope_digest(),
            expected_current_generation,
        );
        if let Some(existing) = self.check_idempotency(idempotency_key, fingerprint)? {
            return Ok(existing);
        }

        if pressure == ResourcePressure::Critical {
            let _ = self.record_denial_best_effort(
                authority,
                tree,
                &audit_handle,
                cx.scope().scope_digest(),
                correlation,
                cx.now(),
                "rotate_shed_under_critical_pressure",
            );
            return Err(SecretLifecycleError::PressureShed {
                pressure,
                operation: SecretLifecycleOp::Rotate.as_str(),
            });
        }
        self.preflight_audit(authority, tree, &correlation, cx.now())?;

        // Check expected generation before rotating.
        if let Some(expected) = expected_current_generation {
            let handles = self.store.list_handles(cx)?;
            let current = handles
                .iter()
                .find(|h| &h.secret_id == secret_id)
                .ok_or_else(|| {
                    SecretLifecycleError::Vault(SecretError::NotFound {
                        secret_id: secret_id.as_str().to_string(),
                    })
                })?;
            if current.generation != expected {
                let actual = current.generation;
                let _ = self.record_denial_best_effort(
                    authority,
                    tree,
                    &audit_handle,
                    cx.scope().scope_digest(),
                    correlation,
                    cx.now(),
                    ERR_SECRET_STALE_GENERATION_001,
                );
                return Err(SecretLifecycleError::StaleGeneration {
                    audit_handle_id: audit_handle,
                    expected,
                    actual,
                });
            }
        }

        let handle = match self.store.rotate(cx, secret_id, new_value) {
            Ok(h) => h,
            Err(err) => {
                let _ = self.record_denial_best_effort(
                    authority,
                    tree,
                    &audit_handle,
                    cx.scope().scope_digest(),
                    correlation,
                    cx.now(),
                    err.error_id(),
                );
                return Err(SecretLifecycleError::Vault(err));
            }
        };
        self.revoke_active_lease_for_handle(&audit_handle);

        let (audit_seq, audit_digest) = self.commit_audit(
            authority,
            tree,
            correlation,
            &audit_handle,
            handle.scope.scope_digest(),
            SecretLifecycleOp::Rotate.to_audit_op(),
            true,
            cx.now(),
            "rotated_secret_generation",
        )?;

        let receipt = SecretLifecycleReceipt::build(
            SecretLifecycleOp::Rotate,
            self.store.backend_kind(),
            audit_handle,
            handle.scope.scope_digest(),
            handle.generation,
            handle.revoked,
            None,
            None,
            audit_seq,
            audit_digest,
            false,
        );
        self.record_idempotency(idempotency_key, fingerprint, receipt.clone());
        Ok(receipt)
    }

    /// Permanently revokes and tombstones a secret, forcibly revoking any active borrow lease.
    ///
    /// Security revocations remain permitted even under `ResourcePressure::Critical` and during
    /// cooperative region cancellation drain (using `allow_during_cancel = true`).
    #[allow(clippy::too_many_arguments)]
    pub fn revoke_audited(
        &mut self,
        authority: &AuthorityCx,
        tree: &RegionTree,
        cx: &SecretAccessCx,
        secret_id: &SecretId,
        correlation: CorrelationContext,
        idempotency_key: Option<&IdempotencyKey>,
    ) -> Result<SecretLifecycleReceipt, SecretLifecycleError> {
        let audit_handle = audit_handle_for_secret(secret_id, cx.scope());
        // Always enforce runtime authority BEFORE probing the idempotency cache.
        if let Err(err) = self.verify_runtime_authority(authority, tree, cx, true) {
            let _ = self.record_denial_best_effort(
                authority,
                tree,
                &audit_handle,
                cx.scope().scope_digest(),
                correlation,
                cx.now(),
                "runtime_authority_denied_on_revoke",
            );
            return Err(err);
        }

        let fingerprint = compute_op_fingerprint(
            SecretLifecycleOp::Revoke,
            &audit_handle,
            cx.scope().scope_digest(),
            None,
        );
        if let Some(existing) = self.check_idempotency(idempotency_key, fingerprint)? {
            return Ok(existing);
        }

        self.preflight_audit(authority, tree, &correlation, cx.now())?;

        // When the bound region is in cooperative cancellation drain, permit emergency
        // revocation through the underlying store while retaining exact capability,
        // principal, scope, and deadline enforcement.
        let region_cancelling = authority.is_cancel_requested(tree)?;
        let handle = if region_cancelling {
            let drain_cx = cx.for_cancellation_drain_revoke();
            self.store.revoke(&drain_cx, secret_id)
        } else {
            self.store.revoke(cx, secret_id)
        };
        let handle = match handle {
            Ok(h) => h,
            Err(err) => {
                let _ = self.record_denial_best_effort(
                    authority,
                    tree,
                    &audit_handle,
                    cx.scope().scope_digest(),
                    correlation,
                    cx.now(),
                    err.error_id(),
                );
                return Err(SecretLifecycleError::Vault(err));
            }
        };
        self.revoke_active_lease_for_handle(&audit_handle);

        let (audit_seq, audit_digest) = self.commit_audit(
            authority,
            tree,
            correlation,
            &audit_handle,
            handle.scope.scope_digest(),
            SecretLifecycleOp::Revoke.to_audit_op(),
            true,
            cx.now(),
            "revoked_secret_permanently",
        )?;

        let receipt = SecretLifecycleReceipt::build(
            SecretLifecycleOp::Revoke,
            self.store.backend_kind(),
            audit_handle,
            handle.scope.scope_digest(),
            handle.generation,
            handle.revoked,
            None,
            None,
            audit_seq,
            audit_digest,
            false,
        );
        self.record_idempotency(idempotency_key, fingerprint, receipt.clone());
        Ok(receipt)
    }

    /// Migrates an active secret from `self` into `destination`, preserving exact [`SecretScope`],
    /// fencing any active source borrow leases, and committing fail-closed audit entries in BOTH providers.
    #[allow(clippy::too_many_arguments)]
    pub fn migrate_secret_to<D: SecretStore>(
        &mut self,
        destination: &mut AuditedSecretProvider<D>,
        authority: &AuthorityCx,
        tree: &RegionTree,
        source_cx: &SecretAccessCx,
        destination_cx: &SecretAccessCx,
        secret_id: &SecretId,
        correlation: CorrelationContext,
    ) -> Result<SecretMigrationReceipt, SecretLifecycleError> {
        if source_cx.scope() != destination_cx.scope() {
            return Err(SecretLifecycleError::Vault(SecretError::ScopeMismatch {
                secret_id: secret_id.as_str().to_string(),
                expected_scope_digest: source_cx.scope().scope_digest(),
                requested_scope_digest: destination_cx.scope().scope_digest(),
            }));
        }
        self.verify_runtime_authority(authority, tree, source_cx, false)?;
        destination.verify_runtime_authority(authority, tree, destination_cx, false)?;
        // Full preflight on BOTH source and destination audit logs BEFORE fetching plaintext
        // or mutating destination store!
        self.preflight_audit(authority, tree, &correlation, source_cx.now())?;
        destination.preflight_audit(authority, tree, &correlation, destination_cx.now())?;

        // Avoid decrypting plaintext from source if destination already holds `secret_id`.
        if let Ok(dst_handles) = destination.store.list_handles(destination_cx)
            && let Some(existing) = dst_handles.iter().find(|h| &h.secret_id == secret_id)
        {
            if existing.revoked {
                return Err(SecretLifecycleError::Vault(SecretError::Revoked {
                    secret_id: secret_id.as_str().to_string(),
                    generation: existing.generation,
                }));
            }
            return Err(SecretLifecycleError::Vault(SecretError::InvalidInput {
                detail: format!(
                    "destination store already holds secret '{}' at generation {}",
                    secret_id, existing.generation
                ),
            }));
        }

        let fetched = self.store.fetch(source_cx, secret_id)?;
        let (src_handle, secret_bytes) = fetched.into_parts();
        let audit_handle = audit_handle_for_secret(secret_id, &src_handle.scope);
        let dst_handle = destination
            .store
            .store(destination_cx, secret_id, secret_bytes)?;

        // Fence any active source lease once migrated.
        self.revoke_active_lease_for_handle(&audit_handle);

        let (src_seq, _) = self.commit_audit(
            authority,
            tree,
            correlation.clone(),
            &audit_handle,
            src_handle.scope.scope_digest(),
            SecretLifecycleOp::Migrate.to_audit_op(),
            true,
            source_cx.now(),
            "migrated_secret_out",
        )?;
        let (dst_seq, _) = destination.commit_audit(
            authority,
            tree,
            correlation,
            &audit_handle,
            dst_handle.scope.scope_digest(),
            SecretLifecycleOp::Migrate.to_audit_op(),
            true,
            destination_cx.now(),
            "migrated_secret_in",
        )?;

        let mut enc = CanonicalEncoder::new();
        enc.text(MIGRATION_RECEIPT_TAG);
        enc.text(self.store.backend_kind().as_str());
        enc.text(destination.store.backend_kind().as_str());
        enc.text(&audit_handle);
        enc.digest(src_handle.scope.scope_digest());
        enc.u64(src_handle.generation);
        enc.u64(dst_handle.generation);
        enc.u64(src_seq);
        enc.u64(dst_seq);
        enc.bool(false); // contains_secret_bytes == false
        let migration_digest = ContentDigest::sha256(&enc.finish());

        Ok(SecretMigrationReceipt {
            source_backend: self.store.backend_kind(),
            destination_backend: destination.store.backend_kind(),
            audit_handle_id: audit_handle,
            scope_digest: src_handle.scope.scope_digest(),
            source_generation: src_handle.generation,
            destination_generation: dst_handle.generation,
            source_audit_sequence: src_seq,
            destination_audit_sequence: dst_seq,
            contains_secret_bytes: false,
            migration_digest,
        })
    }

    fn verify_leased_fence(
        &mut self,
        leased: &LeasedSecret,
        cx: &SecretAccessCx,
    ) -> Result<(), SecretLifecycleError> {
        if cx.now().0 < leased.issued_at.0 {
            if let Err(rev_err @ SecretLifecycleError::Vault(SecretError::Revoked { .. })) =
                self.verify_leased_secret_active(leased, cx)
            {
                return Err(rev_err);
            }
            let code = if leased.handle().scope.adapter_family() == AdapterFamily::SemanticObserver
            {
                ERR_OBSERVER_LEASE_EXPIRED_001
            } else {
                ERR_SECRET_LEASE_INVALID_001
            };
            return Err(SecretLifecycleError::Vault(SecretError::LeaseInvalid {
                code,
                reason: "secret lease evaluated before issued_at (now precedes lease issue time)"
                    .to_owned(),
            }));
        }
        if let Err(err) = self
            .leases
            .check_fence(&leased.lease_resource, leased.fence, cx.now())
        {
            if let Err(rev_err @ SecretLifecycleError::Vault(SecretError::Revoked { .. })) =
                self.verify_leased_secret_active(leased, cx)
            {
                return Err(rev_err);
            }
            return Err(map_lease_fence_error(leased, err));
        }
        Ok(())
    }

    fn verify_leased_secret_active(
        &self,
        leased: &LeasedSecret,
        cx: &SecretAccessCx,
    ) -> Result<(), SecretLifecycleError> {
        if cx.scope() != &leased.handle().scope {
            return Err(SecretLifecycleError::Vault(SecretError::ScopeMismatch {
                secret_id: leased.secret_id.as_str().to_string(),
                expected_scope_digest: leased.handle().scope.scope_digest(),
                requested_scope_digest: cx.scope().scope_digest(),
            }));
        }
        let handles = self.store.list_handles(cx)?;
        let current = handles
            .iter()
            .find(|h| h.secret_id == leased.secret_id)
            .ok_or_else(|| {
                SecretLifecycleError::Vault(SecretError::NotFound {
                    secret_id: leased.secret_id.as_str().to_string(),
                })
            })?;
        if current.revoked {
            return Err(SecretLifecycleError::Vault(SecretError::Revoked {
                secret_id: leased.secret_id.as_str().to_string(),
                generation: current.generation,
            }));
        }
        if current.generation != leased.borrowed_generation {
            return Err(SecretLifecycleError::StaleGeneration {
                audit_handle_id: leased.audit_handle_id.clone(),
                expected: leased.borrowed_generation,
                actual: current.generation,
            });
        }
        Ok(())
    }

    fn verify_runtime_authority(
        &self,
        authority: &AuthorityCx,
        tree: &RegionTree,
        cx: &SecretAccessCx,
        allow_during_cancel: bool,
    ) -> Result<(), SecretLifecycleError> {
        let cancel_requested = authority.is_cancel_requested(tree)?;
        if cancel_requested && !allow_during_cancel {
            return Err(SecretLifecycleError::Vault(SecretError::Cancelled {
                reason: "runtime region cancellation requested".to_string(),
            }));
        }
        let node =
            tree.get(authority.region())
                .map_err(|e| SecretLifecycleError::AuthorityDenied {
                    detail: format!("region lookup failed: {e}"),
                })?;
        if cx.authority().principal != node.authority.principal {
            return Err(SecretLifecycleError::AuthorityDenied {
                detail: "SecretAccessCx principal disagrees with bound AuthorityCx region"
                    .to_string(),
            });
        }
        let required_grant = required_runtime_grant(cx.scope().adapter_family());
        authority.require_grant(required_grant)?;
        Ok(())
    }

    fn preflight_audit(
        &self,
        authority: &AuthorityCx,
        tree: &RegionTree,
        correlation: &CorrelationContext,
        recorded_at: TimestampNs,
    ) -> Result<(), SecretLifecycleError> {
        // Verify authority binding, correlation/region alignment, monotone clock, chain integrity,
        // zero active sink faults, and available capacity BEFORE mutating vault or lease state!
        self.audit
            .preflight_consequential(authority, tree, correlation, recorded_at)?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn commit_audit(
        &mut self,
        authority: &AuthorityCx,
        tree: &RegionTree,
        correlation: CorrelationContext,
        audit_handle_id: &str,
        scope_digest: ContentDigest,
        operation: SecretAccessOp,
        granted: bool,
        recorded_at: TimestampNs,
        note: &str,
    ) -> Result<(u64, ContentDigest), SecretLifecycleError> {
        let outcome = self.audit.append(
            authority,
            tree,
            &mut self.gate,
            AuditAppendRequest {
                correlation,
                action: AuditActionKind::SecretAccessMetadata {
                    secret_handle_id: audit_handle_id.to_string(),
                    scope_digest,
                    operation,
                    granted,
                },
                consequence: AuditConsequence::Consequential,
                retention: RetentionClass::AuditImmutable,
                recorded_at,
                raw_note: note.to_string(),
            },
        )?;
        match outcome {
            AuditAppendOutcome::Committed(entry) => Ok((entry.sequence, entry.entry_digest)),
            AuditAppendOutcome::DegradedReadOnly { fault, .. } => {
                Err(SecretLifecycleError::AuditFailClosed {
                    detail: format!("consequential secret operation degraded on {fault}"),
                })
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn record_denial_best_effort(
        &mut self,
        authority: &AuthorityCx,
        tree: &RegionTree,
        audit_handle_id: &str,
        scope_digest: ContentDigest,
        correlation: CorrelationContext,
        recorded_at: TimestampNs,
        note: &str,
    ) -> Result<(), SecretLifecycleError> {
        // Avoid mutating fail-closed refusal counters when a denial itself cannot be logged
        // due to a pre-existing fault, foreign region, or clock regression.
        if self
            .audit
            .preflight_consequential(authority, tree, &correlation, recorded_at)
            .is_err()
        {
            return Ok(());
        }
        let _ = self.audit.append(
            authority,
            tree,
            &mut self.gate,
            AuditAppendRequest {
                correlation,
                action: AuditActionKind::SecretAccessMetadata {
                    secret_handle_id: audit_handle_id.to_string(),
                    scope_digest,
                    operation: SecretAccessOp::Denied,
                    granted: false,
                },
                consequence: AuditConsequence::Consequential,
                retention: RetentionClass::AuditImmutable,
                recorded_at,
                raw_note: note.to_string(),
            },
        )?;
        Ok(())
    }

    fn revoke_active_lease_for_handle(&mut self, audit_handle: &str) {
        let lease_resource = format!("secret-lease:{audit_handle}");
        if let Some(lease_id) = self.active_leases.remove(&lease_resource) {
            let _ = self.leases.revoke(&lease_id);
        }
    }

    fn check_idempotency(
        &self,
        key: Option<&IdempotencyKey>,
        fingerprint: ContentDigest,
    ) -> Result<Option<SecretLifecycleReceipt>, SecretLifecycleError> {
        let Some(k) = key else {
            return Ok(None);
        };
        if let Some(retained) = self.idempotency.get(k.as_str()) {
            if retained.fingerprint != fingerprint {
                return Err(SecretLifecycleError::IdempotencyConflict {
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
        receipt: SecretLifecycleReceipt,
    ) {
        let Some(k) = key else {
            return;
        };
        let key_str = k.as_str().to_string();
        if !self.idempotency.contains_key(&key_str) {
            if self.idempotency_order.len() >= MAX_RETAINED_SECRET_IDEMPOTENCY
                && let Some(oldest) = self.idempotency_order.pop_front()
            {
                self.idempotency.remove(&oldest);
            }
            self.idempotency_order.push_back(key_str.clone());
        }
        self.idempotency.insert(
            key_str,
            RetainedIdempotency {
                fingerprint,
                receipt,
            },
        );
    }
}

/// Deterministic zero-secret test/documentation fixture containing ONLY non-secret handles,
/// scopes, backend descriptors, and canonical digests — guaranteed free of credentials.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ZeroSecretFixture {
    /// Stable fixture identifier.
    pub fixture_id: String,
    /// Synthetic non-secret handles (`vault-handle:sha256:...` + scope digest).
    pub handle_descriptors: Vec<(String, AdapterFamily, ContentDigest)>,
    /// Structural invariant: contains zero real or raw secret bytes (`true`).
    pub zero_secret_verified: bool,
    /// Canonical bytes of this fixture (verified clean by `CanaryLeakScanner` and `PrivacyRedactionGate`).
    pub canonical_bytes: Vec<u8>,
    /// SHA-256 fixture commitment digest.
    pub fixture_digest: ContentDigest,
}

impl ZeroSecretFixture {
    /// Builds and scans a canonical zero-secret fixture set across representative adapter families.
    pub fn build(
        fixture_id: impl Into<String>,
        scanner: &CanaryLeakScanner,
        gate: &PrivacyRedactionGate,
    ) -> Result<Self, SecretLifecycleError> {
        let fixture_id = fixture_id.into();
        validate_id(&fixture_id).map_err(|err| {
            SecretLifecycleError::Vault(SecretError::InvalidInput {
                detail: format!("invalid fixture_id: {err}"),
            })
        })?;
        let pairs = [
            (
                AdapterFamily::Rtsp,
                "secret:rtsp:fixture-cam-01",
                "sensor:fixture-cam-01",
                "rtsp://192.0.2.10:554/stream1",
            ),
            (
                AdapterFamily::AlertWebhook,
                "secret:webhook:fixture-ops",
                "webhook:fixture-ops",
                "https://hooks.example.invalid/v1/fss",
            ),
            (
                AdapterFamily::ArchiveS3,
                "secret:archive:fixture-cold",
                "bucket:fixture-cold",
                "https://s3.example.invalid/fss-cold",
            ),
        ];

        let mut descriptors = Vec::with_capacity(pairs.len());
        let mut enc = CanonicalEncoder::new();
        enc.text(ZERO_SECRET_FIXTURE_TAG);
        enc.text(&fixture_id);
        enc.u64(pairs.len() as u64);
        for (family, sid, target, endpoint) in pairs {
            let id = SecretId::parse(sid)?;
            let scope = SecretScope::new(family, target, endpoint)?;
            let audit_handle = audit_handle_for_secret(&id, &scope);
            let scope_digest = scope.scope_digest();
            enc.text(&audit_handle);
            enc.text(family.as_str());
            enc.digest(scope_digest);
            descriptors.push((audit_handle, family, scope_digest));
        }
        let canonical_bytes = enc.finish_checked().map_err(|e| {
            SecretLifecycleError::Vault(SecretError::InvalidInput {
                detail: e.to_string(),
            })
        })?;

        // Prove zero leaks against BOTH CanaryLeakScanner and PrivacyRedactionGate!
        scanner
            .assert_clean("zero_secret_fixture", &canonical_bytes)
            .map_err(|report| {
                SecretLifecycleError::Vault(SecretError::InvalidInput {
                    detail: report.to_string(),
                })
            })?;
        gate.assert_binary_surface_clean("zero_secret_fixture", &canonical_bytes)?;

        let fixture_digest = ContentDigest::sha256(&canonical_bytes);
        Ok(Self {
            fixture_id,
            handle_descriptors: descriptors,
            zero_secret_verified: true,
            canonical_bytes,
            fixture_digest,
        })
    }
}

fn map_lease_fence_error(leased: &LeasedSecret, err: LeaseError) -> SecretLifecycleError {
    if leased.handle().scope.adapter_family() == AdapterFamily::SemanticObserver {
        SecretLifecycleError::Vault(SecretError::LeaseInvalid {
            code: ERR_OBSERVER_LEASE_EXPIRED_001,
            reason: err.to_string(),
        })
    } else {
        SecretLifecycleError::Lease(err)
    }
}

fn compute_op_fingerprint(
    op: SecretLifecycleOp,
    audit_handle_id: &str,
    scope_digest: ContentDigest,
    expected_generation: Option<u64>,
) -> ContentDigest {
    let mut enc = CanonicalEncoder::new();
    enc.text(LIFECYCLE_RECEIPT_TAG);
    enc.text("idempotency");
    enc.text(op.as_str());
    enc.text(audit_handle_id);
    enc.digest(scope_digest);
    match expected_generation {
        Some(g) => {
            enc.bool(true);
            enc.u64(g);
        }
        None => enc.bool(false),
    }
    ContentDigest::sha256(&enc.finish())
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

/// Checks if a [`AuditSinkFault`] is currently blocking audited commits (re-exported helper for callers).
pub fn set_audit_sink_fault<S: SecretStore>(
    provider: &mut AuditedSecretProvider<S>,
    fault: Option<AuditSinkFault>,
) {
    provider.audit_log_mut().set_sink_fault(fault);
}

#[cfg(test)]
mod tests {
    use super::*;
    use fss_core::{BudgetVector, OperationId, RegionKind, RootAuthoritySpec};

    #[test]
    fn required_runtime_grant_maps_every_adapter_family() {
        assert_eq!(
            required_runtime_grant(AdapterFamily::Rtsp),
            RuntimeGrant::AdapterAuth
        );
        assert_eq!(
            required_runtime_grant(AdapterFamily::AlertWebhook),
            RuntimeGrant::AlertCommit
        );
        assert_eq!(
            required_runtime_grant(AdapterFamily::ArchiveS3),
            RuntimeGrant::ObjectPublish
        );
        assert_eq!(
            required_runtime_grant(AdapterFamily::StorageKek),
            RuntimeGrant::RepairCommit
        );
        assert_eq!(
            required_runtime_grant(AdapterFamily::OperatorSession),
            RuntimeGrant::ObserveStatus
        );
        assert_eq!(
            required_runtime_grant(AdapterFamily::SemanticObserver),
            RuntimeGrant::OBSERVER_AUTH_GRANT
        );
        assert_eq!(
            required_runtime_grant(AdapterFamily::SemanticObserver),
            RuntimeGrant::AdapterAuth
        );
    }

    #[test]
    fn secret_lease_fence_enforces_900s_ttl_half_open_expiry_rotation_and_revocation() {
        let issued = TimestampNs(10_000_000_000);
        let max_ttl = i128::from(MAX_SECRET_LEASE_TTL_NS);
        assert_eq!(MAX_SECRET_LEASE_TTL_NS, 900 * 1_000_000_000);
        let expires = TimestampNs(issued.0 + max_ttl);

        // Strict half-open `[issued, expires)` with exact 900s TTL.
        assert!(is_secret_lease_valid(1, issued, expires, 1, false, issued));
        assert!(is_secret_lease_valid(
            1,
            issued,
            expires,
            1,
            false,
            TimestampNs(expires.0 - 1)
        ));
        assert!(!is_secret_lease_valid(
            1,
            issued,
            expires,
            1,
            false,
            TimestampNs(issued.0 - 1)
        ));
        assert!(!is_secret_lease_valid(
            1, issued, expires, 1, false, expires
        ));

        // TTL strictly exceeding 900s, zero TTL, inverted window, or overflow rejected.
        assert!(!is_secret_lease_valid(
            1,
            issued,
            TimestampNs(issued.0 + max_ttl + 1),
            1,
            false,
            issued
        ));
        assert!(!is_secret_lease_valid(1, issued, issued, 1, false, issued));
        assert!(!is_secret_lease_valid(
            1,
            issued,
            TimestampNs(issued.0 - 1),
            1,
            false,
            issued
        ));
        assert!(!is_secret_lease_valid(
            1,
            TimestampNs(i128::MIN),
            TimestampNs(i128::MAX),
            1,
            false,
            TimestampNs(0)
        ));

        // Rotation generation bump, zero generation, and revocation immediately fence lease.
        assert!(!is_secret_lease_valid(1, issued, expires, 2, false, issued));
        assert!(!is_secret_lease_valid(2, issued, expires, 1, false, issued));
        assert!(!is_secret_lease_valid(0, issued, expires, 0, false, issued));
        assert!(!is_secret_lease_valid(1, issued, expires, 1, true, issued));
    }

    #[test]
    fn semantic_observer_vault_refuses_cross_family_and_cross_scheme_and_fences_leases()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::fs;
        use std::sync::atomic::{AtomicU64, Ordering};

        use fss_core::{ClockBasis, ContextAuthority};

        use crate::crypto::{KdfParams, LabEntropy};
        use crate::local_vault::LocalEncryptedVault;
        use crate::scope::{
            CAP_SECRET_READ_001, CAP_SECRET_ROTATE_001, CAP_SECRET_WRITE_001,
            canonicalize_observer_endpoint_scope,
        };

        static SEQ: AtomicU64 = AtomicU64::new(1);
        let dir = std::env::temp_dir().join(format!(
            "fss-vault-observer-scope-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&dir)?;

        let result = (|| -> Result<(), Box<dyn std::error::Error>> {
            let pass = SecretBytes::from_slice(b"TEST-CANARY-VAULT-PASS-0000")?;
            let key_v1 = SecretBytes::from_slice(b"TEST-CANARY-OBSERVER-KEY-0001")?;
            let key_v2 = SecretBytes::from_slice(b"TEST-CANARY-OBSERVER-KEY-0002")?;

            let https_scope_str =
                canonicalize_observer_endpoint_scope("https://gateway.respan.ai/api/v1/systemone")?;
            let wss_scope_str =
                canonicalize_observer_endpoint_scope("wss://gateway.respan.ai/api/v1/systemone")?;

            let scope_https = SecretScope::new(
                AdapterFamily::SemanticObserver,
                "observer:respan",
                https_scope_str.as_str(),
            )?;
            let scope_wss = SecretScope::new(
                AdapterFamily::SemanticObserver,
                "observer:respan",
                wss_scope_str.as_str(),
            )?;
            let secret_id = SecretId::parse("secret:observer:respan")?;

            let make_cx = |scope: SecretScope, caps: &[&str], now: TimestampNs| {
                let budget = BudgetVector::builder().bytes(4096).build()?;
                let auth = ContextAuthority::new_root(RootAuthoritySpec {
                    trace_id: "trace:observer:test".to_string(),
                    operation_id: OperationId::parse("op:observer:test")?,
                    principal: "principal:observer-test".to_string(),
                    capabilities: caps.iter().map(|c| (*c).to_string()).collect(),
                    deadline: None,
                    priority: 1,
                    budgets: budget,
                    privacy_scope: "privacy:site".to_string(),
                    retention_scope: "retention:audit".to_string(),
                    anchor_universe: scope.scope_digest(),
                    generation: 1,
                })?;
                Ok::<SecretAccessCx, Box<dyn std::error::Error>>(SecretAccessCx::new(
                    auth, scope, now,
                )?)
            };

            let t0 = TimestampNs(1_000_000_000);
            let mut vault = LocalEncryptedVault::open_with_entropy(
                dir.join("vault"),
                KdfParams::for_testing(1)?,
                LabEntropy::from_seed([0x42_u8; 32]),
            );
            vault.initialize(&pass)?;

            let write_cx = make_cx(scope_https.clone(), &[CAP_SECRET_WRITE_001], t0)?;
            let stored = vault.store(&write_cx, &secret_id, key_v1.clone())?;
            assert_eq!(stored.generation, 1);

            // Cross-family fetch refusals (same target and canonical endpoint).
            for foreign_family in [
                AdapterFamily::Rtsp,
                AdapterFamily::AlertWebhook,
                AdapterFamily::ArchiveS3,
                AdapterFamily::StorageKek,
            ] {
                let foreign_scope =
                    SecretScope::new(foreign_family, "observer:respan", https_scope_str.as_str())?;
                let foreign_cx = make_cx(foreign_scope, &[CAP_SECRET_READ_001], t0)?;
                let err = vault.fetch(&foreign_cx, &secret_id);
                assert!(
                    matches!(err, Err(SecretError::ScopeMismatch { .. })),
                    "expected ScopeMismatch for foreign family {foreign_family}"
                );
            }

            // Cross-scheme fetch refusal (`wss://` vs stored `https://`).
            let wss_cx = make_cx(scope_wss, &[CAP_SECRET_READ_001], t0)?;
            assert!(matches!(
                vault.fetch(&wss_cx, &secret_id),
                Err(SecretError::ScopeMismatch { .. })
            ));

            // Exact scope fetch succeeds.
            let read_cx = make_cx(scope_https.clone(), &[CAP_SECRET_READ_001], t0)?;
            let fetched = vault.fetch(&read_cx, &secret_id)?;
            assert_eq!(fetched.secret(), &key_v1);

            // Audited borrow + LeasedSecret fence check under Option A `OBSERVER_AUTH_GRANT`.
            let budget = BudgetVector::builder().bytes(4096).build()?;
            let region = RegionId::new("region:observer-unit")?;
            let (authority, tree) = AuthorityCx::root(
                RootAuthoritySpec {
                    trace_id: "trace:observer:audit".to_string(),
                    operation_id: OperationId::parse("op:observer:audit")?,
                    principal: "principal:observer-test".to_string(),
                    capabilities: vec![RuntimeGrant::OBSERVER_AUTH_GRANT.as_str().to_string()],
                    deadline: None,
                    priority: 1,
                    budgets: budget,
                    privacy_scope: "privacy:site".to_string(),
                    retention_scope: "retention:audit".to_string(),
                    anchor_universe: scope_https.scope_digest(),
                    generation: 1,
                },
                region.clone(),
                RegionKind::Process,
                budget,
                t0,
            )?;
            let mut provider = AuditedSecretProvider::open(vault, "audit:observer-unit", 64)?;
            let corr = |req: &str| {
                CorrelationContext::new(req, region.clone(), ClockBasis::UtcDisciplined, 1_000)
            };

            let (leased, _receipt) = provider.borrow_leased(
                &authority,
                &tree,
                &read_cx,
                &secret_id,
                Some(1),
                MAX_SECRET_LEASE_TTL_NS,
                corr("req:obs-borrow-1")?,
            )?;
            let expiry = TimestampNs(t0.0 + i128::from(MAX_SECRET_LEASE_TTL_NS));
            assert_eq!(leased.issued_at(), t0);
            assert_eq!(leased.expires_at(), expiry);

            // Clock regression (`now = issued_at - 1`) fails closed BEFORE invoking `f`.
            let early_cx = make_cx(
                scope_https.clone(),
                &[CAP_SECRET_READ_001],
                TimestampNs(t0.0 - 1),
            )?;
            let mut closure_invoked = false;
            let early_err =
                provider.use_leased_secret(&leased, &authority, &tree, &early_cx, |_| {
                    closure_invoked = true;
                });
            assert!(
                !closure_invoked,
                "secret bytes must not be yielded before issued_at"
            );
            let Err(early_err) = early_err else {
                return Err("expected refusal for now = issued_at - 1".into());
            };
            assert!(
                matches!(
                    &early_err,
                    SecretLifecycleError::Vault(SecretError::LeaseInvalid {
                        code: ERR_OBSERVER_LEASE_EXPIRED_001,
                        ..
                    })
                ),
                "expected LeaseInvalid for now = issued_at - 1, got {early_err:?}"
            );
            assert_eq!(early_err.error_id(), ERR_OBSERVER_LEASE_EXPIRED_001);
            assert_eq!(early_err.recovery_class(), RecoveryClass::RefreshAndRetry);
            // Evaluating at exact `issued_at` (`t0`) still succeeds.
            let matched =
                provider
                    .use_leased_secret(&leased, &authority, &tree, &read_cx, |b| b == &key_v1)?;
            assert!(matched);

            assert!(leased.is_lease_valid_at(1, false, TimestampNs(expiry.0 - 1)));
            assert!(
                leased
                    .check_lease_valid(1, false, TimestampNs(expiry.0 - 1))
                    .is_ok()
            );

            // Strict 900s boundary expiry reports `ERR-OBSERVER-LEASE-EXPIRED-001`.
            assert!(!leased.is_lease_valid_at(1, false, expiry));
            let Err(expired_err) = leased.check_lease_valid(1, false, expiry) else {
                return Err("expected ERR-OBSERVER-LEASE-EXPIRED-001 at 900s boundary".into());
            };
            assert!(
                matches!(
                    &expired_err,
                    SecretError::LeaseInvalid {
                        code: ERR_OBSERVER_LEASE_EXPIRED_001,
                        ..
                    }
                ),
                "expected LeaseInvalid at 900s boundary, got {expired_err:?}"
            );
            assert_eq!(expired_err.error_id(), ERR_OBSERVER_LEASE_EXPIRED_001);
            assert_eq!(expired_err.recovery_class(), RecoveryClass::RefreshAndRetry);

            // Rotate bumps generation to 2 and immediately fences generation-1 lease.
            let t1 = TimestampNs(t0.0 + 1_000_000);
            let rot_cx = make_cx(
                scope_https.clone(),
                &[CAP_SECRET_READ_001, CAP_SECRET_ROTATE_001],
                t1,
            )?;
            let rot_receipt = provider.rotate_audited(
                &authority,
                &tree,
                &rot_cx,
                &secret_id,
                Some(1),
                key_v2,
                corr("req:obs-rotate-1")?,
                None,
                ResourcePressure::Nominal,
            )?;
            assert_eq!(rot_receipt.generation, 2);
            assert!(!leased.is_lease_valid_at(2, false, t1));
            let Err(superseded_err) = leased.check_lease_valid(2, false, t1) else {
                return Err("expected superseded observer lease refusal".into());
            };
            assert_eq!(superseded_err.error_id(), ERR_OBSERVER_LEASE_EXPIRED_001);
            assert_eq!(
                superseded_err.recovery_class(),
                RecoveryClass::RefreshAndRetry
            );
            let Err(fenced_err) =
                provider.use_leased_secret(&leased, &authority, &tree, &rot_cx, |_| ())
            else {
                return Err("expected fenced observer lease refusal via use_leased_secret".into());
            };
            assert_eq!(fenced_err.error_id(), ERR_OBSERVER_LEASE_EXPIRED_001);
            assert_eq!(fenced_err.recovery_class(), RecoveryClass::RefreshAndRetry);

            // Expired observer lease via `use_leased_secret` and `renew_lease` yields typed code,
            // and `renew_lease` before `issued_at` fails closed with the same typed code.
            let t2 = TimestampNs(t1.0 + 1_000_000);
            let borrow_v2_cx = make_cx(scope_https.clone(), &[CAP_SECRET_READ_001], t2)?;
            let (mut leased_v2, _) = provider.borrow_leased(
                &authority,
                &tree,
                &borrow_v2_cx,
                &secret_id,
                Some(2),
                MAX_SECRET_LEASE_TTL_NS,
                corr("req:obs-borrow-2")?,
            )?;
            let v2_early_cx = make_cx(
                scope_https.clone(),
                &[CAP_SECRET_READ_001],
                TimestampNs(t2.0 - 1),
            )?;
            let Err(v2_early_renew_err) = provider.renew_lease(
                &mut leased_v2,
                &authority,
                &tree,
                &v2_early_cx,
                MAX_SECRET_LEASE_TTL_NS,
                corr("req:obs-renew-early")?,
            ) else {
                return Err("expected renew_lease refusal for now = issued_at - 1".into());
            };
            assert!(matches!(
                &v2_early_renew_err,
                SecretLifecycleError::Vault(SecretError::LeaseInvalid {
                    code: ERR_OBSERVER_LEASE_EXPIRED_001,
                    ..
                })
            ));
            assert_eq!(
                v2_early_renew_err.error_id(),
                ERR_OBSERVER_LEASE_EXPIRED_001
            );
            assert_eq!(
                v2_early_renew_err.recovery_class(),
                RecoveryClass::RefreshAndRetry
            );
            let v2_expiry_cx = make_cx(
                scope_https.clone(),
                &[CAP_SECRET_READ_001],
                leased_v2.expires_at(),
            )?;
            let Err(v2_expired_err) =
                provider.use_leased_secret(&leased_v2, &authority, &tree, &v2_expiry_cx, |_| ())
            else {
                return Err("expected expired observer lease refusal via use_leased_secret".into());
            };
            assert!(matches!(
                &v2_expired_err,
                SecretLifecycleError::Vault(SecretError::LeaseInvalid {
                    code: ERR_OBSERVER_LEASE_EXPIRED_001,
                    ..
                })
            ));
            assert_eq!(v2_expired_err.error_id(), ERR_OBSERVER_LEASE_EXPIRED_001);
            assert_eq!(
                v2_expired_err.recovery_class(),
                RecoveryClass::RefreshAndRetry
            );
            let Err(v2_expired_renew_err) = provider.renew_lease(
                &mut leased_v2,
                &authority,
                &tree,
                &v2_expiry_cx,
                MAX_SECRET_LEASE_TTL_NS,
                corr("req:obs-renew-expired")?,
            ) else {
                return Err("expected expired observer lease refusal via renew_lease".into());
            };
            assert!(matches!(
                &v2_expired_renew_err,
                SecretLifecycleError::Vault(SecretError::LeaseInvalid {
                    code: ERR_OBSERVER_LEASE_EXPIRED_001,
                    ..
                })
            ));
            assert_eq!(
                v2_expired_renew_err.error_id(),
                ERR_OBSERVER_LEASE_EXPIRED_001
            );
            assert_eq!(
                v2_expired_renew_err.recovery_class(),
                RecoveryClass::RefreshAndRetry
            );

            // Revocation fails closed with `SecretError::Revoked` (`NeverUnchanged`), never masked
            // as `LeaseInvalid` (`RefreshAndRetry`) on `use_leased_secret` or `renew_lease`.
            assert!(!leased.is_lease_valid_at(1, true, t1));
            assert!(matches!(
                leased.check_lease_valid(2, true, t1),
                Err(SecretError::Revoked { .. })
            ));
            let t3 = TimestampNs(leased_v2.expires_at().0 + 1_000_000);
            let borrow_v3_cx = make_cx(scope_https.clone(), &[CAP_SECRET_READ_001], t3)?;
            let (mut leased_v3, _) = provider.borrow_leased(
                &authority,
                &tree,
                &borrow_v3_cx,
                &secret_id,
                Some(2),
                MAX_SECRET_LEASE_TTL_NS,
                corr("req:obs-borrow-3")?,
            )?;
            let t4 = TimestampNs(t3.0 + 1_000_000);
            let rev_cx = make_cx(
                scope_https.clone(),
                &[
                    CAP_SECRET_READ_001,
                    CAP_SECRET_WRITE_001,
                    CAP_SECRET_ROTATE_001,
                ],
                t4,
            )?;
            let rev_receipt = provider.revoke_audited(
                &authority,
                &tree,
                &rev_cx,
                &secret_id,
                corr("req:obs-revoke-1")?,
                None,
            )?;
            assert!(rev_receipt.revoked);
            let Err(use_rev_err) =
                provider.use_leased_secret(&leased_v3, &authority, &tree, &rev_cx, |_| ())
            else {
                return Err("expected SecretError::Revoked via use_leased_secret".into());
            };
            assert!(
                matches!(
                    &use_rev_err,
                    SecretLifecycleError::Vault(SecretError::Revoked { generation: 2, .. })
                ),
                "expected SecretError::Revoked, got {use_rev_err:?}"
            );
            assert_eq!(use_rev_err.error_id(), crate::error::ERR_SECRET_REVOKED_001);
            assert_eq!(use_rev_err.recovery_class(), RecoveryClass::NeverUnchanged);

            let Err(renew_rev_err) = provider.renew_lease(
                &mut leased_v3,
                &authority,
                &tree,
                &rev_cx,
                MAX_SECRET_LEASE_TTL_NS,
                corr("req:obs-renew-revoked")?,
            ) else {
                return Err("expected SecretError::Revoked via renew_lease".into());
            };
            assert!(
                matches!(
                    &renew_rev_err,
                    SecretLifecycleError::Vault(SecretError::Revoked { generation: 2, .. })
                ),
                "expected SecretError::Revoked, got {renew_rev_err:?}"
            );
            assert_eq!(
                renew_rev_err.error_id(),
                crate::error::ERR_SECRET_REVOKED_001
            );
            assert_eq!(
                renew_rev_err.recovery_class(),
                RecoveryClass::NeverUnchanged
            );

            // A lease that already expired at `t2 + 900s` (and transitioned via `use_leased_secret`)
            // before `revoke_audited` — as well as pre-`issued_at` checks and earlier rotated
            // handles — MUST still report `SecretError::Revoked` (`NeverUnchanged`) post-revocation.
            let expired_post_rev_results = [
                (
                    "expired use_leased_secret at expiry",
                    provider.use_leased_secret(
                        &leased_v2,
                        &authority,
                        &tree,
                        &v2_expiry_cx,
                        |_| (),
                    ),
                ),
                (
                    "expired use_leased_secret after revoke",
                    provider.use_leased_secret(&leased_v2, &authority, &tree, &rev_cx, |_| ()),
                ),
                (
                    "pre-issued_at use_leased_secret after revoke",
                    provider.use_leased_secret(&leased_v2, &authority, &tree, &v2_early_cx, |_| ()),
                ),
                (
                    "rotated gen-1 use_leased_secret after revoke",
                    provider.use_leased_secret(&leased, &authority, &tree, &rev_cx, |_| ()),
                ),
                (
                    "expired renew_lease after revoke",
                    provider
                        .renew_lease(
                            &mut leased_v2,
                            &authority,
                            &tree,
                            &v2_expiry_cx,
                            MAX_SECRET_LEASE_TTL_NS,
                            corr("req:obs-renew-expired-revoked")?,
                        )
                        .map(|_| ()),
                ),
                (
                    "pre-issued_at renew_lease after revoke",
                    provider
                        .renew_lease(
                            &mut leased_v2,
                            &authority,
                            &tree,
                            &v2_early_cx,
                            MAX_SECRET_LEASE_TTL_NS,
                            corr("req:obs-renew-early-revoked")?,
                        )
                        .map(|_| ()),
                ),
            ];
            for (label, outcome) in expired_post_rev_results {
                let Err(err) = outcome else {
                    return Err(format!("expected SecretError::Revoked for {label}").into());
                };
                assert!(
                    matches!(
                        &err,
                        SecretLifecycleError::Vault(SecretError::Revoked { generation: 2, .. })
                    ),
                    "expected SecretError::Revoked for {label}, got {err:?}"
                );
                assert_eq!(err.error_id(), crate::error::ERR_SECRET_REVOKED_001);
                assert_eq!(err.recovery_class(), RecoveryClass::NeverUnchanged);
            }
            Ok(())
        })();

        let _ = fs::remove_dir_all(&dir);
        result
    }

    #[test]
    fn zero_secret_fixture_is_deterministic_and_clean() -> Result<(), Box<dyn std::error::Error>> {
        let mut scanner = CanaryLeakScanner::new();
        scanner.register_bytes("real_cam_pass", b"UltraSecretLiveCam9981")?;
        let mut gate = PrivacyRedactionGate::new();
        gate.register_canary("real_cam_pass", b"UltraSecretLiveCam9981")?;

        let f1 = ZeroSecretFixture::build("fixture:doc006:v1", &scanner, &gate)?;
        let f2 = ZeroSecretFixture::build("fixture:doc006:v1", &scanner, &gate)?;
        assert!(f1.zero_secret_verified);
        assert_eq!(f1.fixture_digest, f2.fixture_digest);
        assert_eq!(f1.handle_descriptors.len(), 3);

        // Sanity-check diagnostic redaction on a crafted error containing a secret canary.
        let err = SecretLifecycleError::AuthorityDenied {
            detail: "rtsp://admin:UltraSecretLiveCam9981@10.0.0.5/live refused".to_string(),
        };
        let redacted = err.redacted_diagnostic(&mut gate);
        assert!(!redacted.contains("UltraSecretLiveCam9981"));
        scanner.assert_clean("redacted_diag", redacted.as_bytes())?;
        Ok(())
    }

    #[test]
    fn audit_handle_never_exposes_raw_secret_prefix() -> Result<(), Box<dyn std::error::Error>> {
        let id = SecretId::parse("secret:rtsp:cam-front")?;
        let scope = SecretScope::new(AdapterFamily::Rtsp, "sensor:cam-front", "rtsp://10.0.0.1")?;
        let handle = audit_handle_for_secret(&id, &scope);
        assert!(handle.starts_with("vault-handle:sha256:"));
        assert!(!handle.contains("secret:"));
        let gate = PrivacyRedactionGate::new();
        gate.assert_surface_clean("audit_handle", handle.as_bytes())?;

        // Check AuthorityCx smoke construction compiles cleanly.
        let budget = BudgetVector::builder().bytes(1024).build()?;
        let spec = RootAuthoritySpec {
            trace_id: "trace:lifecycle:unit".to_string(),
            operation_id: OperationId::parse("op:lifecycle:unit")?,
            principal: "principal:alice".to_string(),
            capabilities: vec![RuntimeGrant::AdapterAuth.as_str().to_string()],
            deadline: None,
            priority: 1,
            budgets: budget,
            privacy_scope: "privacy:site".to_string(),
            retention_scope: "retention:audit".to_string(),
            anchor_universe: ContentDigest::sha256(b"site"),
            generation: 1,
        };
        let (_cx, _tree) = AuthorityCx::root(
            spec,
            RegionId::new("region:vault-unit")?,
            RegionKind::Process,
            budget,
            TimestampNs(1_000),
        )?;
        Ok(())
    }
}
