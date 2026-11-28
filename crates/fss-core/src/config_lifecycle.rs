#![forbid(unsafe_code)]
//! Versioned immutable configuration generations, dry-run migrations, atomic rollback,
//! opaque secret references, owner-authorized device onboarding/enrollment/revocation,
//! capability grant/revocation, deployment profile selection, and generated examples
//! (`DOC-018` / `fss-x4a.5.18`).
//!
//! ## Architectural invariants
//!
//! - **Witnessed immutable generations:** every configuration change produces a new
//!   content-addressed generation (`SCHEMA-DOMAIN-CONFIG-GENERATION-001`); `"latest"` aliases
//!   and silent in-place mutation are forbidden.
//! - **Zero plaintext secrets:** configuration carries opaque [`SecretRef`] handles only;
//!   raw passwords, tokens, API keys, PEM blocks, and credentialed URIs are refused fail-closed.
//! - **Two-phase dry-run migration & rollback:** [`ConfigLifecycleManager::dry_run_migration`]
//!   computes an explicit [`MigrationPlan`] (`SCHEMA-DOMAIN-CONFIG-MIGRATION-PLAN-001`) with
//!   authority/privacy/retention diffs without mutating active state; [`ConfigLifecycleManager::apply_migration`]
//!   revalidates exact head generation, authority capability, resource pressure, cancellation,
//!   and appends to [`AppendOnlyAuditLog`] (fail-closed if audit sink unavailable).
//! - **Owner-authorized enrollment & tombstoned revocation:** device onboarding requires a
//!   bounded [`DeviceOwnershipProof`] and explicit effect authority; revoked devices and revoked
//!   capability grants remain permanently tombstoned and cannot be silently resurrected.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::effect::EffectAuthority;
use crate::telemetry::{
    AppendOnlyAuditLog, AuditActionKind, AuditAppendParams, AuditOutcome, CorrelationContext,
    TelemetryError, TelemetryPrivacyClass, validate_privacy_safe_text,
};
use crate::{CanonicalEncoder, ContentDigest, OperationId, ResourcePressure, TimestampNs};

/// Registered digest domain for immutable configuration generations
/// (`SCHEMA-DOMAIN-CONFIG-GENERATION-001`).
pub const CONFIG_GENERATION_DOMAIN: &str = "fss.config.generation.v1";

/// Registered digest domain for sealed dry-run migration plans
/// (`SCHEMA-DOMAIN-CONFIG-MIGRATION-PLAN-001`).
pub const CONFIG_MIGRATION_PLAN_DOMAIN: &str = "fss.config.migration_plan.v1";

/// Required capability to prepare or apply configuration migrations.
pub const CAP_CONFIG_MIGRATE: &str = "CAP-CONFIG-MIGRATE-001";
/// Required capability to roll back a configuration generation.
pub const CAP_CONFIG_ROLLBACK: &str = "CAP-CONFIG-ROLLBACK-001";
/// Required capability to enroll or revoke owner-authorized devices.
pub const CAP_DEVICE_ENROLL: &str = "CAP-DEVICE-ENROLL-001";
/// Required capability to grant or revoke scoped capabilities.
pub const CAP_AUTHORITY_ADMIN: &str = "CAP-AUTHORITY-ADMIN-001";

/// Hard upper bound on enrolled devices per config generation.
pub const MAX_ENROLLED_DEVICES: usize = 256;
/// Hard upper bound on secret references per config generation.
pub const MAX_SECRET_REFS: usize = 512;
/// Hard upper bound on capability grants per config generation.
pub const MAX_CAPABILITY_GRANTS: usize = 512;
/// Hard upper bound on retained rollback generations.
pub const MAX_CONFIG_ROLLBACK_DEPTH: usize = 32;
/// Hard upper bound on concurrently retained dry-run migration plans.
pub const MAX_PREPARED_MIGRATION_PLANS: usize = 64;
/// Hard upper bound on retained applied operation idempotency records.
pub const MAX_APPLIED_OPERATIONS: usize = 4096;
/// Hard upper bound on label byte length.
pub const MAX_CONFIG_LABEL_BYTES: usize = 128;

/// Explicit version tag for configuration schemas (unknown versions fail closed).
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum ConfigSchemaVersion {
    /// Initial frozen schema v1.
    V1,
    /// Extended schema v2 (adds strict air-gap and anti-rollback floor fields).
    V2,
    /// Unknown or future schema version (refused fail-closed).
    Unsupported(u32),
}

impl ConfigSchemaVersion {
    /// Numeric schema version tag.
    #[must_use]
    pub const fn as_u32(self) -> u32 {
        match self {
            Self::V1 => 1,
            Self::V2 => 2,
            Self::Unsupported(v) => v,
        }
    }

    /// True iff this runtime supports validating and activating this schema version.
    #[must_use]
    pub const fn is_supported(self) -> bool {
        matches!(self, Self::V1 | Self::V2)
    }
}

/// Registered deployment operational profile.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum DeploymentProfile {
    /// Standard owner-operated private property deployment.
    OwnerPrivateSite,
    /// Air-gapped high-assurance site (strict offline, mandatory masks).
    HardenedAirGapped,
    /// Sealed laboratory qualification profile (isolated fixtures only).
    LaboratoryQualification,
    /// Resource-constrained edge host with tighter adapter/retention bounds.
    EdgeResourceConstrained,
}

impl DeploymentProfile {
    /// Stable canonical identifier.
    #[must_use]
    pub const fn stable_id(self) -> &'static str {
        match self {
            Self::OwnerPrivateSite => "profile.owner_private_site",
            Self::HardenedAirGapped => "profile.hardened_air_gapped",
            Self::LaboratoryQualification => "profile.laboratory_qualification",
            Self::EdgeResourceConstrained => "profile.edge_resource_constrained",
        }
    }

    /// Canonical tag byte.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::OwnerPrivateSite => 1,
            Self::HardenedAirGapped => 2,
            Self::LaboratoryQualification => 3,
            Self::EdgeResourceConstrained => 4,
        }
    }

    /// Maximum permitted retention window in days for this profile.
    #[must_use]
    pub const fn max_retention_days(self) -> u32 {
        match self {
            Self::OwnerPrivateSite => 365,
            Self::HardenedAirGapped => 730,
            Self::LaboratoryQualification => 30,
            Self::EdgeResourceConstrained => 90,
        }
    }
}

/// Opaque reference to an externally managed secret (NEVER carries plaintext credentials!).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SecretRef {
    /// Logical secret store namespace (e.g. `"vault:site-local"`).
    pub vault_namespace: String,
    /// Opaque key slot identifier (e.g. `"cam-east-rtsp-cred"`).
    pub key_id: String,
    /// Immutable secret version pin (`>= 1`).
    pub version_pin: u64,
    /// Digest of the access policy restricting which adapter capability may read this secret.
    pub policy_digest: ContentDigest,
    /// Last rotation timestamp.
    pub rotated_at: TimestampNs,
    /// True iff this secret version has been permanently revoked.
    pub revoked: bool,
}

impl SecretRef {
    /// Validates bounds, forbids `"latest"` aliases, and ensures ZERO plaintext credentials appear
    /// in any field.
    pub fn validate(&self) -> Result<(), ConfigError> {
        validate_safe_label("secret_ref.vault_namespace", &self.vault_namespace)?;
        if contains_latest_alias(&self.vault_namespace) {
            return Err(ConfigError::ForbiddenLatestAlias(
                self.vault_namespace.clone(),
            ));
        }
        validate_safe_label("secret_ref.key_id", &self.key_id)?;
        if contains_latest_alias(&self.key_id) {
            return Err(ConfigError::ForbiddenLatestAlias(self.key_id.clone()));
        }
        if self.version_pin == 0 {
            return Err(ConfigError::InvalidField {
                field: "secret_ref.version_pin",
                detail: "must be >= 1".to_owned(),
            });
        }
        Ok(())
    }

    fn encode_into(&self, enc: &mut CanonicalEncoder) {
        enc.text(&self.vault_namespace);
        enc.text(&self.key_id);
        enc.u64(self.version_pin);
        enc.digest(self.policy_digest);
        enc.i128(self.rotated_at.0);
        enc.bool(self.revoked);
    }
}

/// Enrollment lifecycle state of one owner-authorized device.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum EnrollmentState {
    /// Verified ownership proof; device is active within its exact adapter capability.
    Enrolled,
    /// Permanently revoked tombstone; cannot be silently resurrected.
    Revoked,
}

impl EnrollmentState {
    /// Canonical tag byte.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::Enrolled => 1,
            Self::Revoked => 2,
        }
    }
}

/// Explicit owner-authorized proof required to onboard a device (`DOC-018` security boundary).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeviceOwnershipProof {
    /// Stable device identifier.
    pub device_id: String,
    /// Exact adapter capability family (e.g. `"ADP-RTSP-001"`).
    pub adapter_id: String,
    /// Digest of the hardware serial / MAC / TLS certificate fingerprint.
    pub hardware_fingerprint_digest: ContentDigest,
    /// Principal asserting physical ownership or explicit test authorization.
    pub owner_principal: String,
    /// Digest of the local physical/LAN challenge-response attestation artifact.
    pub ownership_attestation_digest: ContentDigest,
    /// Opaque secret reference slot bound strictly to this device's adapter capability.
    pub secret_ref_key: String,
    /// Explicit confirmation that onboarding stayed strictly within owner-authorized scope.
    pub owner_authorized_verified: bool,
}

impl DeviceOwnershipProof {
    /// Validates ownership proof fields fail-closed.
    pub fn validate(&self) -> Result<(), ConfigError> {
        validate_safe_label("device.device_id", &self.device_id)?;
        validate_safe_label("device.adapter_id", &self.adapter_id)?;
        validate_safe_label("device.owner_principal", &self.owner_principal)?;
        validate_safe_label("device.secret_ref_key", &self.secret_ref_key)?;
        if !self.owner_authorized_verified {
            return Err(ConfigError::OwnershipProofInvalid(
                "owner_authorized_verified must be true (security boundary)".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Immutable record of an enrolled or tombstoned device inside a config generation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EnrolledDevice {
    /// Stable device identifier.
    pub device_id: String,
    /// Bound adapter capability family.
    pub adapter_id: String,
    /// Hardware fingerprint digest.
    pub hardware_fingerprint_digest: ContentDigest,
    /// Owner principal who attested ownership.
    pub owner_principal: String,
    /// Ownership attestation artifact digest.
    pub ownership_attestation_digest: ContentDigest,
    /// Bound opaque secret reference key (must exist in `secret_refs`).
    pub secret_ref_key: String,
    /// Enrollment state (`Enrolled` or terminal tombstone `Revoked`).
    pub state: EnrollmentState,
    /// Enrollment timestamp.
    pub enrolled_at: TimestampNs,
    /// Optional revocation timestamp.
    pub revoked_at: Option<TimestampNs>,
}

impl EnrolledDevice {
    fn encode_into(&self, enc: &mut CanonicalEncoder) {
        enc.text(&self.device_id);
        enc.text(&self.adapter_id);
        enc.digest(self.hardware_fingerprint_digest);
        enc.text(&self.owner_principal);
        enc.digest(self.ownership_attestation_digest);
        enc.text(&self.secret_ref_key);
        enc.u8(self.state.tag());
        enc.i128(self.enrolled_at.0);
        match self.revoked_at {
            Some(ts) => {
                enc.bool(true);
                enc.i128(ts.0);
            }
            None => enc.bool(false),
        }
    }
}

/// Lifecycle state of a scoped capability grant.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum GrantLifecycleState {
    /// Active within `[granted_at, expires_at]`.
    Active,
    /// Permanently revoked tombstone.
    Revoked,
}

impl GrantLifecycleState {
    /// Canonical tag byte.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::Active => 1,
            Self::Revoked => 2,
        }
    }
}

/// Explicit scoped capability grant bound to a principal, capability, scope, and expiration.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CapabilityGrantRecord {
    /// Stable grant identifier.
    pub grant_id: String,
    /// Grantee principal.
    pub principal: String,
    /// Exact registered capability ID (wildcard `"*"` forbidden!).
    pub capability: String,
    /// Exact privacy/resource scope label.
    pub scope: String,
    /// Current lifecycle state (`Active` or terminal tombstone `Revoked`).
    pub state: GrantLifecycleState,
    /// Issue timestamp.
    pub granted_at: TimestampNs,
    /// Expiration timestamp (`>= granted_at`).
    pub expires_at: TimestampNs,
}

impl CapabilityGrantRecord {
    /// Validates grant bounds and refuses wildcard or ambient capabilities.
    pub fn validate(&self) -> Result<(), ConfigError> {
        validate_safe_label("grant.grant_id", &self.grant_id)?;
        validate_safe_label("grant.principal", &self.principal)?;
        validate_safe_label("grant.capability", &self.capability)?;
        validate_safe_label("grant.scope", &self.scope)?;
        if self.capability.contains('*') || self.capability.eq_ignore_ascii_case("all") {
            return Err(ConfigError::WildcardCapabilityForbidden(
                self.capability.clone(),
            ));
        }
        if self.expires_at < self.granted_at {
            return Err(ConfigError::InvalidField {
                field: "grant.expires_at",
                detail: "expires_at cannot precede granted_at".to_owned(),
            });
        }
        Ok(())
    }

    /// True iff the grant is `Active` and unexpired at `now`.
    #[must_use]
    pub fn is_effective_at(&self, now: TimestampNs) -> bool {
        self.state == GrantLifecycleState::Active
            && now >= self.granted_at
            && now <= self.expires_at
    }

    fn encode_into(&self, enc: &mut CanonicalEncoder) {
        enc.text(&self.grant_id);
        enc.text(&self.principal);
        enc.text(&self.capability);
        enc.text(&self.scope);
        enc.u8(self.state.tag());
        enc.i128(self.granted_at.0);
        enc.i128(self.expires_at.0);
    }
}

/// Complete schema-validated configuration generation specification.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConfigGenerationSpec {
    /// Explicit configuration schema version.
    pub schema_version: ConfigSchemaVersion,
    /// Stable immutable generation identifier (never `"latest"`).
    pub generation_id: String,
    /// Strictly positive monotonic generation order (`>= 1`).
    pub sequence_order: u64,
    /// Active deployment profile.
    pub profile: DeploymentProfile,
    /// Configured source retention window in days (bounded by profile).
    pub retention_days: u32,
    /// True iff privacy masks are mandatory prior to perception/export.
    pub require_privacy_masks: bool,
    /// MUST be `true`: runtime model weight downloads are strictly prohibited.
    pub require_offline_models: bool,
    /// Registered opaque secret references (`key -> SecretRef`).
    pub secret_refs: BTreeMap<String, SecretRef>,
    /// Enrolled and tombstoned devices (`device_id -> EnrolledDevice`).
    pub devices: BTreeMap<String, EnrolledDevice>,
    /// Scoped capability grants and tombstones (`grant_id -> CapabilityGrantRecord`).
    pub capability_grants: BTreeMap<String, CapabilityGrantRecord>,
}

impl ConfigGenerationSpec {
    /// Generates a deterministic, schema-valid, secret-free example for `OwnerPrivateSite`.
    #[must_use]
    pub fn example_owner_private_site(now: TimestampNs) -> Self {
        let mut secret_refs = BTreeMap::new();
        secret_refs.insert(
            "cam-front-rtsp".to_owned(),
            SecretRef {
                vault_namespace: "vault:local-systemd-cred".to_owned(),
                key_id: "cam-front-rtsp-v1".to_owned(),
                version_pin: 1,
                policy_digest: ContentDigest::sha256(b"policy:adp-rtsp-001"),
                rotated_at: now,
                revoked: false,
            },
        );
        let mut devices = BTreeMap::new();
        devices.insert(
            "cam:front-porch".to_owned(),
            EnrolledDevice {
                device_id: "cam:front-porch".to_owned(),
                adapter_id: "ADP-RTSP-001".to_owned(),
                hardware_fingerprint_digest: ContentDigest::sha256(b"hw:front-porch:fp1"),
                owner_principal: "operator:homeowner".to_owned(),
                ownership_attestation_digest: ContentDigest::sha256(b"attest:front-porch:lan"),
                secret_ref_key: "cam-front-rtsp".to_owned(),
                state: EnrollmentState::Enrolled,
                enrolled_at: now,
                revoked_at: None,
            },
        );
        let mut capability_grants = BTreeMap::new();
        capability_grants.insert(
            "grant:owner-query".to_owned(),
            CapabilityGrantRecord {
                grant_id: "grant:owner-query".to_owned(),
                principal: "agent:night-watch".to_owned(),
                capability: "CAP-AGENT-QUERY-001".to_owned(),
                scope: "site:home".to_owned(),
                state: GrantLifecycleState::Active,
                granted_at: now,
                expires_at: TimestampNs(now.0.saturating_add(86_400_000_000_000)),
            },
        );
        Self {
            schema_version: ConfigSchemaVersion::V2,
            generation_id: "cfg:owner-private:v1".to_owned(),
            sequence_order: 1,
            profile: DeploymentProfile::OwnerPrivateSite,
            retention_days: 30,
            require_privacy_masks: true,
            require_offline_models: true,
            secret_refs,
            devices,
            capability_grants,
        }
    }

    /// Generates a deterministic, schema-valid, secret-free example for `HardenedAirGapped`.
    #[must_use]
    pub fn example_hardened_air_gapped(now: TimestampNs) -> Self {
        let mut spec = Self::example_owner_private_site(now);
        spec.generation_id = "cfg:air-gapped:v1".to_owned();
        spec.profile = DeploymentProfile::HardenedAirGapped;
        spec.retention_days = 180;
        spec.require_privacy_masks = true;
        spec.require_offline_models = true;
        spec
    }

    /// Validates schema version, bounds, anti-`"latest"`, profile rules, secret hygiene,
    /// referential integrity (`device.secret_ref_key` exists), and grant rules.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if !self.schema_version.is_supported() {
            return Err(ConfigError::UnsupportedSchemaVersion(
                self.schema_version.as_u32(),
            ));
        }
        validate_safe_label("generation_id", &self.generation_id)?;
        if contains_latest_alias(&self.generation_id) {
            return Err(ConfigError::ForbiddenLatestAlias(
                self.generation_id.clone(),
            ));
        }
        if self.sequence_order == 0 {
            return Err(ConfigError::InvalidField {
                field: "sequence_order",
                detail: "must be >= 1".to_owned(),
            });
        }
        if !self.require_offline_models {
            return Err(ConfigError::InvalidField {
                field: "require_offline_models",
                detail: "offline model verification is mandatory (MODEL-INV-007)".to_owned(),
            });
        }
        if self.retention_days == 0 || self.retention_days > self.profile.max_retention_days() {
            return Err(ConfigError::InvalidField {
                field: "retention_days",
                detail: format!(
                    "must be in 1..={} for profile {}",
                    self.profile.max_retention_days(),
                    self.profile.stable_id()
                ),
            });
        }
        if self.profile == DeploymentProfile::HardenedAirGapped && !self.require_privacy_masks {
            return Err(ConfigError::InvalidField {
                field: "require_privacy_masks",
                detail: "HardenedAirGapped profile mandates privacy masks".to_owned(),
            });
        }
        if self.secret_refs.len() > MAX_SECRET_REFS {
            return Err(ConfigError::CapacityExceeded {
                bound: "MAX_SECRET_REFS",
                limit: MAX_SECRET_REFS,
            });
        }
        if self.devices.len() > MAX_ENROLLED_DEVICES {
            return Err(ConfigError::CapacityExceeded {
                bound: "MAX_ENROLLED_DEVICES",
                limit: MAX_ENROLLED_DEVICES,
            });
        }
        if self.capability_grants.len() > MAX_CAPABILITY_GRANTS {
            return Err(ConfigError::CapacityExceeded {
                bound: "MAX_CAPABILITY_GRANTS",
                limit: MAX_CAPABILITY_GRANTS,
            });
        }
        for (k, sref) in &self.secret_refs {
            validate_safe_label("secret_refs.key", k)?;
            sref.validate()?;
        }
        for (did, dev) in &self.devices {
            validate_safe_label("devices.key", did)?;
            if did != &dev.device_id {
                return Err(ConfigError::InvalidField {
                    field: "devices.device_id",
                    detail: "map key must match EnrolledDevice.device_id".to_owned(),
                });
            }
            validate_safe_label("devices.adapter_id", &dev.adapter_id)?;
            validate_safe_label("devices.owner_principal", &dev.owner_principal)?;
            validate_safe_label("devices.secret_ref_key", &dev.secret_ref_key)?;
            if dev.state == EnrollmentState::Enrolled && dev.revoked_at.is_some() {
                return Err(ConfigError::InvalidField {
                    field: "devices.revoked_at",
                    detail: "enrolled device cannot carry a revoked_at timestamp".to_owned(),
                });
            }
            if let Some(revoked_at) = dev.revoked_at
                && revoked_at < dev.enrolled_at
            {
                return Err(ConfigError::InvalidField {
                    field: "devices.revoked_at",
                    detail: "revoked_at cannot precede enrolled_at".to_owned(),
                });
            }
            let Some(sref) = self.secret_refs.get(&dev.secret_ref_key) else {
                return Err(ConfigError::InvalidField {
                    field: "devices.secret_ref_key",
                    detail: format!(
                        "device '{}' references unknown secret_ref '{}'",
                        dev.device_id, dev.secret_ref_key
                    ),
                });
            };
            if dev.state == EnrollmentState::Enrolled && sref.revoked {
                return Err(ConfigError::InvalidField {
                    field: "devices.secret_ref_key",
                    detail: format!(
                        "enrolled device '{}' cannot bind to revoked secret_ref '{}'",
                        dev.device_id, dev.secret_ref_key
                    ),
                });
            }
        }
        for (gid, grant) in &self.capability_grants {
            if gid != &grant.grant_id {
                return Err(ConfigError::InvalidField {
                    field: "capability_grants.grant_id",
                    detail: "map key must match CapabilityGrantRecord.grant_id".to_owned(),
                });
            }
            grant.validate()?;
        }
        Ok(())
    }

    /// Computes the canonical digest over every field under `CONFIG_GENERATION_DOMAIN`.
    #[must_use]
    pub fn generation_digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text(CONFIG_GENERATION_DOMAIN);
        enc.u32(self.schema_version.as_u32());
        enc.text(&self.generation_id);
        enc.u64(self.sequence_order);
        enc.u8(self.profile.tag());
        enc.u32(self.retention_days);
        enc.bool(self.require_privacy_masks);
        enc.bool(self.require_offline_models);
        enc.u64(self.secret_refs.len() as u64);
        for (k, v) in &self.secret_refs {
            enc.text(k);
            v.encode_into(&mut enc);
        }
        enc.u64(self.devices.len() as u64);
        for (k, v) in &self.devices {
            enc.text(k);
            v.encode_into(&mut enc);
        }
        enc.u64(self.capability_grants.len() as u64);
        for (k, v) in &self.capability_grants {
            enc.text(k);
            v.encode_into(&mut enc);
        }
        ContentDigest::sha256(&enc.finish())
    }
}

/// Typed fail-closed errors emitted by configuration, migration, enrollment, and revocation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ConfigError {
    /// Unsupported or unknown configuration schema version.
    UnsupportedSchemaVersion(u32),
    /// Floating `"latest"` alias is prohibited.
    ForbiddenLatestAlias(String),
    /// Plaintext secret, credentialed URI, or raw media attempted inside config.
    PlaintextSecretForbidden {
        /// Field name.
        field: &'static str,
        /// Pattern category (never echoes the secret!).
        category: &'static str,
    },
    /// Invalid field value or referential integrity violation.
    InvalidField {
        /// Field name.
        field: &'static str,
        /// Machine-readable detail.
        detail: String,
    },
    /// Wildcard or ambient capability refused.
    WildcardCapabilityForbidden(String),
    /// Device ownership proof failed validation.
    OwnershipProofInvalid(String),
    /// Caller lacked required explicit `EffectAuthority` capability or lease fence regressed.
    AuthorityRefused(String),
    /// Prepared migration or request targeted a stale generation digest or order.
    StaleGeneration {
        /// Current active generation digest.
        current_digest: ContentDigest,
        /// Stale expected digest supplied by caller.
        supplied_digest: ContentDigest,
    },
    /// Target generation violated the monotonic anti-rollback floor.
    AntiRollbackRefused {
        /// Candidate order.
        candidate_order: u64,
        /// Minimum allowed order.
        minimum_order: u64,
    },
    /// Attempted to resurrect a permanently tombstoned revoked device or capability grant.
    TombstoneResurrectionRefused {
        /// Kind (`"device"` or `"grant"`).
        kind: &'static str,
        /// Tombstoned identifier.
        id: String,
    },
    /// Unknown migration plan digest.
    UnknownMigrationPlan(ContentDigest),
    /// Non-emergency migration refused under critical resource pressure.
    PressureRefused(ResourcePressure),
    /// Cooperative cancellation drained before commit.
    Cancelled(&'static str),
    /// No eligible rollback generation available.
    NoRollbackTarget,
    /// Capacity bound reached.
    CapacityExceeded {
        /// Bound name.
        bound: &'static str,
        /// Configured limit.
        limit: usize,
    },
    /// Audit write failed closed — consequential config mutation aborted!
    AuditFailedClosed(TelemetryError),
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedSchemaVersion(v) => write!(f, "unsupported config schema v{v}"),
            Self::ForbiddenLatestAlias(raw) => write!(f, "forbidden floating alias '{raw}'"),
            Self::PlaintextSecretForbidden { field, category } => {
                write!(f, "plaintext secret ({category}) forbidden in '{field}'")
            }
            Self::InvalidField { field, detail } => write!(f, "invalid {field}: {detail}"),
            Self::WildcardCapabilityForbidden(cap) => {
                write!(f, "wildcard/ambient capability '{cap}' forbidden")
            }
            Self::OwnershipProofInvalid(msg) => write!(f, "ownership proof invalid: {msg}"),
            Self::AuthorityRefused(msg) => write!(f, "authority refused: {msg}"),
            Self::StaleGeneration {
                current_digest,
                supplied_digest,
            } => write!(
                f,
                "stale config generation: current {current_digest}, supplied {supplied_digest}"
            ),
            Self::AntiRollbackRefused {
                candidate_order,
                minimum_order,
            } => write!(
                f,
                "anti-rollback floor refused order {candidate_order} < min {minimum_order}"
            ),
            Self::TombstoneResurrectionRefused { kind, id } => {
                write!(f, "cannot resurrect revoked {kind} tombstone '{id}'")
            }
            Self::UnknownMigrationPlan(d) => write!(f, "unknown migration plan digest {d}"),
            Self::PressureRefused(p) => {
                write!(f, "resource pressure '{}' refused migration", p.as_str())
            }
            Self::Cancelled(op) => write!(f, "config operation '{op}' cancelled cleanly"),
            Self::NoRollbackTarget => write!(f, "no eligible rollback config generation retained"),
            Self::CapacityExceeded { bound, limit } => {
                write!(f, "config bound '{bound}' exceeded (max {limit})")
            }
            Self::AuditFailedClosed(e) => write!(f, "audit failed closed: {e}"),
        }
    }
}

impl std::error::Error for ConfigError {}

fn contains_latest_alias(val: &str) -> bool {
    val.to_ascii_lowercase()
        .split([':', '/', '-', '_', '.'])
        .any(|tok| tok == "latest")
}

fn validate_safe_label(field: &'static str, val: &str) -> Result<(), ConfigError> {
    if val.trim().is_empty() {
        return Err(ConfigError::InvalidField {
            field,
            detail: "must be non-empty".to_owned(),
        });
    }
    validate_privacy_safe_text(field, val, MAX_CONFIG_LABEL_BYTES).map_err(|err| match err {
        TelemetryError::ProhibitedContentLeak { field, category } => {
            ConfigError::PlaintextSecretForbidden { field, category }
        }
        other => ConfigError::InvalidField {
            field,
            detail: other.to_string(),
        },
    })
}

/// Explicit summary of authority, privacy, retention, device, and grant deltas between two generations.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MigrationDiff {
    /// True iff schema version changes (`V1 -> V2`, etc.).
    pub schema_upgraded: bool,
    /// True iff deployment profile changes.
    pub profile_changed: bool,
    /// True iff retention window or privacy mask requirement changes.
    pub privacy_or_retention_changed: bool,
    /// True iff any capability grant or device enrollment changes.
    pub authority_surface_changed: bool,
    /// Devices newly enrolled in target.
    pub added_devices: Vec<String>,
    /// Devices newly revoked in target.
    pub revoked_devices: Vec<String>,
    /// Capability grants newly added in target.
    pub added_grants: Vec<String>,
    /// Capability grants newly revoked in target.
    pub revoked_grants: Vec<String>,
}

/// Sealed, non-mutating dry-run migration plan (`SCHEMA-DOMAIN-CONFIG-MIGRATION-PLAN-001`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MigrationPlan {
    /// Source active generation digest observed during dry-run.
    pub source_digest: ContentDigest,
    /// Target candidate generation digest.
    pub target_digest: ContentDigest,
    /// Target immutable generation spec.
    pub target_spec: ConfigGenerationSpec,
    /// Explicit authority/privacy/retention diff.
    pub diff: MigrationDiff,
    /// Caller timestamp when planned.
    pub planned_at: TimestampNs,
    /// Canonical plan digest under `CONFIG_MIGRATION_PLAN_DOMAIN`.
    pub plan_digest: ContentDigest,
}

impl MigrationPlan {
    fn compute_digest(
        source_digest: ContentDigest,
        target_digest: ContentDigest,
        diff: &MigrationDiff,
        planned_at: TimestampNs,
    ) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text(CONFIG_MIGRATION_PLAN_DOMAIN);
        enc.digest(source_digest);
        enc.digest(target_digest);
        enc.bool(diff.schema_upgraded);
        enc.bool(diff.profile_changed);
        enc.bool(diff.privacy_or_retention_changed);
        enc.bool(diff.authority_surface_changed);
        enc.u64(diff.added_devices.len() as u64);
        for d in &diff.added_devices {
            enc.text(d);
        }
        enc.u64(diff.revoked_devices.len() as u64);
        for d in &diff.revoked_devices {
            enc.text(d);
        }
        enc.u64(diff.added_grants.len() as u64);
        for g in &diff.added_grants {
            enc.text(g);
        }
        enc.u64(diff.revoked_grants.len() as u64);
        for g in &diff.revoked_grants {
            enc.text(g);
        }
        enc.i128(planned_at.0);
        ContentDigest::sha256(&enc.finish())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum AppliedOperationKind {
    ApplyMigration(ContentDigest),
    Rollback,
}

/// Deterministic manager governing versioned config generations, dry-run migrations,
/// atomic rollback, device enrollment/revocation, capability grant/revocation, and
/// fail-closed audit logging.
#[derive(Clone, Debug)]
pub struct ConfigLifecycleManager {
    active: ConfigGenerationSpec,
    active_digest: ContentDigest,
    activation_epoch: u64,
    rollback_stack: Vec<ConfigGenerationSpec>,
    prepared_plans: BTreeMap<ContentDigest, MigrationPlan>,
    applied_operations: BTreeMap<OperationId, (AppliedOperationKind, ContentDigest)>,
    min_allowed_sequence_order: u64,
    highest_lease_fence: u64,
    revoked_device_tombstones: BTreeSet<String>,
    revoked_grant_tombstones: BTreeSet<String>,
}

impl ConfigLifecycleManager {
    /// Initializes a manager from an initial validated [`ConfigGenerationSpec`].
    pub fn bootstrap(initial: ConfigGenerationSpec) -> Result<Self, ConfigError> {
        initial.validate()?;
        let active_digest = initial.generation_digest();
        let mut revoked_device_tombstones = BTreeSet::new();
        for (id, dev) in &initial.devices {
            if dev.state == EnrollmentState::Revoked {
                revoked_device_tombstones.insert(id.clone());
            }
        }
        let mut revoked_grant_tombstones = BTreeSet::new();
        for (id, grant) in &initial.capability_grants {
            if grant.state == GrantLifecycleState::Revoked {
                revoked_grant_tombstones.insert(id.clone());
            }
        }
        Ok(Self {
            active: initial,
            active_digest,
            activation_epoch: 1,
            rollback_stack: Vec::new(),
            prepared_plans: BTreeMap::new(),
            applied_operations: BTreeMap::new(),
            min_allowed_sequence_order: 1,
            highest_lease_fence: 0,
            revoked_device_tombstones,
            revoked_grant_tombstones,
        })
    }

    /// Current active immutable generation spec.
    #[must_use]
    pub const fn active(&self) -> &ConfigGenerationSpec {
        &self.active
    }

    /// Canonical digest of the active generation.
    #[must_use]
    pub const fn active_digest(&self) -> ContentDigest {
        self.active_digest
    }

    /// Strictly monotonic activation epoch (`>= 1`).
    #[must_use]
    pub const fn activation_epoch(&self) -> u64 {
        self.activation_epoch
    }

    /// Retained prior rollback generations (most recent last).
    #[must_use]
    pub fn rollback_stack(&self) -> &[ConfigGenerationSpec] {
        &self.rollback_stack
    }

    fn check_authority(
        &self,
        authority: &EffectAuthority,
        required_cap: &str,
    ) -> Result<(), ConfigError> {
        if authority.capability != required_cap {
            return Err(ConfigError::AuthorityRefused(format!(
                "expected capability '{required_cap}', observed '{}'",
                authority.capability
            )));
        }
        if let Some(fence) = authority.lease_fence
            && fence < self.highest_lease_fence
        {
            return Err(ConfigError::AuthorityRefused(format!(
                "stale lease fence {fence} < highest {}",
                self.highest_lease_fence
            )));
        }
        Ok(())
    }

    fn record_lease_fence(&mut self, authority: &EffectAuthority) {
        if let Some(fence) = authority.lease_fence
            && fence > self.highest_lease_fence
        {
            self.highest_lease_fence = fence;
        }
    }

    fn check_tombstones(&self, candidate: &ConfigGenerationSpec) -> Result<(), ConfigError> {
        for (id, dev) in &candidate.devices {
            if self.revoked_device_tombstones.contains(id) && dev.state != EnrollmentState::Revoked
            {
                return Err(ConfigError::TombstoneResurrectionRefused {
                    kind: "device",
                    id: id.clone(),
                });
            }
        }
        for (id, grant) in &candidate.capability_grants {
            if self.revoked_grant_tombstones.contains(id)
                && grant.state != GrantLifecycleState::Revoked
            {
                return Err(ConfigError::TombstoneResurrectionRefused {
                    kind: "grant",
                    id: id.clone(),
                });
            }
        }
        Ok(())
    }

    /// Phase 1 (read-only dry-run): validates `candidate`, verifies tombstone monotonicity and
    /// anti-rollback floor, computes [`MigrationDiff`], and registers a sealed [`MigrationPlan`]
    /// without mutating active state.
    pub fn dry_run_migration(
        &mut self,
        candidate: ConfigGenerationSpec,
        authority: &EffectAuthority,
        now: TimestampNs,
    ) -> Result<MigrationPlan, ConfigError> {
        self.check_authority(authority, CAP_CONFIG_MIGRATE)?;
        candidate.validate()?;
        self.check_tombstones(&candidate)?;
        if candidate.sequence_order < self.min_allowed_sequence_order {
            return Err(ConfigError::AntiRollbackRefused {
                candidate_order: candidate.sequence_order,
                minimum_order: self.min_allowed_sequence_order,
            });
        }
        if candidate.sequence_order <= self.active.sequence_order {
            return Err(ConfigError::InvalidField {
                field: "sequence_order",
                detail: format!(
                    "migration target order {} must exceed active order {}",
                    candidate.sequence_order, self.active.sequence_order
                ),
            });
        }

        let added_devices: Vec<String> = candidate
            .devices
            .iter()
            .filter(|(id, d)| {
                d.state == EnrollmentState::Enrolled && !self.active.devices.contains_key(*id)
            })
            .map(|(id, _)| id.clone())
            .collect();
        let revoked_devices: Vec<String> = candidate
            .devices
            .iter()
            .filter(|(id, d)| {
                d.state == EnrollmentState::Revoked
                    && self
                        .active
                        .devices
                        .get(*id)
                        .is_some_and(|old| old.state == EnrollmentState::Enrolled)
            })
            .map(|(id, _)| id.clone())
            .collect();
        let added_grants: Vec<String> = candidate
            .capability_grants
            .iter()
            .filter(|(id, g)| {
                g.state == GrantLifecycleState::Active
                    && !self.active.capability_grants.contains_key(*id)
            })
            .map(|(id, _)| id.clone())
            .collect();
        let revoked_grants: Vec<String> = candidate
            .capability_grants
            .iter()
            .filter(|(id, g)| {
                g.state == GrantLifecycleState::Revoked
                    && self
                        .active
                        .capability_grants
                        .get(*id)
                        .is_some_and(|old| old.state == GrantLifecycleState::Active)
            })
            .map(|(id, _)| id.clone())
            .collect();

        let diff = MigrationDiff {
            schema_upgraded: candidate.schema_version != self.active.schema_version,
            profile_changed: candidate.profile != self.active.profile,
            privacy_or_retention_changed: candidate.retention_days != self.active.retention_days
                || candidate.require_privacy_masks != self.active.require_privacy_masks,
            authority_surface_changed: candidate.devices != self.active.devices
                || candidate.capability_grants != self.active.capability_grants,
            added_devices,
            revoked_devices,
            added_grants,
            revoked_grants,
        };

        let target_digest = candidate.generation_digest();
        let plan_digest =
            MigrationPlan::compute_digest(self.active_digest, target_digest, &diff, now);
        let plan = MigrationPlan {
            source_digest: self.active_digest,
            target_digest,
            target_spec: candidate,
            diff,
            planned_at: now,
            plan_digest,
        };
        if !self.prepared_plans.contains_key(&plan_digest)
            && self.prepared_plans.len() >= MAX_PREPARED_MIGRATION_PLANS
        {
            return Err(ConfigError::CapacityExceeded {
                bound: "MAX_PREPARED_MIGRATION_PLANS",
                limit: MAX_PREPARED_MIGRATION_PLANS,
            });
        }
        self.prepared_plans.insert(plan_digest, plan.clone());
        Ok(plan)
    }

    /// Phase 2 (witnessed commit): idempotently applies a prepared [`MigrationPlan`] after
    /// checking authority, cancellation, resource pressure, exact source anchor, and fail-closed
    /// audit logging.
    #[allow(clippy::too_many_arguments)]
    pub fn apply_migration(
        &mut self,
        operation_id: OperationId,
        plan_digest: ContentDigest,
        authority: &EffectAuthority,
        pressure: ResourcePressure,
        cancelled: bool,
        now: TimestampNs,
        audit: &mut AppendOnlyAuditLog,
        correlation: CorrelationContext,
    ) -> Result<ContentDigest, ConfigError> {
        self.check_authority(authority, CAP_CONFIG_MIGRATE)?;
        if let Some(&(kind, already)) = self.applied_operations.get(&operation_id) {
            if kind != AppliedOperationKind::ApplyMigration(plan_digest) {
                return Err(ConfigError::InvalidField {
                    field: "operation_id",
                    detail: "operation_id already committed for a different migration or operation"
                        .to_owned(),
                });
            }
            return Ok(already);
        }
        if cancelled {
            return Err(ConfigError::Cancelled("apply_migration"));
        }
        if matches!(pressure, ResourcePressure::Critical) {
            return Err(ConfigError::PressureRefused(pressure));
        }
        if self.applied_operations.len() >= MAX_APPLIED_OPERATIONS {
            return Err(ConfigError::CapacityExceeded {
                bound: "MAX_APPLIED_OPERATIONS",
                limit: MAX_APPLIED_OPERATIONS,
            });
        }
        let Some(plan) = self.prepared_plans.get(&plan_digest).cloned() else {
            return Err(ConfigError::UnknownMigrationPlan(plan_digest));
        };
        if plan.source_digest != self.active_digest {
            return Err(ConfigError::StaleGeneration {
                current_digest: self.active_digest,
                supplied_digest: plan.source_digest,
            });
        }
        if plan.target_spec.sequence_order < self.min_allowed_sequence_order {
            return Err(ConfigError::AntiRollbackRefused {
                candidate_order: plan.target_spec.sequence_order,
                minimum_order: self.min_allowed_sequence_order,
            });
        }
        self.check_tombstones(&plan.target_spec)?;

        // Fail-closed audit BEFORE flipping active generation!
        audit
            .append_consequential(AuditAppendParams {
                recorded_at: now,
                correlation,
                principal: authority.principal.clone(),
                capability: authority.capability.clone(),
                action: AuditActionKind::ConfigGenerationActivation,
                outcome: AuditOutcome::Allowed,
                target_digest: plan.target_digest,
                privacy_class: TelemetryPrivacyClass::InternalDiagnostic,
                detail: format!(
                    "applied config migration to {} (order={})",
                    plan.target_spec.generation_id, plan.target_spec.sequence_order
                ),
            })
            .map_err(ConfigError::AuditFailedClosed)?;

        self.record_lease_fence(authority);
        self.commit_active(plan.target_spec, plan.target_digest);
        self.applied_operations.insert(
            operation_id,
            (
                AppliedOperationKind::ApplyMigration(plan_digest),
                plan.target_digest,
            ),
        );
        self.prepared_plans.remove(&plan_digest);
        Ok(plan.target_digest)
    }

    /// Rolls back atomically to the most recently displaced healthy config generation.
    /// Remains admissible even under `ResourcePressure::Critical` (emergency recovery),
    /// while still enforcing authority, anti-rollback floor, tombstone preservation, and audit
    /// logging.
    pub fn rollback_to_previous(
        &mut self,
        operation_id: OperationId,
        authority: &EffectAuthority,
        now: TimestampNs,
        audit: &mut AppendOnlyAuditLog,
        correlation: CorrelationContext,
    ) -> Result<ContentDigest, ConfigError> {
        self.check_authority(authority, CAP_CONFIG_ROLLBACK)?;
        if let Some(&(kind, already)) = self.applied_operations.get(&operation_id) {
            if kind != AppliedOperationKind::Rollback {
                return Err(ConfigError::InvalidField {
                    field: "operation_id",
                    detail: "operation_id already committed for a non-rollback operation"
                        .to_owned(),
                });
            }
            return Ok(already);
        }
        if self.applied_operations.len() >= MAX_APPLIED_OPERATIONS {
            return Err(ConfigError::CapacityExceeded {
                bound: "MAX_APPLIED_OPERATIONS",
                limit: MAX_APPLIED_OPERATIONS,
            });
        }
        let Some(mut prev) = self.rollback_stack.last().cloned() else {
            return Err(ConfigError::NoRollbackTarget);
        };
        if prev.sequence_order < self.min_allowed_sequence_order {
            return Err(ConfigError::AntiRollbackRefused {
                candidate_order: prev.sequence_order,
                minimum_order: self.min_allowed_sequence_order,
            });
        }
        // Preserve tombstones across rollback so revoked devices/grants cannot come back!
        for id in &self.revoked_device_tombstones {
            if let Some(dev) = prev.devices.get_mut(id) {
                dev.state = EnrollmentState::Revoked;
                if dev.revoked_at.is_none() {
                    dev.revoked_at = Some(TimestampNs(now.0.max(dev.enrolled_at.0)));
                }
            }
        }
        // Keep secret_refs exclusively owned by revoked devices tombstoned across rollback.
        let active_secret_keys: BTreeSet<String> = prev
            .devices
            .values()
            .filter(|d| d.state == EnrollmentState::Enrolled)
            .map(|d| d.secret_ref_key.clone())
            .collect();
        for id in &self.revoked_device_tombstones {
            if let Some(dev) = prev.devices.get(id)
                && !active_secret_keys.contains(&dev.secret_ref_key)
                && let Some(sref) = prev.secret_refs.get_mut(&dev.secret_ref_key)
            {
                sref.revoked = true;
            }
        }
        for id in &self.revoked_grant_tombstones {
            if let Some(grant) = prev.capability_grants.get_mut(id) {
                grant.state = GrantLifecycleState::Revoked;
            }
        }
        prev.validate()?;
        let target_digest = prev.generation_digest();
        audit
            .append_consequential(AuditAppendParams {
                recorded_at: now,
                correlation,
                principal: authority.principal.clone(),
                capability: authority.capability.clone(),
                action: AuditActionKind::ConfigGenerationActivation,
                outcome: AuditOutcome::Allowed,
                target_digest,
                privacy_class: TelemetryPrivacyClass::InternalDiagnostic,
                detail: format!("rolled back config to {}", prev.generation_id),
            })
            .map_err(ConfigError::AuditFailedClosed)?;

        // Pop only after anti-rollback validation and fail-closed audit commit succeed.
        let _ = self.rollback_stack.pop();
        self.record_lease_fence(authority);
        self.active = prev;
        self.active_digest = target_digest;
        self.activation_epoch = self.activation_epoch.saturating_add(1);
        self.applied_operations.insert(
            operation_id,
            (AppliedOperationKind::Rollback, target_digest),
        );
        Ok(target_digest)
    }

    /// Onboards and enrolls an owner-authorized device into a new immutable config generation.
    pub fn enroll_device(
        &mut self,
        proof: DeviceOwnershipProof,
        authority: &EffectAuthority,
        now: TimestampNs,
        audit: &mut AppendOnlyAuditLog,
        correlation: CorrelationContext,
    ) -> Result<ContentDigest, ConfigError> {
        self.check_authority(authority, CAP_DEVICE_ENROLL)?;
        proof.validate()?;
        if self.revoked_device_tombstones.contains(&proof.device_id) {
            return Err(ConfigError::TombstoneResurrectionRefused {
                kind: "device",
                id: proof.device_id,
            });
        }
        if self.active.devices.contains_key(&proof.device_id) {
            return Err(ConfigError::InvalidField {
                field: "device_id",
                detail: format!("device '{}' is already enrolled", proof.device_id),
            });
        }
        let mut next = self.active.clone();
        next.sequence_order =
            next.sequence_order
                .checked_add(1)
                .ok_or(ConfigError::CapacityExceeded {
                    bound: "sequence_order_u64",
                    limit: usize::MAX,
                })?;
        next.generation_id = format!("cfg:gen-{}", next.sequence_order);
        next.devices.insert(
            proof.device_id.clone(),
            EnrolledDevice {
                device_id: proof.device_id.clone(),
                adapter_id: proof.adapter_id,
                hardware_fingerprint_digest: proof.hardware_fingerprint_digest,
                owner_principal: proof.owner_principal,
                ownership_attestation_digest: proof.ownership_attestation_digest,
                secret_ref_key: proof.secret_ref_key,
                state: EnrollmentState::Enrolled,
                enrolled_at: now,
                revoked_at: None,
            },
        );
        next.validate()?;
        let digest = next.generation_digest();
        audit
            .append_consequential(AuditAppendParams {
                recorded_at: now,
                correlation,
                principal: authority.principal.clone(),
                capability: authority.capability.clone(),
                action: AuditActionKind::DeviceGenerationActivation,
                outcome: AuditOutcome::Allowed,
                target_digest: digest,
                privacy_class: TelemetryPrivacyClass::InternalDiagnostic,
                detail: format!("enrolled owner-verified device {}", proof.device_id),
            })
            .map_err(ConfigError::AuditFailedClosed)?;
        self.record_lease_fence(authority);
        self.commit_active(next, digest);
        Ok(digest)
    }

    /// Permanently revokes an enrolled device and its bound secret reference, optionally bumping
    /// the anti-rollback floor so pre-revocation generations cannot be restored.
    #[allow(clippy::too_many_arguments)]
    pub fn revoke_device(
        &mut self,
        device_id: &str,
        authority: &EffectAuthority,
        bump_anti_rollback_floor: bool,
        now: TimestampNs,
        audit: &mut AppendOnlyAuditLog,
        correlation: CorrelationContext,
    ) -> Result<ContentDigest, ConfigError> {
        self.check_authority(authority, CAP_DEVICE_ENROLL)?;
        let mut next = self.active.clone();
        let Some(dev) = next.devices.get_mut(device_id) else {
            return Err(ConfigError::InvalidField {
                field: "device_id",
                detail: format!("unknown device '{device_id}'"),
            });
        };
        if dev.state == EnrollmentState::Revoked {
            return Err(ConfigError::InvalidField {
                field: "device_id",
                detail: format!("device '{device_id}' is already revoked"),
            });
        }
        dev.state = EnrollmentState::Revoked;
        dev.revoked_at = Some(now);
        let secret_key = dev.secret_ref_key.clone();
        if let Some(sref) = next.secret_refs.get_mut(&secret_key) {
            sref.revoked = true;
        }
        next.sequence_order =
            next.sequence_order
                .checked_add(1)
                .ok_or(ConfigError::CapacityExceeded {
                    bound: "sequence_order_u64",
                    limit: usize::MAX,
                })?;
        next.generation_id = format!("cfg:gen-{}", next.sequence_order);
        next.validate()?;
        let digest = next.generation_digest();
        audit
            .append_consequential(AuditAppendParams {
                recorded_at: now,
                correlation,
                principal: authority.principal.clone(),
                capability: authority.capability.clone(),
                action: AuditActionKind::DeviceGenerationActivation,
                outcome: AuditOutcome::Allowed,
                target_digest: digest,
                privacy_class: TelemetryPrivacyClass::ProtectedMetadata,
                detail: format!("revoked device {device_id} and secret slot {secret_key}"),
            })
            .map_err(ConfigError::AuditFailedClosed)?;
        self.record_lease_fence(authority);
        if bump_anti_rollback_floor {
            self.min_allowed_sequence_order = next.sequence_order;
        }
        self.commit_active(next, digest);
        Ok(digest)
    }

    /// Grants a scoped non-wildcard capability inside a new immutable config generation.
    pub fn grant_capability(
        &mut self,
        grant: CapabilityGrantRecord,
        authority: &EffectAuthority,
        now: TimestampNs,
        audit: &mut AppendOnlyAuditLog,
        correlation: CorrelationContext,
    ) -> Result<ContentDigest, ConfigError> {
        self.check_authority(authority, CAP_AUTHORITY_ADMIN)?;
        grant.validate()?;
        if grant.state != GrantLifecycleState::Active {
            return Err(ConfigError::InvalidField {
                field: "grant.state",
                detail: "new capability grant must start in Active state".to_owned(),
            });
        }
        if self.revoked_grant_tombstones.contains(&grant.grant_id) {
            return Err(ConfigError::TombstoneResurrectionRefused {
                kind: "grant",
                id: grant.grant_id,
            });
        }
        if self.active.capability_grants.contains_key(&grant.grant_id) {
            return Err(ConfigError::InvalidField {
                field: "grant_id",
                detail: format!("grant '{}' already exists", grant.grant_id),
            });
        }
        let mut next = self.active.clone();
        next.sequence_order =
            next.sequence_order
                .checked_add(1)
                .ok_or(ConfigError::CapacityExceeded {
                    bound: "sequence_order_u64",
                    limit: usize::MAX,
                })?;
        next.generation_id = format!("cfg:gen-{}", next.sequence_order);
        let gid = grant.grant_id.clone();
        next.capability_grants.insert(gid.clone(), grant);
        next.validate()?;
        let digest = next.generation_digest();
        audit
            .append_consequential(AuditAppendParams {
                recorded_at: now,
                correlation,
                principal: authority.principal.clone(),
                capability: authority.capability.clone(),
                action: AuditActionKind::CapabilityGrantOrRevoke,
                outcome: AuditOutcome::Allowed,
                target_digest: digest,
                privacy_class: TelemetryPrivacyClass::ProtectedMetadata,
                detail: format!("granted capability record {gid}"),
            })
            .map_err(ConfigError::AuditFailedClosed)?;
        self.record_lease_fence(authority);
        self.commit_active(next, digest);
        Ok(digest)
    }

    /// Permanently revokes a capability grant tombstone.
    pub fn revoke_capability(
        &mut self,
        grant_id: &str,
        authority: &EffectAuthority,
        now: TimestampNs,
        audit: &mut AppendOnlyAuditLog,
        correlation: CorrelationContext,
    ) -> Result<ContentDigest, ConfigError> {
        self.check_authority(authority, CAP_AUTHORITY_ADMIN)?;
        let mut next = self.active.clone();
        let Some(grant) = next.capability_grants.get_mut(grant_id) else {
            return Err(ConfigError::InvalidField {
                field: "grant_id",
                detail: format!("unknown grant '{grant_id}'"),
            });
        };
        if grant.state == GrantLifecycleState::Revoked {
            return Err(ConfigError::InvalidField {
                field: "grant_id",
                detail: format!("grant '{grant_id}' is already revoked"),
            });
        }
        grant.state = GrantLifecycleState::Revoked;
        next.sequence_order =
            next.sequence_order
                .checked_add(1)
                .ok_or(ConfigError::CapacityExceeded {
                    bound: "sequence_order_u64",
                    limit: usize::MAX,
                })?;
        next.generation_id = format!("cfg:gen-{}", next.sequence_order);
        next.validate()?;
        let digest = next.generation_digest();
        audit
            .append_consequential(AuditAppendParams {
                recorded_at: now,
                correlation,
                principal: authority.principal.clone(),
                capability: authority.capability.clone(),
                action: AuditActionKind::CapabilityGrantOrRevoke,
                outcome: AuditOutcome::Allowed,
                target_digest: digest,
                privacy_class: TelemetryPrivacyClass::ProtectedMetadata,
                detail: format!("revoked capability record {grant_id}"),
            })
            .map_err(ConfigError::AuditFailedClosed)?;
        self.record_lease_fence(authority);
        self.commit_active(next, digest);
        Ok(digest)
    }

    fn commit_active(&mut self, next: ConfigGenerationSpec, next_digest: ContentDigest) {
        for (id, dev) in &next.devices {
            if dev.state == EnrollmentState::Revoked {
                self.revoked_device_tombstones.insert(id.clone());
            }
        }
        for (id, grant) in &next.capability_grants {
            if grant.state == GrantLifecycleState::Revoked {
                self.revoked_grant_tombstones.insert(id.clone());
            }
        }
        let displaced = std::mem::replace(&mut self.active, next);
        self.rollback_stack.push(displaced);
        if self.rollback_stack.len() > MAX_CONFIG_ROLLBACK_DEPTH {
            self.rollback_stack.remove(0);
        }
        self.active_digest = next_digest;
        self.activation_epoch = self.activation_epoch.saturating_add(1);
    }
}
