#![forbid(unsafe_code)]
//! Consume FLDT `FootageRightsProfile` verdict leases as capability authority (`VIT-010` / `fss-vit-je36t.10`).
//!
//! ## Safety & governance contract (`docs/VITTLES_FOOTAGE_PLANE_PLAN.md` §5, §7 inv. 4, §8 D4)
//!
//! 1. **Default deny without a signed verdict:** Every use context (`collect`, `persist`,
//!    `local_inference`, `archive_egress`, `identity_bearing_analytics`, `audio`, `annotation`,
//!    `disclosure`) checks a current, unexpired, Ed25519-signed [`FootageRightsVerdictLease`]
//!    for that exact site, source, manifest digest, source generation, `rights_verdict_ref`,
//!    and context. Absent, expired, not-yet-valid, untrusted, invalidly signed, `forbidden`,
//!    or `unresolved` verdicts fail closed naming the exact cited constraint(s).
//! 2. **Non-transitivity:** An `allowed` verdict for one context (for example `collect`)
//!    NEVER implies permission for any other context (`persist`, `audio`,
//!    `identity_bearing_analytics`, `disclosure`, etc.).
//! 3. **Evidence binding:** Every admitted capability returns a [`RightsEvidenceBinding`]
//!    carrying the governing `policy_epoch`, `decision_key`, `profile_id`, and `lease_digest`,
//!    and [`bind_evidence_object`] binds those fields into every resulting evidence object.
//! 4. **Cross-property & cross-tenant identity rules (Plan Decision D4, 2026-11-04):**
//!    - Single-site `identity_bearing_analytics` is default-off and enabled as first-class ONLY
//!      by an explicit `allowed` signed verdict for that site.
//!    - Cross-property identity linkage within one tenant is allowed in principle ONLY where a
//!      multi-site `FootageRightsProfile` resolves it (never a blanket ban in either direction);
//!      because FLDT's `FootageUseContext` is single-site today (bead request `F9`), FSS stays
//!      fail-closed (`CrossPropertyContextUnsupportedPendingF9`) until F9 lands.
//!    - Cross-tenant identity linkage is unconditionally forbidden (`CrossTenantLinkageForbidden`).
//! 5. **Notice & excluded-zone enforcement:** Any source whose manifest declares an excluded
//!    zone named by the lease, or any lease whose required notice is not attested, fails closed.
//! 6. **Zero secret / PAN / raw-media leakage:** Raw PANs, credentials, stream URIs with
//!    credentials, and raw media bytes are rejected fail-closed and never echoed in diagnostics.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use fss_core::json_input::{self, Value};
use fss_core::{CanonicalEncoder, ContentDigest};

use super::ed25519::{ed25519_public_key_is_valid, ed25519_sign, ed25519_verify};
use super::{
    MAX_SITE_INPUT_BYTES, MAX_SITE_SOURCES, MIN_PLAUSIBLE_WALL_CLOCK_UNIX_NS, SiteManifest,
    SiteSource, digest, identifier,
};

/// Input JSON schema for one FLDT rights verdict lease (`VIT-010`).
pub const RIGHTS_VERDICT_LEASE_SCHEMA: &str = "fss.fldt_rights_verdict_lease.v1";

/// Input JSON schema for an Ed25519 verifying keyring (`VIT-010`).
pub const RIGHTS_KEYRING_SCHEMA: &str = "fss.rights_verifying_keyring.v1";

/// Canonical digest domain for a complete signed verdict lease (`payload` + `signature`).
pub const RIGHTS_VERDICT_LEASE_DIGEST_DOMAIN: &str = "fss.fldt_rights_verdict_lease.v1";

/// Canonical signing payload domain covered by the Ed25519 lease signature.
pub const RIGHTS_VERDICT_LEASE_SIGNING_DOMAIN: &str = "fss.fldt_rights_verdict_lease.sig.v1";

/// Canonical digest domain for a verified rights capability evidence binding.
pub const RIGHTS_EVIDENCE_BINDING_DOMAIN: &str = "fss.rights_evidence_binding.v1";

/// Canonical digest domain for an evidence object sealed with a rights binding.
pub const RIGHTS_BOUND_EVIDENCE_DOMAIN: &str = "fss.rights_bound_evidence.v1";

/// Canonical digest domain for a site-level rights admission report.
pub const RIGHTS_SITE_ADMISSION_DOMAIN: &str = "fss.site_rights_admission.v1";

/// Maximum signing keys allowed in one verifying keyring.
pub const MAX_RIGHTS_SIGNING_KEYS: usize = 32;

/// Maximum verdict leases allowed in one site evaluation input (`64 sources * 8 contexts`).
pub const MAX_RIGHTS_LEASES: usize = MAX_SITE_SOURCES * 8;

/// Maximum cited policy/legal constraints in one verdict lease.
pub const MAX_CITED_CONSTRAINTS: usize = 16;

/// Maximum excluded zone identifiers in one verdict lease.
pub const MAX_EXCLUDED_ZONES: usize = 32;

/// Maximum allowed lease lifetime (30 days in nanoseconds).
pub const MAX_LEASE_LIFETIME_NS: u64 = 30 * 24 * 60 * 60 * 1_000_000_000;

/// Cited constraint returned for Plan Decision D4 pending FLDT bead request F9.
pub const CONSTRAINT_D4_PENDING_F9: &str = "fldt:d4:multi_site_use_context_pending_f9";

/// Cited constraint returned for unconditionally forbidden cross-tenant identity linkage.
pub const CONSTRAINT_CROSS_TENANT_FORBIDDEN: &str = "fss:privacy:cross_tenant_linkage_forbidden";

/// Eight explicit, non-transitive FLDT `FootageUseContext` capability classes (`VIT-010`).
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum RightsUseContext {
    /// Device collection / capture from camera or recorder.
    Collect,
    /// Durable persistence in vault / archive storage.
    Persist,
    /// Local non-identifying inference (motion, counts, queue, dwell).
    LocalInference,
    /// Archive replication or egress beyond the local site node.
    ArchiveEgress,
    /// Identity-bearing analytics (employee/person re-identification, face/biometric opt-in).
    IdentityBearingAnalytics,
    /// Audio acquisition, decode, storage, or analysis (hard-off by default).
    Audio,
    /// Human or structured annotation over retained windows.
    Annotation,
    /// Disclosure / export to an external or internal recipient (counsel, insurer, operator).
    Disclosure,
}

impl RightsUseContext {
    /// All eight capability contexts in canonical order.
    pub const ALL: [Self; 8] = [
        Self::Collect,
        Self::Persist,
        Self::LocalInference,
        Self::ArchiveEgress,
        Self::IdentityBearingAnalytics,
        Self::Audio,
        Self::Annotation,
        Self::Disclosure,
    ];

    /// Stable machine spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Collect => "collect",
            Self::Persist => "persist",
            Self::LocalInference => "local_inference",
            Self::ArchiveEgress => "archive_egress",
            Self::IdentityBearingAnalytics => "identity_bearing_analytics",
            Self::Audio => "audio",
            Self::Annotation => "annotation",
            Self::Disclosure => "disclosure",
        }
    }

    /// Parses exact lowercase spelling, failing closed on any unknown context.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "collect" => Some(Self::Collect),
            "persist" => Some(Self::Persist),
            "local_inference" => Some(Self::LocalInference),
            "archive_egress" => Some(Self::ArchiveEgress),
            "identity_bearing_analytics" => Some(Self::IdentityBearingAnalytics),
            "audio" => Some(Self::Audio),
            "annotation" => Some(Self::Annotation),
            "disclosure" => Some(Self::Disclosure),
            _ => None,
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::Collect => 1,
            Self::Persist => 2,
            Self::LocalInference => 3,
            Self::ArchiveEgress => 4,
            Self::IdentityBearingAnalytics => 5,
            Self::Audio => 6,
            Self::Annotation => 7,
            Self::Disclosure => 8,
        }
    }
}

impl fmt::Display for RightsUseContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Orthogonal FLDT verdict disposition (never collapsed to a boolean).
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum RightsVerdictStatus {
    /// Capability explicitly permitted by the site's `FootageRightsProfile`.
    Allowed,
    /// Capability explicitly forbidden by contract, jurisdiction law, or operator policy.
    Forbidden,
    /// Rights profile has unresolved facts/clauses — FSS MUST fail closed.
    Unresolved,
}

impl RightsVerdictStatus {
    /// Stable machine spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Allowed => "allowed",
            Self::Forbidden => "forbidden",
            Self::Unresolved => "unresolved",
        }
    }

    /// Parses exact lowercase disposition spelling.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "allowed" => Some(Self::Allowed),
            "forbidden" => Some(Self::Forbidden),
            "unresolved" => Some(Self::Unresolved),
            _ => None,
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::Allowed => 1,
            Self::Forbidden => 2,
            Self::Unresolved => 3,
        }
    }
}

/// Identity linkage scope governed by Plan Decision D4 (2026-11-04).
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum IdentityLinkageScope {
    /// Scoped strictly to a single site (current FLDT `FootageUseContext` scope).
    SingleSite,
    /// Cross-property within one tenant — default-off and fail-closed until FLDT F9 adds multi-site context.
    CrossPropertySameTenant,
    /// Cross-tenant linkage — unconditionally forbidden with no decision pending.
    CrossTenant,
}

impl IdentityLinkageScope {
    /// Stable machine spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SingleSite => "single_site",
            Self::CrossPropertySameTenant => "cross_property_same_tenant",
            Self::CrossTenant => "cross_tenant",
        }
    }

    /// Parses exact lowercase scope spelling.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "single_site" => Some(Self::SingleSite),
            "cross_property_same_tenant" => Some(Self::CrossPropertySameTenant),
            "cross_tenant" => Some(Self::CrossTenant),
            _ => None,
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::SingleSite => 1,
            Self::CrossPropertySameTenant => 2,
            Self::CrossTenant => 3,
        }
    }
}

/// Typed refusal for rights verdict lease parsing, cryptographic verification, and capability gating.
/// Never echoes untrusted secrets, credentials, PANs, stream URIs, or raw media bytes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RightsLeaseError {
    /// Input exceeded hard byte or count ceiling.
    Limit,
    /// Invalid UTF-8, JSON syntax, or duplicate key.
    Json,
    /// Wrong JSON shape, missing required field, unknown field, or invalid value.
    InvalidField(&'static str),
    /// Raw PAN, credential/URI secret, or raw media payload rejected.
    SensitiveDataRejected,
    /// Keyring is empty, repeats a key_id, or contains an invalid/small-order public key.
    InvalidKeyring(&'static str),
    /// Lease bundle repeated a `(source_id, use_context)` pair or `lease_id`.
    DuplicateLease,
    /// Requested context or source list contained a duplicate.
    DuplicateRequest,
    /// Governing site manifest failed validation.
    InvalidManifest,
    /// No signed verdict lease was supplied for the requested `(source_id, use_context)`.
    MissingVerdictLease(RightsUseContext),
    /// Lease signing key is absent from the trusted verifying keyring.
    UntrustedSigningKey,
    /// Ed25519 signature verification failed (forged, tampered, or non-canonical signature).
    InvalidSignature,
    /// Lease site or manifest digest does not match the current manifest.
    StaleManifest,
    /// Lease names a source absent from the manifest.
    UnknownSource,
    /// Lease source generation does not match manifest source generation.
    StaleGeneration,
    /// Lease `rights_verdict_ref` does not match manifest `SiteSource::rights_verdict_ref`.
    VerdictRefMismatch,
    /// Lease is not yet valid at the caller-supplied UTC timestamp.
    NotYetValid,
    /// Lease has expired (`now >= expires_at_unix_ns`) or exceeded the offline age ceiling.
    Expired,
    /// Lease required camera notice was not attested (`required_notice_attested == false`).
    NoticeNotAttested,
    /// Source declares a zone that the governing rights lease explicitly excludes.
    ExcludedZonePresent,
    /// Verdict is `forbidden` with exact cited policy/contract/statutory constraints.
    VerdictForbidden {
        /// Capability context refused.
        context: RightsUseContext,
        /// Exact cited constraint identifiers from the signed verdict.
        cited_constraints: Vec<String>,
    },
    /// Verdict is `unresolved` with exact cited unresolved constraints (fails closed).
    VerdictUnresolved {
        /// Capability context refused.
        context: RightsUseContext,
        /// Exact cited unresolved constraint identifiers from the signed verdict.
        cited_constraints: Vec<String>,
    },
    /// Source in manifest has `owner_authorized == false`; FLDT lease cannot override owner refusal.
    OwnerNotAuthorized,
    /// Cross-property same-tenant identity linkage is default-off and unsupported until FLDT F9 lands.
    CrossPropertyContextUnsupportedPendingF9,
    /// Cross-tenant identity linkage is unconditionally forbidden.
    CrossTenantLinkageForbidden,
}

impl RightsLeaseError {
    /// Stable machine diagnostic identity.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Limit => "ERR-SITE-RIGHTS-LIMIT-001",
            Self::Json | Self::InvalidField(_) | Self::InvalidManifest => {
                "ERR-SITE-RIGHTS-SCHEMA-001"
            }
            Self::SensitiveDataRejected => "ERR-SITE-RIGHTS-SENSITIVE-001",
            Self::InvalidKeyring(_) => "ERR-SITE-RIGHTS-KEYRING-001",
            Self::DuplicateLease | Self::DuplicateRequest => "ERR-SITE-RIGHTS-DUPLICATE-001",
            Self::MissingVerdictLease(_) => "ERR-SITE-RIGHTS-MISSING-LEASE-001",
            Self::UntrustedSigningKey => "ERR-SITE-RIGHTS-UNTRUSTED-KEY-001",
            Self::InvalidSignature => "ERR-SITE-RIGHTS-INVALID-SIGNATURE-001",
            Self::StaleManifest => "ERR-SITE-RIGHTS-STALE-MANIFEST-001",
            Self::UnknownSource => "ERR-SITE-RIGHTS-UNKNOWN-SOURCE-001",
            Self::StaleGeneration => "ERR-SITE-RIGHTS-STALE-GENERATION-001",
            Self::VerdictRefMismatch => "ERR-SITE-RIGHTS-VERDICT-REF-MISMATCH-001",
            Self::NotYetValid => "ERR-SITE-RIGHTS-NOT-YET-VALID-001",
            Self::Expired => "ERR-SITE-RIGHTS-EXPIRED-001",
            Self::NoticeNotAttested => "ERR-SITE-RIGHTS-NOTICE-UNATTESTED-001",
            Self::ExcludedZonePresent => "ERR-SITE-RIGHTS-EXCLUDED-ZONE-001",
            Self::OwnerNotAuthorized => "ERR-SITE-RIGHTS-OWNER-UNAUTHORIZED-001",
            Self::VerdictForbidden { .. } => "ERR-SITE-RIGHTS-VERDICT-FORBIDDEN-001",
            Self::VerdictUnresolved { .. } => "ERR-SITE-RIGHTS-VERDICT-UNRESOLVED-001",
            Self::CrossPropertyContextUnsupportedPendingF9 => {
                "ERR-SITE-RIGHTS-CROSS-PROPERTY-PENDING-F9-001"
            }
            Self::CrossTenantLinkageForbidden => "ERR-SITE-RIGHTS-CROSS-TENANT-FORBIDDEN-001",
        }
    }

    /// Returns cited policy/contract constraints associated with a refusal, if any.
    #[must_use]
    pub fn cited_constraints(&self) -> Vec<String> {
        match self {
            Self::VerdictForbidden {
                cited_constraints, ..
            }
            | Self::VerdictUnresolved {
                cited_constraints, ..
            } => cited_constraints.clone(),
            Self::CrossPropertyContextUnsupportedPendingF9 => {
                vec![CONSTRAINT_D4_PENDING_F9.to_owned()]
            }
            Self::CrossTenantLinkageForbidden => {
                vec![CONSTRAINT_CROSS_TENANT_FORBIDDEN.to_owned()]
            }
            _ => Vec::new(),
        }
    }
}

impl fmt::Display for RightsLeaseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidField(field) => {
                write!(f, "{}: invalid or missing field '{field}'", self.code())
            }
            Self::InvalidKeyring(reason) => {
                write!(f, "{}: verifying keyring invalid ({reason})", self.code())
            }
            Self::MissingVerdictLease(ctx) => write!(
                f,
                "{}: default-deny refusal — no signed FLDT rights verdict lease for context '{}'",
                self.code(),
                ctx.as_str()
            ),
            Self::VerdictForbidden {
                context,
                cited_constraints,
            } => write!(
                f,
                "{}: FLDT rights verdict is forbidden for context '{}' (constraints: {})",
                self.code(),
                context.as_str(),
                cited_constraints.join(", ")
            ),
            Self::VerdictUnresolved {
                context,
                cited_constraints,
            } => write!(
                f,
                "{}: FLDT rights verdict is unresolved for context '{}' (constraints: {})",
                self.code(),
                context.as_str(),
                cited_constraints.join(", ")
            ),
            Self::CrossPropertyContextUnsupportedPendingF9 => write!(
                f,
                "{}: cross_property_same_tenant identity linkage is default-deny until FLDT multi-site use context lands ({CONSTRAINT_D4_PENDING_F9})",
                self.code()
            ),
            Self::CrossTenantLinkageForbidden => write!(
                f,
                "{}: cross-tenant identity linkage is unconditionally forbidden ({CONSTRAINT_CROSS_TENANT_FORBIDDEN})",
                self.code()
            ),
            _ => write!(f, "{}: {self:?}", self.code()),
        }
    }
}

impl std::error::Error for RightsLeaseError {}

/// Trusted Ed25519 verifying keyring held by an FSS site node (public keys ONLY).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RightsVerifyingKeyring {
    keys: BTreeMap<String, [u8; 32]>,
}

impl RightsVerifyingKeyring {
    /// Builds a validated keyring from `(key_id, ed25519_public_key_bytes)` pairs.
    pub fn new(entries: Vec<(String, [u8; 32])>) -> Result<Self, RightsLeaseError> {
        if entries.is_empty() {
            return Err(RightsLeaseError::InvalidKeyring("empty keyring"));
        }
        if entries.len() > MAX_RIGHTS_SIGNING_KEYS {
            return Err(RightsLeaseError::Limit);
        }
        let mut keys = BTreeMap::new();
        for (key_id, pk) in entries {
            if contains_sensitive_material(&key_id) {
                return Err(RightsLeaseError::SensitiveDataRejected);
            }
            identifier(&key_id, "key_id")
                .map_err(|_| RightsLeaseError::InvalidKeyring("invalid key_id"))?;
            if !ed25519_public_key_is_valid(&pk) {
                return Err(RightsLeaseError::InvalidKeyring(
                    "invalid or small-order Ed25519 public key",
                ));
            }
            if keys.insert(key_id, pk).is_some() {
                return Err(RightsLeaseError::InvalidKeyring("duplicate key_id"));
            }
        }
        Ok(Self { keys })
    }

    /// Looks up a trusted Ed25519 public key by `key_id`.
    #[must_use]
    pub fn get(&self, key_id: &str) -> Option<&[u8; 32]> {
        self.keys.get(key_id)
    }

    /// Number of trusted verifying keys.
    #[must_use]
    pub fn len(&self) -> usize {
        self.keys.len()
    }

    /// Returns true if no keys are loaded.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }
}

/// Unsigned canonical body of an FLDT `FootageRightsProfile` verdict lease.
#[derive(Clone, Eq, PartialEq)]
pub struct FootageRightsVerdictLeasePayload {
    /// Unique lease identifier issued by FLDT.
    pub lease_id: String,
    /// Owning tenant identity (single-tenant scoped).
    pub tenant_id: String,
    /// Exact site identity matching [`SiteManifest::site_id`].
    pub site_id: String,
    /// Exact source identity matching [`SiteSource::source_id`].
    pub source_id: String,
    /// Exact canonical SHA-256 digest of the governing [`SiteManifest`].
    pub manifest_digest: ContentDigest,
    /// Exact immutable source generation matching [`SiteSource::generation`].
    pub source_generation: u64,
    /// Exact FLDT rights verdict reference matching [`SiteSource::rights_verdict_ref`].
    pub rights_verdict_ref: String,
    /// FLDT `FootageRightsProfile` identifier.
    pub profile_id: String,
    /// Monotone FLDT policy epoch bound into every resulting evidence object.
    pub policy_epoch: u64,
    /// FLDT decision key bound into every resulting evidence object.
    pub decision_key: String,
    /// Exact capability use context governed by this lease.
    pub use_context: RightsUseContext,
    /// Identity linkage scope (single-site, cross-property same-tenant, or cross-tenant).
    pub linkage_scope: IdentityLinkageScope,
    /// Orthogonal verdict disposition (`allowed`, `forbidden`, `unresolved`).
    pub verdict: RightsVerdictStatus,
    /// Cited legal/contract/policy constraints (mandatory when `forbidden` or `unresolved`).
    pub cited_constraints: Vec<String>,
    /// Whether required site camera notices were attested before issuing this lease.
    pub required_notice_attested: bool,
    /// Zone IDs or zone kinds explicitly excluded by the rights profile for this source.
    pub excluded_zones: Vec<String>,
    /// Profile-governed retention ceiling in seconds (never defaulted by FSS).
    pub max_retention_secs: Option<u64>,
    /// UTC Unix nanoseconds when the lease became valid.
    pub issued_at_unix_ns: u64,
    /// UTC Unix nanoseconds when the lease expires (`now >= expires` refuses).
    pub expires_at_unix_ns: u64,
    /// Identifier of the FLDT Ed25519 signing key in [`RightsVerifyingKeyring`].
    pub signing_key_id: String,
}

impl fmt::Debug for FootageRightsVerdictLeasePayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FootageRightsVerdictLeasePayload")
            .field("source_generation", &self.source_generation)
            .field("policy_epoch", &self.policy_epoch)
            .field("use_context", &self.use_context)
            .field("linkage_scope", &self.linkage_scope)
            .field("verdict", &self.verdict)
            .finish_non_exhaustive()
    }
}

impl FootageRightsVerdictLeasePayload {
    /// Validates internal structure, bounds, hygiene, and canonical field constraints.
    pub fn validate(&self) -> Result<(), RightsLeaseError> {
        for text in [
            self.lease_id.as_str(),
            self.tenant_id.as_str(),
            self.site_id.as_str(),
            self.source_id.as_str(),
            self.rights_verdict_ref.as_str(),
            self.profile_id.as_str(),
            self.decision_key.as_str(),
            self.signing_key_id.as_str(),
        ] {
            if contains_sensitive_material(text) {
                return Err(RightsLeaseError::SensitiveDataRejected);
            }
        }
        identifier(&self.lease_id, "lease_id")
            .map_err(|_| RightsLeaseError::InvalidField("lease_id"))?;
        identifier(&self.tenant_id, "tenant_id")
            .map_err(|_| RightsLeaseError::InvalidField("tenant_id"))?;
        identifier(&self.site_id, "site_id")
            .map_err(|_| RightsLeaseError::InvalidField("site_id"))?;
        identifier(&self.source_id, "source_id")
            .map_err(|_| RightsLeaseError::InvalidField("source_id"))?;
        identifier(&self.rights_verdict_ref, "rights_verdict_ref")
            .map_err(|_| RightsLeaseError::InvalidField("rights_verdict_ref"))?;
        identifier(&self.profile_id, "profile_id")
            .map_err(|_| RightsLeaseError::InvalidField("profile_id"))?;
        identifier(&self.decision_key, "decision_key")
            .map_err(|_| RightsLeaseError::InvalidField("decision_key"))?;
        identifier(&self.signing_key_id, "signing_key_id")
            .map_err(|_| RightsLeaseError::InvalidField("signing_key_id"))?;
        digest(self.manifest_digest)
            .map_err(|_| RightsLeaseError::InvalidField("manifest_digest"))?;
        if self.source_generation == 0 {
            return Err(RightsLeaseError::InvalidField("source_generation"));
        }
        if self.policy_epoch == 0 {
            return Err(RightsLeaseError::InvalidField("policy_epoch"));
        }
        if self.cited_constraints.len() > MAX_CITED_CONSTRAINTS {
            return Err(RightsLeaseError::Limit);
        }
        let mut seen_constraints = BTreeSet::new();
        for c in &self.cited_constraints {
            if contains_sensitive_material(c) {
                return Err(RightsLeaseError::SensitiveDataRejected);
            }
            identifier(c, "cited_constraints")
                .map_err(|_| RightsLeaseError::InvalidField("cited_constraints"))?;
            if !seen_constraints.insert(c.as_str()) {
                return Err(RightsLeaseError::InvalidField("cited_constraints"));
            }
        }
        if matches!(
            self.verdict,
            RightsVerdictStatus::Forbidden | RightsVerdictStatus::Unresolved
        ) && self.cited_constraints.is_empty()
        {
            return Err(RightsLeaseError::InvalidField("cited_constraints"));
        }
        if self.excluded_zones.len() > MAX_EXCLUDED_ZONES {
            return Err(RightsLeaseError::Limit);
        }
        let mut seen_zones = BTreeSet::new();
        for z in &self.excluded_zones {
            if contains_sensitive_material(z) {
                return Err(RightsLeaseError::SensitiveDataRejected);
            }
            identifier(z, "excluded_zones")
                .map_err(|_| RightsLeaseError::InvalidField("excluded_zones"))?;
            if !seen_zones.insert(z.as_str()) {
                return Err(RightsLeaseError::InvalidField("excluded_zones"));
            }
        }
        if self.max_retention_secs == Some(0) {
            return Err(RightsLeaseError::InvalidField("max_retention_secs"));
        }
        if self.issued_at_unix_ns < MIN_PLAUSIBLE_WALL_CLOCK_UNIX_NS
            || self.expires_at_unix_ns <= self.issued_at_unix_ns
            || self
                .expires_at_unix_ns
                .saturating_sub(self.issued_at_unix_ns)
                > MAX_LEASE_LIFETIME_NS
        {
            return Err(RightsLeaseError::InvalidField("validity_window"));
        }
        Ok(())
    }

    /// Encodes the canonical domain-separated byte vector signed by Ed25519.
    pub fn canonical_signing_bytes(&self) -> Result<Vec<u8>, RightsLeaseError> {
        self.validate()?;
        let mut constraints = self.cited_constraints.clone();
        constraints.sort();
        let mut excluded = self.excluded_zones.clone();
        excluded.sort();

        let mut enc = CanonicalEncoder::new();
        enc.text(RIGHTS_VERDICT_LEASE_SIGNING_DOMAIN);
        enc.text(&self.lease_id);
        enc.text(&self.tenant_id);
        enc.text(&self.site_id);
        enc.text(&self.source_id);
        enc.digest(self.manifest_digest);
        enc.u64(self.source_generation);
        enc.text(&self.rights_verdict_ref);
        enc.text(&self.profile_id);
        enc.u64(self.policy_epoch);
        enc.text(&self.decision_key);
        enc.u8(self.use_context.tag());
        enc.u8(self.linkage_scope.tag());
        enc.u8(self.verdict.tag());
        enc.u64(constraints.len() as u64);
        for c in &constraints {
            enc.text(c);
        }
        enc.bool(self.required_notice_attested);
        enc.u64(excluded.len() as u64);
        for z in &excluded {
            enc.text(z);
        }
        match self.max_retention_secs {
            Some(secs) => {
                enc.bool(true);
                enc.u64(secs);
            }
            None => enc.bool(false),
        }
        enc.u64(self.issued_at_unix_ns);
        enc.u64(self.expires_at_unix_ns);
        enc.text(&self.signing_key_id);
        Ok(enc.finish())
    }

    /// Signs this payload with an Ed25519 seed (used by FLDT issuers and deterministic fixtures).
    pub fn sign_ed25519(
        self,
        signing_seed: &[u8; 32],
    ) -> Result<FootageRightsVerdictLease, RightsLeaseError> {
        let msg = self.canonical_signing_bytes()?;
        let signature_ed25519 = ed25519_sign(signing_seed, &msg);
        Ok(FootageRightsVerdictLease {
            payload: self,
            signature_ed25519,
        })
    }
}

/// Complete Ed25519-signed FLDT `FootageRightsProfile` verdict lease.
#[derive(Clone, Eq, PartialEq)]
pub struct FootageRightsVerdictLease {
    /// Canonical lease claims.
    pub payload: FootageRightsVerdictLeasePayload,
    /// 64-byte RFC 8032 Ed25519 signature over `payload.canonical_signing_bytes()`.
    pub signature_ed25519: [u8; 64],
}

impl fmt::Debug for FootageRightsVerdictLease {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FootageRightsVerdictLease")
            .field("payload", &self.payload)
            .finish_non_exhaustive()
    }
}

impl FootageRightsVerdictLease {
    /// Computes canonical domain-separated SHA-256 digest over payload + signature.
    pub fn digest(&self) -> Result<ContentDigest, RightsLeaseError> {
        let payload_bytes = self.payload.canonical_signing_bytes()?;
        let mut enc = CanonicalEncoder::new();
        enc.text(RIGHTS_VERDICT_LEASE_DIGEST_DOMAIN);
        enc.bytes(&payload_bytes);
        enc.bytes(&self.signature_ed25519);
        Ok(ContentDigest::sha256(&enc.finish()))
    }

    /// Verifies payload structure, trusted key lookup, and strict RFC 8032 Ed25519 signature.
    pub fn verify_signature(
        &self,
        keyring: &RightsVerifyingKeyring,
    ) -> Result<(), RightsLeaseError> {
        let msg = self.payload.canonical_signing_bytes()?;
        let Some(pk) = keyring.get(&self.payload.signing_key_id) else {
            return Err(RightsLeaseError::UntrustedSigningKey);
        };
        if !ed25519_verify(pk, &msg, &self.signature_ed25519) {
            return Err(RightsLeaseError::InvalidSignature);
        }
        Ok(())
    }
}

/// Capability token + immutable evidence binding emitted ONLY after a signed FLDT verdict clears all gates.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RightsEvidenceBinding {
    /// Governing site identity.
    pub site_id: String,
    /// Governing source identity.
    pub source_id: String,
    /// Immutable source configuration generation.
    pub source_generation: u64,
    /// Exact enabled use context (non-transitive).
    pub use_context: RightsUseContext,
    /// Verified linkage scope (`SingleSite` today; multi-site pending F9).
    pub linkage_scope: IdentityLinkageScope,
    /// FLDT `FootageRightsProfile` identifier.
    pub profile_id: String,
    /// FLDT policy epoch bound into every resulting evidence object.
    pub policy_epoch: u64,
    /// FLDT decision key bound into every resulting evidence object.
    pub decision_key: String,
    /// Governing lease identifier.
    pub lease_id: String,
    /// Canonical SHA-256 digest of the verified signed lease.
    pub lease_digest: ContentDigest,
    /// Trusted signing key ID that verified the lease signature.
    pub signing_key_id: String,
    /// Optional profile-governed retention ceiling in seconds.
    pub max_retention_secs: Option<u64>,
    /// Lease expiry timestamp in UTC Unix nanoseconds.
    pub expires_at_unix_ns: u64,
    /// Explicit non-transitivity marker: this binding NEVER authorizes any other use context.
    pub grants_additional_contexts: bool,
    /// Explicit non-authority marker: verification binds rights scope without granting ambient effects.
    pub grants_ambient_effect_authority: bool,
    /// Canonical SHA-256 digest of this evidence binding.
    pub binding_digest: ContentDigest,
}

/// Result of binding an evidence object's content digest to a verified [`RightsEvidenceBinding`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BoundRightsEvidence {
    /// Content digest of the resulting FSS evidence object (capsule, event, observation, or export).
    pub evidence_digest: ContentDigest,
    /// Exact use context under which this evidence object was produced.
    pub use_context: RightsUseContext,
    /// Bound FLDT policy epoch (`VIT-010`).
    pub policy_epoch: u64,
    /// Bound FLDT decision key (`VIT-010`).
    pub decision_key: String,
    /// Bound verified lease digest.
    pub lease_digest: ContentDigest,
    /// Bound capability binding digest.
    pub binding_digest: ContentDigest,
    /// Canonical SHA-256 digest sealing `evidence_digest` + `policy_epoch` + `decision_key` + `lease_digest`.
    pub bound_evidence_digest: ContentDigest,
}

/// Binds a verified FLDT verdict's `policy_epoch` and `decision_key` into a resulting evidence object.
pub fn bind_evidence_object(
    binding: &RightsEvidenceBinding,
    evidence_digest: ContentDigest,
) -> Result<BoundRightsEvidence, RightsLeaseError> {
    digest(evidence_digest).map_err(|_| RightsLeaseError::InvalidField("evidence_digest"))?;
    digest(binding.lease_digest).map_err(|_| RightsLeaseError::InvalidField("lease_digest"))?;
    digest(binding.binding_digest).map_err(|_| RightsLeaseError::InvalidField("binding_digest"))?;
    if binding.policy_epoch == 0 {
        return Err(RightsLeaseError::InvalidField("policy_epoch"));
    }
    if binding.grants_additional_contexts || binding.grants_ambient_effect_authority {
        return Err(RightsLeaseError::InvalidField("binding_invariants"));
    }
    if contains_sensitive_material(&binding.decision_key) {
        return Err(RightsLeaseError::SensitiveDataRejected);
    }
    identifier(&binding.decision_key, "decision_key")
        .map_err(|_| RightsLeaseError::InvalidField("decision_key"))?;
    let mut enc = CanonicalEncoder::new();
    enc.text(RIGHTS_BOUND_EVIDENCE_DOMAIN);
    enc.digest(evidence_digest);
    enc.u8(binding.use_context.tag());
    enc.u64(binding.policy_epoch);
    enc.text(&binding.decision_key);
    enc.digest(binding.lease_digest);
    enc.digest(binding.binding_digest);
    let bound_evidence_digest = ContentDigest::sha256(&enc.finish());
    Ok(BoundRightsEvidence {
        evidence_digest,
        use_context: binding.use_context,
        policy_epoch: binding.policy_epoch,
        decision_key: binding.decision_key.clone(),
        lease_digest: binding.lease_digest,
        binding_digest: binding.binding_digest,
        bound_evidence_digest,
    })
}

/// Atomic site-level rights capability evaluation report.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SiteRightsAdmissionReport {
    /// Governing site identity.
    pub site_id: String,
    /// Governing manifest generation.
    pub manifest_generation: u64,
    /// Governing manifest canonical digest.
    pub manifest_digest: ContentDigest,
    /// Explicit caller timestamp used for validity checks.
    pub evaluated_at_unix_ns: u64,
    /// Verified per-(source, context) bindings in canonical order.
    pub admitted_grants: Vec<RightsEvidenceBinding>,
    /// Optional evidence-object bindings when caller supplied an evidence digest.
    pub bound_evidence: Vec<BoundRightsEvidence>,
    /// Explicit verification flag.
    pub rights_verdict_verified: bool,
    /// Explicit non-transitivity marker.
    pub grants_unverified_contexts: bool,
    /// Canonical SHA-256 digest of this admission decision.
    pub decision_digest: ContentDigest,
}

/// Evaluates one `(source, use_context)` capability gate against a signed FLDT verdict lease.
///
/// Default-deny: passing `lease = None` ALWAYS refuses with [`RightsLeaseError::MissingVerdictLease`].
pub fn verify_source_context_rights(
    manifest: &SiteManifest,
    source: &SiteSource,
    requested_context: RightsUseContext,
    lease: Option<&FootageRightsVerdictLease>,
    keyring: &RightsVerifyingKeyring,
    now_unix_ns: u64,
) -> Result<RightsEvidenceBinding, RightsLeaseError> {
    manifest
        .validate()
        .map_err(|_| RightsLeaseError::InvalidManifest)?;
    if !manifest.sources.iter().any(|s| s == source) {
        return Err(RightsLeaseError::UnknownSource);
    }
    if now_unix_ns < MIN_PLAUSIBLE_WALL_CLOCK_UNIX_NS {
        return Err(RightsLeaseError::InvalidField("now_unix_ns"));
    }
    let manifest_digest = manifest
        .digest()
        .map_err(|_| RightsLeaseError::InvalidManifest)?;
    if let Some(lease) = lease {
        lease.verify_signature(keyring)?;
    }
    verify_source_context_rights_after_sig(
        manifest,
        manifest_digest,
        source,
        requested_context,
        lease,
        now_unix_ns,
    )
}

fn verify_source_context_rights_after_sig(
    manifest: &SiteManifest,
    manifest_digest: ContentDigest,
    source: &SiteSource,
    requested_context: RightsUseContext,
    lease: Option<&FootageRightsVerdictLease>,
    now_unix_ns: u64,
) -> Result<RightsEvidenceBinding, RightsLeaseError> {
    if !source.owner_authorized {
        return Err(RightsLeaseError::OwnerNotAuthorized);
    }
    let Some(lease) = lease else {
        return Err(RightsLeaseError::MissingVerdictLease(requested_context));
    };
    let p = &lease.payload;

    // 2. Exact site, manifest, source, generation, rights_verdict_ref, and context binding.
    if p.site_id != manifest.site_id || p.manifest_digest != manifest_digest {
        return Err(RightsLeaseError::StaleManifest);
    }
    if p.source_id != source.source_id {
        return Err(RightsLeaseError::UnknownSource);
    }
    if p.source_generation != source.generation {
        return Err(RightsLeaseError::StaleGeneration);
    }
    if p.rights_verdict_ref != source.rights_verdict_ref {
        return Err(RightsLeaseError::VerdictRefMismatch);
    }
    if p.use_context != requested_context {
        return Err(RightsLeaseError::MissingVerdictLease(requested_context));
    }

    // 3. Explicit validity window check (never ambient clock).
    if now_unix_ns < p.issued_at_unix_ns {
        return Err(RightsLeaseError::NotYetValid);
    }
    if now_unix_ns >= p.expires_at_unix_ns {
        return Err(RightsLeaseError::Expired);
    }

    // 4. Plan Decision D4 & cross-tenant identity linkage gates (checked BEFORE allowing!).
    match p.linkage_scope {
        IdentityLinkageScope::SingleSite => {}
        IdentityLinkageScope::CrossPropertySameTenant => {
            return Err(RightsLeaseError::CrossPropertyContextUnsupportedPendingF9);
        }
        IdentityLinkageScope::CrossTenant => {
            return Err(RightsLeaseError::CrossTenantLinkageForbidden);
        }
    }

    // 5. Verdict disposition check (allowed enables; forbidden/unresolved fail closed with constraints).
    match p.verdict {
        RightsVerdictStatus::Allowed => {}
        RightsVerdictStatus::Forbidden => {
            let mut constraints = p.cited_constraints.clone();
            constraints.sort();
            return Err(RightsLeaseError::VerdictForbidden {
                context: requested_context,
                cited_constraints: constraints,
            });
        }
        RightsVerdictStatus::Unresolved => {
            let mut constraints = p.cited_constraints.clone();
            constraints.sort();
            return Err(RightsLeaseError::VerdictUnresolved {
                context: requested_context,
                cited_constraints: constraints,
            });
        }
    }

    // 6. Notice attestation & excluded-zone invariants (Plan §7 invariant 4).
    if !p.required_notice_attested {
        return Err(RightsLeaseError::NoticeNotAttested);
    }
    if !p.excluded_zones.is_empty() {
        let excluded: BTreeSet<&str> = p.excluded_zones.iter().map(String::as_str).collect();
        if source
            .zones
            .iter()
            .any(|z| excluded.contains(z.zone_id.as_str()) || excluded.contains(z.kind.as_str()))
        {
            return Err(RightsLeaseError::ExcludedZonePresent);
        }
    }

    let lease_digest = lease.digest()?;
    let mut enc = CanonicalEncoder::new();
    enc.text(RIGHTS_EVIDENCE_BINDING_DOMAIN);
    enc.text(&manifest.site_id);
    enc.text(&source.source_id);
    enc.u64(source.generation);
    enc.u8(requested_context.tag());
    enc.u8(p.linkage_scope.tag());
    enc.text(&p.profile_id);
    enc.u64(p.policy_epoch);
    enc.text(&p.decision_key);
    enc.text(&p.lease_id);
    enc.digest(lease_digest);
    enc.text(&p.signing_key_id);
    match p.max_retention_secs {
        Some(secs) => {
            enc.bool(true);
            enc.u64(secs);
        }
        None => enc.bool(false),
    }
    enc.u64(p.expires_at_unix_ns);
    enc.bool(false); // grants_additional_contexts
    enc.bool(false); // grants_ambient_effect_authority
    let binding_digest = ContentDigest::sha256(&enc.finish());

    Ok(RightsEvidenceBinding {
        site_id: manifest.site_id.clone(),
        source_id: source.source_id.clone(),
        source_generation: source.generation,
        use_context: requested_context,
        linkage_scope: p.linkage_scope,
        profile_id: p.profile_id.clone(),
        policy_epoch: p.policy_epoch,
        decision_key: p.decision_key.clone(),
        lease_id: p.lease_id.clone(),
        lease_digest,
        signing_key_id: p.signing_key_id.clone(),
        max_retention_secs: p.max_retention_secs,
        expires_at_unix_ns: p.expires_at_unix_ns,
        grants_additional_contexts: false,
        grants_ambient_effect_authority: false,
        binding_digest,
    })
}

/// Evaluates all requested `(source, use_context)` gates atomically across a site manifest.
pub fn evaluate_site_rights_admission(
    manifest: &SiteManifest,
    leases: &[FootageRightsVerdictLease],
    keyring: &RightsVerifyingKeyring,
    requested_contexts: &[RightsUseContext],
    now_unix_ns: u64,
    selected_sources: Option<&[String]>,
    evidence_digest: Option<ContentDigest>,
) -> Result<SiteRightsAdmissionReport, (Option<usize>, RightsLeaseError)> {
    manifest
        .validate()
        .map_err(|_| (None, RightsLeaseError::InvalidManifest))?;
    if now_unix_ns < MIN_PLAUSIBLE_WALL_CLOCK_UNIX_NS {
        return Err((None, RightsLeaseError::InvalidField("now_unix_ns")));
    }
    if leases.len() > MAX_RIGHTS_LEASES {
        return Err((None, RightsLeaseError::Limit));
    }
    if requested_contexts.is_empty() || requested_contexts.len() > RightsUseContext::ALL.len() {
        return Err((None, RightsLeaseError::InvalidField("contexts")));
    }
    let mut ctx_set = BTreeSet::new();
    for &ctx in requested_contexts {
        if !ctx_set.insert(ctx) {
            return Err((None, RightsLeaseError::DuplicateRequest));
        }
    }
    if let Some(ev) = evidence_digest {
        digest(ev).map_err(|_| (None, RightsLeaseError::InvalidField("evidence_digest")))?;
    }

    let manifest_digest = manifest
        .digest()
        .map_err(|_| (None, RightsLeaseError::InvalidManifest))?;

    // Index all supplied leases, verifying structure, uniqueness, and signature.
    let mut seen_lease_ids = BTreeSet::new();
    let mut by_key: BTreeMap<(&str, RightsUseContext), &FootageRightsVerdictLease> =
        BTreeMap::new();
    for lease in leases {
        lease.verify_signature(keyring).map_err(|e| (None, e))?;
        let p = &lease.payload;
        if !seen_lease_ids.insert(p.lease_id.as_str()) {
            return Err((None, RightsLeaseError::DuplicateLease));
        }
        if p.site_id != manifest.site_id || p.manifest_digest != manifest_digest {
            return Err((None, RightsLeaseError::StaleManifest));
        }
        if !manifest.sources.iter().any(|s| s.source_id == p.source_id) {
            return Err((None, RightsLeaseError::UnknownSource));
        }
        if by_key
            .insert((p.source_id.as_str(), p.use_context), lease)
            .is_some()
        {
            return Err((None, RightsLeaseError::DuplicateLease));
        }
    }

    let selected_indices: Vec<usize> = if let Some(ids) = selected_sources {
        if ids.is_empty() || ids.len() > manifest.sources.len() {
            return Err((None, RightsLeaseError::InvalidField("source_ids")));
        }
        let mut set = BTreeSet::new();
        for id in ids {
            let idx = manifest
                .sources
                .iter()
                .position(|s| s.source_id == *id)
                .ok_or((None, RightsLeaseError::UnknownSource))?;
            if !set.insert(idx) {
                return Err((Some(idx), RightsLeaseError::DuplicateRequest));
            }
        }
        set.into_iter().collect()
    } else {
        (0..manifest.sources.len()).collect()
    };

    let mut admitted_grants = Vec::with_capacity(selected_indices.len() * requested_contexts.len());
    let mut bound_evidence = Vec::new();
    for idx in selected_indices {
        let source = &manifest.sources[idx];
        for &ctx in &ctx_set {
            let lease = by_key.get(&(source.source_id.as_str(), ctx)).copied();
            let binding = verify_source_context_rights_after_sig(
                manifest,
                manifest_digest,
                source,
                ctx,
                lease,
                now_unix_ns,
            )
            .map_err(|e| (Some(idx), e))?;
            if let Some(ev_digest) = evidence_digest {
                let bound =
                    bind_evidence_object(&binding, ev_digest).map_err(|e| (Some(idx), e))?;
                bound_evidence.push(bound);
            }
            admitted_grants.push(binding);
        }
    }

    let mut enc = CanonicalEncoder::new();
    enc.text(RIGHTS_SITE_ADMISSION_DOMAIN);
    enc.text(&manifest.site_id);
    enc.u64(manifest.generation);
    enc.digest(manifest_digest);
    enc.u64(now_unix_ns);
    enc.u64(admitted_grants.len() as u64);
    for g in &admitted_grants {
        enc.digest(g.binding_digest);
    }
    enc.u64(bound_evidence.len() as u64);
    for b in &bound_evidence {
        enc.digest(b.bound_evidence_digest);
    }
    let decision_digest = ContentDigest::sha256(&enc.finish());

    Ok(SiteRightsAdmissionReport {
        site_id: manifest.site_id.clone(),
        manifest_generation: manifest.generation,
        manifest_digest,
        evaluated_at_unix_ns: now_unix_ns,
        admitted_grants,
        bound_evidence,
        rights_verdict_verified: true,
        grants_unverified_contexts: false,
        decision_digest,
    })
}

// ---------------------------------------------------------------------------
// Strict bounded JSON parsing for verifying keyring and verdict leases
// ---------------------------------------------------------------------------

/// Parses a bounded JSON verifying keyring (`fss.rights_verifying_keyring.v1`).
pub fn parse_rights_verifying_keyring(
    bytes: &[u8],
) -> Result<RightsVerifyingKeyring, RightsLeaseError> {
    if bytes.is_empty() || bytes.len() > MAX_SITE_INPUT_BYTES {
        return Err(RightsLeaseError::Limit);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| RightsLeaseError::Json)?;
    let root = json_input::parse(text).map_err(|_| RightsLeaseError::Json)?;
    let obj = root
        .object()
        .ok_or(RightsLeaseError::InvalidKeyring("root must be object"))?;
    check_exact_keys(obj, &["schema", "keys"])?;
    let schema = req_str(obj, "schema")?;
    if schema != RIGHTS_KEYRING_SCHEMA {
        return Err(RightsLeaseError::InvalidField("schema"));
    }
    let arr = obj
        .get("keys")
        .and_then(Value::array)
        .ok_or(RightsLeaseError::InvalidField("keys"))?;
    if arr.is_empty() {
        return Err(RightsLeaseError::InvalidKeyring("empty keys array"));
    }
    if arr.len() > MAX_RIGHTS_SIGNING_KEYS {
        return Err(RightsLeaseError::Limit);
    }
    let mut entries = Vec::with_capacity(arr.len());
    for item in arr {
        let kobj = item
            .object()
            .ok_or(RightsLeaseError::InvalidField("keys"))?;
        check_exact_keys(kobj, &["key_id", "algorithm", "public_key_hex"])?;
        let key_id = req_str(kobj, "key_id")?.to_owned();
        let alg = req_str(kobj, "algorithm")?;
        if alg != "ed25519" {
            return Err(RightsLeaseError::InvalidField("algorithm"));
        }
        let pk_hex = req_str(kobj, "public_key_hex")?;
        let pk = decode_fixed_hex::<32>(pk_hex)
            .ok_or(RightsLeaseError::InvalidField("public_key_hex"))?;
        entries.push((key_id, pk));
    }
    RightsVerifyingKeyring::new(entries)
}

/// Parses a bounded JSON array of Ed25519-signed FLDT verdict leases (`fss.fldt_rights_verdict_lease.v1`).
pub fn parse_rights_verdict_leases(
    bytes: &[u8],
) -> Result<Vec<FootageRightsVerdictLease>, RightsLeaseError> {
    if bytes.is_empty() || bytes.len() > MAX_SITE_INPUT_BYTES {
        return Err(RightsLeaseError::Limit);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| RightsLeaseError::Json)?;
    let root = json_input::parse(text).map_err(|_| RightsLeaseError::Json)?;
    let arr = root
        .array()
        .ok_or(RightsLeaseError::InvalidField("leases"))?;
    if arr.len() > MAX_RIGHTS_LEASES {
        return Err(RightsLeaseError::Limit);
    }
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        out.push(parse_one_lease(item)?);
    }
    Ok(out)
}

fn parse_one_lease(value: &Value) -> Result<FootageRightsVerdictLease, RightsLeaseError> {
    let obj = value
        .object()
        .ok_or(RightsLeaseError::InvalidField("lease"))?;
    check_exact_keys(
        obj,
        &[
            "schema",
            "lease_id",
            "tenant_id",
            "site_id",
            "source_id",
            "manifest_digest",
            "source_generation",
            "rights_verdict_ref",
            "profile_id",
            "policy_epoch",
            "decision_key",
            "use_context",
            "linkage_scope",
            "verdict",
            "cited_constraints",
            "required_notice_attested",
            "excluded_zones",
            "max_retention_secs",
            "issued_at_unix_ns",
            "expires_at_unix_ns",
            "signing_key_id",
            "signature_ed25519_hex",
        ],
    )?;
    if req_str(obj, "schema")? != RIGHTS_VERDICT_LEASE_SCHEMA {
        return Err(RightsLeaseError::InvalidField("schema"));
    }
    let md_raw = req_str(obj, "manifest_digest")?;
    let manifest_digest = ContentDigest::parse(md_raw)
        .map_err(|_| RightsLeaseError::InvalidField("manifest_digest"))?;
    if manifest_digest.to_text() != md_raw {
        return Err(RightsLeaseError::InvalidField("manifest_digest"));
    }
    let use_context = RightsUseContext::parse(req_str(obj, "use_context")?)
        .ok_or(RightsLeaseError::InvalidField("use_context"))?;
    let linkage_scope = IdentityLinkageScope::parse(req_str(obj, "linkage_scope")?)
        .ok_or(RightsLeaseError::InvalidField("linkage_scope"))?;
    let verdict = RightsVerdictStatus::parse(req_str(obj, "verdict")?)
        .ok_or(RightsLeaseError::InvalidField("verdict"))?;
    let cited_constraints = req_str_array(obj, "cited_constraints", MAX_CITED_CONSTRAINTS)?;
    let excluded_zones = req_str_array(obj, "excluded_zones", MAX_EXCLUDED_ZONES)?;
    let max_retention_secs = match obj.get("max_retention_secs") {
        None | Some(Value::Null) => None,
        Some(v) => Some(parse_canonical_u64(v, "max_retention_secs")?),
    };
    let sig_hex = req_str(obj, "signature_ed25519_hex")?;
    let signature_ed25519 = decode_fixed_hex::<64>(sig_hex)
        .ok_or(RightsLeaseError::InvalidField("signature_ed25519_hex"))?;

    let payload = FootageRightsVerdictLeasePayload {
        lease_id: req_str(obj, "lease_id")?.to_owned(),
        tenant_id: req_str(obj, "tenant_id")?.to_owned(),
        site_id: req_str(obj, "site_id")?.to_owned(),
        source_id: req_str(obj, "source_id")?.to_owned(),
        manifest_digest,
        source_generation: req_u64(obj, "source_generation")?,
        rights_verdict_ref: req_str(obj, "rights_verdict_ref")?.to_owned(),
        profile_id: req_str(obj, "profile_id")?.to_owned(),
        policy_epoch: req_u64(obj, "policy_epoch")?,
        decision_key: req_str(obj, "decision_key")?.to_owned(),
        use_context,
        linkage_scope,
        verdict,
        cited_constraints,
        required_notice_attested: req_bool(obj, "required_notice_attested")?,
        excluded_zones,
        max_retention_secs,
        issued_at_unix_ns: req_u64(obj, "issued_at_unix_ns")?,
        expires_at_unix_ns: req_u64(obj, "expires_at_unix_ns")?,
        signing_key_id: req_str(obj, "signing_key_id")?.to_owned(),
    };
    payload.validate()?;
    Ok(FootageRightsVerdictLease {
        payload,
        signature_ed25519,
    })
}

fn check_exact_keys(
    obj: &BTreeMap<String, Value>,
    allowed: &[&str],
) -> Result<(), RightsLeaseError> {
    for key in obj.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(RightsLeaseError::InvalidField("unknown_field"));
        }
    }
    Ok(())
}

fn req_str<'a>(
    obj: &'a BTreeMap<String, Value>,
    name: &'static str,
) -> Result<&'a str, RightsLeaseError> {
    let text = obj
        .get(name)
        .and_then(Value::text)
        .ok_or(RightsLeaseError::InvalidField(name))?;
    if contains_sensitive_material(text) {
        return Err(RightsLeaseError::SensitiveDataRejected);
    }
    Ok(text)
}

fn parse_canonical_u64(value: &Value, name: &'static str) -> Result<u64, RightsLeaseError> {
    let Value::Number(raw) = value else {
        return Err(RightsLeaseError::InvalidField(name));
    };
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(RightsLeaseError::InvalidField(name));
    }
    let parsed: u64 = raw
        .parse()
        .map_err(|_| RightsLeaseError::InvalidField(name))?;
    if parsed.to_string() != *raw {
        return Err(RightsLeaseError::InvalidField(name));
    }
    Ok(parsed)
}

fn req_u64(obj: &BTreeMap<String, Value>, name: &'static str) -> Result<u64, RightsLeaseError> {
    let Some(value) = obj.get(name) else {
        return Err(RightsLeaseError::InvalidField(name));
    };
    parse_canonical_u64(value, name)
}

fn req_bool(obj: &BTreeMap<String, Value>, name: &'static str) -> Result<bool, RightsLeaseError> {
    obj.get(name)
        .and_then(Value::boolean)
        .ok_or(RightsLeaseError::InvalidField(name))
}

fn req_str_array(
    obj: &BTreeMap<String, Value>,
    name: &'static str,
    max_len: usize,
) -> Result<Vec<String>, RightsLeaseError> {
    let arr = obj
        .get(name)
        .and_then(Value::array)
        .ok_or(RightsLeaseError::InvalidField(name))?;
    if arr.len() > max_len {
        return Err(RightsLeaseError::Limit);
    }
    let mut out = Vec::with_capacity(arr.len());
    for v in arr {
        let s = v.text().ok_or(RightsLeaseError::InvalidField(name))?;
        if contains_sensitive_material(s) {
            return Err(RightsLeaseError::SensitiveDataRejected);
        }
        out.push(s.to_owned());
    }
    Ok(out)
}

/// Decodes exact lowercase hex of length `2 * N` into `[u8; N]`.
#[must_use]
pub fn decode_fixed_hex<const N: usize>(hex: &str) -> Option<[u8; N]> {
    let b = hex.as_bytes();
    if b.len() != N * 2 {
        return None;
    }
    let mut out = [0u8; N];
    for i in 0..N {
        let hi = decode_lower_nibble(b[2 * i])?;
        let lo = decode_lower_nibble(b[2 * i + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

/// Encodes bytes as lowercase hex.
#[must_use]
pub fn encode_lower_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(char::from(HEX[usize::from(byte >> 4)]));
        out.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    out
}

fn decode_lower_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

/// Rejects embedded credentials, PEM/token secrets, stream URIs with userinfo, data-URI media payloads, or Luhn-valid PAN sequences.
fn contains_sensitive_material(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    if (lower.contains("-----begin ") && lower.contains("private key-----"))
        || text.contains("ghp_")
        || text.contains("gho_")
        || text.contains("ghu_")
        || text.contains("ghs_")
        || text.contains("ghr_")
        || lower.contains("rtsp://")
        || lower.contains("rtsps://")
        || lower.contains("http://")
        || lower.contains("https://")
        || lower.contains("data:image/")
        || lower.contains("data:video/")
        || lower.contains("data:audio/")
        || lower.contains("password=")
        || lower.contains("passwd=")
        || lower.contains("secret=")
        || lower.contains("token=")
        || lower.contains("bearer ")
        || lower.contains("private_key")
        || text.contains('@')
    {
        return true;
    }
    contains_luhn_pan(text)
}

fn contains_luhn_pan(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_digit() {
            let mut digits = [0u8; 24];
            let mut count = 0usize;
            let mut j = i;
            while j < bytes.len() {
                if bytes[j].is_ascii_digit() {
                    if count < digits.len() {
                        digits[count] = bytes[j] - b'0';
                    }
                    count += 1;
                    j += 1;
                } else if bytes[j] == b'-' || bytes[j] == b' ' {
                    j += 1;
                } else {
                    break;
                }
            }
            if (13..=19).contains(&count) && luhn_valid(&digits[..count]) {
                return true;
            }
            i = j;
        } else {
            i += 1;
        }
    }
    false
}

fn luhn_valid(digits: &[u8]) -> bool {
    let mut sum = 0u32;
    let mut double = false;
    for &d in digits.iter().rev() {
        let mut v = u32::from(d);
        if double {
            v *= 2;
            if v > 9 {
                v -= 9;
            }
        }
        sum += v;
        double = !double;
    }
    sum.is_multiple_of(10)
}
