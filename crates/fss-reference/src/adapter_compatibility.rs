#![forbid(unsafe_code)]
//! Exact-tuple compatibility claims, expiry, drift detection, shadow/quarantine lifecycle,
//! authorized upgrade/rollback, and safe standards alternatives (`DOC-028` / `fss-x4a.5.28`),
//! together with the live exact-tuple [`AdapterCompatibilityRegistry`] bridging
//! `SCHEMA-ADAPTER-CERT-001` (`fss_core::AdapterCompatibilityCertificateV1`, `INV-024`, `GATE-020`).
//!
//! ## Architectural contract
//!
//! Compatibility is a **versioned evidence statement** over one exact nine-dimension tuple,
//! NEVER a brand-level or device-family promise (`PUB-ADAPTER-001`, `SCHEMA-ADAPTER-CERT-001`,
//! `RISK-001`, `RISK-016`, `GATE-090`):
//!
//! 1. **Exact-tuple binding:** every claim binds exact `device` (manufacturer, model, hardware
//!    revision, generation), `firmware` (version + generation), `account` generation (where
//!    applicable), `region`, companion `app` (version + generation), host `platform`, registered
//!    `adapter` (ID + protocol profile + generation), `policy` generation, and `evidence`
//!    generation, plus fine-grained wire invariants (`auth_mode`, `crop_geometry`,
//!    `timestamp_profile`, `stream_format`). Wildcards (`*`, `all`, `any`, `universal`) and
//!    moving aliases (`latest`, `nightly`, `auto`, `current`, `head`) fail closed.
//! 2. **Orthogonal axes, never collapsed:** authority, [`KnowledgeState`], [`ProvenanceClass`],
//!    [`HypothesisDisposition`], [`CompatibilityEffectOutcome`], uncertainty, contradictions,
//!    coverage validity impact, privacy/capability access transform, and generation validity
//!    remain distinct typed fields in every receipt.
//! 3. **Drift detection & automatic quarantine:** any exact-tuple mismatch, ambiguous version
//!    report, stale cached certificate, revoked credential, mixed reconnect generation, or
//!    ContractBasis drift fails closed (`ERR-FIRMWARE-DRIFT-001`) into `Quarantined` — OR enters
//!    one explicitly registered bounded `DeclaredDegraded` mode if and only if the governing
//!    certificate explicitly permits that drift class and no critical security/revocation
//!    invalidator fired. Existing valid evidence is strictly preserved untouched with its
//!    original provenance; optimistic retry is forbidden; registered standards-first
//!    alternatives (`ADP-RTSP-001`, `ADP-ONVIF-T-001`, `ADP-UVC-001`, `ADP-FILE-001`, etc.)
//!    are always surfaced.
//! 4. **Root-last durable publication & rebuildable derived state:** certificate objects and
//!    hash-chained journal transitions are staged and fsynced before atomically flipping `ROOT`
//!    last. Derived active state is 100% rebuildable from the ordered transition journal.
//! 5. **Explicit authority, idempotency, cancellation, privacy, and zero secret echo:** all I/O,
//!    time (`now_unix_ns`), upgrades (`EFFECT-ADAPTER-UPGRADE-001`), rollbacks, and revocations
//!    require explicit authority and capabilities. Secrets, credentials, credentialed URIs, PEM
//!    blocks, and Luhn-valid PANs are refused fail-closed with zero input echo.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use fss_core::json_input::{self, Value};
use fss_core::{
    AdapterCertValidFromV1, AdapterCompatibilityCertificateError,
    AdapterCompatibilityCertificateV1, AdapterCompatibilityStatusV1, AdapterCompatibilityTupleV1,
    AdapterIdentity, CanonicalEncoder, ContentDigest, ContractError, DeviceIdentity,
    DigestAlgorithm, HypothesisDisposition, KnowledgeState, ProvenanceClass, ResourcePressure,
    SensorCapsuleV1,
};

/// Normative requirement identity (`DOC-028`).
pub const DOC_028_REQUIREMENT_ID: &str = "DOC-028";
/// Owning publication primitive (`PUB-ADAPTER-001`).
pub const PUB_ADAPTER_PRIMITIVE_ID: &str = "PUB-ADAPTER-001";
/// Owning upgrade effect identity (`EFFECT-ADAPTER-UPGRADE-001`).
pub const EFFECT_ADAPTER_UPGRADE_ID: &str = "EFFECT-ADAPTER-UPGRADE-001";
/// Frozen adapter registry generation aligned with `architecture/device_adapters.json`.
pub const REGISTERED_ADAPTER_REGISTRY_GENERATION: &str = "gen:fss1:adapters-v4";

/// Registered certificate JSON schema v1 (`SCHEMA-ADAPTER-CERT-001`).
pub const ADAPTER_COMPAT_CERT_SCHEMA_V1: &str = "fss.adapter_compatibility_certificate.v1";
/// Registered certificate JSON schema v2 (DOC-028 extended exact-tuple + expiry + degraded policy).
pub const ADAPTER_COMPAT_CERT_SCHEMA_V2: &str = "fss.adapter_compatibility_certificate.v2";
/// Registered observed-tuple input JSON schema.
pub const ADAPTER_COMPAT_OBSERVATION_SCHEMA: &str = "fss.adapter_compatibility_observation.v1";
/// Registered decision receipt JSON schema.
pub const ADAPTER_COMPAT_DECISION_SCHEMA: &str = "fss.adapter_compatibility_decision.v1";

/// Registered digest domain (`SCHEMA-DOMAIN-ADAPTER-COMPAT-TUPLE-001`).
pub const ADAPTER_COMPAT_TUPLE_DOMAIN: &str = "fss.adapter_compatibility_tuple.v1";
/// Registered digest domain (`SCHEMA-DOMAIN-ADAPTER-COMPAT-CERT-001`).
pub const ADAPTER_COMPAT_CERT_DOMAIN: &str = "fss.adapter_compatibility_cert.v1";
/// Registered digest domain (`SCHEMA-DOMAIN-ADAPTER-COMPAT-OBSERVATION-001`).
pub const ADAPTER_COMPAT_OBSERVATION_DOMAIN: &str = "fss.adapter_compatibility_observation.v1";
/// Registered digest domain (`SCHEMA-DOMAIN-ADAPTER-COMPAT-DECISION-001`).
pub const ADAPTER_COMPAT_DECISION_DOMAIN: &str = "fss.adapter_compatibility_decision.v1";
/// Registered digest domain (`SCHEMA-DOMAIN-ADAPTER-COMPAT-EVENT-001`).
pub const ADAPTER_COMPAT_EVENT_DOMAIN: &str = "fss.adapter_compatibility_event.v1";
/// Registered digest domain (`SCHEMA-DOMAIN-ADAPTER-COMPAT-STORE-ROOT-001`).
pub const ADAPTER_COMPAT_STORE_ROOT_DOMAIN: &str = "fss.adapter_compatibility_store_root.v1";

/// Registered error identity: principal lacks exact capability (`registries/ERRORS.md`).
pub const ERR_AUTH_DENIED: &str = "ERR-AUTH-DENIED-001";
/// Registered error identity: exact product/firmware/app tuple not certified (`registries/ERRORS.md`).
pub const ERR_DEVICE_UNSUPPORTED: &str = "ERR-DEVICE-UNSUPPORTED-001";
/// Registered error identity: observed device generation differs from registry (`registries/ERRORS.md`).
pub const ERR_FIRMWARE_DRIFT: &str = "ERR-FIRMWARE-DRIFT-001";
/// Registered error identity: adapter response violates typed protocol (`registries/ERRORS.md`).
pub const ERR_ADAPTER_PROTOCOL: &str = "ERR-ADAPTER-PROTOCOL-001";
/// Registered error identity: malformed or schema-invalid compatibility input.
pub const ERR_COMPAT_INPUT: &str = "ERR-COMPAT-INPUT-001";
/// Registered error identity: compatibility input or output exceeded a hard bound.
pub const ERR_COMPAT_LIMIT: &str = "ERR-COMPAT-LIMIT-001";
/// Registered error identity: compatibility input contained credentials, tokens, PEM keys, or a Luhn-valid PAN.
pub const ERR_COMPAT_SENSITIVE: &str = "ERR-COMPAT-SENSITIVE-001";
/// Registered error identity: compatibility certificate expired at caller UTC time.
pub const ERR_COMPAT_EXPIRED: &str = "ERR-COMPAT-EXPIRED-001";
/// Registered error identity: compatibility certificate is not yet valid at caller UTC time.
pub const ERR_COMPAT_NOT_YET_VALID: &str = "ERR-COMPAT-NOT-YET-VALID-001";
/// Registered error identity: compatibility certificate is revoked or tombstoned.
pub const ERR_COMPAT_REVOKED: &str = "ERR-COMPAT-REVOKED-001";
/// Registered error identity: stale generation, stale head sequence, stale cache, or ContractBasis drift.
pub const ERR_COMPAT_STALE_GENERATION: &str = "ERR-COMPAT-STALE-GENERATION-001";
/// Registered error identity: idempotency key reused with a different canonical request payload.
pub const ERR_COMPAT_IDEMPOTENCY_CONFLICT: &str = "ERR-COMPAT-IDEMPOTENCY-CONFLICT-001";
/// Registered error identity: rollback target certificate is missing, revoked, expired, or corrupt.
pub const ERR_COMPAT_ROLLBACK_REFUSED: &str = "ERR-COMPAT-ROLLBACK-REFUSED-001";
/// Registered error identity: promotion from shadow refused (missing shadow/soak receipt, expired, or ineligible).
pub const ERR_COMPAT_PROMOTION_REFUSED: &str = "ERR-COMPAT-PROMOTION-REFUSED-001";
/// Registered error identity: operation cancelled cooperatively at a durable boundary.
pub const ERR_COMPAT_CANCELLED: &str = "ERR-COMPAT-CANCELLED-001";
/// Registered error identity: resource budget exhausted or critical resource pressure prevented work.
pub const ERR_COMPAT_BUDGET_EXHAUSTED: &str = "ERR-COMPAT-BUDGET-EXHAUSTED-001";
/// Registered error identity: unsupported compatibility certificate or store schema version.
pub const ERR_COMPAT_SCHEMA_UNSUPPORTED: &str = "ERR-COMPAT-SCHEMA-UNSUPPORTED-001";
/// Registered error identity: compatibility store lock is held by another active writer.
pub const ERR_COMPAT_STORE_LOCKED: &str = "ERR-COMPAT-STORE-LOCKED-001";
/// Registered error identity: compatibility store root, journal, or object custody failed integrity check.
pub const ERR_COMPAT_STORE_CORRUPT: &str = "ERR-COMPAT-STORE-CORRUPT-001";

/// Required capability to inspect compatibility status and projections.
pub const CAP_COMPAT_READ: &str = "CAP-ADAPTER-COMPAT-READ-001";
/// Required capability to evaluate an observed device tuple against a certificate.
pub const CAP_COMPAT_EVALUATE: &str = "CAP-ADAPTER-COMPAT-EVALUATE-001";
/// Required capability to register or migrate compatibility certificates.
pub const CAP_COMPAT_REGISTER: &str = "CAP-ADAPTER-COMPAT-REGISTER-001";
/// Required capability to promote a shadow tuple (`EFFECT-ADAPTER-UPGRADE-001`).
pub const CAP_COMPAT_UPGRADE: &str = "CAP-ADAPTER-UPGRADE-001";
/// Required capability to roll back an active/quarantined adapter tuple.
pub const CAP_COMPAT_ROLLBACK: &str = "CAP-ADAPTER-ROLLBACK-001";
/// Required capability to revoke or tombstone a compatibility certificate.
pub const CAP_COMPAT_REVOKE: &str = "CAP-ADAPTER-REVOKE-001";
/// Required capability to recover a crashed/torn compatibility store.
pub const CAP_COMPAT_RECOVER: &str = "CAP-ADAPTER-RECOVER-001";

/// Hard upper bound on a single compatibility JSON input document (256 KiB).
pub const MAX_COMPAT_INPUT_BYTES: usize = 256 * 1024;
/// Hard upper bound on canonical identifier/field length.
pub const MAX_COMPAT_FIELD_BYTES: usize = 256;
/// Hard upper bound on limitation / guidance text length.
pub const MAX_COMPAT_TEXT_BYTES: usize = 2048;
/// Hard upper bound on capabilities per certificate.
pub const MAX_COMPAT_CAPABILITIES: usize = 32;
/// Hard upper bound on limitations per certificate.
pub const MAX_COMPAT_LIMITATIONS: usize = 32;
/// Hard upper bound on invalidators per certificate.
pub const MAX_COMPAT_INVALIDATORS: usize = 32;
/// Hard upper bound on retained evidence roots per store/observation.
pub const MAX_RETAINED_EVIDENCE_ROOTS: usize = 256;
/// Hard upper bound on journal events replayed during open/recovery.
pub const MAX_COMPAT_JOURNAL_EVENTS: usize = 4_096;
/// Hard upper bound on a single serialized journal record (512 KiB).
pub const MAX_COMPAT_JOURNAL_RECORD_BYTES: usize = 512 * 1024;
/// Minimum plausible UTC wall clock (2023-11-14T22:13:20Z in ns).
pub const MIN_COMPAT_WALL_CLOCK_NS: u64 = 1_700_000_000_000_000_000;
/// Maximum allowed certificate validity span (365 days in ns).
pub const MAX_COMPAT_CERT_LIFETIME_NS: u64 = 365 * 24 * 60 * 60 * 1_000_000_000;
/// Current on-disk compatibility store format version.
pub const COMPAT_STORE_FORMAT_VERSION: u32 = 1;

const COMPAT_JOURNAL_MAGIC: [u8; 8] = *b"FSSCMPT1";
const COMPAT_ROOT_SCHEMA: &str = "fss.adapter_compatibility_store_root.v1";

/// Wildcard tokens forbidden in any concrete exact-tuple field.
const WILDCARD_TOKENS: &[&str] = &[
    "*",
    "all",
    "any",
    "universal",
    "every",
    "all-devices",
    "all-cameras",
    "all-models",
    "all-platforms",
    "all-targets",
    "all-firmware",
    "unbounded",
];

/// Moving aliases forbidden in any pinned generation, version, or profile field.
const MOVING_ALIAS_TOKENS: &[&str] = &[
    "latest", "nightly", "main", "master", "head", "current", "auto", "unpinned", "floating",
];

/// One canonical adapter row from `architecture/device_adapters.json`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RegisteredAdapterRow {
    /// Registered adapter identifier (e.g. `ADP-RTSP-001`).
    pub id: &'static str,
    /// Human surface summary matching `registries/DEVICE_ADAPTERS.md`.
    pub surface: &'static str,
    /// Tier classification (`T0`, `T1`, `T3`, `T4`, `T0/T4`, `T3/T4`).
    pub tier: &'static str,
    /// Promotion gate (`GATE-010`..`GATE-100`).
    pub promotion_gate: &'static str,
    /// True iff this row is a proprietary/vendor-lab adapter (Tier T3).
    pub is_proprietary_lab: bool,
    /// True iff this row is a standards-first or local import alternative.
    pub is_standards_alternative: bool,
}

/// Complete canonical table of registered adapters from `architecture/device_adapters.json`.
pub const REGISTERED_ADAPTER_ROWS: &[RegisteredAdapterRow] = &[
    RegisteredAdapterRow {
        id: "ADP-REPLAY-001",
        surface: "deterministic replay",
        tier: "T0",
        promotion_gate: "GATE-010",
        is_proprietary_lab: false,
        is_standards_alternative: false,
    },
    RegisteredAdapterRow {
        id: "ADP-FILE-001",
        surface: "bounded media import",
        tier: "T0/T4",
        promotion_gate: "GATE-010",
        is_proprietary_lab: false,
        is_standards_alternative: true,
    },
    RegisteredAdapterRow {
        id: "ADP-UVC-001",
        surface: "UVC/UAC",
        tier: "T1",
        promotion_gate: "GATE-020",
        is_proprietary_lab: false,
        is_standards_alternative: true,
    },
    RegisteredAdapterRow {
        id: "ADP-INSTA-LINK-001",
        surface: "Insta360 Link via UVC/UAC",
        tier: "T1",
        promotion_gate: "GATE-020",
        is_proprietary_lab: false,
        is_standards_alternative: false,
    },
    RegisteredAdapterRow {
        id: "ADP-RTSP-001",
        surface: "RTSP/RTP",
        tier: "T1",
        promotion_gate: "GATE-030",
        is_proprietary_lab: false,
        is_standards_alternative: true,
    },
    RegisteredAdapterRow {
        id: "ADP-ONVIF-T-001",
        surface: "ONVIF Profile T",
        tier: "T1",
        promotion_gate: "GATE-030",
        is_proprietary_lab: false,
        is_standards_alternative: true,
    },
    RegisteredAdapterRow {
        id: "ADP-ONVIF-M-001",
        surface: "ONVIF Profile M metadata",
        tier: "T1",
        promotion_gate: "GATE-030",
        is_proprietary_lab: false,
        is_standards_alternative: true,
    },
    RegisteredAdapterRow {
        id: "ADP-MPEGTS-FILE-001",
        surface: "finite MPEG-TS file to source-closed native AVC/HEVC import",
        tier: "T4",
        promotion_gate: "GATE-040",
        is_proprietary_lab: false,
        is_standards_alternative: true,
    },
    RegisteredAdapterRow {
        id: "ADP-RTSP-JPEG-ARCHIVE-001",
        surface: "exact retained RTP/JPEG prefix to source-closed MJPEG import",
        tier: "T4",
        promotion_gate: "GATE-040",
        is_proprietary_lab: false,
        is_standards_alternative: true,
    },
    RegisteredAdapterRow {
        id: "ADP-RTSP-REPLAY-ARCHIVE-001",
        surface: "whole-receipt AVC/HEVC replay to source-closed MP4 import",
        tier: "T4",
        promotion_gate: "GATE-040",
        is_proprietary_lab: false,
        is_standards_alternative: true,
    },
    RegisteredAdapterRow {
        id: "ADP-S3-IMPORT-001",
        surface: "S3-compatible import",
        tier: "T4",
        promotion_gate: "GATE-040",
        is_proprietary_lab: false,
        is_standards_alternative: true,
    },
    RegisteredAdapterRow {
        id: "ADP-WYZE-V4-LAB-001",
        surface: "Wyze Cam v4 owner-auth lab",
        tier: "T3",
        promotion_gate: "GATE-090",
        is_proprietary_lab: true,
        is_standards_alternative: false,
    },
    RegisteredAdapterRow {
        id: "ADP-AOSU-P1MAX-LAB-001",
        surface: "AOSU P1 Max owner-auth lab",
        tier: "T3",
        promotion_gate: "GATE-090",
        is_proprietary_lab: true,
        is_standards_alternative: false,
    },
    RegisteredAdapterRow {
        id: "ADP-YI-IPC-LAB-001",
        surface: "Yi IPC owner-auth lab (ONVIF gated pre-provisioning)",
        tier: "T3",
        promotion_gate: "GATE-090",
        is_proprietary_lab: true,
        is_standards_alternative: false,
    },
    RegisteredAdapterRow {
        id: "ADP-DJI-FLIP-LAB-001",
        surface: "DJI Flip manual capture/import lab (NEG-001 non-SDK)",
        tier: "T3/T4",
        promotion_gate: "GATE-100",
        is_proprietary_lab: true,
        is_standards_alternative: false,
    },
];

/// Looks up one registered adapter row by exact ID.
#[must_use]
pub fn lookup_registered_adapter(adapter_id: &str) -> Option<&'static RegisteredAdapterRow> {
    REGISTERED_ADAPTER_ROWS
        .iter()
        .find(|row| row.id == adapter_id)
}

/// Verifies that the embedded canonical adapter table matches `architecture/device_adapters.json`.
pub fn verify_embedded_registry_matches_json(
    registry_json: &str,
) -> Result<usize, CompatibilityError> {
    let root = json_input::parse(registry_json).map_err(|_| {
        CompatibilityError::new(
            ERR_COMPAT_INPUT,
            "device_adapters.json failed strict JSON parsing",
            "repair architecture/device_adapters.json syntax",
        )
    })?;
    let obj = root.object().ok_or_else(|| {
        CompatibilityError::new(
            ERR_COMPAT_INPUT,
            "device_adapters.json root must be a JSON object",
            "supply a valid fss.device_adapters.v1 registry",
        )
    })?;
    let adapters = obj.get("adapters").and_then(Value::array).ok_or_else(|| {
        CompatibilityError::new(
            ERR_COMPAT_INPUT,
            "device_adapters.json missing adapters array",
            "supply adapters[] entries matching registries/DEVICE_ADAPTERS.md",
        )
    })?;
    let mut json_ids: BTreeSet<String> = BTreeSet::new();
    for item in adapters {
        let row = item.object().ok_or_else(|| {
            CompatibilityError::new(
                ERR_COMPAT_INPUT,
                "device_adapters.json adapter entry must be an object",
                "repair adapter entry structure",
            )
        })?;
        let id = row.get("id").and_then(Value::text).ok_or_else(|| {
            CompatibilityError::new(
                ERR_COMPAT_INPUT,
                "device_adapters.json entry missing string id",
                "repair adapter id field",
            )
        })?;
        let tier = row.get("tier").and_then(Value::text).unwrap_or("");
        let gate = row.get("promotionGate").and_then(Value::text).unwrap_or("");
        let embedded = lookup_registered_adapter(id).ok_or_else(|| {
            CompatibilityError::new(
                ERR_COMPAT_STALE_GENERATION,
                "device_adapters.json contains an adapter id absent from compiled registry table",
                "synchronize REGISTERED_ADAPTER_ROWS with architecture/device_adapters.json",
            )
        })?;
        if embedded.tier != tier || embedded.promotion_gate != gate {
            return Err(CompatibilityError::new(
                ERR_COMPAT_STALE_GENERATION,
                "device_adapters.json tier or promotionGate drifted from compiled table",
                "synchronize REGISTERED_ADAPTER_ROWS with architecture/device_adapters.json",
            ));
        }
        json_ids.insert(id.to_owned());
    }
    if json_ids.len() != REGISTERED_ADAPTER_ROWS.len() {
        return Err(CompatibilityError::new(
            ERR_COMPAT_STALE_GENERATION,
            "device_adapters.json adapter count differs from compiled table",
            "synchronize REGISTERED_ADAPTER_ROWS with architecture/device_adapters.json",
        ));
    }
    Ok(json_ids.len())
}

/// Typed fail-closed error emitted by the compatibility engine. Never echoes raw secrets or inputs.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CompatibilityError {
    /// Registered stable error identity (e.g. `ERR-FIRMWARE-DRIFT-001`, `ERR-COMPAT-EXPIRED-001`).
    pub error_id: &'static str,
    /// Static sanitized message (never echoes raw sensitive values).
    pub detail: String,
    /// Actionable safe repair or escalation guidance.
    pub repair_guidance: String,
    /// True iff any durable state transition could have been partially written before refusal.
    pub effect_started: bool,
    /// True iff retrying unchanged is safe (always false for auth/schema/conflict/drift refusals).
    pub safe_retry_unchanged: bool,
}

impl CompatibilityError {
    /// Constructs a new pre-mutation refusal error.
    #[must_use]
    pub fn new(
        error_id: &'static str,
        detail: impl Into<String>,
        repair_guidance: impl Into<String>,
    ) -> Self {
        Self {
            error_id,
            detail: detail.into(),
            repair_guidance: repair_guidance.into(),
            effect_started: false,
            safe_retry_unchanged: false,
        }
    }

    /// Marks whether a durable step may have started before interruption.
    #[must_use]
    pub const fn with_effect_started(mut self, started: bool) -> Self {
        self.effect_started = started;
        self
    }

    /// Renders a secret-free diagnostic JSON object.
    #[must_use]
    pub fn to_json(&self) -> String {
        format!(
            "{{\"schema\":\"fss.error.v1\",\"errorId\":\"{}\",\"detail\":\"{}\",\"repairGuidance\":\"{}\",\"effectStarted\":{},\"safeRetryUnchanged\":{}}}",
            escape_json(self.error_id),
            escape_json(&self.detail),
            escape_json(&self.repair_guidance),
            self.effect_started,
            self.safe_retry_unchanged,
        )
    }
}

impl fmt::Display for CompatibilityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}: {} (repair: {})",
            self.error_id, self.detail, self.repair_guidance
        )
    }
}

impl std::error::Error for CompatibilityError {}

/// Certificate schema format version (`V1` legacy, `V2` DOC-028 extended, `Unsupported` fail-closed).
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum CertificateFormatVersion {
    /// Legacy `fss.adapter_compatibility_certificate.v1` (`SCHEMA-ADAPTER-CERT-001`).
    V1,
    /// Extended `fss.adapter_compatibility_certificate.v2` with explicit expiry, account/region,
    /// policy/evidence generations, ContractBasis digest, wire invariants, and degraded-mode contract.
    V2,
    /// Unknown or future version tag — refused fail-closed.
    Unsupported(u32),
}

impl CertificateFormatVersion {
    /// Numeric version value.
    #[must_use]
    pub const fn as_u32(self) -> u32 {
        match self {
            Self::V1 => 1,
            Self::V2 => 2,
            Self::Unsupported(v) => v,
        }
    }

    /// Stable schema string.
    #[must_use]
    pub const fn schema_str(self) -> &'static str {
        match self {
            Self::V1 => ADAPTER_COMPAT_CERT_SCHEMA_V1,
            Self::V2 => ADAPTER_COMPAT_CERT_SCHEMA_V2,
            Self::Unsupported(_) => "fss.adapter_compatibility_certificate.unsupported",
        }
    }
}

/// Normative certificate status matching `schemas/adapter_compatibility_certificate.v1.json`.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum CertificateStatus {
    /// Proven on the exact tuple under its qualification receipt.
    Qualified,
    /// Explicitly bounded degraded mode only.
    Degraded,
    /// Permanently revoked; cannot be reactivated in-place.
    Revoked,
    /// Sealed laboratory qualification only; never production-eligible.
    LabOnly,
}

impl CertificateStatus {
    /// Stable schema spelling matching `adapter_compatibility_certificate.v1.json`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Qualified => "qualified",
            Self::Degraded => "degraded",
            Self::Revoked => "revoked",
            Self::LabOnly => "lab_only",
        }
    }

    /// Parses one certificate status fail-closed.
    pub fn parse(raw: &str) -> Result<Self, CompatibilityError> {
        match raw {
            "qualified" => Ok(Self::Qualified),
            "degraded" => Ok(Self::Degraded),
            "revoked" => Ok(Self::Revoked),
            "lab_only" => Ok(Self::LabOnly),
            _ => Err(CompatibilityError::new(
                ERR_COMPAT_INPUT,
                "certificate status must be one of qualified, degraded, revoked, lab_only",
                "supply a registered SCHEMA-ADAPTER-CERT-001 status value",
            )),
        }
    }

    /// Canonical byte tag.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::Qualified => 1,
            Self::Degraded => 2,
            Self::Revoked => 3,
            Self::LabOnly => 4,
        }
    }
}

/// Interval timestamp matching `validFrom` in `schemas/adapter_compatibility_certificate.v1.json`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ValidityInterval {
    /// Earliest plausible UTC nanosecond timestamp.
    pub earliest_ns: u64,
    /// Latest plausible UTC nanosecond timestamp (`>= earliest_ns`).
    pub latest_ns: u64,
    /// Clock basis label (e.g. `utc_ntp_bounded`, `monotonic_lab_oracle`).
    pub clock_basis: String,
    /// Optional reason describing interval uncertainty.
    pub uncertainty_reason: Option<String>,
}

impl ValidityInterval {
    /// Validates interval ordering, plausible clock floor, and text hygiene.
    pub fn validate(&self) -> Result<(), CompatibilityError> {
        if self.earliest_ns < MIN_COMPAT_WALL_CLOCK_NS {
            return Err(CompatibilityError::new(
                ERR_COMPAT_INPUT,
                "validFrom.earliestNs is below plausible UTC floor",
                "supply a valid UTC nanosecond timestamp >= 1700000000000000000",
            ));
        }
        if self.latest_ns < self.earliest_ns {
            return Err(CompatibilityError::new(
                ERR_COMPAT_INPUT,
                "validFrom interval is inverted (latestNs < earliestNs)",
                "ensure validFrom.latestNs >= validFrom.earliestNs",
            ));
        }
        validate_exact_field("validFrom.clockBasis", &self.clock_basis, false)?;
        if let Some(reason) = &self.uncertainty_reason {
            validate_free_text("validFrom.uncertaintyReason", reason)?;
        }
        Ok(())
    }

    fn encode_into(&self, enc: &mut CanonicalEncoder) {
        enc.u64(self.earliest_ns);
        enc.u64(self.latest_ns);
        enc.text(&self.clock_basis);
        encode_opt_text(enc, self.uncertainty_reason.as_deref());
    }
}

/// Exact nine-dimension compatibility tuple + fine-grained wire invariants (`DOC-028` & `NS-4`).
///
/// Every dimension is exact, bounded, non-wildcard, non-moving-alias, and secret-free.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExactCompatibilityTuple {
    /// Registered adapter row ID (must exist in `architecture/device_adapters.json`).
    pub adapter_id: String,
    /// Hardware manufacturer (exact, e.g. `Wyze`, `AOSU`, `Ubiquiti`, `Axis`).
    pub device_manufacturer: String,
    /// Hardware model (exact, e.g. `HL_CAM4`, `P1-Max`, `UVC-G4-Instant`).
    pub device_model: String,
    /// Hardware PCB/SKU revision (exact, e.g. `rev-a`, `v1.0`).
    pub hardware_revision: String,
    /// Device generation identity (e.g. `gen:device:wyze-v4:1`).
    pub device_generation: String,
    /// Exact firmware version string (e.g. `4.52.17.26`).
    pub firmware_version: String,
    /// Exact firmware generation identity (e.g. `gen:fw:4.52.17.26`).
    pub firmware_generation: String,
    /// Exact non-secret account profile/generation pin (`None` for local/standards adapters).
    pub account_generation: Option<String>,
    /// Exact deployment/service region pin (e.g. `local-lan`, `us-west`).
    pub region: String,
    /// Companion application version (`None` for standards-only adapters).
    pub application_version: Option<String>,
    /// Companion application generation pin (`None` for standards-only adapters).
    pub app_generation: Option<String>,
    /// Host OS/architecture target triple (e.g. `x86_64-unknown-linux-gnu`).
    pub platform: String,
    /// Exact protocol profile string (e.g. `tutk-iotc:new;0xcc51;gate-090`).
    pub protocol_profile: String,
    /// Exact adapter registry generation (e.g. `gen:fss1:adapters-v4`).
    pub adapter_generation: String,
    /// Exact privacy/compatibility policy generation (e.g. `gen:fss1:policy-v1`).
    pub policy_generation: String,
    /// Exact fixture/qualification evidence generation (e.g. `gen:fss1:evidence-v1`).
    pub evidence_generation: String,
    /// Wire authentication mode invariant (e.g. `x25519-chacha20poly1305`, `rtsp-digest-sha256`).
    pub auth_mode: String,
    /// Frame crop/aspect geometry invariant (e.g. `2560x1440:crop=0,0,2560,1440`).
    pub crop_geometry: String,
    /// Timestamp/buffering contract invariant (e.g. `rtcp-sr-ntp-bounded`, `device-ms-jitter<=50ms`).
    pub timestamp_profile: String,
    /// Media codec/container stream format invariant (e.g. `h264:high:yuv420p:30fps`).
    pub stream_format: String,
}

impl ExactCompatibilityTuple {
    /// Validates every exact-tuple dimension fail-closed.
    pub fn validate(&self) -> Result<&'static RegisteredAdapterRow, CompatibilityError> {
        validate_exact_field("tuple.adapterId", &self.adapter_id, true)?;
        let row = lookup_registered_adapter(&self.adapter_id).ok_or_else(|| {
            CompatibilityError::new(
                ERR_DEVICE_UNSUPPORTED,
                "adapterId is not registered in architecture/device_adapters.json",
                "use a registered adapter row ID or choose a standards-first T1 adapter",
            )
        })?;
        validate_exact_field("tuple.deviceManufacturer", &self.device_manufacturer, true)?;
        validate_exact_field("tuple.deviceModel", &self.device_model, true)?;
        validate_exact_field("tuple.hardwareRevision", &self.hardware_revision, true)?;
        validate_exact_field("tuple.deviceGeneration", &self.device_generation, true)?;
        validate_exact_field("tuple.firmwareVersion", &self.firmware_version, true)?;
        validate_exact_field("tuple.firmwareGeneration", &self.firmware_generation, true)?;
        if let Some(acct) = &self.account_generation {
            validate_exact_field("tuple.accountGeneration", acct, true)?;
        }
        validate_exact_field("tuple.region", &self.region, true)?;
        if let Some(app_ver) = &self.application_version {
            validate_exact_field("tuple.applicationVersion", app_ver, true)?;
        }
        if let Some(app_gen) = &self.app_generation {
            validate_exact_field("tuple.appGeneration", app_gen, true)?;
        }
        if self.application_version.is_some() != self.app_generation.is_some() {
            return Err(CompatibilityError::new(
                ERR_COMPAT_INPUT,
                "applicationVersion and appGeneration must either both be pinned or both be null",
                "supply both applicationVersion and appGeneration for app-coupled adapters",
            ));
        }
        if row.is_proprietary_lab && self.account_generation.is_none() {
            return Err(CompatibilityError::new(
                ERR_COMPAT_INPUT,
                "proprietary lab adapter tuples require an explicit non-secret accountGeneration pin",
                "supply a pinned opaque accountGeneration (never raw credentials or email)",
            ));
        }
        validate_exact_field("tuple.platform", &self.platform, true)?;
        validate_exact_field("tuple.protocolProfile", &self.protocol_profile, true)?;
        validate_exact_field("tuple.adapterGeneration", &self.adapter_generation, true)?;
        validate_exact_field("tuple.policyGeneration", &self.policy_generation, true)?;
        validate_exact_field("tuple.evidenceGeneration", &self.evidence_generation, true)?;
        validate_exact_field("tuple.authMode", &self.auth_mode, true)?;
        validate_exact_field("tuple.cropGeometry", &self.crop_geometry, true)?;
        validate_exact_field("tuple.timestampProfile", &self.timestamp_profile, true)?;
        validate_exact_field("tuple.streamFormat", &self.stream_format, true)?;
        Ok(row)
    }

    /// Computes the canonical domain-separated SHA-256 digest of this exact tuple.
    #[must_use]
    pub fn canonical_digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text(ADAPTER_COMPAT_TUPLE_DOMAIN);
        self.encode_into(&mut enc);
        ContentDigest::sha256(&enc.finish())
    }

    fn encode_into(&self, enc: &mut CanonicalEncoder) {
        enc.text(&self.adapter_id);
        enc.text(&self.device_manufacturer);
        enc.text(&self.device_model);
        enc.text(&self.hardware_revision);
        enc.text(&self.device_generation);
        enc.text(&self.firmware_version);
        enc.text(&self.firmware_generation);
        encode_opt_text(enc, self.account_generation.as_deref());
        enc.text(&self.region);
        encode_opt_text(enc, self.application_version.as_deref());
        encode_opt_text(enc, self.app_generation.as_deref());
        enc.text(&self.platform);
        enc.text(&self.protocol_profile);
        enc.text(&self.adapter_generation);
        enc.text(&self.policy_generation);
        enc.text(&self.evidence_generation);
        enc.text(&self.auth_mode);
        enc.text(&self.crop_geometry);
        enc.text(&self.timestamp_profile);
        enc.text(&self.stream_format);
    }

    /// Computes a deterministic privacy-projected view of the tuple for operator access.
    ///
    /// Owner access preserves exact fields; operator access replaces `account_generation`
    /// with a non-reversible digest marker (`redacted:sha256:...`) so account metadata is
    /// never over-disclosed.
    #[must_use]
    pub fn projected_account_generation(
        &self,
        access: CompatibilityAccessTransform,
    ) -> Option<String> {
        let acct = self.account_generation.as_deref()?;
        match access {
            CompatibilityAccessTransform::UnredactedOwner => Some(acct.to_owned()),
            CompatibilityAccessTransform::RedactedOperator => {
                let d = ContentDigest::sha256(acct.as_bytes()).to_text();
                Some(format!("redacted:{d}"))
            }
            CompatibilityAccessTransform::Denied => None,
        }
    }
}

/// Explicitly registered bounded degraded/import-only mode allowed for named non-critical drift.
///
/// Degraded mode is NEVER implicit: if absent, ANY drift quarantines fail-closed.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DegradedModeContract {
    /// Stable mode identifier (e.g. `import_only_recorded_media`, `video_only_no_timestamp_cert`).
    pub mode_id: String,
    /// Drift dimensions tolerated by this bounded degraded mode (e.g. `crop_geometry`, `timestamp_profile`).
    /// Security/identity dimensions (`adapter_id`, `device_manufacturer`, `device_model`, `auth_mode`,
    /// `account_generation`, `policy_generation`, `credential_revoked`) are NEVER allowed here.
    pub tolerated_drift_dimensions: BTreeSet<String>,
    /// Strictly bounded capabilities retained while in this degraded mode (must be a strict subset
    /// of the certificate's proven capabilities).
    pub permitted_capabilities: BTreeSet<String>,
    /// Human explanation of degraded-mode restrictions.
    pub limitation_notice: String,
}

impl DegradedModeContract {
    /// Validates the degraded-mode contract against the certificate's proven capabilities.
    pub fn validate(&self, cert_caps: &BTreeSet<String>) -> Result<(), CompatibilityError> {
        validate_exact_field("degradedModePolicy.modeId", &self.mode_id, true)?;
        validate_free_text(
            "degradedModePolicy.limitationNotice",
            &self.limitation_notice,
        )?;
        if self.tolerated_drift_dimensions.is_empty() {
            return Err(CompatibilityError::new(
                ERR_COMPAT_INPUT,
                "degradedModePolicy.toleratedDriftDimensions must be non-empty",
                "name the exact non-critical drift dimensions permitted to enter degraded mode",
            ));
        }
        if self.tolerated_drift_dimensions.len() > MAX_COMPAT_INVALIDATORS {
            return Err(CompatibilityError::new(
                ERR_COMPAT_LIMIT,
                "degradedModePolicy.toleratedDriftDimensions exceeded hard bound",
                "bound tolerated drift dimensions to <= 32 entries",
            ));
        }
        for dim in &self.tolerated_drift_dimensions {
            validate_exact_field("degradedModePolicy.toleratedDriftDimensions[]", dim, true)?;
            if is_non_degradable_critical_dimension(dim) {
                return Err(CompatibilityError::new(
                    ERR_COMPAT_INPUT,
                    "critical security/identity dimension cannot be tolerated by degradedModePolicy",
                    "remove auth/device/account/policy/adapter dimensions from toleratedDriftDimensions",
                ));
            }
        }
        if self.permitted_capabilities.is_empty() {
            return Err(CompatibilityError::new(
                ERR_COMPAT_INPUT,
                "degradedModePolicy.permittedCapabilities must be non-empty",
                "declare at least one bounded read/import-only capability for degraded mode",
            ));
        }
        for cap in &self.permitted_capabilities {
            validate_exact_field("degradedModePolicy.permittedCapabilities[]", cap, true)?;
            if !cert_caps.contains(cap) {
                return Err(CompatibilityError::new(
                    ERR_COMPAT_INPUT,
                    "degradedModePolicy.permittedCapabilities widens beyond certificate capabilities",
                    "restrict degradedModePolicy.permittedCapabilities to a strict subset of certificate capabilities",
                ));
            }
        }
        if self.permitted_capabilities.len() >= cert_caps.len() {
            return Err(CompatibilityError::new(
                ERR_COMPAT_INPUT,
                "degradedModePolicy.permittedCapabilities must strictly narrow certificate capabilities",
                "remove at least one unsafe/unverified capability in degraded mode",
            ));
        }
        Ok(())
    }

    fn encode_into(&self, enc: &mut CanonicalEncoder) {
        enc.text(&self.mode_id);
        encode_text_set(enc, &self.tolerated_drift_dimensions);
        encode_text_set(enc, &self.permitted_capabilities);
        enc.text(&self.limitation_notice);
    }
}

/// Complete exact-tuple compatibility certificate (`SCHEMA-ADAPTER-CERT-001` / `DOC-028`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AdapterCompatibilityCertificate {
    /// Format version (`V1` or `V2`).
    pub format_version: CertificateFormatVersion,
    /// Stable certificate identifier (never renumbered; e.g. `cert:wyze-v4:4.52.17.26:v1`).
    pub certificate_id: String,
    /// Exact nine-dimension compatibility tuple + wire invariants.
    pub tuple: ExactCompatibilityTuple,
    /// Proven capabilities strictly scoped to this exact tuple.
    pub capabilities: BTreeSet<String>,
    /// Explicit honest limitations and exclusions (never suppressed).
    pub limitations: Vec<String>,
    /// Content-addressed fixture corpus root digest.
    pub fixture_root: ContentDigest,
    /// Optional content-addressed live owner-hardware evidence root digest.
    pub live_evidence_root: Option<ContentDigest>,
    /// Content-addressed qualification receipt root digest.
    pub qualification_receipt_root: ContentDigest,
    /// Exact ContractBasis digest under which this certificate was qualified.
    pub contract_basis_digest: ContentDigest,
    /// Validity window start interval (`validFrom`).
    pub valid_from: ValidityInterval,
    /// Explicit mandatory UTC expiry instant (`validUntilNs`, strictly > `valid_from.latest_ns`).
    pub valid_until_ns: u64,
    /// Registered invalidator triggers (e.g. `firmware_change`, `auth_protocol_change`).
    pub invalidators: BTreeSet<String>,
    /// Declared certificate status (`qualified`, `degraded`, `revoked`, `lab_only`).
    pub status: CertificateStatus,
    /// Optional explicitly registered bounded degraded/import-only contract.
    pub degraded_mode_policy: Option<DegradedModeContract>,
    /// Optional predecessor certificate ID when superseding an earlier generation.
    pub supersedes_certificate_id: Option<String>,
}

impl AdapterCompatibilityCertificate {
    /// Validates every structural, temporal, scope, capability, and hygiene invariant fail-closed.
    pub fn validate(&self) -> Result<&'static RegisteredAdapterRow, CompatibilityError> {
        if matches!(
            self.format_version,
            CertificateFormatVersion::Unsupported(_)
        ) {
            return Err(CompatibilityError::new(
                ERR_COMPAT_SCHEMA_UNSUPPORTED,
                "unsupported compatibility certificate schema version",
                "supply a v1 (for migration) or v2 compatibility certificate",
            ));
        }
        validate_exact_field("certificateId", &self.certificate_id, true)?;
        let row = self.tuple.validate()?;
        if self.capabilities.is_empty() {
            return Err(CompatibilityError::new(
                ERR_COMPAT_INPUT,
                "capabilities must contain at least one proven capability",
                "declare the exact proven capability set for this tuple",
            ));
        }
        if self.capabilities.len() > MAX_COMPAT_CAPABILITIES {
            return Err(CompatibilityError::new(
                ERR_COMPAT_LIMIT,
                "capabilities exceeded hard bound",
                "bound capabilities to <= 32 entries",
            ));
        }
        for cap in &self.capabilities {
            validate_exact_field("capabilities[]", cap, true)?;
        }
        if self.limitations.len() > MAX_COMPAT_LIMITATIONS {
            return Err(CompatibilityError::new(
                ERR_COMPAT_LIMIT,
                "limitations exceeded hard bound",
                "bound limitations to <= 32 entries",
            ));
        }
        for lim in &self.limitations {
            validate_free_text("limitations[]", lim)?;
        }
        self.valid_from.validate()?;
        if self.valid_until_ns <= self.valid_from.latest_ns {
            return Err(CompatibilityError::new(
                ERR_COMPAT_INPUT,
                "validUntilNs must be strictly greater than validFrom.latestNs",
                "supply an explicit future UTC expiry timestamp after validFrom.latestNs",
            ));
        }
        let lifetime = self
            .valid_until_ns
            .saturating_sub(self.valid_from.earliest_ns);
        if lifetime > MAX_COMPAT_CERT_LIFETIME_NS {
            return Err(CompatibilityError::new(
                ERR_COMPAT_LIMIT,
                "certificate validity window exceeds 365-day maximum bound",
                "set validUntilNs within 365 days of validFrom.earliestNs",
            ));
        }
        if self.invalidators.is_empty() {
            return Err(CompatibilityError::new(
                ERR_COMPAT_INPUT,
                "invalidators must be non-empty",
                "declare explicit invalidators such as firmware_change and auth_protocol_change",
            ));
        }
        if self.invalidators.len() > MAX_COMPAT_INVALIDATORS {
            return Err(CompatibilityError::new(
                ERR_COMPAT_LIMIT,
                "invalidators exceeded hard bound",
                "bound invalidators to <= 32 entries",
            ));
        }
        for inv in &self.invalidators {
            validate_exact_field("invalidators[]", inv, true)?;
        }
        if row.is_proprietary_lab
            && self.status == CertificateStatus::Qualified
            && self.live_evidence_root.is_none()
        {
            return Err(CompatibilityError::new(
                ERR_COMPAT_INPUT,
                "proprietary T3 qualified certificate requires a non-null liveEvidenceRoot",
                "supply retained owner-hardware liveEvidenceRoot or keep status lab_only",
            ));
        }
        if let Some(degraded) = &self.degraded_mode_policy {
            degraded.validate(&self.capabilities)?;
        }
        if let Some(prev) = &self.supersedes_certificate_id {
            validate_exact_field("supersedesCertificateId", prev, true)?;
            if prev == &self.certificate_id {
                return Err(CompatibilityError::new(
                    ERR_COMPAT_INPUT,
                    "certificate cannot supersede itself",
                    "assign a new stable certificateId for each new generation",
                ));
            }
        }
        Ok(row)
    }

    /// Computes the canonical domain-separated SHA-256 digest of this certificate.
    #[must_use]
    pub fn canonical_digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text(ADAPTER_COMPAT_CERT_DOMAIN);
        enc.u32(self.format_version.as_u32());
        enc.text(&self.certificate_id);
        enc.digest(self.tuple.canonical_digest());
        encode_text_set(&mut enc, &self.capabilities);
        enc.u64(self.limitations.len() as u64);
        for lim in &self.limitations {
            enc.text(lim);
        }
        enc.digest(self.fixture_root);
        encode_opt_digest(&mut enc, self.live_evidence_root);
        enc.digest(self.qualification_receipt_root);
        enc.digest(self.contract_basis_digest);
        self.valid_from.encode_into(&mut enc);
        enc.u64(self.valid_until_ns);
        encode_text_set(&mut enc, &self.invalidators);
        enc.u8(self.status.tag());
        match &self.degraded_mode_policy {
            Some(policy) => {
                enc.bool(true);
                policy.encode_into(&mut enc);
            }
            None => enc.bool(false),
        }
        encode_opt_text(&mut enc, self.supersedes_certificate_id.as_deref());
        ContentDigest::sha256(&enc.finish())
    }
}

/// Receipt proving a lossless schema migration from legacy `v1` certificate to `v2`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CertificateMigrationReceipt {
    /// Original v1 input JSON SHA-256 digest.
    pub source_v1_digest: ContentDigest,
    /// Migrated v2 certificate canonical digest.
    pub migrated_v2_digest: ContentDigest,
    /// Certificate ID preserved verbatim without renumbering.
    pub certificate_id: String,
    /// Explicit expiry assigned during migration.
    pub assigned_valid_until_ns: u64,
    /// Migration notes explaining conservative defaults applied.
    pub migration_notes: Vec<String>,
}

/// Live or replay observation of a device tuple presented for compatibility evaluation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ObservedDeviceTuple {
    /// Observed nine-dimension exact tuple + wire invariants.
    pub tuple: ExactCompatibilityTuple,
    /// Explicit caller-supplied UTC nanosecond timestamp of evaluation.
    pub observed_at_ns: u64,
    /// Clock uncertainty bound in nanoseconds at observation time.
    pub clock_uncertainty_ns: u64,
    /// Clock basis label (e.g. `utc_ntp_bounded`).
    pub clock_basis: String,
    /// True iff the device reported ambiguous, conflicting, or partial version metadata.
    pub ambiguous_version_reported: bool,
    /// True iff the bound adapter credential or vendor session token has been revoked.
    pub credential_revoked: bool,
    /// Active runtime ContractBasis digest observed at evaluation time.
    pub observed_contract_basis_digest: ContentDigest,
    /// Optional digest of a cached certificate presented by a caller (detects stale cache!).
    pub cached_certificate_digest: Option<ContentDigest>,
    /// Optional reconnect generation pin to detect mixed-generation reconnect races.
    pub reconnect_generation: Option<String>,
    /// Existing committed evidence roots already retained prior to this observation
    /// (MUST remain preserved untouched across drift, quarantine, degraded mode, or rollback).
    pub retained_evidence_roots: Vec<ContentDigest>,
}

impl ObservedDeviceTuple {
    /// Validates observed tuple fields and bounds fail-closed.
    pub fn validate(&self) -> Result<&'static RegisteredAdapterRow, CompatibilityError> {
        let row = self.tuple.validate()?;
        if self.observed_at_ns < MIN_COMPAT_WALL_CLOCK_NS {
            return Err(CompatibilityError::new(
                ERR_COMPAT_INPUT,
                "observedAtNs is below plausible UTC floor",
                "supply a valid explicit UTC nanosecond observation timestamp",
            ));
        }
        validate_exact_field("observation.clockBasis", &self.clock_basis, false)?;
        if let Some(rg) = &self.reconnect_generation {
            validate_exact_field("observation.reconnectGeneration", rg, true)?;
        }
        if self.retained_evidence_roots.len() > MAX_RETAINED_EVIDENCE_ROOTS {
            return Err(CompatibilityError::new(
                ERR_COMPAT_LIMIT,
                "retainedEvidenceRoots exceeded hard bound",
                "bound retainedEvidenceRoots to <= 256 digests",
            ));
        }
        Ok(row)
    }

    /// Computes canonical domain-separated SHA-256 digest of this observation.
    #[must_use]
    pub fn canonical_digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text(ADAPTER_COMPAT_OBSERVATION_DOMAIN);
        enc.digest(self.tuple.canonical_digest());
        enc.u64(self.observed_at_ns);
        enc.u64(self.clock_uncertainty_ns);
        enc.text(&self.clock_basis);
        enc.bool(self.ambiguous_version_reported);
        enc.bool(self.credential_revoked);
        enc.digest(self.observed_contract_basis_digest);
        encode_opt_digest(&mut enc, self.cached_certificate_digest);
        encode_opt_text(&mut enc, self.reconnect_generation.as_deref());
        enc.u64(self.retained_evidence_roots.len() as u64);
        for root in &self.retained_evidence_roots {
            enc.digest(*root);
        }
        ContentDigest::sha256(&enc.finish())
    }
}

/// Access level requested for privacy/capability projection.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum CompatibilityAccessLevel {
    /// Site owner with full unredacted visibility (still zero raw secrets).
    Owner,
    /// Operator view with account-generation metadata redacted to non-reversible digests.
    Operator,
}

impl CompatibilityAccessLevel {
    /// Stable schema spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Owner => "owner",
            Self::Operator => "operator",
        }
    }

    /// Parses access level fail-closed.
    pub fn parse(raw: &str) -> Result<Self, CompatibilityError> {
        match raw {
            "owner" => Ok(Self::Owner),
            "operator" => Ok(Self::Operator),
            _ => Err(CompatibilityError::new(
                ERR_COMPAT_INPUT,
                "accessLevel must be owner or operator",
                "supply --access-level owner or --access-level operator",
            )),
        }
    }
}

/// Explicit authority context required for every read or state transition.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CompatibilityAuthority {
    /// Requesting principal identity (e.g. `principal:owner-local`).
    pub principal_id: String,
    /// Exact capabilities held by this caller.
    pub capabilities: BTreeSet<String>,
    /// Privacy projection access level (`Owner` vs `Operator`).
    pub access_level: CompatibilityAccessLevel,
    /// Authority anchor digest pinning this operation.
    pub authority_anchor: ContentDigest,
    /// Expected active ContractBasis digest.
    pub expected_contract_basis: ContentDigest,
    /// Expected active compatibility policy generation.
    pub expected_policy_generation: String,
}

impl CompatibilityAuthority {
    /// Validates authority fields and requires one exact capability fail-closed.
    pub fn require_capability(&self, required_cap: &str) -> Result<(), CompatibilityError> {
        validate_exact_field("authority.principalId", &self.principal_id, true)?;
        validate_exact_field(
            "authority.expectedPolicyGeneration",
            &self.expected_policy_generation,
            true,
        )?;
        if !self.capabilities.contains(required_cap) {
            return Err(CompatibilityError::new(
                ERR_AUTH_DENIED,
                format!("principal lacks required capability {required_cap}"),
                format!(
                    "obtain explicit authority granting {required_cap}; do not retry unchanged"
                ),
            ));
        }
        Ok(())
    }

    /// Returns the orthogonal privacy access transform for this authority.
    #[must_use]
    pub const fn access_transform(&self) -> CompatibilityAccessTransform {
        match self.access_level {
            CompatibilityAccessLevel::Owner => CompatibilityAccessTransform::UnredactedOwner,
            CompatibilityAccessLevel::Operator => CompatibilityAccessTransform::RedactedOperator,
        }
    }
}

/// Deterministic cut-point stages for cancellation/drain fault verification.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum CompatibilityCancelStage {
    /// Cancel before writing immutable object files (clean pre-mutation cancel).
    BeforeObjectWrite,
    /// Cancel after staging objects, before appending journal record (clean cancel, zero visible state).
    BeforeJournalAppend,
    /// Cancel after appending journal record, before flipping `ROOT` (indeterminate; cleanly recoverable).
    BeforeRootPublish,
}

impl CompatibilityCancelStage {
    /// Stable schema spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BeforeObjectWrite => "before_object_write",
            Self::BeforeJournalAppend => "before_journal_append",
            Self::BeforeRootPublish => "before_root_publish",
        }
    }
}

/// Explicit bounded work budget & resource-pressure context for compatibility evaluation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CompatibilityBudget {
    /// Maximum allowed work units for this operation (`>= 1`).
    pub max_work_units: u64,
    /// Work units consumed so far.
    pub used_work_units: u64,
    /// Active runtime resource pressure class.
    pub pressure: ResourcePressure,
    /// Explicitly degraded dimensions under elevated/constrained pressure.
    pub degraded_dimensions: BTreeSet<String>,
    /// Cooperative cancellation flag.
    pub cancelled: bool,
    /// Optional deterministic cut-point stage for cancellation fault testing.
    pub cancel_stage: Option<CompatibilityCancelStage>,
}

impl CompatibilityBudget {
    /// Constructs a nominal budget with the given work ceiling.
    #[must_use]
    pub fn nominal(max_work_units: u64) -> Self {
        Self {
            max_work_units,
            used_work_units: 0,
            pressure: ResourcePressure::Nominal,
            degraded_dimensions: BTreeSet::new(),
            cancelled: false,
            cancel_stage: None,
        }
    }

    /// Remaining work units.
    #[must_use]
    pub const fn remaining(&self) -> u64 {
        self.max_work_units.saturating_sub(self.used_work_units)
    }

    /// Spends work units fail-closed, enforcing critical-pressure refusal and overdraft limits.
    pub fn spend(&mut self, units: u64) -> Result<(), CompatibilityError> {
        if self.cancelled && self.cancel_stage.is_none() {
            return Err(CompatibilityError::new(
                ERR_COMPAT_CANCELLED,
                "compatibility operation observed cooperative cancellation before mutation",
                "drain region cleanly and submit a fresh request under active authority if needed",
            ));
        }
        if self.pressure == ResourcePressure::Critical {
            self.degraded_dimensions
                .insert("compatibility_evaluation_shed_critical_pressure".to_owned());
            return Err(CompatibilityError::new(
                ERR_COMPAT_BUDGET_EXHAUSTED,
                "critical resource pressure refuses non-essential compatibility work",
                "relieve host pressure or allocate explicit emergency budget before retry",
            ));
        }
        if self.pressure == ResourcePressure::Elevated {
            self.degraded_dimensions
                .insert("pressure_elevated_extended_diagnostics_omitted".to_owned());
        } else if self.pressure == ResourcePressure::Constrained {
            self.degraded_dimensions
                .insert("pressure_constrained_minimal_projection_only".to_owned());
        }
        let next = self.used_work_units.saturating_add(units);
        if next > self.max_work_units {
            self.degraded_dimensions
                .insert("work_unit_budget_exhausted".to_owned());
            return Err(CompatibilityError::new(
                ERR_COMPAT_BUDGET_EXHAUSTED,
                "compatibility work-unit budget exhausted",
                "increase max_work_units within declared limits and retry",
            ));
        }
        self.used_work_units = next;
        Ok(())
    }

    fn check_cancel_stage(
        &self,
        stage: CompatibilityCancelStage,
        effect_started: bool,
    ) -> Result<(), CompatibilityError> {
        if self.cancelled && self.cancel_stage == Some(stage) {
            return Err(CompatibilityError::new(
                ERR_COMPAT_CANCELLED,
                format!("cooperative cancellation triggered at {}", stage.as_str()),
                if effect_started {
                    "run fss adapter-compat recover to reconcile unflipped root cleanly"
                } else {
                    "no durable root changed; resubmit under fresh authority if desired"
                },
            )
            .with_effect_started(effect_started));
        }
        Ok(())
    }
}

/// Orthogonal lifecycle state of one exact-tuple compatibility claim.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum CompatibilityLifecycleState {
    /// Exact tuple matches unexpired `Qualified` certificate; only proven capabilities admitted.
    QualifiedActive,
    /// Exact tuple matches unexpired `LabOnly` certificate; sealed laboratory scope only.
    LabOnlyActive,
    /// Candidate or drifted tuple in read-only shadow observation; zero production effect authority.
    Shadow,
    /// Explicitly registered bounded degraded/import-only mode after non-critical drift.
    DeclaredDegraded,
    /// Automatic fail-closed quarantine on drift, ambiguity, credential revocation, or cache/basis mismatch.
    Quarantined,
    /// Certificate validity window elapsed (`now_ns >= valid_until_ns`).
    Expired,
    /// Caller timestamp precedes `valid_from.earliest_ns`.
    NotYetValid,
    /// Certificate explicitly revoked; cannot be reactivated in-place.
    Revoked,
    /// Certificate permanently tombstoned after supersession/retirement.
    Tombstoned,
}

impl CompatibilityLifecycleState {
    /// Stable schema spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::QualifiedActive => "qualified_active",
            Self::LabOnlyActive => "lab_only_active",
            Self::Shadow => "shadow",
            Self::DeclaredDegraded => "declared_degraded",
            Self::Quarantined => "quarantined",
            Self::Expired => "expired",
            Self::NotYetValid => "not_yet_valid",
            Self::Revoked => "revoked",
            Self::Tombstoned => "tombstoned",
        }
    }

    /// Canonical byte tag.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::QualifiedActive => 1,
            Self::LabOnlyActive => 2,
            Self::Shadow => 3,
            Self::DeclaredDegraded => 4,
            Self::Quarantined => 5,
            Self::Expired => 6,
            Self::NotYetValid => 7,
            Self::Revoked => 8,
            Self::Tombstoned => 9,
        }
    }

    /// Parses a lifecycle state from canonical byte tag.
    pub const fn from_tag(tag: u8) -> Option<Self> {
        match tag {
            1 => Some(Self::QualifiedActive),
            2 => Some(Self::LabOnlyActive),
            3 => Some(Self::Shadow),
            4 => Some(Self::DeclaredDegraded),
            5 => Some(Self::Quarantined),
            6 => Some(Self::Expired),
            7 => Some(Self::NotYetValid),
            8 => Some(Self::Revoked),
            9 => Some(Self::Tombstoned),
            _ => None,
        }
    }

    /// Parses a lifecycle state from schema string.
    pub fn parse(raw: &str) -> Result<Self, CompatibilityError> {
        match raw {
            "qualified_active" => Ok(Self::QualifiedActive),
            "lab_only_active" => Ok(Self::LabOnlyActive),
            "shadow" => Ok(Self::Shadow),
            "declared_degraded" => Ok(Self::DeclaredDegraded),
            "quarantined" => Ok(Self::Quarantined),
            "expired" => Ok(Self::Expired),
            "not_yet_valid" => Ok(Self::NotYetValid),
            "revoked" => Ok(Self::Revoked),
            "tombstoned" => Ok(Self::Tombstoned),
            _ => Err(CompatibilityError::new(
                ERR_COMPAT_STORE_CORRUPT,
                "unknown persisted compatibility lifecycle state",
                "run recovery or inspect compatibility store integrity",
            )),
        }
    }
}

/// Orthogonal effect outcome of a compatibility operation.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum CompatibilityEffectOutcome {
    /// Exact tuple admitted within its proven surface.
    Admitted,
    /// Tuple quarantined fail-closed.
    Quarantined,
    /// Tuple entered bounded read-only shadow mode.
    EnteredShadow,
    /// Tuple entered explicitly registered degraded/import-only mode.
    EnteredDeclaredDegraded,
    /// Candidate tuple promoted from shadow with verified soak receipt.
    Promoted,
    /// Tuple rolled back under explicit authority to a verified prior certificate.
    RolledBack,
    /// Certificate revoked and tombstoned.
    Revoked,
    /// Legacy v1 certificate migrated losslessly to v2.
    Migrated,
    /// Crashed/torn store recovered cleanly from committed history.
    Recovered,
    /// Operation refused fail-closed with zero mutation.
    Refused,
    /// Operation cancelled cooperatively before root publication.
    Cancelled,
    /// Operation interrupted after journal write before root flip; requires explicit recovery.
    Indeterminate,
}

impl CompatibilityEffectOutcome {
    /// Stable schema spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Admitted => "admitted",
            Self::Quarantined => "quarantined",
            Self::EnteredShadow => "entered_shadow",
            Self::EnteredDeclaredDegraded => "entered_declared_degraded",
            Self::Promoted => "promoted",
            Self::RolledBack => "rolled_back",
            Self::Revoked => "revoked",
            Self::Migrated => "migrated",
            Self::Recovered => "recovered",
            Self::Refused => "refused",
            Self::Cancelled => "cancelled",
            Self::Indeterminate => "indeterminate",
        }
    }

    /// Canonical byte tag.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::Admitted => 1,
            Self::Quarantined => 2,
            Self::EnteredShadow => 3,
            Self::EnteredDeclaredDegraded => 4,
            Self::Promoted => 5,
            Self::RolledBack => 6,
            Self::Revoked => 7,
            Self::Migrated => 8,
            Self::Recovered => 9,
            Self::Refused => 10,
            Self::Cancelled => 11,
            Self::Indeterminate => 12,
        }
    }
}

/// Orthogonal privacy/capability projection transform applied before emission.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum CompatibilityAccessTransform {
    /// Site owner view (unredacted non-secret tuple fields).
    UnredactedOwner,
    /// Operator view (account-generation fields redacted to non-reversible SHA-256 markers).
    RedactedOperator,
    /// Access refused by authority check; no sensitive payload emitted.
    Denied,
}

impl CompatibilityAccessTransform {
    /// Stable schema spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UnredactedOwner => "unredacted_owner",
            Self::RedactedOperator => "redacted_operator",
            Self::Denied => "denied",
        }
    }

    /// Canonical byte tag.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::UnredactedOwner => 1,
            Self::RedactedOperator => 2,
            Self::Denied => 3,
        }
    }
}

/// Orthogonal generation-validity classification.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum GenerationValidity {
    /// All device, firmware, app, account, adapter, policy, evidence, and ContractBasis pins are current.
    Current,
    /// One or more pinned generations drifted or fell behind expected head/policy.
    StaleGeneration,
    /// Reconnect or compound observation mixed incompatible generations.
    MixedGenerations,
    /// Observed runtime ContractBasis digest disagrees with the certificate's bound basis.
    ContractBasisDrifted,
    /// Validity window has elapsed at caller UTC timestamp.
    Expired,
    /// Validity window has not yet opened at caller UTC timestamp.
    NotYetValid,
    /// Certificate was explicitly revoked.
    Revoked,
    /// Certificate is permanently tombstoned.
    Tombstoned,
    /// Certificate requires explicit schema migration before admission.
    MigrationRequired,
}

impl GenerationValidity {
    /// Stable schema spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Current => "current",
            Self::StaleGeneration => "stale_generation",
            Self::MixedGenerations => "mixed_generations",
            Self::ContractBasisDrifted => "contract_basis_drifted",
            Self::Expired => "expired",
            Self::NotYetValid => "not_yet_valid",
            Self::Revoked => "revoked",
            Self::Tombstoned => "tombstoned",
            Self::MigrationRequired => "migration_required",
        }
    }

    /// Canonical byte tag.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::Current => 1,
            Self::StaleGeneration => 2,
            Self::MixedGenerations => 3,
            Self::ContractBasisDrifted => 4,
            Self::Expired => 5,
            Self::NotYetValid => 6,
            Self::Revoked => 7,
            Self::Tombstoned => 8,
            Self::MigrationRequired => 9,
        }
    }
}

/// Orthogonal impact on downstream coverage and timestamp validity.
///
/// Missing observability during quarantine or degraded mode is NEVER evidence of physical absence.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum CoverageValidityImpact {
    /// Coverage and timestamp witness eligibility remain unchanged within proven scope.
    Unchanged,
    /// Timestamp buffering or clock drift downgraded timestamp witness precision.
    DowngradedTimestampUncertain,
    /// Degraded/import-only mode strips live continuous coverage claims.
    DowngradedDegradedMode,
    /// Quarantined/expired/revoked adapter cannot emit coverage witnesses (`not_observable`, never absence).
    UncoveredQuarantined,
}

impl CoverageValidityImpact {
    /// Stable schema spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unchanged => "unchanged",
            Self::DowngradedTimestampUncertain => "downgraded_timestamp_uncertain",
            Self::DowngradedDegradedMode => "downgraded_degraded_mode",
            Self::UncoveredQuarantined => "uncovered_quarantined",
        }
    }

    /// Canonical byte tag.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::Unchanged => 1,
            Self::DowngradedTimestampUncertain => 2,
            Self::DowngradedDegradedMode => 3,
            Self::UncoveredQuarantined => 4,
        }
    }
}

/// One exact field mismatch detected during tuple drift evaluation.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct CompatibilityMismatch {
    /// Dimension name (e.g. `firmware_version`, `auth_mode`, `crop_geometry`, `timestamp_profile`).
    pub dimension: String,
    /// Privacy-projected expected value from the governing certificate.
    pub expected_sanitized: String,
    /// Privacy-projected observed value from the device/transport.
    pub observed_sanitized: String,
    /// Triggered invalidator identity (e.g. `firmware_change`, `auth_protocol_change`).
    pub invalidator_triggered: String,
    /// True iff this mismatch is security/identity critical and forbids degraded fallback.
    pub critical: bool,
}

impl CompatibilityMismatch {
    fn encode_into(&self, enc: &mut CanonicalEncoder) {
        enc.text(&self.dimension);
        enc.text(&self.expected_sanitized);
        enc.text(&self.observed_sanitized);
        enc.text(&self.invalidator_triggered);
        enc.bool(self.critical);
    }
}

/// Explicit uncertainty summary preserved orthogonally on every decision receipt.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CompatibilityUncertainty {
    /// Observation clock uncertainty in nanoseconds.
    pub clock_uncertainty_ns: u64,
    /// Clock basis string.
    pub clock_basis: String,
    /// True iff device version reporting was ambiguous or incomplete.
    pub ambiguous_version_reported: bool,
    /// Unverified or drifted dimensions named explicitly.
    pub unverified_dimensions: BTreeSet<String>,
}

impl CompatibilityUncertainty {
    fn encode_into(&self, enc: &mut CanonicalEncoder) {
        enc.u64(self.clock_uncertainty_ns);
        enc.text(&self.clock_basis);
        enc.bool(self.ambiguous_version_reported);
        encode_text_set(enc, &self.unverified_dimensions);
    }
}

/// One concrete registered standards-first alternative recommended when a tuple drifts/quarantines.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SafeStandardsAlternative {
    /// Registered adapter row ID from `architecture/device_adapters.json`.
    pub adapter_id: String,
    /// Adapter tier (`T0/T4`, `T1`, `T4`).
    pub tier: String,
    /// Surface description.
    pub surface: String,
    /// Governing qualification gate (`GATE-010`, `GATE-020`, `GATE-030`, `GATE-040`).
    pub promotion_gate: String,
    /// Concrete operator rationale explaining why this alternative avoids vendor drift.
    pub rationale: String,
    /// Always true: standards/import paths preserve local source custody without vendor cloud lock-in.
    pub preserves_local_custody: bool,
}

impl SafeStandardsAlternative {
    fn encode_into(&self, enc: &mut CanonicalEncoder) {
        enc.text(&self.adapter_id);
        enc.text(&self.tier);
        enc.text(&self.surface);
        enc.text(&self.promotion_gate);
        enc.text(&self.rationale);
        enc.bool(self.preserves_local_custody);
    }
}

/// Complete sealed decision receipt emitted by every compatibility evaluation or transition.
///
/// Preserves every orthogonal epistemic, authority, privacy, coverage, generation, cost,
/// and non-claim invariant required by `DOC-028`, `NS-4`, and `AGENTS.md`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CompatibilityDecisionReceipt {
    /// Schema identifier (`fss.adapter_compatibility_decision.v1`).
    pub schema: String,
    /// Requirement identity (`DOC-028`).
    pub requirement_id: String,
    /// Operation name (`register`, `evaluate`, `shadow`, `promote`, `rollback`, `revoke`, `migrate`, `recover`, `status`).
    pub operation: String,
    /// Governing certificate ID.
    pub certificate_id: String,
    /// Governing certificate canonical SHA-256 digest.
    pub certificate_digest: ContentDigest,
    /// Observed tuple canonical SHA-256 digest (when evaluating an observation).
    pub observed_tuple_digest: Option<ContentDigest>,
    /// Adapter row ID from `architecture/device_adapters.json`.
    pub adapter_id: String,
    /// Exact device generation bound by the governing certificate.
    pub device_generation: String,
    /// Exact firmware generation bound by the governing certificate.
    pub firmware_generation: String,
    /// Privacy-projected account generation (`None`, literal for owner, or `redacted:sha256:...` for operator).
    pub projected_account_generation: Option<String>,
    /// Exact adapter generation.
    pub adapter_generation: String,
    /// Exact policy generation.
    pub policy_generation: String,
    /// Exact evidence generation.
    pub evidence_generation: String,
    /// Caller authority principal.
    pub principal_id: String,
    /// Caller authority anchor digest.
    pub authority_anchor: ContentDigest,
    /// Explicit evaluation UTC timestamp in nanoseconds.
    pub evaluated_at_ns: u64,
    /// Resulting lifecycle state.
    pub lifecycle_state: CompatibilityLifecycleState,
    /// Orthogonal knowledge state.
    pub knowledge_state: KnowledgeState,
    /// Orthogonal provenance class.
    pub provenance_class: ProvenanceClass,
    /// Orthogonal hypothesis disposition.
    pub hypothesis_disposition: HypothesisDisposition,
    /// Orthogonal effect outcome.
    pub effect_outcome: CompatibilityEffectOutcome,
    /// Orthogonal privacy/capability access transform.
    pub access_transform: CompatibilityAccessTransform,
    /// Orthogonal generation validity.
    pub generation_validity: GenerationValidity,
    /// Orthogonal coverage/timestamp validity impact.
    pub coverage_impact: CoverageValidityImpact,
    /// Explicit uncertainty record.
    pub uncertainty: CompatibilityUncertainty,
    /// Exact ordered field-level contradictions / drift dimensions (empty iff exact match).
    pub contradictions: Vec<CompatibilityMismatch>,
    /// Triggered error identity if non-admitted (e.g. `ERR-FIRMWARE-DRIFT-001`, `ERR-COMPAT-EXPIRED-001`).
    pub error_id: Option<String>,
    /// Explicitly active degraded mode ID when `lifecycle_state == DeclaredDegraded`.
    pub active_degraded_mode: Option<String>,
    /// Capabilities admitted after capability/privacy/safety clamps.
    pub allowed_capabilities: BTreeSet<String>,
    /// Capabilities explicitly stripped or denied.
    pub denied_capabilities: BTreeSet<String>,
    /// Retained evidence roots preserved untouched across this decision.
    pub retained_evidence_roots: Vec<ContentDigest>,
    /// Concrete registered standards-first alternatives (populated on drift/quarantine/expiry/revocation).
    pub standards_alternatives: Vec<SafeStandardsAlternative>,
    /// Actionable safe repair/rollback/re-qualification guidance.
    pub safe_repair_guidance: String,
    /// True iff this receipt was replayed idempotently from an earlier identical request.
    pub replayed_idempotent: bool,
    /// Monotone store sequence number (`0` for pure read-only evaluation).
    pub store_sequence: u64,
    /// Store root digest after publication (`None` for pure read-only evaluation).
    pub store_root_digest: Option<ContentDigest>,
    /// Work units consumed by this operation.
    pub budget_used: u64,
    /// Work units remaining after this operation.
    pub budget_remaining: u64,
    /// Observed resource pressure class.
    pub pressure: ResourcePressure,
    /// Explicitly degraded resource dimensions.
    pub degraded_dimensions: BTreeSet<String>,
    /// Non-terminal leaked obligations (always 0 on clean completion/cancellation).
    pub orphan_obligations: u32,
    /// Mandatory honesty lock: a compatibility evaluation NEVER grants ambient effect authority.
    pub grants_effect_authority: bool,
    /// Mandatory honesty lock: exact-tuple success NEVER promotes a brand/device-family claim.
    pub promotes_brand_family_claim: bool,
    /// Mandatory honesty lock: drift/quarantine/rollback NEVER rewrites already retained evidence.
    pub rewrites_retained_evidence: bool,
    /// Canonical domain-separated SHA-256 digest of this receipt.
    pub decision_digest: ContentDigest,
}

impl CompatibilityDecisionReceipt {
    /// Recomputes the canonical domain-separated digest of this receipt (excluding `decision_digest`).
    #[must_use]
    pub fn compute_digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text(ADAPTER_COMPAT_DECISION_DOMAIN);
        enc.text(&self.schema);
        enc.text(&self.requirement_id);
        enc.text(&self.operation);
        enc.text(&self.certificate_id);
        enc.digest(self.certificate_digest);
        encode_opt_digest(&mut enc, self.observed_tuple_digest);
        enc.text(&self.adapter_id);
        enc.text(&self.device_generation);
        enc.text(&self.firmware_generation);
        encode_opt_text(&mut enc, self.projected_account_generation.as_deref());
        enc.text(&self.adapter_generation);
        enc.text(&self.policy_generation);
        enc.text(&self.evidence_generation);
        enc.text(&self.principal_id);
        enc.digest(self.authority_anchor);
        enc.u64(self.evaluated_at_ns);
        enc.u8(self.lifecycle_state.tag());
        enc.text(self.knowledge_state.as_str());
        enc.text(self.provenance_class.as_str());
        enc.text(self.hypothesis_disposition.as_str());
        enc.u8(self.effect_outcome.tag());
        enc.u8(self.access_transform.tag());
        enc.u8(self.generation_validity.tag());
        enc.u8(self.coverage_impact.tag());
        self.uncertainty.encode_into(&mut enc);
        enc.u64(self.contradictions.len() as u64);
        for mismatch in &self.contradictions {
            mismatch.encode_into(&mut enc);
        }
        encode_opt_text(&mut enc, self.error_id.as_deref());
        encode_opt_text(&mut enc, self.active_degraded_mode.as_deref());
        encode_text_set(&mut enc, &self.allowed_capabilities);
        encode_text_set(&mut enc, &self.denied_capabilities);
        enc.u64(self.retained_evidence_roots.len() as u64);
        for root in &self.retained_evidence_roots {
            enc.digest(*root);
        }
        enc.u64(self.standards_alternatives.len() as u64);
        for alt in &self.standards_alternatives {
            alt.encode_into(&mut enc);
        }
        enc.text(&self.safe_repair_guidance);
        enc.bool(self.replayed_idempotent);
        enc.u64(self.store_sequence);
        encode_opt_digest(&mut enc, self.store_root_digest);
        enc.u64(self.budget_used);
        enc.u64(self.budget_remaining);
        enc.text(self.pressure.as_str());
        encode_text_set(&mut enc, &self.degraded_dimensions);
        enc.u32(self.orphan_obligations);
        enc.bool(self.grants_effect_authority);
        enc.bool(self.promotes_brand_family_claim);
        enc.bool(self.rewrites_retained_evidence);
        ContentDigest::sha256(&enc.finish())
    }

    fn seal(mut self) -> Self {
        self.decision_digest = self.compute_digest();
        self
    }

    /// Renders deterministic canonical JSON for CLI and proof-bundle consumption.
    #[must_use]
    pub fn to_json(&self) -> String {
        let observed_json = opt_digest_json(self.observed_tuple_digest);
        let acct_json = opt_str_json(self.projected_account_generation.as_deref());
        let err_json = opt_str_json(self.error_id.as_deref());
        let degraded_mode_json = opt_str_json(self.active_degraded_mode.as_deref());
        let store_root_json = opt_digest_json(self.store_root_digest);
        let contradictions_json = json_array(self.contradictions.iter().map(|m| {
            format!(
                "{{\"dimension\":\"{}\",\"expected\":\"{}\",\"observed\":\"{}\",\"invalidator\":\"{}\",\"critical\":{}}}",
                escape_json(&m.dimension),
                escape_json(&m.expected_sanitized),
                escape_json(&m.observed_sanitized),
                escape_json(&m.invalidator_triggered),
                m.critical
            )
        }));
        let alternatives_json = json_array(self.standards_alternatives.iter().map(|a| {
            format!(
                "{{\"adapterId\":\"{}\",\"tier\":\"{}\",\"surface\":\"{}\",\"promotionGate\":\"{}\",\"rationale\":\"{}\",\"preservesLocalCustody\":{}}}",
                escape_json(&a.adapter_id),
                escape_json(&a.tier),
                escape_json(&a.surface),
                escape_json(&a.promotion_gate),
                escape_json(&a.rationale),
                a.preserves_local_custody
            )
        }));
        let unverified_json = json_str_set(&self.uncertainty.unverified_dimensions);
        let allowed_json = json_str_set(&self.allowed_capabilities);
        let denied_json = json_str_set(&self.denied_capabilities);
        let evidence_json = json_array(
            self.retained_evidence_roots
                .iter()
                .map(|d| format!("\"{}\"", escape_json(&d.to_text()))),
        );
        let degraded_dims_json = json_str_set(&self.degraded_dimensions);

        format!(
            concat!(
                "{{",
                "\"schema\":\"{}\",",
                "\"requirementId\":\"{}\",",
                "\"operation\":\"{}\",",
                "\"certificateId\":\"{}\",",
                "\"certificateDigest\":\"{}\",",
                "\"observedTupleDigest\":{},",
                "\"adapterId\":\"{}\",",
                "\"deviceGeneration\":\"{}\",",
                "\"firmwareGeneration\":\"{}\",",
                "\"projectedAccountGeneration\":{},",
                "\"adapterGeneration\":\"{}\",",
                "\"policyGeneration\":\"{}\",",
                "\"evidenceGeneration\":\"{}\",",
                "\"principalId\":\"{}\",",
                "\"authorityAnchor\":\"{}\",",
                "\"evaluatedAtNs\":{},",
                "\"lifecycleState\":\"{}\",",
                "\"knowledgeState\":\"{}\",",
                "\"provenanceClass\":\"{}\",",
                "\"hypothesisDisposition\":\"{}\",",
                "\"effectOutcome\":\"{}\",",
                "\"accessTransform\":\"{}\",",
                "\"generationValidity\":\"{}\",",
                "\"coverageImpact\":\"{}\",",
                "\"uncertainty\":{{\"clockUncertaintyNs\":{},\"clockBasis\":\"{}\",\"ambiguousVersionReported\":{},\"unverifiedDimensions\":{}}},",
                "\"contradictions\":{},",
                "\"errorId\":{},",
                "\"activeDegradedMode\":{},",
                "\"allowedCapabilities\":{},",
                "\"deniedCapabilities\":{},",
                "\"retainedEvidenceRoots\":{},",
                "\"standardsAlternatives\":{},",
                "\"safeRepairGuidance\":\"{}\",",
                "\"replayedIdempotent\":{},",
                "\"storeSequence\":{},",
                "\"storeRootDigest\":{},",
                "\"budgetUsed\":{},",
                "\"budgetRemaining\":{},",
                "\"pressure\":\"{}\",",
                "\"degradedDimensions\":{},",
                "\"orphanObligations\":{},",
                "\"grantsEffectAuthority\":{},",
                "\"promotesBrandFamilyClaim\":{},",
                "\"rewritesRetainedEvidence\":{},",
                "\"decisionDigest\":\"{}\"",
                "}}"
            ),
            escape_json(&self.schema),
            escape_json(&self.requirement_id),
            escape_json(&self.operation),
            escape_json(&self.certificate_id),
            escape_json(&self.certificate_digest.to_text()),
            observed_json,
            escape_json(&self.adapter_id),
            escape_json(&self.device_generation),
            escape_json(&self.firmware_generation),
            acct_json,
            escape_json(&self.adapter_generation),
            escape_json(&self.policy_generation),
            escape_json(&self.evidence_generation),
            escape_json(&self.principal_id),
            escape_json(&self.authority_anchor.to_text()),
            self.evaluated_at_ns,
            escape_json(self.lifecycle_state.as_str()),
            escape_json(self.knowledge_state.as_str()),
            escape_json(self.provenance_class.as_str()),
            escape_json(self.hypothesis_disposition.as_str()),
            escape_json(self.effect_outcome.as_str()),
            escape_json(self.access_transform.as_str()),
            escape_json(self.generation_validity.as_str()),
            escape_json(self.coverage_impact.as_str()),
            self.uncertainty.clock_uncertainty_ns,
            escape_json(&self.uncertainty.clock_basis),
            self.uncertainty.ambiguous_version_reported,
            unverified_json,
            contradictions_json,
            err_json,
            degraded_mode_json,
            allowed_json,
            denied_json,
            evidence_json,
            alternatives_json,
            escape_json(&self.safe_repair_guidance),
            self.replayed_idempotent,
            self.store_sequence,
            store_root_json,
            self.budget_used,
            self.budget_remaining,
            escape_json(self.pressure.as_str()),
            degraded_dims_json,
            self.orphan_obligations,
            self.grants_effect_authority,
            self.promotes_brand_family_claim,
            self.rewrites_retained_evidence,
            escape_json(&self.decision_digest.to_text()),
        )
    }
}

/// Computes deterministic registered standards-first alternatives for a given adapter row.
#[must_use]
pub fn recommend_standards_alternatives(adapter_id: &str) -> Vec<SafeStandardsAlternative> {
    let mut out = Vec::new();
    let row = lookup_registered_adapter(adapter_id);
    let is_proprietary = row.is_none_or(|r| r.is_proprietary_lab);

    let preferred_ids: &[(&str, &str)] = if is_proprietary {
        match adapter_id {
            "ADP-DJI-FLIP-LAB-001" => &[
                (
                    "ADP-FILE-001",
                    "Import recorded MP4/MJPEG files with full source custody and zero vendor SDK dependence.",
                ),
                (
                    "ADP-MPEGTS-FILE-001",
                    "Import finite MPEG-TS recordings into native source-closed AVC/HEVC custody.",
                ),
                (
                    "ADP-UVC-001",
                    "Use a wired standards UVC/UAC capture path when live host capture is required.",
                ),
            ],
            _ => &[
                (
                    "ADP-RTSP-001",
                    "Prefer standards-first local RTSP/RTP (RFC 2326/3550) on a standards-capable camera or local NVR.",
                ),
                (
                    "ADP-ONVIF-T-001",
                    "Prefer standards-first ONVIF Profile T with local Digest auth and zero vendor cloud lock-in.",
                ),
                (
                    "ADP-UVC-001",
                    "Use local wired UVC/UAC capture where physically feasible for deterministic host acquisition.",
                ),
                (
                    "ADP-FILE-001",
                    "Preserve offline continuity via bounded recorded-media import while quarantined tuple is re-qualified.",
                ),
            ],
        }
    } else {
        &[
            (
                "ADP-FILE-001",
                "Use bounded recorded-media import to preserve evidence custody while re-qualifying drifted firmware.",
            ),
            (
                "ADP-RTSP-REPLAY-ARCHIVE-001",
                "Replay verified local AVC/HEVC capture archives without live drifted camera sessions.",
            ),
            (
                "ADP-RTSP-001",
                "Fall back to strict baseline RTSP/RTP profile after explicit re-qualification of the exact firmware tuple.",
            ),
        ]
    };

    for (alt_id, rationale) in preferred_ids {
        if *alt_id == adapter_id {
            continue;
        }
        if let Some(alt_row) = lookup_registered_adapter(alt_id) {
            out.push(SafeStandardsAlternative {
                adapter_id: alt_row.id.to_owned(),
                tier: alt_row.tier.to_owned(),
                surface: alt_row.surface.to_owned(),
                promotion_gate: alt_row.promotion_gate.to_owned(),
                rationale: (*rationale).to_owned(),
                preserves_local_custody: true,
            });
        }
    }
    out
}

/// Evaluates an [`ObservedDeviceTuple`] against one governing [`AdapterCompatibilityCertificate`]
/// without mutating disk state (pure deterministic reference evaluation).
pub fn evaluate_exact_tuple(
    cert: &AdapterCompatibilityCertificate,
    observed: &ObservedDeviceTuple,
    authority: &CompatibilityAuthority,
    budget: &mut CompatibilityBudget,
) -> Result<CompatibilityDecisionReceipt, CompatibilityError> {
    authority.require_capability(CAP_COMPAT_EVALUATE)?;
    budget.spend(10)?;
    let row = cert.validate()?;
    let _obs_row = observed.validate()?;
    let access = authority.access_transform();
    let cert_digest = cert.canonical_digest();
    let obs_digest = observed.tuple.canonical_digest();
    let mut unverified_dims: BTreeSet<String> = BTreeSet::new();

    // 1. Certificate-level status checks (revoked cannot be evaluated as active).
    if cert.status == CertificateStatus::Revoked {
        return Ok(build_receipt(
            "evaluate",
            cert,
            cert_digest,
            Some(obs_digest),
            authority,
            observed.observed_at_ns,
            CompatibilityLifecycleState::Revoked,
            KnowledgeState::Known,
            ProvenanceClass::Policy,
            HypothesisDisposition::Refuted,
            CompatibilityEffectOutcome::Refused,
            GenerationValidity::Revoked,
            CoverageValidityImpact::UncoveredQuarantined,
            CompatibilityUncertainty {
                clock_uncertainty_ns: observed.clock_uncertainty_ns,
                clock_basis: observed.clock_basis.clone(),
                ambiguous_version_reported: observed.ambiguous_version_reported,
                unverified_dimensions: unverified_dims,
            },
            Vec::new(),
            Some(ERR_COMPAT_REVOKED.to_owned()),
            None,
            BTreeSet::new(),
            cert.capabilities.clone(),
            observed.retained_evidence_roots.clone(),
            recommend_standards_alternatives(&cert.tuple.adapter_id),
            "Certificate is permanently revoked; issue a new generation certificate with fresh qualification or switch to a standards-first alternative.",
            false,
            0,
            None,
            budget,
        ));
    }

    // 2. Policy generation & ContractBasis currency checks.
    if cert.tuple.policy_generation != authority.expected_policy_generation {
        unverified_dims.insert("policy_generation".to_owned());
        let mismatches = vec![CompatibilityMismatch {
            dimension: "policy_generation".to_owned(),
            expected_sanitized: authority.expected_policy_generation.clone(),
            observed_sanitized: cert.tuple.policy_generation.clone(),
            invalidator_triggered: "policy_generation_change".to_owned(),
            critical: true,
        }];
        return Ok(build_receipt(
            "evaluate",
            cert,
            cert_digest,
            Some(obs_digest),
            authority,
            observed.observed_at_ns,
            CompatibilityLifecycleState::Quarantined,
            KnowledgeState::Stale,
            ProvenanceClass::Policy,
            HypothesisDisposition::Refuted,
            CompatibilityEffectOutcome::Quarantined,
            GenerationValidity::StaleGeneration,
            CoverageValidityImpact::UncoveredQuarantined,
            CompatibilityUncertainty {
                clock_uncertainty_ns: observed.clock_uncertainty_ns,
                clock_basis: observed.clock_basis.clone(),
                ambiguous_version_reported: observed.ambiguous_version_reported,
                unverified_dimensions: unverified_dims,
            },
            mismatches,
            Some(ERR_COMPAT_STALE_GENERATION.to_owned()),
            None,
            BTreeSet::new(),
            cert.capabilities.clone(),
            observed.retained_evidence_roots.clone(),
            recommend_standards_alternatives(&cert.tuple.adapter_id),
            "Certificate policy_generation lags active authority policy_generation; re-qualify under current policy generation before activating.",
            false,
            0,
            None,
            budget,
        ));
    }

    if cert.contract_basis_digest != authority.expected_contract_basis
        || observed.observed_contract_basis_digest != authority.expected_contract_basis
    {
        unverified_dims.insert("contract_basis_digest".to_owned());
        let mismatches = vec![CompatibilityMismatch {
            dimension: "contract_basis_digest".to_owned(),
            expected_sanitized: authority.expected_contract_basis.to_text(),
            observed_sanitized: if cert.contract_basis_digest != authority.expected_contract_basis {
                cert.contract_basis_digest.to_text()
            } else {
                observed.observed_contract_basis_digest.to_text()
            },
            invalidator_triggered: "contract_basis_drift".to_owned(),
            critical: true,
        }];
        return Ok(build_receipt(
            "evaluate",
            cert,
            cert_digest,
            Some(obs_digest),
            authority,
            observed.observed_at_ns,
            CompatibilityLifecycleState::Quarantined,
            KnowledgeState::Stale,
            ProvenanceClass::Policy,
            HypothesisDisposition::Refuted,
            CompatibilityEffectOutcome::Quarantined,
            GenerationValidity::ContractBasisDrifted,
            CoverageValidityImpact::UncoveredQuarantined,
            CompatibilityUncertainty {
                clock_uncertainty_ns: observed.clock_uncertainty_ns,
                clock_basis: observed.clock_basis.clone(),
                ambiguous_version_reported: observed.ambiguous_version_reported,
                unverified_dimensions: unverified_dims,
            },
            mismatches,
            Some(ERR_COMPAT_STALE_GENERATION.to_owned()),
            None,
            BTreeSet::new(),
            cert.capabilities.clone(),
            observed.retained_evidence_roots.clone(),
            recommend_standards_alternatives(&cert.tuple.adapter_id),
            "ContractBasis digest drifted; re-qualify certificate against the active ContractBasis.",
            false,
            0,
            None,
            budget,
        ));
    }

    // 3. Stale cached certificate check.
    if let Some(cached) = observed.cached_certificate_digest
        && cached != cert_digest
    {
        unverified_dims.insert("cached_certificate_digest".to_owned());
        let mismatches = vec![CompatibilityMismatch {
            dimension: "cached_certificate_digest".to_owned(),
            expected_sanitized: cert_digest.to_text(),
            observed_sanitized: cached.to_text(),
            invalidator_triggered: "stale_cached_certificate".to_owned(),
            critical: true,
        }];
        return Ok(build_receipt(
            "evaluate",
            cert,
            cert_digest,
            Some(obs_digest),
            authority,
            observed.observed_at_ns,
            CompatibilityLifecycleState::Quarantined,
            KnowledgeState::Stale,
            ProvenanceClass::Derived,
            HypothesisDisposition::Refuted,
            CompatibilityEffectOutcome::Quarantined,
            GenerationValidity::StaleGeneration,
            CoverageValidityImpact::UncoveredQuarantined,
            CompatibilityUncertainty {
                clock_uncertainty_ns: observed.clock_uncertainty_ns,
                clock_basis: observed.clock_basis.clone(),
                ambiguous_version_reported: observed.ambiguous_version_reported,
                unverified_dimensions: unverified_dims,
            },
            mismatches,
            Some(ERR_COMPAT_STALE_GENERATION.to_owned()),
            None,
            BTreeSet::new(),
            cert.capabilities.clone(),
            observed.retained_evidence_roots.clone(),
            recommend_standards_alternatives(&cert.tuple.adapter_id),
            "Caller presented a stale cached certificate digest; invalidate cache and re-evaluate against the current canonical certificate.",
            false,
            0,
            None,
            budget,
        ));
    }

    // 4. Temporal validity window checks (not yet valid / expired).
    if observed.observed_at_ns < cert.valid_from.earliest_ns {
        return Ok(build_receipt(
            "evaluate",
            cert,
            cert_digest,
            Some(obs_digest),
            authority,
            observed.observed_at_ns,
            CompatibilityLifecycleState::NotYetValid,
            KnowledgeState::Unknown,
            ProvenanceClass::Policy,
            HypothesisDisposition::Disfavored,
            CompatibilityEffectOutcome::Refused,
            GenerationValidity::NotYetValid,
            CoverageValidityImpact::UncoveredQuarantined,
            CompatibilityUncertainty {
                clock_uncertainty_ns: observed.clock_uncertainty_ns,
                clock_basis: observed.clock_basis.clone(),
                ambiguous_version_reported: observed.ambiguous_version_reported,
                unverified_dimensions: unverified_dims,
            },
            Vec::new(),
            Some(ERR_COMPAT_NOT_YET_VALID.to_owned()),
            None,
            BTreeSet::new(),
            cert.capabilities.clone(),
            observed.retained_evidence_roots.clone(),
            recommend_standards_alternatives(&cert.tuple.adapter_id),
            "Observation timestamp precedes certificate validFrom window; verify node clock witness or wait until validity begins.",
            false,
            0,
            None,
            budget,
        ));
    }
    if observed.observed_at_ns >= cert.valid_until_ns {
        return Ok(build_receipt(
            "evaluate",
            cert,
            cert_digest,
            Some(obs_digest),
            authority,
            observed.observed_at_ns,
            CompatibilityLifecycleState::Expired,
            KnowledgeState::Stale,
            ProvenanceClass::Policy,
            HypothesisDisposition::Refuted,
            CompatibilityEffectOutcome::Refused,
            GenerationValidity::Expired,
            CoverageValidityImpact::UncoveredQuarantined,
            CompatibilityUncertainty {
                clock_uncertainty_ns: observed.clock_uncertainty_ns,
                clock_basis: observed.clock_basis.clone(),
                ambiguous_version_reported: observed.ambiguous_version_reported,
                unverified_dimensions: unverified_dims,
            },
            Vec::new(),
            Some(ERR_COMPAT_EXPIRED.to_owned()),
            None,
            BTreeSet::new(),
            cert.capabilities.clone(),
            observed.retained_evidence_roots.clone(),
            recommend_standards_alternatives(&cert.tuple.adapter_id),
            "Compatibility certificate expired; re-qualify exact tuple under fresh soak/conformance evidence or switch to a standards-first alternative.",
            false,
            0,
            None,
            budget,
        ));
    }

    // 5. Credential revocation & ambiguous version reporting & reconnect mixed-generation checks.
    let mut mismatches = diff_exact_tuples(&cert.tuple, &observed.tuple, access);

    if observed.credential_revoked {
        unverified_dims.insert("credential_revoked".to_owned());
        mismatches.push(CompatibilityMismatch {
            dimension: "credential_revoked".to_owned(),
            expected_sanitized: "active_scoped_secret_ref".to_owned(),
            observed_sanitized: "revoked".to_owned(),
            invalidator_triggered: "credential_revoked".to_owned(),
            critical: true,
        });
    }
    if observed.ambiguous_version_reported {
        unverified_dims.insert("firmware_version_ambiguous".to_owned());
        mismatches.push(CompatibilityMismatch {
            dimension: "ambiguous_version_reported".to_owned(),
            expected_sanitized: "unambiguous_exact_tuple".to_owned(),
            observed_sanitized: "ambiguous_or_partial_vendor_report".to_owned(),
            invalidator_triggered: "ambiguous_version_reporting".to_owned(),
            critical: true,
        });
    }
    let mixed_gen = observed
        .reconnect_generation
        .as_deref()
        .is_some_and(|rg| rg != cert.tuple.firmware_generation);
    if mixed_gen {
        unverified_dims.insert("reconnect_generation".to_owned());
        mismatches.push(CompatibilityMismatch {
            dimension: "reconnect_generation".to_owned(),
            expected_sanitized: cert.tuple.firmware_generation.clone(),
            observed_sanitized: observed
                .reconnect_generation
                .clone()
                .unwrap_or_else(|| "missing".to_owned()),
            invalidator_triggered: "mixed_reconnect_generation".to_owned(),
            critical: true,
        });
    }
    for m in &mismatches {
        unverified_dims.insert(m.dimension.clone());
    }
    mismatches.sort();

    // 6. Evaluate drift outcome: exact match vs declared bounded degraded mode vs fail-closed quarantine.
    if !mismatches.is_empty() {
        let has_critical = mismatches.iter().any(|m| m.critical);
        let gen_validity = if mixed_gen {
            GenerationValidity::MixedGenerations
        } else {
            GenerationValidity::StaleGeneration
        };

        if !has_critical
            && let Some(degraded) = &cert.degraded_mode_policy
            && mismatches
                .iter()
                .all(|m| degraded.tolerated_drift_dimensions.contains(&m.dimension))
        {
            let allowed = degraded.permitted_capabilities.clone();
            let denied: BTreeSet<String> =
                cert.capabilities.difference(&allowed).cloned().collect();
            let coverage_impact = if mismatches
                .iter()
                .any(|m| m.dimension == "timestamp_profile")
            {
                CoverageValidityImpact::DowngradedTimestampUncertain
            } else {
                CoverageValidityImpact::DowngradedDegradedMode
            };
            return Ok(build_receipt(
                "evaluate",
                cert,
                cert_digest,
                Some(obs_digest),
                authority,
                observed.observed_at_ns,
                CompatibilityLifecycleState::DeclaredDegraded,
                KnowledgeState::Conflicted,
                ProvenanceClass::Observed,
                HypothesisDisposition::Disfavored,
                CompatibilityEffectOutcome::EnteredDeclaredDegraded,
                gen_validity,
                coverage_impact,
                CompatibilityUncertainty {
                    clock_uncertainty_ns: observed.clock_uncertainty_ns,
                    clock_basis: observed.clock_basis.clone(),
                    ambiguous_version_reported: observed.ambiguous_version_reported,
                    unverified_dimensions: unverified_dims,
                },
                mismatches,
                Some(ERR_FIRMWARE_DRIFT.to_owned()),
                Some(degraded.mode_id.clone()),
                allowed,
                denied,
                observed.retained_evidence_roots.clone(),
                recommend_standards_alternatives(&cert.tuple.adapter_id),
                &format!(
                    "Entered explicitly registered degraded mode '{}': {}. Unsafe capabilities stripped; existing valid evidence preserved untouched; schedule shadow re-qualification or authorized rollback.",
                    degraded.mode_id, degraded.limitation_notice
                ),
                false,
                0,
                None,
                budget,
            ));
        }

        // Fail closed into automatic quarantine!
        let error_id = if observed.credential_revoked {
            ERR_AUTH_DENIED
        } else if mismatches
            .iter()
            .any(|m| m.dimension == "adapter_id" || m.dimension == "device_model")
        {
            ERR_DEVICE_UNSUPPORTED
        } else {
            ERR_FIRMWARE_DRIFT
        };
        return Ok(build_receipt(
            "evaluate",
            cert,
            cert_digest,
            Some(obs_digest),
            authority,
            observed.observed_at_ns,
            CompatibilityLifecycleState::Quarantined,
            KnowledgeState::Conflicted,
            ProvenanceClass::Observed,
            HypothesisDisposition::Refuted,
            CompatibilityEffectOutcome::Quarantined,
            gen_validity,
            CoverageValidityImpact::UncoveredQuarantined,
            CompatibilityUncertainty {
                clock_uncertainty_ns: observed.clock_uncertainty_ns,
                clock_basis: observed.clock_basis.clone(),
                ambiguous_version_reported: observed.ambiguous_version_reported,
                unverified_dimensions: unverified_dims,
            },
            mismatches,
            Some(error_id.to_owned()),
            None,
            BTreeSet::new(),
            cert.capabilities.clone(),
            observed.retained_evidence_roots.clone(),
            recommend_standards_alternatives(&cert.tuple.adapter_id),
            "Exact-tuple drift detected: adapter quarantined fail-closed with zero optimistic retry. Existing retained evidence remains intact. Move candidate to shadow for differential re-qualification, run authorized rollback, or adopt a registered standards-first alternative.",
            false,
            0,
            None,
            budget,
        ));
    }

    // 7. Exact match! Admitted strictly within the certificate's declared status and proven surface.
    let (lifecycle, allowed, denied, coverage, guidance, active_degraded_mode) = match cert.status {
        CertificateStatus::Qualified => {
            if row.is_proprietary_lab {
                // Proprietary lab adapters admit only their proven capabilities; still zero brand promotion.
                (
                    CompatibilityLifecycleState::QualifiedActive,
                    cert.capabilities.clone(),
                    BTreeSet::new(),
                    CoverageValidityImpact::Unchanged,
                    "Exact proprietary lab tuple matched qualified certificate; monitor firmware/app invalidators continuously and prefer standards-first T1 adapters where available.",
                    None,
                )
            } else {
                (
                    CompatibilityLifecycleState::QualifiedActive,
                    cert.capabilities.clone(),
                    BTreeSet::new(),
                    CoverageValidityImpact::Unchanged,
                    "Exact tuple matched unexpired qualified certificate within proven capability surface.",
                    None,
                )
            }
        }
        CertificateStatus::LabOnly => (
            CompatibilityLifecycleState::LabOnlyActive,
            cert.capabilities.clone(),
            BTreeSet::new(),
            CoverageValidityImpact::Unchanged,
            "Exact tuple matched lab_only certificate; restricted to sealed laboratory scope, never production deployment.",
            None,
        ),
        CertificateStatus::Degraded => {
            if let Some(degraded) = &cert.degraded_mode_policy {
                let allowed = degraded.permitted_capabilities.clone();
                let denied = cert.capabilities.difference(&allowed).cloned().collect();
                (
                    CompatibilityLifecycleState::DeclaredDegraded,
                    allowed,
                    denied,
                    CoverageValidityImpact::DowngradedDegradedMode,
                    "Exact tuple matched certificate currently pinned in declared degraded mode.",
                    Some(degraded.mode_id.clone()),
                )
            } else {
                (
                    CompatibilityLifecycleState::Quarantined,
                    BTreeSet::new(),
                    cert.capabilities.clone(),
                    CoverageValidityImpact::UncoveredQuarantined,
                    "Certificate marked degraded without an explicit degradedModePolicy; failed closed into quarantine.",
                    None,
                )
            }
        }
        CertificateStatus::Revoked => (
            CompatibilityLifecycleState::Revoked,
            BTreeSet::new(),
            cert.capabilities.clone(),
            CoverageValidityImpact::UncoveredQuarantined,
            "Certificate is revoked.",
            None,
        ),
    };

    let (outcome, error_id) = match lifecycle {
        CompatibilityLifecycleState::QualifiedActive
        | CompatibilityLifecycleState::LabOnlyActive => {
            (CompatibilityEffectOutcome::Admitted, None)
        }
        CompatibilityLifecycleState::DeclaredDegraded => {
            (CompatibilityEffectOutcome::EnteredDeclaredDegraded, None)
        }
        _ => (
            CompatibilityEffectOutcome::Quarantined,
            Some(ERR_COMPAT_INPUT.to_owned()),
        ),
    };

    Ok(build_receipt(
        "evaluate",
        cert,
        cert_digest,
        Some(obs_digest),
        authority,
        observed.observed_at_ns,
        lifecycle,
        KnowledgeState::Known,
        ProvenanceClass::Observed,
        if matches!(
            lifecycle,
            CompatibilityLifecycleState::QualifiedActive
                | CompatibilityLifecycleState::LabOnlyActive
        ) {
            HypothesisDisposition::Supported
        } else {
            HypothesisDisposition::Disfavored
        },
        outcome,
        GenerationValidity::Current,
        coverage,
        CompatibilityUncertainty {
            clock_uncertainty_ns: observed.clock_uncertainty_ns,
            clock_basis: observed.clock_basis.clone(),
            ambiguous_version_reported: false,
            unverified_dimensions: BTreeSet::new(),
        },
        Vec::new(),
        error_id,
        active_degraded_mode,
        allowed,
        denied,
        observed.retained_evidence_roots.clone(),
        if row.is_proprietary_lab {
            recommend_standards_alternatives(&cert.tuple.adapter_id)
        } else {
            Vec::new()
        },
        guidance,
        false,
        0,
        None,
        budget,
    ))
}

#[allow(clippy::too_many_arguments)]
fn build_receipt(
    operation: &str,
    cert: &AdapterCompatibilityCertificate,
    cert_digest: ContentDigest,
    observed_tuple_digest: Option<ContentDigest>,
    authority: &CompatibilityAuthority,
    evaluated_at_ns: u64,
    lifecycle_state: CompatibilityLifecycleState,
    knowledge_state: KnowledgeState,
    provenance_class: ProvenanceClass,
    hypothesis_disposition: HypothesisDisposition,
    effect_outcome: CompatibilityEffectOutcome,
    generation_validity: GenerationValidity,
    coverage_impact: CoverageValidityImpact,
    uncertainty: CompatibilityUncertainty,
    contradictions: Vec<CompatibilityMismatch>,
    error_id: Option<String>,
    active_degraded_mode: Option<String>,
    allowed_capabilities: BTreeSet<String>,
    denied_capabilities: BTreeSet<String>,
    retained_evidence_roots: Vec<ContentDigest>,
    standards_alternatives: Vec<SafeStandardsAlternative>,
    safe_repair_guidance: &str,
    replayed_idempotent: bool,
    store_sequence: u64,
    store_root_digest: Option<ContentDigest>,
    budget: &CompatibilityBudget,
) -> CompatibilityDecisionReceipt {
    let access = authority.access_transform();
    CompatibilityDecisionReceipt {
        schema: ADAPTER_COMPAT_DECISION_SCHEMA.to_owned(),
        requirement_id: DOC_028_REQUIREMENT_ID.to_owned(),
        operation: operation.to_owned(),
        certificate_id: cert.certificate_id.clone(),
        certificate_digest: cert_digest,
        observed_tuple_digest,
        adapter_id: cert.tuple.adapter_id.clone(),
        device_generation: cert.tuple.device_generation.clone(),
        firmware_generation: cert.tuple.firmware_generation.clone(),
        projected_account_generation: cert.tuple.projected_account_generation(access),
        adapter_generation: cert.tuple.adapter_generation.clone(),
        policy_generation: cert.tuple.policy_generation.clone(),
        evidence_generation: cert.tuple.evidence_generation.clone(),
        principal_id: authority.principal_id.clone(),
        authority_anchor: authority.authority_anchor,
        evaluated_at_ns,
        lifecycle_state,
        knowledge_state,
        provenance_class,
        hypothesis_disposition,
        effect_outcome,
        access_transform: access,
        generation_validity,
        coverage_impact,
        uncertainty,
        contradictions,
        error_id,
        active_degraded_mode,
        allowed_capabilities,
        denied_capabilities,
        retained_evidence_roots,
        standards_alternatives,
        safe_repair_guidance: safe_repair_guidance.to_owned(),
        replayed_idempotent,
        store_sequence,
        store_root_digest,
        budget_used: budget.used_work_units,
        budget_remaining: budget.remaining(),
        pressure: budget.pressure,
        degraded_dimensions: budget.degraded_dimensions.clone(),
        orphan_obligations: 0,
        grants_effect_authority: false,
        promotes_brand_family_claim: false,
        rewrites_retained_evidence: false,
        decision_digest: ContentDigest::sha256(b"unsealed"),
    }
    .seal()
}

fn diff_exact_tuples(
    expected: &ExactCompatibilityTuple,
    observed: &ExactCompatibilityTuple,
    access: CompatibilityAccessTransform,
) -> Vec<CompatibilityMismatch> {
    let mut out = Vec::new();
    let mut cmp = |dim: &str, exp: &str, obs: &str, inv: &str, critical: bool| {
        if exp != obs {
            out.push(CompatibilityMismatch {
                dimension: dim.to_owned(),
                expected_sanitized: exp.to_owned(),
                observed_sanitized: obs.to_owned(),
                invalidator_triggered: inv.to_owned(),
                critical,
            });
        }
    };
    cmp(
        "adapter_id",
        &expected.adapter_id,
        &observed.adapter_id,
        "adapter_change",
        true,
    );
    cmp(
        "device_manufacturer",
        &expected.device_manufacturer,
        &observed.device_manufacturer,
        "device_change",
        true,
    );
    cmp(
        "device_model",
        &expected.device_model,
        &observed.device_model,
        "device_change",
        true,
    );
    cmp(
        "hardware_revision",
        &expected.hardware_revision,
        &observed.hardware_revision,
        "hardware_revision_change",
        true,
    );
    cmp(
        "device_generation",
        &expected.device_generation,
        &observed.device_generation,
        "device_generation_change",
        true,
    );
    cmp(
        "firmware_version",
        &expected.firmware_version,
        &observed.firmware_version,
        "firmware_change",
        false,
    );
    cmp(
        "firmware_generation",
        &expected.firmware_generation,
        &observed.firmware_generation,
        "firmware_change",
        false,
    );
    cmp(
        "region",
        &expected.region,
        &observed.region,
        "account_region_change",
        true,
    );
    let exp_app_ver = expected.application_version.as_deref().unwrap_or("none");
    let obs_app_ver = observed.application_version.as_deref().unwrap_or("none");
    cmp(
        "application_version",
        exp_app_ver,
        obs_app_ver,
        "app_change",
        false,
    );
    let exp_app_gen = expected.app_generation.as_deref().unwrap_or("none");
    let obs_app_gen = observed.app_generation.as_deref().unwrap_or("none");
    cmp(
        "app_generation",
        exp_app_gen,
        obs_app_gen,
        "app_change",
        false,
    );
    cmp(
        "platform",
        &expected.platform,
        &observed.platform,
        "platform_change",
        true,
    );
    cmp(
        "protocol_profile",
        &expected.protocol_profile,
        &observed.protocol_profile,
        "protocol_profile_change",
        true,
    );
    cmp(
        "adapter_generation",
        &expected.adapter_generation,
        &observed.adapter_generation,
        "adapter_generation_change",
        true,
    );
    cmp(
        "policy_generation",
        &expected.policy_generation,
        &observed.policy_generation,
        "policy_generation_change",
        true,
    );
    cmp(
        "evidence_generation",
        &expected.evidence_generation,
        &observed.evidence_generation,
        "evidence_generation_change",
        false,
    );
    cmp(
        "auth_mode",
        &expected.auth_mode,
        &observed.auth_mode,
        "auth_protocol_change",
        true,
    );
    cmp(
        "crop_geometry",
        &expected.crop_geometry,
        &observed.crop_geometry,
        "crop_geometry_change",
        false,
    );
    cmp(
        "timestamp_profile",
        &expected.timestamp_profile,
        &observed.timestamp_profile,
        "timestamp_buffer_change",
        false,
    );
    cmp(
        "stream_format",
        &expected.stream_format,
        &observed.stream_format,
        "stream_format_change",
        false,
    );

    if expected.account_generation != observed.account_generation {
        let exp_acct = expected
            .projected_account_generation(access)
            .unwrap_or_else(|| "none".to_owned());
        let obs_acct = observed
            .projected_account_generation(access)
            .unwrap_or_else(|| "none".to_owned());
        out.push(CompatibilityMismatch {
            dimension: "account_generation".to_owned(),
            expected_sanitized: exp_acct,
            observed_sanitized: obs_acct,
            invalidator_triggered: "account_generation_change".to_owned(),
            critical: true,
        });
    }
    out
}

fn is_non_degradable_critical_dimension(dim: &str) -> bool {
    matches!(
        dim,
        "adapter_id"
            | "device_manufacturer"
            | "device_model"
            | "hardware_revision"
            | "device_generation"
            | "account_generation"
            | "region"
            | "platform"
            | "protocol_profile"
            | "adapter_generation"
            | "policy_generation"
            | "auth_mode"
            | "credential_revoked"
            | "contract_basis_digest"
    )
}

/// Losslessly migrates a legacy `SCHEMA-ADAPTER-CERT-001` (`v1`) JSON certificate into a
/// validated `v2` [`AdapterCompatibilityCertificate`] with explicit expiry and conservative defaults.
pub fn migrate_certificate_v1_to_v2(
    v1_json: &str,
    valid_until_ns: u64,
    contract_basis_digest: ContentDigest,
    policy_generation: &str,
    evidence_generation: &str,
    region: &str,
    account_generation: Option<&str>,
) -> Result<(AdapterCompatibilityCertificate, CertificateMigrationReceipt), CompatibilityError> {
    if v1_json.len() > MAX_COMPAT_INPUT_BYTES {
        return Err(CompatibilityError::new(
            ERR_COMPAT_LIMIT,
            "v1 certificate input exceeded 256 KiB bound",
            "bound certificate JSON <= 256 KiB",
        ));
    }
    reject_sensitive_material("v1_certificate", v1_json)?;
    let source_v1_digest = ContentDigest::sha256(v1_json.as_bytes());
    let root = json_input::parse(v1_json).map_err(|_| {
        CompatibilityError::new(
            ERR_COMPAT_INPUT,
            "v1 certificate failed strict JSON parsing",
            "supply valid UTF-8 JSON without duplicate keys or trailing tokens",
        )
    })?;
    let obj = root.object().ok_or_else(|| {
        CompatibilityError::new(
            ERR_COMPAT_INPUT,
            "v1 certificate root must be a JSON object",
            "supply a SCHEMA-ADAPTER-CERT-001 JSON object",
        )
    })?;
    let schema = req_str(obj, "schema")?;
    if schema != ADAPTER_COMPAT_CERT_SCHEMA_V1 {
        return Err(CompatibilityError::new(
            ERR_COMPAT_SCHEMA_UNSUPPORTED,
            "migration source schema is not fss.adapter_compatibility_certificate.v1",
            "supply a fss.adapter_compatibility_certificate.v1 document for v1->v2 migration",
        ));
    }
    reject_unknown_keys(
        obj,
        &[
            "schema",
            "certificateId",
            "adapterId",
            "deviceManufacturer",
            "deviceModel",
            "hardwareRevision",
            "firmwareVersion",
            "applicationVersion",
            "protocolProfile",
            "platform",
            "capabilities",
            "limitations",
            "fixtureRoot",
            "liveEvidenceRoot",
            "qualificationReceiptRoot",
            "validFrom",
            "invalidators",
            "status",
        ],
    )?;

    let certificate_id = req_str(obj, "certificateId")?.to_owned();
    let adapter_id = req_str(obj, "adapterId")?.to_owned();
    let device_manufacturer = req_str(obj, "deviceManufacturer")?.to_owned();
    let device_model = req_str(obj, "deviceModel")?.to_owned();
    let hardware_revision = req_str(obj, "hardwareRevision")?.to_owned();
    let firmware_version = req_str(obj, "firmwareVersion")?.to_owned();
    let application_version = opt_nullable_str(obj, "applicationVersion")?;
    let protocol_profile = req_str(obj, "protocolProfile")?.to_owned();
    let platform = req_str(obj, "platform")?.to_owned();
    let capabilities = req_str_set(obj, "capabilities", MAX_COMPAT_CAPABILITIES)?;
    let limitations = req_str_vec(obj, "limitations", MAX_COMPAT_LIMITATIONS)?;
    let fixture_root = req_digest(obj, "fixtureRoot")?;
    let live_evidence_root = opt_nullable_digest(obj, "liveEvidenceRoot")?;
    let qualification_receipt_root = req_digest(obj, "qualificationReceiptRoot")?;
    let valid_from = parse_valid_from(obj.get("validFrom"))?;
    let invalidators = req_str_set(obj, "invalidators", MAX_COMPAT_INVALIDATORS)?;
    let status = CertificateStatus::parse(req_str(obj, "status")?)?;

    let device_generation = format!("gen:device:{}:{}:{}", device_model, hardware_revision, 1);
    let firmware_generation = format!("gen:fw:{firmware_version}");
    let app_generation = application_version
        .as_ref()
        .map(|ver| format!("gen:app:{ver}"));

    let cert = AdapterCompatibilityCertificate {
        format_version: CertificateFormatVersion::V2,
        certificate_id: certificate_id.clone(),
        tuple: ExactCompatibilityTuple {
            adapter_id,
            device_manufacturer,
            device_model,
            hardware_revision,
            device_generation,
            firmware_version,
            firmware_generation,
            account_generation: account_generation.map(str::to_owned),
            region: region.to_owned(),
            application_version,
            app_generation,
            platform,
            protocol_profile,
            adapter_generation: REGISTERED_ADAPTER_REGISTRY_GENERATION.to_owned(),
            policy_generation: policy_generation.to_owned(),
            evidence_generation: evidence_generation.to_owned(),
            auth_mode: "migrated-v1-pinned-auth".to_owned(),
            crop_geometry: "migrated-v1-pinned-crop".to_owned(),
            timestamp_profile: "migrated-v1-pinned-time".to_owned(),
            stream_format: "migrated-v1-pinned-stream".to_owned(),
        },
        capabilities,
        limitations,
        fixture_root,
        live_evidence_root,
        qualification_receipt_root,
        contract_basis_digest,
        valid_from,
        valid_until_ns,
        invalidators,
        status,
        degraded_mode_policy: None,
        supersedes_certificate_id: None,
    };
    cert.validate()?;
    let migrated_v2_digest = cert.canonical_digest();
    let receipt = CertificateMigrationReceipt {
        source_v1_digest,
        migrated_v2_digest,
        certificate_id,
        assigned_valid_until_ns: valid_until_ns,
        migration_notes: vec![
            "preserved certificateId and all v1 tuple, capability, limitation, invalidator, and evidence roots verbatim".to_owned(),
            "pinned explicit validUntilNs, ContractBasis digest, policyGeneration, evidenceGeneration, and region".to_owned(),
            "no implicit degradedModePolicy added during migration; drift remains fail-closed quarantine".to_owned(),
        ],
    };
    Ok((cert, receipt))
}

/// Parses a `v2` compatibility certificate JSON document strictly (rejects unknown fields,
/// duplicate keys, unsupported versions, wildcards, moving aliases, and secrets/PANs).
pub fn parse_certificate_json(
    json_text: &str,
) -> Result<AdapterCompatibilityCertificate, CompatibilityError> {
    if json_text.len() > MAX_COMPAT_INPUT_BYTES {
        return Err(CompatibilityError::new(
            ERR_COMPAT_LIMIT,
            "certificate JSON input exceeded 256 KiB bound",
            "bound certificate JSON <= 256 KiB",
        ));
    }
    reject_sensitive_material("certificate", json_text)?;
    let root = json_input::parse(json_text).map_err(|_| {
        CompatibilityError::new(
            ERR_COMPAT_INPUT,
            "certificate failed strict JSON parsing",
            "supply valid UTF-8 JSON without duplicate keys or trailing tokens",
        )
    })?;
    let obj = root.object().ok_or_else(|| {
        CompatibilityError::new(
            ERR_COMPAT_INPUT,
            "certificate root must be a JSON object",
            "supply a valid compatibility certificate JSON object",
        )
    })?;
    let schema = req_str(obj, "schema")?;
    if schema == ADAPTER_COMPAT_CERT_SCHEMA_V1 {
        return Err(CompatibilityError::new(
            ERR_COMPAT_SCHEMA_UNSUPPORTED,
            "legacy v1 certificate requires explicit migrate before direct v2 registration",
            "run fss adapter-compat migrate --cert <v1-file> --valid-until-unix-ns <u64> to migrate losslessly",
        ));
    }
    if schema != ADAPTER_COMPAT_CERT_SCHEMA_V2 {
        return Err(CompatibilityError::new(
            ERR_COMPAT_SCHEMA_UNSUPPORTED,
            "unsupported compatibility certificate schema version",
            "supply fss.adapter_compatibility_certificate.v2 or migrate from v1",
        ));
    }
    reject_unknown_keys(
        obj,
        &[
            "schema",
            "certificateId",
            "adapterId",
            "deviceManufacturer",
            "deviceModel",
            "hardwareRevision",
            "deviceGeneration",
            "firmwareVersion",
            "firmwareGeneration",
            "accountGeneration",
            "region",
            "applicationVersion",
            "appGeneration",
            "platform",
            "protocolProfile",
            "adapterGeneration",
            "policyGeneration",
            "evidenceGeneration",
            "authMode",
            "cropGeometry",
            "timestampProfile",
            "streamFormat",
            "capabilities",
            "limitations",
            "fixtureRoot",
            "liveEvidenceRoot",
            "qualificationReceiptRoot",
            "contractBasisDigest",
            "validFrom",
            "validUntilNs",
            "invalidators",
            "status",
            "degradedModePolicy",
            "supersedesCertificateId",
        ],
    )?;
    let degraded_mode_policy = match obj.get("degradedModePolicy") {
        None | Some(Value::Null) => None,
        Some(Value::Object(d_obj)) => {
            reject_unknown_keys(
                d_obj,
                &[
                    "modeId",
                    "toleratedDriftDimensions",
                    "permittedCapabilities",
                    "limitationNotice",
                ],
            )?;
            Some(DegradedModeContract {
                mode_id: req_str(d_obj, "modeId")?.to_owned(),
                tolerated_drift_dimensions: req_str_set(
                    d_obj,
                    "toleratedDriftDimensions",
                    MAX_COMPAT_INVALIDATORS,
                )?,
                permitted_capabilities: req_str_set(
                    d_obj,
                    "permittedCapabilities",
                    MAX_COMPAT_CAPABILITIES,
                )?,
                limitation_notice: req_str(d_obj, "limitationNotice")?.to_owned(),
            })
        }
        Some(_) => {
            return Err(CompatibilityError::new(
                ERR_COMPAT_INPUT,
                "degradedModePolicy must be an object or null",
                "supply a valid degradedModePolicy object or null",
            ));
        }
    };

    let cert = AdapterCompatibilityCertificate {
        format_version: CertificateFormatVersion::V2,
        certificate_id: req_str(obj, "certificateId")?.to_owned(),
        tuple: ExactCompatibilityTuple {
            adapter_id: req_str(obj, "adapterId")?.to_owned(),
            device_manufacturer: req_str(obj, "deviceManufacturer")?.to_owned(),
            device_model: req_str(obj, "deviceModel")?.to_owned(),
            hardware_revision: req_str(obj, "hardwareRevision")?.to_owned(),
            device_generation: req_str(obj, "deviceGeneration")?.to_owned(),
            firmware_version: req_str(obj, "firmwareVersion")?.to_owned(),
            firmware_generation: req_str(obj, "firmwareGeneration")?.to_owned(),
            account_generation: opt_nullable_str(obj, "accountGeneration")?,
            region: req_str(obj, "region")?.to_owned(),
            application_version: opt_nullable_str(obj, "applicationVersion")?,
            app_generation: opt_nullable_str(obj, "appGeneration")?,
            platform: req_str(obj, "platform")?.to_owned(),
            protocol_profile: req_str(obj, "protocolProfile")?.to_owned(),
            adapter_generation: req_str(obj, "adapterGeneration")?.to_owned(),
            policy_generation: req_str(obj, "policyGeneration")?.to_owned(),
            evidence_generation: req_str(obj, "evidenceGeneration")?.to_owned(),
            auth_mode: req_str(obj, "authMode")?.to_owned(),
            crop_geometry: req_str(obj, "cropGeometry")?.to_owned(),
            timestamp_profile: req_str(obj, "timestampProfile")?.to_owned(),
            stream_format: req_str(obj, "streamFormat")?.to_owned(),
        },
        capabilities: req_str_set(obj, "capabilities", MAX_COMPAT_CAPABILITIES)?,
        limitations: req_str_vec(obj, "limitations", MAX_COMPAT_LIMITATIONS)?,
        fixture_root: req_digest(obj, "fixtureRoot")?,
        live_evidence_root: opt_nullable_digest(obj, "liveEvidenceRoot")?,
        qualification_receipt_root: req_digest(obj, "qualificationReceiptRoot")?,
        contract_basis_digest: req_digest(obj, "contractBasisDigest")?,
        valid_from: parse_valid_from(obj.get("validFrom"))?,
        valid_until_ns: req_u64(obj, "validUntilNs")?,
        invalidators: req_str_set(obj, "invalidators", MAX_COMPAT_INVALIDATORS)?,
        status: CertificateStatus::parse(req_str(obj, "status")?)?,
        degraded_mode_policy,
        supersedes_certificate_id: opt_nullable_str(obj, "supersedesCertificateId")?,
    };
    cert.validate()?;
    Ok(cert)
}

/// Parses an [`ObservedDeviceTuple`] JSON document strictly.
pub fn parse_observation_json(json_text: &str) -> Result<ObservedDeviceTuple, CompatibilityError> {
    if json_text.len() > MAX_COMPAT_INPUT_BYTES {
        return Err(CompatibilityError::new(
            ERR_COMPAT_LIMIT,
            "observation JSON input exceeded 256 KiB bound",
            "bound observation JSON <= 256 KiB",
        ));
    }
    reject_sensitive_material("observation", json_text)?;
    let root = json_input::parse(json_text).map_err(|_| {
        CompatibilityError::new(
            ERR_COMPAT_INPUT,
            "observation failed strict JSON parsing",
            "supply valid UTF-8 JSON without duplicate keys or trailing tokens",
        )
    })?;
    let obj = root.object().ok_or_else(|| {
        CompatibilityError::new(
            ERR_COMPAT_INPUT,
            "observation root must be a JSON object",
            "supply a fss.adapter_compatibility_observation.v1 JSON object",
        )
    })?;
    let schema = req_str(obj, "schema")?;
    if schema != ADAPTER_COMPAT_OBSERVATION_SCHEMA {
        return Err(CompatibilityError::new(
            ERR_COMPAT_SCHEMA_UNSUPPORTED,
            "unsupported compatibility observation schema",
            "supply schema fss.adapter_compatibility_observation.v1",
        ));
    }
    reject_unknown_keys(
        obj,
        &[
            "schema",
            "adapterId",
            "deviceManufacturer",
            "deviceModel",
            "hardwareRevision",
            "deviceGeneration",
            "firmwareVersion",
            "firmwareGeneration",
            "accountGeneration",
            "region",
            "applicationVersion",
            "appGeneration",
            "platform",
            "protocolProfile",
            "adapterGeneration",
            "policyGeneration",
            "evidenceGeneration",
            "authMode",
            "cropGeometry",
            "timestampProfile",
            "streamFormat",
            "observedAtNs",
            "clockUncertaintyNs",
            "clockBasis",
            "ambiguousVersionReported",
            "credentialRevoked",
            "observedContractBasisDigest",
            "cachedCertificateDigest",
            "reconnectGeneration",
            "retainedEvidenceRoots",
        ],
    )?;
    let retained_evidence_roots = match obj.get("retainedEvidenceRoots") {
        None => Vec::new(),
        Some(Value::Array(items)) => {
            if items.len() > MAX_RETAINED_EVIDENCE_ROOTS {
                return Err(CompatibilityError::new(
                    ERR_COMPAT_LIMIT,
                    "retainedEvidenceRoots exceeded hard bound",
                    "bound retainedEvidenceRoots to <= 256 entries",
                ));
            }
            let mut roots = Vec::with_capacity(items.len());
            for item in items {
                let text = item.text().ok_or_else(|| {
                    CompatibilityError::new(
                        ERR_COMPAT_INPUT,
                        "retainedEvidenceRoots entry must be a sha256 digest string",
                        "supply sha256:<64 hex> digests",
                    )
                })?;
                roots.push(parse_sha256_digest("retainedEvidenceRoots[]", text)?);
            }
            roots
        }
        Some(_) => {
            return Err(CompatibilityError::new(
                ERR_COMPAT_INPUT,
                "retainedEvidenceRoots must be an array of digest strings",
                "supply an array of sha256:<64 hex> strings",
            ));
        }
    };

    let obs = ObservedDeviceTuple {
        tuple: ExactCompatibilityTuple {
            adapter_id: req_str(obj, "adapterId")?.to_owned(),
            device_manufacturer: req_str(obj, "deviceManufacturer")?.to_owned(),
            device_model: req_str(obj, "deviceModel")?.to_owned(),
            hardware_revision: req_str(obj, "hardwareRevision")?.to_owned(),
            device_generation: req_str(obj, "deviceGeneration")?.to_owned(),
            firmware_version: req_str(obj, "firmwareVersion")?.to_owned(),
            firmware_generation: req_str(obj, "firmwareGeneration")?.to_owned(),
            account_generation: opt_nullable_str(obj, "accountGeneration")?,
            region: req_str(obj, "region")?.to_owned(),
            application_version: opt_nullable_str(obj, "applicationVersion")?,
            app_generation: opt_nullable_str(obj, "appGeneration")?,
            platform: req_str(obj, "platform")?.to_owned(),
            protocol_profile: req_str(obj, "protocolProfile")?.to_owned(),
            adapter_generation: req_str(obj, "adapterGeneration")?.to_owned(),
            policy_generation: req_str(obj, "policyGeneration")?.to_owned(),
            evidence_generation: req_str(obj, "evidenceGeneration")?.to_owned(),
            auth_mode: req_str(obj, "authMode")?.to_owned(),
            crop_geometry: req_str(obj, "cropGeometry")?.to_owned(),
            timestamp_profile: req_str(obj, "timestampProfile")?.to_owned(),
            stream_format: req_str(obj, "streamFormat")?.to_owned(),
        },
        observed_at_ns: req_u64(obj, "observedAtNs")?,
        clock_uncertainty_ns: req_u64(obj, "clockUncertaintyNs")?,
        clock_basis: req_str(obj, "clockBasis")?.to_owned(),
        ambiguous_version_reported: opt_bool(obj, "ambiguousVersionReported")?.unwrap_or(false),
        credential_revoked: opt_bool(obj, "credentialRevoked")?.unwrap_or(false),
        observed_contract_basis_digest: req_digest(obj, "observedContractBasisDigest")?,
        cached_certificate_digest: opt_nullable_digest(obj, "cachedCertificateDigest")?,
        reconnect_generation: opt_nullable_str(obj, "reconnectGeneration")?,
        retained_evidence_roots,
    };
    obs.validate()?;
    Ok(obs)
}

/// Renders one validated `v2` certificate into deterministic JSON for object storage.
#[must_use]
pub fn render_certificate_v2_json(cert: &AdapterCompatibilityCertificate) -> String {
    let degraded_json = match &cert.degraded_mode_policy {
        None => "null".to_owned(),
        Some(d) => format!(
            "{{\"modeId\":\"{}\",\"toleratedDriftDimensions\":{},\"permittedCapabilities\":{},\"limitationNotice\":\"{}\"}}",
            escape_json(&d.mode_id),
            json_str_set(&d.tolerated_drift_dimensions),
            json_str_set(&d.permitted_capabilities),
            escape_json(&d.limitation_notice),
        ),
    };
    let unc_reason = match &cert.valid_from.uncertainty_reason {
        Some(r) => format!(",\"uncertaintyReason\":\"{}\"", escape_json(r)),
        None => String::new(),
    };
    format!(
        concat!(
            "{{",
            "\"schema\":\"{}\",",
            "\"certificateId\":\"{}\",",
            "\"adapterId\":\"{}\",",
            "\"deviceManufacturer\":\"{}\",",
            "\"deviceModel\":\"{}\",",
            "\"hardwareRevision\":\"{}\",",
            "\"deviceGeneration\":\"{}\",",
            "\"firmwareVersion\":\"{}\",",
            "\"firmwareGeneration\":\"{}\",",
            "\"accountGeneration\":{},",
            "\"region\":\"{}\",",
            "\"applicationVersion\":{},",
            "\"appGeneration\":{},",
            "\"platform\":\"{}\",",
            "\"protocolProfile\":\"{}\",",
            "\"adapterGeneration\":\"{}\",",
            "\"policyGeneration\":\"{}\",",
            "\"evidenceGeneration\":\"{}\",",
            "\"authMode\":\"{}\",",
            "\"cropGeometry\":\"{}\",",
            "\"timestampProfile\":\"{}\",",
            "\"streamFormat\":\"{}\",",
            "\"capabilities\":{},",
            "\"limitations\":{},",
            "\"fixtureRoot\":\"{}\",",
            "\"liveEvidenceRoot\":{},",
            "\"qualificationReceiptRoot\":\"{}\",",
            "\"contractBasisDigest\":\"{}\",",
            "\"validFrom\":{{\"earliestNs\":{},\"latestNs\":{},\"clockBasis\":\"{}\"{}}},",
            "\"validUntilNs\":{},",
            "\"invalidators\":{},",
            "\"status\":\"{}\",",
            "\"degradedModePolicy\":{},",
            "\"supersedesCertificateId\":{}",
            "}}"
        ),
        ADAPTER_COMPAT_CERT_SCHEMA_V2,
        escape_json(&cert.certificate_id),
        escape_json(&cert.tuple.adapter_id),
        escape_json(&cert.tuple.device_manufacturer),
        escape_json(&cert.tuple.device_model),
        escape_json(&cert.tuple.hardware_revision),
        escape_json(&cert.tuple.device_generation),
        escape_json(&cert.tuple.firmware_version),
        escape_json(&cert.tuple.firmware_generation),
        opt_str_json(cert.tuple.account_generation.as_deref()),
        escape_json(&cert.tuple.region),
        opt_str_json(cert.tuple.application_version.as_deref()),
        opt_str_json(cert.tuple.app_generation.as_deref()),
        escape_json(&cert.tuple.platform),
        escape_json(&cert.tuple.protocol_profile),
        escape_json(&cert.tuple.adapter_generation),
        escape_json(&cert.tuple.policy_generation),
        escape_json(&cert.tuple.evidence_generation),
        escape_json(&cert.tuple.auth_mode),
        escape_json(&cert.tuple.crop_geometry),
        escape_json(&cert.tuple.timestamp_profile),
        escape_json(&cert.tuple.stream_format),
        json_str_set(&cert.capabilities),
        json_str_vec(&cert.limitations),
        escape_json(&cert.fixture_root.to_text()),
        opt_digest_json(cert.live_evidence_root),
        escape_json(&cert.qualification_receipt_root.to_text()),
        escape_json(&cert.contract_basis_digest.to_text()),
        cert.valid_from.earliest_ns,
        cert.valid_from.latest_ns,
        escape_json(&cert.valid_from.clock_basis),
        unc_reason,
        cert.valid_until_ns,
        json_str_set(&cert.invalidators),
        escape_json(cert.status.as_str()),
        degraded_json,
        opt_str_json(cert.supersedes_certificate_id.as_deref()),
    )
}

/// Summary of one certificate's current derived state rebuilt from journal history.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CertificateRuntimeEntry {
    /// Governing certificate object.
    pub certificate: AdapterCompatibilityCertificate,
    /// Canonical certificate digest.
    pub certificate_digest: ContentDigest,
    /// Current lifecycle state derived strictly from ordered transition history.
    pub lifecycle_state: CompatibilityLifecycleState,
    /// Active degraded mode ID if currently in `DeclaredDegraded`.
    pub active_degraded_mode: Option<String>,
    /// Optional verified shadow/soak receipt digest bound on promotion.
    pub shadow_receipt_digest: Option<ContentDigest>,
    /// Optional revocation reason when revoked/tombstoned.
    pub revocation_reason: Option<String>,
    /// Sequence number of the last transition affecting this certificate.
    pub last_sequence: u64,
}

/// Persisted root-last descriptor pinned atomically at `<root>/compat/ROOT`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CompatibilityStoreRoot {
    /// Store format version (`COMPAT_STORE_FORMAT_VERSION`).
    pub format_version: u32,
    /// Monotone committed transition sequence number.
    pub head_sequence: u64,
    /// Hash-chain head digest of the last committed journal record.
    pub head_event_digest: ContentDigest,
    /// Active primary certificate ID (if any).
    pub active_certificate_id: Option<String>,
    /// Active lifecycle state of the primary certificate (if any).
    pub active_state: Option<CompatibilityLifecycleState>,
    /// Monotone incarnation fence advanced on recovery.
    pub incarnation_fence: u64,
    /// Append-only set of retained evidence roots preserved across every transition.
    pub retained_evidence_roots: Vec<ContentDigest>,
    /// Canonical root digest over all fields above.
    pub root_digest: ContentDigest,
}

impl CompatibilityStoreRoot {
    fn compute_digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text(ADAPTER_COMPAT_STORE_ROOT_DOMAIN);
        enc.u32(self.format_version);
        enc.u64(self.head_sequence);
        enc.digest(self.head_event_digest);
        encode_opt_text(&mut enc, self.active_certificate_id.as_deref());
        match self.active_state {
            Some(s) => {
                enc.bool(true);
                enc.u8(s.tag());
            }
            None => enc.bool(false),
        }
        enc.u64(self.incarnation_fence);
        enc.u64(self.retained_evidence_roots.len() as u64);
        for r in &self.retained_evidence_roots {
            enc.digest(*r);
        }
        ContentDigest::sha256(&enc.finish())
    }

    fn seal(mut self) -> Self {
        self.root_digest = self.compute_digest();
        self
    }

    fn to_json(&self) -> String {
        let active_id = opt_str_json(self.active_certificate_id.as_deref());
        let active_state = opt_str_json(self.active_state.map(CompatibilityLifecycleState::as_str));
        let roots = json_array(
            self.retained_evidence_roots
                .iter()
                .map(|d| format!("\"{}\"", escape_json(&d.to_text()))),
        );
        format!(
            "{{\"schema\":\"{}\",\"formatVersion\":{},\"headSequence\":{},\"headEventDigest\":\"{}\",\"activeCertificateId\":{},\"activeState\":{},\"incarnationFence\":{},\"retainedEvidenceRoots\":{},\"rootDigest\":\"{}\"}}",
            COMPAT_ROOT_SCHEMA,
            self.format_version,
            self.head_sequence,
            escape_json(&self.head_event_digest.to_text()),
            active_id,
            active_state,
            self.incarnation_fence,
            roots,
            escape_json(&self.root_digest.to_text()),
        )
    }

    fn parse_json(text: &str) -> Result<Self, CompatibilityError> {
        let root = json_input::parse(text).map_err(|_| {
            CompatibilityError::new(
                ERR_COMPAT_STORE_CORRUPT,
                "compat ROOT file failed strict JSON parsing",
                "run fss adapter-compat recover to rebuild ROOT from verified journal history",
            )
        })?;
        let obj = root.object().ok_or_else(|| {
            CompatibilityError::new(
                ERR_COMPAT_STORE_CORRUPT,
                "compat ROOT must be a JSON object",
                "run fss adapter-compat recover",
            )
        })?;
        let schema = req_str(obj, "schema").map_err(|_| {
            CompatibilityError::new(
                ERR_COMPAT_STORE_CORRUPT,
                "compat ROOT missing schema",
                "run fss adapter-compat recover",
            )
        })?;
        if schema != COMPAT_ROOT_SCHEMA {
            return Err(CompatibilityError::new(
                ERR_COMPAT_SCHEMA_UNSUPPORTED,
                "unsupported compat ROOT schema",
                "upgrade binary or run an explicit schema migration",
            ));
        }
        let format_version = u32::try_from(req_u64(obj, "formatVersion")?).map_err(|_| {
            CompatibilityError::new(
                ERR_COMPAT_SCHEMA_UNSUPPORTED,
                "compat ROOT formatVersion overflow",
                "inspect compat ROOT formatVersion",
            )
        })?;
        if format_version != COMPAT_STORE_FORMAT_VERSION {
            return Err(CompatibilityError::new(
                ERR_COMPAT_SCHEMA_UNSUPPORTED,
                "unsupported compat store formatVersion",
                "use matching store format version",
            ));
        }
        let head_sequence = req_u64(obj, "headSequence")?;
        let head_event_digest = req_digest(obj, "headEventDigest")?;
        let active_certificate_id = opt_nullable_str(obj, "activeCertificateId")?;
        let active_state = match opt_nullable_str(obj, "activeState")? {
            Some(s) => Some(CompatibilityLifecycleState::parse(&s)?),
            None => None,
        };
        let incarnation_fence = req_u64(obj, "incarnationFence")?;
        let mut retained_evidence_roots = Vec::new();
        if let Some(Value::Array(items)) = obj.get("retainedEvidenceRoots") {
            for item in items {
                let s = item.text().ok_or_else(|| {
                    CompatibilityError::new(
                        ERR_COMPAT_STORE_CORRUPT,
                        "compat ROOT retainedEvidenceRoots entry is not a string",
                        "run fss adapter-compat recover",
                    )
                })?;
                retained_evidence_roots.push(parse_sha256_digest("retainedEvidenceRoots[]", s)?);
            }
        }
        let recorded_digest = req_digest(obj, "rootDigest")?;
        let parsed = Self {
            format_version,
            head_sequence,
            head_event_digest,
            active_certificate_id,
            active_state,
            incarnation_fence,
            retained_evidence_roots,
            root_digest: recorded_digest,
        };
        if parsed.compute_digest() != recorded_digest {
            return Err(CompatibilityError::new(
                ERR_COMPAT_STORE_CORRUPT,
                "compat ROOT digest verification failed (tampered or corrupt ROOT)",
                "run fss adapter-compat recover to verify journal and rebuild ROOT",
            ));
        }
        Ok(parsed)
    }
}

/// Recovery report produced by [`CompatibilityStore::recover`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CompatibilityRecoveryReport {
    /// Bytes truncated from a torn/corrupt trailing journal record (`0` if clean).
    pub torn_tail_bytes_quarantined: u64,
    /// Orphaned `.tmp` files removed during recovery.
    pub orphaned_tmp_files_removed: u32,
    /// True iff `ROOT` lagged committed journal history (e.g. crash/cancel before root flip) and was rebuilt.
    pub rebuilt_unflipped_root: bool,
    /// New monotone incarnation fence after recovery.
    pub incarnation_fence: u64,
    /// Rebuilt store head sequence.
    pub head_sequence: u64,
    /// Rebuilt store root digest.
    pub store_root_digest: ContentDigest,
    /// Count of retained evidence roots preserved untouched.
    pub preserved_evidence_root_count: usize,
    /// Actionable recovery summary.
    pub summary: String,
}

impl CompatibilityRecoveryReport {
    /// Renders deterministic recovery JSON.
    #[must_use]
    pub fn to_json(&self) -> String {
        format!(
            "{{\"schema\":\"fss.adapter_compatibility_recovery.v1\",\"requirementId\":\"{}\",\"tornTailBytesQuarantined\":{},\"orphanedTmpFilesRemoved\":{},\"rebuiltUnflippedRoot\":{},\"incarnationFence\":{},\"headSequence\":{},\"storeRootDigest\":\"{}\",\"preservedEvidenceRootCount\":{},\"rewritesRetainedEvidence\":false,\"orphanObligations\":0,\"summary\":\"{}\"}}",
            DOC_028_REQUIREMENT_ID,
            self.torn_tail_bytes_quarantined,
            self.orphaned_tmp_files_removed,
            self.rebuilt_unflipped_root,
            self.incarnation_fence,
            self.head_sequence,
            escape_json(&self.store_root_digest.to_text()),
            self.preserved_evidence_root_count,
            escape_json(&self.summary),
        )
    }
}

/// One hash-chained durable transition event stored in `<root>/compat/journal.fssj`.
#[derive(Clone, Debug)]
struct JournalEventRecord {
    seq: u64,
    prev_event_digest: ContentDigest,
    operation: String,
    idempotency_key: String,
    request_digest: ContentDigest,
    certificate_id: String,
    certificate_digest: ContentDigest,
    new_state: CompatibilityLifecycleState,
    active_degraded_mode: Option<String>,
    shadow_receipt_digest: Option<ContentDigest>,
    revocation_reason: Option<String>,
    set_active_primary: bool,
    added_evidence_roots: Vec<ContentDigest>,
    receipt_json: String,
    receipt_digest: ContentDigest,
    event_digest: ContentDigest,
}

impl JournalEventRecord {
    fn compute_event_digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text(ADAPTER_COMPAT_EVENT_DOMAIN);
        enc.u64(self.seq);
        enc.digest(self.prev_event_digest);
        enc.text(&self.operation);
        enc.text(&self.idempotency_key);
        enc.digest(self.request_digest);
        enc.text(&self.certificate_id);
        enc.digest(self.certificate_digest);
        enc.u8(self.new_state.tag());
        encode_opt_text(&mut enc, self.active_degraded_mode.as_deref());
        encode_opt_digest(&mut enc, self.shadow_receipt_digest);
        encode_opt_text(&mut enc, self.revocation_reason.as_deref());
        enc.bool(self.set_active_primary);
        enc.u64(self.added_evidence_roots.len() as u64);
        for root in &self.added_evidence_roots {
            enc.digest(*root);
        }
        enc.digest(self.receipt_digest);
        ContentDigest::sha256(&enc.finish())
    }

    fn to_json_line(&self) -> String {
        let roots = json_array(
            self.added_evidence_roots
                .iter()
                .map(|d| format!("\"{}\"", escape_json(&d.to_text()))),
        );
        format!(
            "{{\"seq\":{},\"prevEventDigest\":\"{}\",\"operation\":\"{}\",\"idempotencyKey\":\"{}\",\"requestDigest\":\"{}\",\"certificateId\":\"{}\",\"certificateDigest\":\"{}\",\"newState\":\"{}\",\"activeDegradedMode\":{},\"shadowReceiptDigest\":{},\"revocationReason\":{},\"setActivePrimary\":{},\"addedEvidenceRoots\":{},\"receiptJson\":\"{}\",\"receiptDigest\":\"{}\",\"eventDigest\":\"{}\"}}",
            self.seq,
            escape_json(&self.prev_event_digest.to_text()),
            escape_json(&self.operation),
            escape_json(&self.idempotency_key),
            escape_json(&self.request_digest.to_text()),
            escape_json(&self.certificate_id),
            escape_json(&self.certificate_digest.to_text()),
            escape_json(self.new_state.as_str()),
            opt_str_json(self.active_degraded_mode.as_deref()),
            opt_digest_json(self.shadow_receipt_digest),
            opt_str_json(self.revocation_reason.as_deref()),
            self.set_active_primary,
            roots,
            escape_json(&self.receipt_json),
            escape_json(&self.receipt_digest.to_text()),
            escape_json(&self.event_digest.to_text()),
        )
    }

    fn from_json_line(line: &str) -> Result<Self, CompatibilityError> {
        let root = json_input::parse(line).map_err(|_| {
            CompatibilityError::new(
                ERR_COMPAT_STORE_CORRUPT,
                "journal event failed JSON parse",
                "run fss adapter-compat recover",
            )
        })?;
        let obj = root.object().ok_or_else(|| {
            CompatibilityError::new(
                ERR_COMPAT_STORE_CORRUPT,
                "journal event must be an object",
                "run fss adapter-compat recover",
            )
        })?;
        let mut added_evidence_roots = Vec::new();
        if let Some(Value::Array(items)) = obj.get("addedEvidenceRoots") {
            for item in items {
                let s = item.text().ok_or_else(|| {
                    CompatibilityError::new(
                        ERR_COMPAT_STORE_CORRUPT,
                        "journal addedEvidenceRoots entry invalid",
                        "run fss adapter-compat recover",
                    )
                })?;
                added_evidence_roots.push(parse_sha256_digest("addedEvidenceRoots[]", s)?);
            }
        }
        let rec = Self {
            seq: req_u64(obj, "seq")?,
            prev_event_digest: req_digest(obj, "prevEventDigest")?,
            operation: req_str(obj, "operation")?.to_owned(),
            idempotency_key: req_str(obj, "idempotencyKey")?.to_owned(),
            request_digest: req_digest(obj, "requestDigest")?,
            certificate_id: req_str(obj, "certificateId")?.to_owned(),
            certificate_digest: req_digest(obj, "certificateDigest")?,
            new_state: CompatibilityLifecycleState::parse(req_str(obj, "newState")?)?,
            active_degraded_mode: opt_nullable_str(obj, "activeDegradedMode")?,
            shadow_receipt_digest: opt_nullable_digest(obj, "shadowReceiptDigest")?,
            revocation_reason: opt_nullable_str(obj, "revocationReason")?,
            set_active_primary: opt_bool(obj, "setActivePrimary")?.unwrap_or(false),
            added_evidence_roots,
            receipt_json: req_str(obj, "receiptJson")?.to_owned(),
            receipt_digest: req_digest(obj, "receiptDigest")?,
            event_digest: req_digest(obj, "eventDigest")?,
        };
        if rec.compute_event_digest() != rec.event_digest {
            return Err(CompatibilityError::new(
                ERR_COMPAT_STORE_CORRUPT,
                "journal event digest mismatch",
                "run fss adapter-compat recover",
            ));
        }
        Ok(rec)
    }
}

/// Root-last durable exact-tuple compatibility registry and transition store (`PUB-ADAPTER-001`).
///
/// Layout under `<root>/compat/`:
/// - `LOCK`: exclusive writer lock (`ERR-COMPAT-STORE-LOCKED-001` if contended)
/// - `objects/<sha256>.json`: immutable content-addressed `v2` certificates (`0600`)
/// - `journal.fssj`: length+SHA-256 framed append-only hash-chained transition records (`0600`)
/// - `ROOT`: atomic tmp+fsync+rename published last (`0600`)
pub struct CompatibilityStore {
    objects_dir: PathBuf,
    journal_path: PathBuf,
    root_path: PathBuf,
    lock_path: PathBuf,
    root: CompatibilityStoreRoot,
    entries: BTreeMap<String, CertificateRuntimeEntry>,
    idempotency: BTreeMap<String, (ContentDigest, ContentDigest, String)>,
    read_only: bool,
}

impl Drop for CompatibilityStore {
    fn drop(&mut self) {
        if !self.read_only {
            let _ = fs::remove_file(&self.lock_path);
        }
    }
}

impl CompatibilityStore {
    /// Opens or initializes a writable root-last compatibility store under `<base_root>/compat/`.
    pub fn open_or_init(base_root: &Path) -> Result<Self, CompatibilityError> {
        let compat_dir = base_root.join("compat");
        let objects_dir = compat_dir.join("objects");
        let journal_path = compat_dir.join("journal.fssj");
        let root_path = compat_dir.join("ROOT");
        let lock_path = compat_dir.join("LOCK");

        reject_symlink_path(base_root)?;
        fs::create_dir_all(&objects_dir).map_err(|_| {
            CompatibilityError::new(
                ERR_COMPAT_STORE_CORRUPT,
                "failed creating compat store directories",
                "verify directory permissions under deployment root",
            )
        })?;
        set_private_dir_perms(&compat_dir)?;
        set_private_dir_perms(&objects_dir)?;
        reject_symlink_path(&compat_dir)?;
        reject_symlink_path(&objects_dir)?;
        reject_symlink_path(&journal_path)?;
        reject_symlink_path(&root_path)?;
        reject_symlink_path(&lock_path)?;

        // Exclusive create-only LOCK file.
        let mut lock_file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&lock_path)
            .map_err(|_| {
                CompatibilityError::new(
                    ERR_COMPAT_STORE_LOCKED,
                    "compatibility store LOCK is currently held by another writer",
                    "wait for active writer to finish or run fss adapter-compat recover after confirming no live writer",
                )
            })?;
        let _ = lock_file.write_all(b"fss-compat-lock-v1\n");
        let _ = lock_file.sync_all();
        drop(lock_file);
        set_private_file_perms(&lock_path)?;

        let mut store = Self {
            objects_dir,
            journal_path,
            root_path,
            lock_path,
            root: genesis_root(),
            entries: BTreeMap::new(),
            idempotency: BTreeMap::new(),
            read_only: false,
        };

        if !store.journal_path.exists() && !store.root_path.exists() {
            write_atomic_file(&store.journal_path, &COMPAT_JOURNAL_MAGIC)?;
            write_atomic_file(&store.root_path, store.root.to_json().as_bytes())?;
            return Ok(store);
        }

        store.load_and_verify_strict()?;
        Ok(store)
    }

    /// Opens an existing store strictly read-only (never creates, writes, or acquires `LOCK`).
    pub fn open_read_only(base_root: &Path) -> Result<Self, CompatibilityError> {
        let compat_dir = base_root.join("compat");
        let objects_dir = compat_dir.join("objects");
        let journal_path = compat_dir.join("journal.fssj");
        let root_path = compat_dir.join("ROOT");
        let lock_path = compat_dir.join("LOCK");
        reject_symlink_path(&compat_dir)?;
        reject_symlink_path(&journal_path)?;
        reject_symlink_path(&root_path)?;
        if !root_path.exists() || !journal_path.exists() {
            return Err(CompatibilityError::new(
                ERR_COMPAT_STORE_CORRUPT,
                "compatibility store is not initialized at root",
                "register a compatibility certificate first or verify --root path",
            ));
        }
        let mut store = Self {
            objects_dir,
            journal_path,
            root_path,
            lock_path,
            root: genesis_root(),
            entries: BTreeMap::new(),
            idempotency: BTreeMap::new(),
            read_only: true,
        };
        store.load_and_verify_strict()?;
        Ok(store)
    }

    /// Recovers a crashed/torn/unflipped compatibility store cleanly under explicit authority.
    ///
    /// Truncates torn trailing journal bytes, deletes orphaned `.tmp` files, rebuilds derived
    /// state from the complete valid journal prefix, advances `incarnation_fence`, preserves all
    /// `retained_evidence_roots` untouched, and atomically flips `ROOT` last.
    pub fn recover(
        base_root: &Path,
        authority: &CompatibilityAuthority,
        budget: &mut CompatibilityBudget,
    ) -> Result<CompatibilityRecoveryReport, CompatibilityError> {
        authority.require_capability(CAP_COMPAT_RECOVER)?;
        budget.spend(15)?;
        let compat_dir = base_root.join("compat");
        let objects_dir = compat_dir.join("objects");
        let journal_path = compat_dir.join("journal.fssj");
        let root_path = compat_dir.join("ROOT");
        let lock_path = compat_dir.join("LOCK");
        reject_symlink_path(&compat_dir)?;
        reject_symlink_path(&journal_path)?;
        reject_symlink_path(&root_path)?;
        if !compat_dir.exists() {
            return Err(CompatibilityError::new(
                ERR_COMPAT_STORE_CORRUPT,
                "compat directory does not exist; nothing to recover",
                "verify --root path",
            ));
        }
        if lock_path.exists() {
            return Err(CompatibilityError::new(
                ERR_COMPAT_STORE_LOCKED,
                "cannot recover while active LOCK exists",
                "ensure no live writer holds compat/LOCK before removing stale lock and recovering",
            ));
        }

        // Remove orphaned .tmp files in compat/ and compat/objects/.
        let mut orphaned_tmp = 0u32;
        for dir in [&compat_dir, &objects_dir] {
            if let Ok(read_dir) = fs::read_dir(dir) {
                for entry in read_dir.flatten() {
                    let path = entry.path();
                    if path.extension().and_then(|s| s.to_str()) == Some("tmp")
                        && fs::remove_file(&path).is_ok()
                    {
                        orphaned_tmp = orphaned_tmp.saturating_add(1);
                    }
                }
            }
        }

        let prev_fence = if root_path.exists() {
            fs::read_to_string(&root_path)
                .ok()
                .and_then(|s| CompatibilityStoreRoot::parse_json(&s).ok())
                .map_or(0, |r| r.incarnation_fence)
        } else {
            0
        };
        let prev_root_seq = if root_path.exists() {
            fs::read_to_string(&root_path)
                .ok()
                .and_then(|s| CompatibilityStoreRoot::parse_json(&s).ok())
                .map(|r| r.head_sequence)
        } else {
            None
        };

        let raw = fs::read(&journal_path).map_err(|_| {
            CompatibilityError::new(
                ERR_COMPAT_STORE_CORRUPT,
                "unable to read compat journal during recovery",
                "inspect filesystem permissions on compat/journal.fssj",
            )
        })?;
        let (events, valid_prefix_len) = parse_journal_prefix(&raw)?;
        let torn_bytes = raw.len().saturating_sub(valid_prefix_len) as u64;
        if torn_bytes > 0 {
            write_atomic_file(&journal_path, &raw[..valid_prefix_len])?;
        }

        let (entries, _idem, rebuilt_root) =
            rebuild_from_events(&objects_dir, &events, prev_fence.saturating_add(1))?;
        let _ = entries;
        let rebuilt_unflipped = prev_root_seq != Some(rebuilt_root.head_sequence);
        write_atomic_file(&root_path, rebuilt_root.to_json().as_bytes())?;

        Ok(CompatibilityRecoveryReport {
            torn_tail_bytes_quarantined: torn_bytes,
            orphaned_tmp_files_removed: orphaned_tmp,
            rebuilt_unflipped_root: rebuilt_unflipped,
            incarnation_fence: rebuilt_root.incarnation_fence,
            head_sequence: rebuilt_root.head_sequence,
            store_root_digest: rebuilt_root.root_digest,
            preserved_evidence_root_count: rebuilt_root.retained_evidence_roots.len(),
            summary: format!(
                "Recovered compatibility store at seq={} fence={} (torn_bytes={}, tmp_removed={}, rebuilt_root={}); all {} retained evidence roots preserved untouched.",
                rebuilt_root.head_sequence,
                rebuilt_root.incarnation_fence,
                torn_bytes,
                orphaned_tmp,
                rebuilt_unflipped,
                rebuilt_root.retained_evidence_roots.len()
            ),
        })
    }

    /// Returns the currently published root descriptor.
    #[must_use]
    pub const fn root(&self) -> &CompatibilityStoreRoot {
        &self.root
    }

    /// Returns a certificate entry by ID if present.
    #[must_use]
    pub fn get_entry(&self, cert_id: &str) -> Option<&CertificateRuntimeEntry> {
        self.entries.get(cert_id)
    }

    /// Registers a validated `v2` compatibility certificate root-last.
    pub fn register_certificate(
        &mut self,
        cert: &AdapterCompatibilityCertificate,
        authority: &CompatibilityAuthority,
        idempotency_key: &str,
        expected_head_seq: Option<u64>,
        now_unix_ns: u64,
        budget: &mut CompatibilityBudget,
    ) -> Result<CompatibilityDecisionReceipt, CompatibilityError> {
        self.ensure_writable()?;
        authority.require_capability(CAP_COMPAT_REGISTER)?;
        validate_exact_field("idempotencyKey", idempotency_key, true)?;
        budget.spend(10)?;
        let _row = cert.validate()?;
        if cert.contract_basis_digest != authority.expected_contract_basis
            || cert.tuple.policy_generation != authority.expected_policy_generation
        {
            return Err(CompatibilityError::new(
                ERR_COMPAT_STALE_GENERATION,
                "certificate ContractBasis or policyGeneration disagrees with active authority",
                "re-generate certificate under active ContractBasis and policyGeneration",
            ));
        }
        let cert_digest = cert.canonical_digest();
        let request_digest = compute_request_digest(
            "register",
            authority,
            &[&cert.certificate_id, &cert_digest.to_text()],
        );
        if let Some(replayed) = self.check_idempotency(idempotency_key, request_digest)? {
            return Ok(replayed);
        }
        self.check_expected_seq(expected_head_seq)?;

        if let Some(existing) = self.entries.get(&cert.certificate_id) {
            if existing.lifecycle_state == CompatibilityLifecycleState::Revoked
                || existing.lifecycle_state == CompatibilityLifecycleState::Tombstoned
            {
                return Err(CompatibilityError::new(
                    ERR_COMPAT_REVOKED,
                    "cannot re-register or resurrect a revoked/tombstoned certificateId",
                    "assign a new stable certificateId for the new generation",
                ));
            }
            return Err(CompatibilityError::new(
                ERR_COMPAT_STALE_GENERATION,
                "certificateId is already registered; stable IDs are immutable and never overwritten in-place",
                "register a new certificateId with supersedesCertificateId pointing to the old ID",
            ));
        }

        let initial_state = match cert.status {
            CertificateStatus::Qualified => CompatibilityLifecycleState::QualifiedActive,
            CertificateStatus::LabOnly => CompatibilityLifecycleState::LabOnlyActive,
            CertificateStatus::Degraded => CompatibilityLifecycleState::DeclaredDegraded,
            CertificateStatus::Revoked => CompatibilityLifecycleState::Revoked,
        };
        let active_degraded = if initial_state == CompatibilityLifecycleState::DeclaredDegraded {
            cert.degraded_mode_policy
                .as_ref()
                .map(|d| d.mode_id.clone())
        } else {
            None
        };
        let allowed = match initial_state {
            CompatibilityLifecycleState::QualifiedActive
            | CompatibilityLifecycleState::LabOnlyActive => cert.capabilities.clone(),
            CompatibilityLifecycleState::DeclaredDegraded => cert
                .degraded_mode_policy
                .as_ref()
                .map_or_else(BTreeSet::new, |d| d.permitted_capabilities.clone()),
            _ => BTreeSet::new(),
        };
        let denied: BTreeSet<String> = cert.capabilities.difference(&allowed).cloned().collect();

        // Stage object first (root-last!).
        budget.check_cancel_stage(CompatibilityCancelStage::BeforeObjectWrite, false)?;
        self.write_certificate_object(cert, cert_digest)?;

        let next_seq = self.root.head_sequence.saturating_add(1);
        let mut receipt = build_receipt(
            "register",
            cert,
            cert_digest,
            None,
            authority,
            now_unix_ns,
            initial_state,
            KnowledgeState::Known,
            ProvenanceClass::Policy,
            HypothesisDisposition::Supported,
            CompatibilityEffectOutcome::Admitted,
            GenerationValidity::Current,
            CoverageValidityImpact::Unchanged,
            CompatibilityUncertainty {
                clock_uncertainty_ns: cert
                    .valid_from
                    .latest_ns
                    .saturating_sub(cert.valid_from.earliest_ns),
                clock_basis: cert.valid_from.clock_basis.clone(),
                ambiguous_version_reported: false,
                unverified_dimensions: BTreeSet::new(),
            },
            Vec::new(),
            None,
            active_degraded.clone(),
            allowed,
            denied,
            self.root.retained_evidence_roots.clone(),
            Vec::new(),
            "Registered exact-tuple compatibility certificate root-last.",
            false,
            next_seq,
            None,
            budget,
        );

        let committed_root = self.append_and_publish(
            "register",
            idempotency_key,
            request_digest,
            cert,
            cert_digest,
            initial_state,
            active_degraded,
            None,
            None,
            true,
            Vec::new(),
            &mut receipt,
            budget,
        )?;
        receipt.store_root_digest = Some(committed_root);
        receipt.decision_digest = receipt.compute_digest();
        Ok(receipt)
    }

    /// Evaluates an observed tuple against a registered certificate and durably records
    /// drift/quarantine/degraded transitions root-last while preserving retained evidence roots.
    pub fn evaluate_and_record(
        &mut self,
        cert_id: &str,
        observed: &ObservedDeviceTuple,
        authority: &CompatibilityAuthority,
        idempotency_key: &str,
        expected_head_seq: Option<u64>,
        budget: &mut CompatibilityBudget,
    ) -> Result<CompatibilityDecisionReceipt, CompatibilityError> {
        self.ensure_writable()?;
        authority.require_capability(CAP_COMPAT_EVALUATE)?;
        validate_exact_field("idempotencyKey", idempotency_key, true)?;
        let obs_digest = observed.canonical_digest();
        let request_digest =
            compute_request_digest("evaluate", authority, &[cert_id, &obs_digest.to_text()]);
        if let Some(replayed) = self.check_idempotency(idempotency_key, request_digest)? {
            return Ok(replayed);
        }
        self.check_expected_seq(expected_head_seq)?;

        let entry = self.entries.get(cert_id).cloned().ok_or_else(|| {
            CompatibilityError::new(
                ERR_DEVICE_UNSUPPORTED,
                "certificateId is not registered in compatibility store",
                "register an exact-tuple compatibility certificate or adopt a standards-first adapter",
            )
        })?;

        // Respect already-revoked / tombstoned runtime state even if the original certificate object was active.
        let mut effective_cert = entry.certificate.clone();
        if matches!(
            entry.lifecycle_state,
            CompatibilityLifecycleState::Revoked | CompatibilityLifecycleState::Tombstoned
        ) {
            effective_cert.status = CertificateStatus::Revoked;
        }

        let mut receipt = evaluate_exact_tuple(&effective_cert, observed, authority, budget)?;

        // Anti-auto-heal latch: a Quarantined certificate NEVER optimistically auto-heals back to
        // active/degraded on a matching observation; explicit shadow->promote or authorized rollback is required.
        if entry.lifecycle_state == CompatibilityLifecycleState::Quarantined
            && matches!(
                receipt.lifecycle_state,
                CompatibilityLifecycleState::QualifiedActive
                    | CompatibilityLifecycleState::LabOnlyActive
                    | CompatibilityLifecycleState::DeclaredDegraded
            )
        {
            receipt.lifecycle_state = CompatibilityLifecycleState::Quarantined;
            receipt.knowledge_state = KnowledgeState::Conflicted;
            receipt.hypothesis_disposition = HypothesisDisposition::Refuted;
            receipt.effect_outcome = CompatibilityEffectOutcome::Quarantined;
            receipt.coverage_impact = CoverageValidityImpact::UncoveredQuarantined;
            receipt.error_id = Some(ERR_FIRMWARE_DRIFT.to_owned());
            receipt.active_degraded_mode = None;
            receipt.allowed_capabilities = BTreeSet::new();
            receipt.denied_capabilities = entry.certificate.capabilities.clone();
            receipt
                .uncertainty
                .unverified_dimensions
                .insert("quarantine_latch".to_owned());
            receipt.contradictions.push(CompatibilityMismatch {
                dimension: "quarantine_latch".to_owned(),
                expected_sanitized: "explicit_shadow_soak_or_authorized_rollback".to_owned(),
                observed_sanitized: "optimistic_evaluate_while_quarantined".to_owned(),
                invalidator_triggered: "no_optimistic_retry_from_quarantine".to_owned(),
                critical: true,
            });
            receipt.contradictions.sort();
            receipt.standards_alternatives =
                recommend_standards_alternatives(&entry.certificate.tuple.adapter_id);
            receipt.safe_repair_guidance = "Certificate remains latched in quarantine (no optimistic auto-heal). Enter shadow mode and promote with CAP-ADAPTER-UPGRADE-001 + verified soak receipt, run authorized rollback, or adopt a standards-first alternative.".to_owned();
        } else if entry.lifecycle_state == CompatibilityLifecycleState::Shadow
            && matches!(
                receipt.lifecycle_state,
                CompatibilityLifecycleState::QualifiedActive
                    | CompatibilityLifecycleState::LabOnlyActive
                    | CompatibilityLifecycleState::DeclaredDegraded
            )
        {
            // Shadow observation NEVER bypasses CAP-ADAPTER-UPGRADE-001 / promote_from_shadow!
            receipt.lifecycle_state = CompatibilityLifecycleState::Shadow;
            receipt.knowledge_state = KnowledgeState::Estimated;
            receipt.hypothesis_disposition = HypothesisDisposition::Live;
            receipt.effect_outcome = CompatibilityEffectOutcome::EnteredShadow;
            receipt.coverage_impact = CoverageValidityImpact::DowngradedDegradedMode;
            receipt.error_id = None;
            receipt.active_degraded_mode = None;
            receipt.allowed_capabilities = BTreeSet::new();
            receipt.denied_capabilities = entry.certificate.capabilities.clone();
            receipt.standards_alternatives =
                recommend_standards_alternatives(&entry.certificate.tuple.adapter_id);
            receipt.safe_repair_guidance = "Shadow observation matched exact tuple; certificate remains in read-only shadow mode (zero production effect authority) until promoted under CAP-ADAPTER-UPGRADE-001 with a verified soak receipt.".to_owned();
        }
        // Merge existing retained evidence roots with newly presented ones (strictly append-only!).
        let mut combined_roots = self.root.retained_evidence_roots.clone();
        let mut newly_added = Vec::new();
        for root in &observed.retained_evidence_roots {
            if !combined_roots.contains(root) {
                if combined_roots.len() >= MAX_RETAINED_EVIDENCE_ROOTS {
                    return Err(CompatibilityError::new(
                        ERR_COMPAT_LIMIT,
                        "store retainedEvidenceRoots ceiling reached",
                        "rotate store archive before appending additional evidence roots",
                    ));
                }
                combined_roots.push(*root);
                newly_added.push(*root);
            }
        }
        receipt.retained_evidence_roots = combined_roots;
        receipt.store_sequence = self.root.head_sequence.saturating_add(1);
        receipt.decision_digest = receipt.compute_digest();

        let committed_root = self.append_and_publish(
            "evaluate",
            idempotency_key,
            request_digest,
            &entry.certificate,
            entry.certificate_digest,
            receipt.lifecycle_state,
            receipt.active_degraded_mode.clone(),
            entry.shadow_receipt_digest,
            entry.revocation_reason.clone(),
            false,
            newly_added,
            &mut receipt,
            budget,
        )?;
        receipt.store_root_digest = Some(committed_root);
        receipt.decision_digest = receipt.compute_digest();
        Ok(receipt)
    }

    /// Places a registered certificate into read-only `Shadow` observation mode.
    pub fn enter_shadow(
        &mut self,
        cert_id: &str,
        authority: &CompatibilityAuthority,
        idempotency_key: &str,
        now_unix_ns: u64,
        budget: &mut CompatibilityBudget,
    ) -> Result<CompatibilityDecisionReceipt, CompatibilityError> {
        self.ensure_writable()?;
        authority.require_capability(CAP_COMPAT_UPGRADE)?;
        validate_exact_field("idempotencyKey", idempotency_key, true)?;
        budget.spend(10)?;
        let request_digest = compute_request_digest("shadow", authority, &[cert_id]);
        if let Some(replayed) = self.check_idempotency(idempotency_key, request_digest)? {
            return Ok(replayed);
        }
        let entry = self.entries.get(cert_id).cloned().ok_or_else(|| {
            CompatibilityError::new(
                ERR_DEVICE_UNSUPPORTED,
                "certificateId is not registered",
                "register the candidate certificate before entering shadow mode",
            )
        })?;
        if matches!(
            entry.lifecycle_state,
            CompatibilityLifecycleState::Revoked | CompatibilityLifecycleState::Tombstoned
        ) {
            return Err(CompatibilityError::new(
                ERR_COMPAT_REVOKED,
                "cannot move a revoked or tombstoned certificate into shadow mode",
                "issue a new certificateId generation",
            ));
        }
        let next_seq = self.root.head_sequence.saturating_add(1);
        let mut receipt = build_receipt(
            "shadow",
            &entry.certificate,
            entry.certificate_digest,
            None,
            authority,
            now_unix_ns,
            CompatibilityLifecycleState::Shadow,
            KnowledgeState::Estimated,
            ProvenanceClass::Policy,
            HypothesisDisposition::Live,
            CompatibilityEffectOutcome::EnteredShadow,
            GenerationValidity::Current,
            CoverageValidityImpact::DowngradedDegradedMode,
            CompatibilityUncertainty {
                clock_uncertainty_ns: 0,
                clock_basis: "utc_caller_explicit".to_owned(),
                ambiguous_version_reported: false,
                unverified_dimensions: BTreeSet::new(),
            },
            Vec::new(),
            None,
            None,
            BTreeSet::new(),
            entry.certificate.capabilities.clone(),
            self.root.retained_evidence_roots.clone(),
            recommend_standards_alternatives(&entry.certificate.tuple.adapter_id),
            "Entered bounded read-only shadow mode; zero production effect authority granted. Capture shadow/soak receipt before promoting via EFFECT-ADAPTER-UPGRADE-001.",
            false,
            next_seq,
            None,
            budget,
        );
        let committed_root = self.append_and_publish(
            "shadow",
            idempotency_key,
            request_digest,
            &entry.certificate,
            entry.certificate_digest,
            CompatibilityLifecycleState::Shadow,
            None,
            None,
            None,
            false,
            Vec::new(),
            &mut receipt,
            budget,
        )?;
        receipt.store_root_digest = Some(committed_root);
        receipt.decision_digest = receipt.compute_digest();
        Ok(receipt)
    }

    /// Promotes a `Shadow` tuple to active status (`EFFECT-ADAPTER-UPGRADE-001`) requiring
    /// explicit `CAP-ADAPTER-UPGRADE-001`, a verified shadow/soak receipt digest, and an unexpired cert.
    pub fn promote_from_shadow(
        &mut self,
        cert_id: &str,
        shadow_soak_receipt: ContentDigest,
        authority: &CompatibilityAuthority,
        idempotency_key: &str,
        now_unix_ns: u64,
        budget: &mut CompatibilityBudget,
    ) -> Result<CompatibilityDecisionReceipt, CompatibilityError> {
        self.ensure_writable()?;
        authority.require_capability(CAP_COMPAT_UPGRADE)?;
        validate_exact_field("idempotencyKey", idempotency_key, true)?;
        budget.spend(15)?;
        let request_digest = compute_request_digest(
            "promote",
            authority,
            &[cert_id, &shadow_soak_receipt.to_text()],
        );
        if let Some(replayed) = self.check_idempotency(idempotency_key, request_digest)? {
            return Ok(replayed);
        }
        let entry = self.entries.get(cert_id).cloned().ok_or_else(|| {
            CompatibilityError::new(
                ERR_COMPAT_PROMOTION_REFUSED,
                "certificateId is not registered",
                "register and shadow-qualify the certificate first",
            )
        })?;
        if entry.lifecycle_state != CompatibilityLifecycleState::Shadow {
            return Err(CompatibilityError::new(
                ERR_COMPAT_PROMOTION_REFUSED,
                "promotion requires certificate to currently be in shadow state",
                "enter shadow mode and complete bounded soak verification before promoting",
            ));
        }
        if now_unix_ns >= entry.certificate.valid_until_ns {
            return Err(CompatibilityError::new(
                ERR_COMPAT_EXPIRED,
                "cannot promote an expired certificate",
                "issue a fresh unexpired certificate with new qualification evidence",
            ));
        }
        if now_unix_ns < entry.certificate.valid_from.earliest_ns {
            return Err(CompatibilityError::new(
                ERR_COMPAT_NOT_YET_VALID,
                "cannot promote a certificate before its validFrom window",
                "wait for validity window or verify clock witness",
            ));
        }
        if entry.certificate.contract_basis_digest != authority.expected_contract_basis
            || entry.certificate.tuple.policy_generation != authority.expected_policy_generation
        {
            return Err(CompatibilityError::new(
                ERR_COMPAT_STALE_GENERATION,
                "cannot promote certificate with stale ContractBasis or policyGeneration",
                "re-qualify certificate against current ContractBasis and policyGeneration",
            ));
        }
        let target_state = match entry.certificate.status {
            CertificateStatus::Qualified => CompatibilityLifecycleState::QualifiedActive,
            CertificateStatus::LabOnly => CompatibilityLifecycleState::LabOnlyActive,
            _ => {
                return Err(CompatibilityError::new(
                    ERR_COMPAT_PROMOTION_REFUSED,
                    "revoked or degraded certificate cannot be promoted to active",
                    "issue a qualified or lab_only certificate backed by soak evidence",
                ));
            }
        };
        let next_seq = self.root.head_sequence.saturating_add(1);
        let mut receipt = build_receipt(
            "promote",
            &entry.certificate,
            entry.certificate_digest,
            None,
            authority,
            now_unix_ns,
            target_state,
            KnowledgeState::Known,
            ProvenanceClass::Policy,
            HypothesisDisposition::Resolved,
            CompatibilityEffectOutcome::Promoted,
            GenerationValidity::Current,
            CoverageValidityImpact::Unchanged,
            CompatibilityUncertainty {
                clock_uncertainty_ns: 0,
                clock_basis: "utc_caller_explicit".to_owned(),
                ambiguous_version_reported: false,
                unverified_dimensions: BTreeSet::new(),
            },
            Vec::new(),
            None,
            None,
            entry.certificate.capabilities.clone(),
            BTreeSet::new(),
            self.root.retained_evidence_roots.clone(),
            Vec::new(),
            "Promoted exact tuple from shadow under EFFECT-ADAPTER-UPGRADE-001 with bound soak receipt.",
            false,
            next_seq,
            None,
            budget,
        );
        let committed_root = self.append_and_publish(
            "promote",
            idempotency_key,
            request_digest,
            &entry.certificate,
            entry.certificate_digest,
            target_state,
            None,
            Some(shadow_soak_receipt),
            None,
            true,
            Vec::new(),
            &mut receipt,
            budget,
        )?;
        receipt.store_root_digest = Some(committed_root);
        receipt.decision_digest = receipt.compute_digest();
        Ok(receipt)
    }

    /// Executes an explicitly authorized rollback (`CAP-ADAPTER-ROLLBACK-001`) to a verified
    /// prior unexpired non-revoked certificate. Fails closed if target is revoked, expired,
    /// missing, or stale — leaving current quarantine and retained evidence completely untouched!
    pub fn rollback_to_certificate(
        &mut self,
        from_cert_id: &str,
        target_cert_id: &str,
        authority: &CompatibilityAuthority,
        idempotency_key: &str,
        now_unix_ns: u64,
        budget: &mut CompatibilityBudget,
    ) -> Result<CompatibilityDecisionReceipt, CompatibilityError> {
        self.ensure_writable()?;
        authority.require_capability(CAP_COMPAT_ROLLBACK)?;
        validate_exact_field("idempotencyKey", idempotency_key, true)?;
        budget.spend(15)?;
        let request_digest =
            compute_request_digest("rollback", authority, &[from_cert_id, target_cert_id]);
        if let Some(replayed) = self.check_idempotency(idempotency_key, request_digest)? {
            return Ok(replayed);
        }
        if !self.entries.contains_key(from_cert_id) {
            return Err(CompatibilityError::new(
                ERR_COMPAT_ROLLBACK_REFUSED,
                "source certificateId for rollback is not registered",
                "inspect compatibility status and supply an existing certificateId",
            ));
        }
        let target = self.entries.get(target_cert_id).cloned().ok_or_else(|| {
            CompatibilityError::new(
                ERR_COMPAT_ROLLBACK_REFUSED,
                "rollback target certificateId does not exist",
                "stay quarantined or adopt a registered standards-first alternative",
            )
        })?;
        if matches!(
            target.lifecycle_state,
            CompatibilityLifecycleState::Revoked
                | CompatibilityLifecycleState::Tombstoned
                | CompatibilityLifecycleState::Quarantined
        ) || target.certificate.status == CertificateStatus::Revoked
        {
            return Err(CompatibilityError::new(
                ERR_COMPAT_ROLLBACK_REFUSED,
                "rollback target certificate is revoked, tombstoned, or quarantined; downgrade refused fail-closed",
                "stay quarantined, preserve retained evidence, and adopt a standards-first adapter or re-qualify",
            ));
        }
        if now_unix_ns < target.certificate.valid_from.earliest_ns {
            return Err(CompatibilityError::new(
                ERR_COMPAT_ROLLBACK_REFUSED,
                "rollback target certificate is not yet valid at caller UTC time; rollback refused fail-closed",
                "stay quarantined until validity begins or verify node clock witness",
            ));
        }
        if now_unix_ns >= target.certificate.valid_until_ns {
            return Err(CompatibilityError::new(
                ERR_COMPAT_ROLLBACK_REFUSED,
                "rollback target certificate has expired; rollback refused fail-closed",
                "stay quarantined and re-qualify a fresh exact tuple",
            ));
        }
        if target.certificate.contract_basis_digest != authority.expected_contract_basis
            || target.certificate.tuple.policy_generation != authority.expected_policy_generation
        {
            return Err(CompatibilityError::new(
                ERR_COMPAT_ROLLBACK_REFUSED,
                "rollback target certificate ContractBasis or policyGeneration is stale",
                "stay quarantined until re-qualified under active ContractBasis",
            ));
        }

        let (
            restored_state,
            restored_degraded_mode,
            restored_allowed,
            restored_denied,
            restored_coverage,
        ) = match target.certificate.status {
            CertificateStatus::Qualified => (
                CompatibilityLifecycleState::QualifiedActive,
                None,
                target.certificate.capabilities.clone(),
                BTreeSet::new(),
                CoverageValidityImpact::Unchanged,
            ),
            CertificateStatus::LabOnly => (
                CompatibilityLifecycleState::LabOnlyActive,
                None,
                target.certificate.capabilities.clone(),
                BTreeSet::new(),
                CoverageValidityImpact::Unchanged,
            ),
            CertificateStatus::Degraded => {
                let Some(degraded) = &target.certificate.degraded_mode_policy else {
                    return Err(CompatibilityError::new(
                        ERR_COMPAT_ROLLBACK_REFUSED,
                        "degraded rollback target lacks an explicit degradedModePolicy; refused fail-closed",
                        "stay quarantined or adopt a standards-first adapter",
                    ));
                };
                let allowed = degraded.permitted_capabilities.clone();
                let denied = target
                    .certificate
                    .capabilities
                    .difference(&allowed)
                    .cloned()
                    .collect();
                (
                    CompatibilityLifecycleState::DeclaredDegraded,
                    Some(degraded.mode_id.clone()),
                    allowed,
                    denied,
                    CoverageValidityImpact::DowngradedDegradedMode,
                )
            }
            CertificateStatus::Revoked => {
                return Err(CompatibilityError::new(
                    ERR_COMPAT_ROLLBACK_REFUSED,
                    "rollback target certificate is revoked",
                    "stay quarantined and adopt a standards-first adapter",
                ));
            }
        };
        let next_seq = self.root.head_sequence.saturating_add(1);
        let mut receipt = build_receipt(
            "rollback",
            &target.certificate,
            target.certificate_digest,
            None,
            authority,
            now_unix_ns,
            restored_state,
            KnowledgeState::Known,
            ProvenanceClass::Policy,
            HypothesisDisposition::Resolved,
            CompatibilityEffectOutcome::RolledBack,
            GenerationValidity::Current,
            restored_coverage,
            CompatibilityUncertainty {
                clock_uncertainty_ns: 0,
                clock_basis: "utc_caller_explicit".to_owned(),
                ambiguous_version_reported: false,
                unverified_dimensions: BTreeSet::new(),
            },
            Vec::new(),
            None,
            restored_degraded_mode.clone(),
            restored_allowed,
            restored_denied,
            self.root.retained_evidence_roots.clone(),
            Vec::new(),
            "Authorized rollback completed to verified unexpired prior certificate; retained evidence preserved untouched.",
            false,
            next_seq,
            None,
            budget,
        );
        let committed_root = self.append_and_publish(
            "rollback",
            idempotency_key,
            request_digest,
            &target.certificate,
            target.certificate_digest,
            restored_state,
            restored_degraded_mode,
            target.shadow_receipt_digest,
            None,
            true,
            Vec::new(),
            &mut receipt,
            budget,
        )?;
        receipt.store_root_digest = Some(committed_root);
        receipt.decision_digest = receipt.compute_digest();
        Ok(receipt)
    }

    /// Permanently revokes and tombstones a registered certificate (`CAP-ADAPTER-REVOKE-001`).
    pub fn revoke_certificate(
        &mut self,
        cert_id: &str,
        reason: &str,
        authority: &CompatibilityAuthority,
        idempotency_key: &str,
        now_unix_ns: u64,
        budget: &mut CompatibilityBudget,
    ) -> Result<CompatibilityDecisionReceipt, CompatibilityError> {
        self.ensure_writable()?;
        authority.require_capability(CAP_COMPAT_REVOKE)?;
        validate_exact_field("idempotencyKey", idempotency_key, true)?;
        validate_free_text("revocationReason", reason)?;
        budget.spend(10)?;
        let request_digest = compute_request_digest("revoke", authority, &[cert_id, reason]);
        if let Some(replayed) = self.check_idempotency(idempotency_key, request_digest)? {
            return Ok(replayed);
        }
        let entry = self.entries.get(cert_id).cloned().ok_or_else(|| {
            CompatibilityError::new(
                ERR_DEVICE_UNSUPPORTED,
                "certificateId is not registered",
                "verify certificateId before revocation",
            )
        })?;
        let next_seq = self.root.head_sequence.saturating_add(1);
        let mut receipt = build_receipt(
            "revoke",
            &entry.certificate,
            entry.certificate_digest,
            None,
            authority,
            now_unix_ns,
            CompatibilityLifecycleState::Revoked,
            KnowledgeState::Known,
            ProvenanceClass::Policy,
            HypothesisDisposition::Refuted,
            CompatibilityEffectOutcome::Revoked,
            GenerationValidity::Revoked,
            CoverageValidityImpact::UncoveredQuarantined,
            CompatibilityUncertainty {
                clock_uncertainty_ns: 0,
                clock_basis: "utc_caller_explicit".to_owned(),
                ambiguous_version_reported: false,
                unverified_dimensions: BTreeSet::new(),
            },
            Vec::new(),
            Some(ERR_COMPAT_REVOKED.to_owned()),
            None,
            BTreeSet::new(),
            entry.certificate.capabilities.clone(),
            self.root.retained_evidence_roots.clone(),
            recommend_standards_alternatives(&entry.certificate.tuple.adapter_id),
            "Certificate permanently revoked and tombstoned; retained evidence preserved untouched; adopt a standards-first alternative or issue a fresh certificate generation.",
            false,
            next_seq,
            None,
            budget,
        );
        let committed_root = self.append_and_publish(
            "revoke",
            idempotency_key,
            request_digest,
            &entry.certificate,
            entry.certificate_digest,
            CompatibilityLifecycleState::Revoked,
            None,
            entry.shadow_receipt_digest,
            Some(reason.to_owned()),
            false,
            Vec::new(),
            &mut receipt,
            budget,
        )?;
        receipt.store_root_digest = Some(committed_root);
        receipt.decision_digest = receipt.compute_digest();
        Ok(receipt)
    }

    /// Produces a privacy-projected read-only status receipt for one registered certificate.
    pub fn inspect_status(
        &self,
        cert_id: &str,
        authority: &CompatibilityAuthority,
        now_unix_ns: u64,
        budget: &mut CompatibilityBudget,
    ) -> Result<CompatibilityDecisionReceipt, CompatibilityError> {
        authority.require_capability(CAP_COMPAT_READ)?;
        budget.spend(5)?;
        let entry = self.entries.get(cert_id).ok_or_else(|| {
            CompatibilityError::new(
                ERR_DEVICE_UNSUPPORTED,
                "certificateId is not registered",
                "verify certificateId or register an exact-tuple certificate",
            )
        })?;
        let mut effective_state = entry.lifecycle_state;
        let mut gen_validity = GenerationValidity::Current;
        let mut error_id = None;
        if effective_state == CompatibilityLifecycleState::Revoked
            || effective_state == CompatibilityLifecycleState::Tombstoned
        {
            gen_validity = GenerationValidity::Revoked;
            error_id = Some(ERR_COMPAT_REVOKED.to_owned());
        } else if entry.certificate.contract_basis_digest != authority.expected_contract_basis {
            effective_state = CompatibilityLifecycleState::Quarantined;
            gen_validity = GenerationValidity::ContractBasisDrifted;
            error_id = Some(ERR_COMPAT_STALE_GENERATION.to_owned());
        } else if entry.certificate.tuple.policy_generation != authority.expected_policy_generation
        {
            effective_state = CompatibilityLifecycleState::Quarantined;
            gen_validity = GenerationValidity::StaleGeneration;
            error_id = Some(ERR_COMPAT_STALE_GENERATION.to_owned());
        } else if now_unix_ns >= entry.certificate.valid_until_ns {
            effective_state = CompatibilityLifecycleState::Expired;
            gen_validity = GenerationValidity::Expired;
            error_id = Some(ERR_COMPAT_EXPIRED.to_owned());
        } else if now_unix_ns < entry.certificate.valid_from.earliest_ns {
            effective_state = CompatibilityLifecycleState::NotYetValid;
            gen_validity = GenerationValidity::NotYetValid;
            error_id = Some(ERR_COMPAT_NOT_YET_VALID.to_owned());
        } else if effective_state == CompatibilityLifecycleState::Quarantined {
            gen_validity = GenerationValidity::StaleGeneration;
            error_id = Some(ERR_FIRMWARE_DRIFT.to_owned());
        }
        let allowed = match effective_state {
            CompatibilityLifecycleState::QualifiedActive
            | CompatibilityLifecycleState::LabOnlyActive => entry.certificate.capabilities.clone(),
            CompatibilityLifecycleState::DeclaredDegraded => entry
                .certificate
                .degraded_mode_policy
                .as_ref()
                .map_or_else(BTreeSet::new, |d| d.permitted_capabilities.clone()),
            _ => BTreeSet::new(),
        };
        let denied: BTreeSet<String> = entry
            .certificate
            .capabilities
            .difference(&allowed)
            .cloned()
            .collect();
        let coverage = match effective_state {
            CompatibilityLifecycleState::QualifiedActive
            | CompatibilityLifecycleState::LabOnlyActive => CoverageValidityImpact::Unchanged,
            CompatibilityLifecycleState::DeclaredDegraded | CompatibilityLifecycleState::Shadow => {
                CoverageValidityImpact::DowngradedDegradedMode
            }
            _ => CoverageValidityImpact::UncoveredQuarantined,
        };
        let knowledge = match effective_state {
            CompatibilityLifecycleState::QualifiedActive
            | CompatibilityLifecycleState::LabOnlyActive
            | CompatibilityLifecycleState::Revoked => KnowledgeState::Known,
            CompatibilityLifecycleState::Shadow => KnowledgeState::Estimated,
            CompatibilityLifecycleState::Quarantined
            | CompatibilityLifecycleState::DeclaredDegraded => KnowledgeState::Conflicted,
            CompatibilityLifecycleState::NotYetValid => KnowledgeState::Unknown,
            CompatibilityLifecycleState::Expired | CompatibilityLifecycleState::Tombstoned => {
                KnowledgeState::Stale
            }
        };
        Ok(build_receipt(
            "status",
            &entry.certificate,
            entry.certificate_digest,
            None,
            authority,
            now_unix_ns,
            effective_state,
            knowledge,
            ProvenanceClass::Derived,
            if allowed.is_empty() {
                HypothesisDisposition::Disfavored
            } else {
                HypothesisDisposition::Supported
            },
            if allowed.is_empty() {
                CompatibilityEffectOutcome::Refused
            } else {
                CompatibilityEffectOutcome::Admitted
            },
            gen_validity,
            coverage,
            CompatibilityUncertainty {
                clock_uncertainty_ns: 0,
                clock_basis: "utc_caller_explicit".to_owned(),
                ambiguous_version_reported: false,
                unverified_dimensions: BTreeSet::new(),
            },
            Vec::new(),
            error_id,
            entry.active_degraded_mode.clone(),
            allowed,
            denied,
            self.root.retained_evidence_roots.clone(),
            if !matches!(
                effective_state,
                CompatibilityLifecycleState::QualifiedActive
            ) {
                recommend_standards_alternatives(&entry.certificate.tuple.adapter_id)
            } else {
                Vec::new()
            },
            "Read-only derived compatibility status rebuilt from verified journal history; grants zero effect authority.",
            false,
            self.root.head_sequence,
            Some(self.root.root_digest),
            budget,
        ))
    }

    fn ensure_writable(&self) -> Result<(), CompatibilityError> {
        if self.read_only {
            return Err(CompatibilityError::new(
                ERR_AUTH_DENIED,
                "compatibility store was opened read-only",
                "reopen with write authority to mutate compatibility state",
            ));
        }
        Ok(())
    }

    fn check_expected_seq(&self, expected: Option<u64>) -> Result<(), CompatibilityError> {
        if let Some(exp) = expected
            && exp != self.root.head_sequence
        {
            return Err(CompatibilityError::new(
                ERR_COMPAT_STALE_GENERATION,
                "expected store headSequence disagrees with current committed head",
                "re-read current compatibility status and resubmit with current headSequence",
            ));
        }
        Ok(())
    }

    fn check_idempotency(
        &self,
        key: &str,
        request_digest: ContentDigest,
    ) -> Result<Option<CompatibilityDecisionReceipt>, CompatibilityError> {
        let Some((recorded_req, _recorded_rec_digest, receipt_json)) = self.idempotency.get(key)
        else {
            return Ok(None);
        };
        if *recorded_req != request_digest {
            return Err(CompatibilityError::new(
                ERR_COMPAT_IDEMPOTENCY_CONFLICT,
                "idempotencyKey was previously committed with a different request payload",
                "use a fresh idempotencyKey for a new operation or resend the exact original request",
            ));
        }
        let mut parsed = parse_replayed_receipt_json(receipt_json, &self.entries)?;
        parsed.replayed_idempotent = true;
        parsed.decision_digest = parsed.compute_digest();
        Ok(Some(parsed))
    }

    fn write_certificate_object(
        &self,
        cert: &AdapterCompatibilityCertificate,
        cert_digest: ContentDigest,
    ) -> Result<(), CompatibilityError> {
        let obj_path = object_path_for(&self.objects_dir, cert_digest);
        if obj_path.exists() {
            return Ok(());
        }
        let bytes = render_certificate_v2_json(cert).into_bytes();
        write_atomic_file(&obj_path, &bytes)
    }

    #[allow(clippy::too_many_arguments)]
    fn append_and_publish(
        &mut self,
        operation: &str,
        idempotency_key: &str,
        request_digest: ContentDigest,
        cert: &AdapterCompatibilityCertificate,
        cert_digest: ContentDigest,
        new_state: CompatibilityLifecycleState,
        active_degraded_mode: Option<String>,
        shadow_receipt_digest: Option<ContentDigest>,
        revocation_reason: Option<String>,
        set_active_primary: bool,
        added_evidence_roots: Vec<ContentDigest>,
        receipt: &mut CompatibilityDecisionReceipt,
        budget: &CompatibilityBudget,
    ) -> Result<ContentDigest, CompatibilityError> {
        budget.check_cancel_stage(CompatibilityCancelStage::BeforeJournalAppend, false)?;

        let next_seq = self.root.head_sequence.saturating_add(1);
        let mut next_roots = self.root.retained_evidence_roots.clone();
        for r in &added_evidence_roots {
            if !next_roots.contains(r) {
                next_roots.push(*r);
            }
        }
        let next_active_id = if set_active_primary {
            Some(cert.certificate_id.clone())
        } else {
            self.root.active_certificate_id.clone()
        };
        let next_active_state = if next_active_id.as_deref() == Some(cert.certificate_id.as_str()) {
            Some(new_state)
        } else {
            self.root.active_state
        };

        receipt.store_sequence = next_seq;
        receipt.retained_evidence_roots = next_roots.clone();
        receipt.store_root_digest = None;
        let pre_root_receipt_digest = receipt.compute_digest();

        let mut event = JournalEventRecord {
            seq: next_seq,
            prev_event_digest: self.root.head_event_digest,
            operation: operation.to_owned(),
            idempotency_key: idempotency_key.to_owned(),
            request_digest,
            certificate_id: cert.certificate_id.clone(),
            certificate_digest: cert_digest,
            new_state,
            active_degraded_mode: active_degraded_mode.clone(),
            shadow_receipt_digest,
            revocation_reason: revocation_reason.clone(),
            set_active_primary,
            added_evidence_roots: added_evidence_roots.clone(),
            receipt_json: String::new(),
            receipt_digest: pre_root_receipt_digest,
            event_digest: ContentDigest::sha256(b"unsealed"),
        };
        event.event_digest = event.compute_event_digest();

        let new_root = CompatibilityStoreRoot {
            format_version: COMPAT_STORE_FORMAT_VERSION,
            head_sequence: next_seq,
            head_event_digest: event.event_digest,
            active_certificate_id: next_active_id,
            active_state: next_active_state,
            incarnation_fence: self.root.incarnation_fence,
            retained_evidence_roots: next_roots,
            root_digest: ContentDigest::sha256(b"unsealed"),
        }
        .seal();

        // Bind exact committed store_root_digest into the receipt persisted for idempotent replay.
        receipt.store_root_digest = Some(new_root.root_digest);
        receipt.decision_digest = receipt.compute_digest();
        let receipt_json = receipt.to_json();
        event.receipt_json = receipt_json.clone();

        append_journal_frame(&self.journal_path, &event)?;

        // Cancellation cut-point AFTER journal append, BEFORE ROOT flip -> Indeterminate & recoverable!
        budget.check_cancel_stage(CompatibilityCancelStage::BeforeRootPublish, true)?;

        // Root-last atomic publication!
        write_atomic_file(&self.root_path, new_root.to_json().as_bytes())?;

        // Update in-memory derived state only after durable ROOT publish succeeded.
        self.root = new_root;
        self.entries.insert(
            cert.certificate_id.clone(),
            CertificateRuntimeEntry {
                certificate: cert.clone(),
                certificate_digest: cert_digest,
                lifecycle_state: new_state,
                active_degraded_mode,
                shadow_receipt_digest,
                revocation_reason,
                last_sequence: next_seq,
            },
        );
        self.idempotency.insert(
            idempotency_key.to_owned(),
            (request_digest, pre_root_receipt_digest, receipt_json),
        );
        Ok(self.root.root_digest)
    }

    fn load_and_verify_strict(&mut self) -> Result<(), CompatibilityError> {
        let root_text = fs::read_to_string(&self.root_path).map_err(|_| {
            CompatibilityError::new(
                ERR_COMPAT_STORE_CORRUPT,
                "unable to read compat ROOT",
                "run fss adapter-compat recover",
            )
        })?;
        let pinned_root = CompatibilityStoreRoot::parse_json(&root_text)?;
        let raw_journal = fs::read(&self.journal_path).map_err(|_| {
            CompatibilityError::new(
                ERR_COMPAT_STORE_CORRUPT,
                "unable to read compat journal.fssj",
                "run fss adapter-compat recover",
            )
        })?;
        let (events, valid_len) = parse_journal_prefix(&raw_journal)?;
        if valid_len != raw_journal.len() {
            return Err(CompatibilityError::new(
                ERR_COMPAT_STORE_CORRUPT,
                "compat journal has a torn or trailing corrupt tail",
                "run fss adapter-compat recover to quarantine torn tail bytes and rebuild ROOT",
            ));
        }
        let (entries, idem, rebuilt_root) =
            rebuild_from_events(&self.objects_dir, &events, pinned_root.incarnation_fence)?;
        if rebuilt_root.head_sequence != pinned_root.head_sequence
            || rebuilt_root.head_event_digest != pinned_root.head_event_digest
            || rebuilt_root.root_digest != pinned_root.root_digest
        {
            return Err(CompatibilityError::new(
                ERR_COMPAT_STORE_CORRUPT,
                "compat ROOT disagrees with committed journal history (unflipped root or rollback detected)",
                "run fss adapter-compat recover to reconcile ROOT from verified journal history",
            ));
        }
        self.root = pinned_root;
        self.entries = entries;
        self.idempotency = idem;
        Ok(())
    }
}

fn genesis_root() -> CompatibilityStoreRoot {
    CompatibilityStoreRoot {
        format_version: COMPAT_STORE_FORMAT_VERSION,
        head_sequence: 0,
        head_event_digest: ContentDigest::sha256(b"fss.adapter_compatibility.genesis.v1"),
        active_certificate_id: None,
        active_state: None,
        incarnation_fence: 1,
        retained_evidence_roots: Vec::new(),
        root_digest: ContentDigest::sha256(b"unsealed"),
    }
    .seal()
}

fn object_path_for(objects_dir: &Path, digest: ContentDigest) -> PathBuf {
    let text = digest.to_text();
    let hex = text.strip_prefix("sha256:").unwrap_or(&text);
    objects_dir.join(format!("{hex}.json"))
}

fn append_journal_frame(
    journal_path: &Path,
    event: &JournalEventRecord,
) -> Result<(), CompatibilityError> {
    let payload = event.to_json_line().into_bytes();
    if payload.len() > MAX_COMPAT_JOURNAL_RECORD_BYTES {
        return Err(CompatibilityError::new(
            ERR_COMPAT_LIMIT,
            "journal record exceeded 512 KiB ceiling",
            "reduce limitation/evidence list size",
        ));
    }
    let checksum = ContentDigest::sha256(&payload);
    let mut file = OpenOptions::new()
        .append(true)
        .open(journal_path)
        .map_err(|_| {
            CompatibilityError::new(
                ERR_COMPAT_STORE_CORRUPT,
                "failed opening compat journal for append",
                "verify filesystem permissions on compat/journal.fssj",
            )
        })?;
    let len_bytes = (payload.len() as u32).to_be_bytes();
    file.write_all(&len_bytes)
        .and_then(|()| file.write_all(&payload))
        .and_then(|()| file.write_all(&checksum.bytes()))
        .and_then(|()| file.sync_all())
        .map_err(|_| {
            CompatibilityError::new(
                ERR_COMPAT_STORE_CORRUPT,
                "failed appending frame to compat journal",
                "run fss adapter-compat recover",
            )
            .with_effect_started(true)
        })
}

fn parse_journal_prefix(
    raw: &[u8],
) -> Result<(Vec<JournalEventRecord>, usize), CompatibilityError> {
    if raw.len() < COMPAT_JOURNAL_MAGIC.len()
        || raw[..COMPAT_JOURNAL_MAGIC.len()] != COMPAT_JOURNAL_MAGIC
    {
        return Err(CompatibilityError::new(
            ERR_COMPAT_STORE_CORRUPT,
            "compat journal magic header invalid or missing",
            "verify compat store integrity",
        ));
    }
    let mut pos = COMPAT_JOURNAL_MAGIC.len();
    let mut events = Vec::new();
    let mut expected_prev = genesis_root().head_event_digest;

    while pos < raw.len() {
        if events.len() >= MAX_COMPAT_JOURNAL_EVENTS {
            return Err(CompatibilityError::new(
                ERR_COMPAT_LIMIT,
                "compat journal exceeded maximum replay event bound",
                "archive and compact compatibility journal before continuing",
            ));
        }
        if raw.len() - pos < 4 {
            // Torn trailing length header.
            break;
        }
        let len_arr = [raw[pos], raw[pos + 1], raw[pos + 2], raw[pos + 3]];
        let frame_len = u32::from_be_bytes(len_arr) as usize;
        if frame_len == 0 || frame_len > MAX_COMPAT_JOURNAL_RECORD_BYTES {
            // Torn or corrupt trailing length.
            break;
        }
        let needed = match 4usize
            .checked_add(frame_len)
            .and_then(|v| v.checked_add(32))
        {
            Some(n) => n,
            None => break,
        };
        if raw.len() - pos < needed {
            // Torn trailing payload or checksum.
            break;
        }
        let payload = &raw[pos + 4..pos + 4 + frame_len];
        let checksum_slice = &raw[pos + 4 + frame_len..pos + needed];
        let computed = ContentDigest::sha256(payload);
        if computed.bytes() != checksum_slice {
            // Torn or corrupt trailing frame checksum.
            break;
        }
        let Ok(payload_str) = std::str::from_utf8(payload) else {
            break;
        };
        let Ok(record) = JournalEventRecord::from_json_line(payload_str) else {
            break;
        };
        let expected_seq = (events.len() as u64).saturating_add(1);
        if record.seq != expected_seq || record.prev_event_digest != expected_prev {
            return Err(CompatibilityError::new(
                ERR_COMPAT_STORE_CORRUPT,
                "compat journal hash chain discontinuity detected",
                "inspect journal for tampering; committed history cannot be forged",
            ));
        }
        expected_prev = record.event_digest;
        events.push(record);
        pos += needed;
    }
    Ok((events, pos))
}

type IdempotencyIndex = BTreeMap<String, (ContentDigest, ContentDigest, String)>;
type RebuiltStoreState = (
    BTreeMap<String, CertificateRuntimeEntry>,
    IdempotencyIndex,
    CompatibilityStoreRoot,
);

fn rebuild_from_events(
    objects_dir: &Path,
    events: &[JournalEventRecord],
    incarnation_fence: u64,
) -> Result<RebuiltStoreState, CompatibilityError> {
    let mut entries: BTreeMap<String, CertificateRuntimeEntry> = BTreeMap::new();
    let mut idem: BTreeMap<String, (ContentDigest, ContentDigest, String)> = BTreeMap::new();
    let mut head_seq = 0u64;
    let mut head_event_digest = genesis_root().head_event_digest;
    let mut active_cert_id: Option<String> = None;
    let mut active_state: Option<CompatibilityLifecycleState> = None;
    let mut retained_roots: Vec<ContentDigest> = Vec::new();

    for ev in events {
        let obj_path = object_path_for(objects_dir, ev.certificate_digest);
        let cert_text = fs::read_to_string(&obj_path).map_err(|_| {
            CompatibilityError::new(
                ERR_COMPAT_STORE_CORRUPT,
                "missing immutable certificate object referenced by compat journal",
                "restore missing object under compat/objects/ before recovery",
            )
        })?;
        let cert = parse_certificate_json(&cert_text)?;
        if cert.canonical_digest() != ev.certificate_digest {
            return Err(CompatibilityError::new(
                ERR_COMPAT_STORE_CORRUPT,
                "certificate object content digest disagrees with journal pin",
                "restore untampered immutable certificate object",
            ));
        }
        entries.insert(
            ev.certificate_id.clone(),
            CertificateRuntimeEntry {
                certificate: cert,
                certificate_digest: ev.certificate_digest,
                lifecycle_state: ev.new_state,
                active_degraded_mode: ev.active_degraded_mode.clone(),
                shadow_receipt_digest: ev.shadow_receipt_digest,
                revocation_reason: ev.revocation_reason.clone(),
                last_sequence: ev.seq,
            },
        );
        idem.insert(
            ev.idempotency_key.clone(),
            (
                ev.request_digest,
                ev.receipt_digest,
                ev.receipt_json.clone(),
            ),
        );
        if ev.set_active_primary {
            active_cert_id = Some(ev.certificate_id.clone());
        }
        if active_cert_id.as_deref() == Some(ev.certificate_id.as_str()) {
            active_state = Some(ev.new_state);
        }
        for r in &ev.added_evidence_roots {
            if !retained_roots.contains(r) {
                retained_roots.push(*r);
            }
        }
        head_seq = ev.seq;
        head_event_digest = ev.event_digest;
    }

    let rebuilt_root = CompatibilityStoreRoot {
        format_version: COMPAT_STORE_FORMAT_VERSION,
        head_sequence: head_seq,
        head_event_digest,
        active_certificate_id: active_cert_id,
        active_state,
        incarnation_fence,
        retained_evidence_roots: retained_roots,
        root_digest: ContentDigest::sha256(b"unsealed"),
    }
    .seal();
    Ok((entries, idem, rebuilt_root))
}

fn parse_replayed_receipt_json(
    json_text: &str,
    entries: &BTreeMap<String, CertificateRuntimeEntry>,
) -> Result<CompatibilityDecisionReceipt, CompatibilityError> {
    let root = json_input::parse(json_text).map_err(|_| {
        CompatibilityError::new(
            ERR_COMPAT_STORE_CORRUPT,
            "stored idempotency receipt JSON is corrupt",
            "run fss adapter-compat recover",
        )
    })?;
    let obj = root.object().ok_or_else(|| {
        CompatibilityError::new(
            ERR_COMPAT_STORE_CORRUPT,
            "stored receipt must be an object",
            "run fss adapter-compat recover",
        )
    })?;
    let cert_id = req_str(obj, "certificateId")?.to_owned();
    let entry = entries.get(&cert_id).ok_or_else(|| {
        CompatibilityError::new(
            ERR_COMPAT_STORE_CORRUPT,
            "stored receipt references unknown certificateId",
            "run fss adapter-compat recover",
        )
    })?;
    let lifecycle_state = CompatibilityLifecycleState::parse(req_str(obj, "lifecycleState")?)?;
    let knowledge_state =
        KnowledgeState::from_name(req_str(obj, "knowledgeState")?).map_err(|_| {
            CompatibilityError::new(
                ERR_COMPAT_STORE_CORRUPT,
                "stored receipt has invalid knowledgeState",
                "run fss adapter-compat recover",
            )
        })?;
    let provenance_class =
        ProvenanceClass::from_name(req_str(obj, "provenanceClass")?).map_err(|_| {
            CompatibilityError::new(
                ERR_COMPAT_STORE_CORRUPT,
                "stored receipt has invalid provenanceClass",
                "run fss adapter-compat recover",
            )
        })?;
    let hypothesis_disposition = match req_str(obj, "hypothesisDisposition")? {
        "live" => HypothesisDisposition::Live,
        "supported" => HypothesisDisposition::Supported,
        "disfavored" => HypothesisDisposition::Disfavored,
        "refuted" => HypothesisDisposition::Refuted,
        "resolved" => HypothesisDisposition::Resolved,
        "superseded" => HypothesisDisposition::Superseded,
        _ => {
            return Err(CompatibilityError::new(
                ERR_COMPAT_STORE_CORRUPT,
                "stored receipt has invalid hypothesisDisposition",
                "run fss adapter-compat recover",
            ));
        }
    };
    let effect_outcome = match req_str(obj, "effectOutcome")? {
        "admitted" => CompatibilityEffectOutcome::Admitted,
        "quarantined" => CompatibilityEffectOutcome::Quarantined,
        "entered_shadow" => CompatibilityEffectOutcome::EnteredShadow,
        "entered_declared_degraded" => CompatibilityEffectOutcome::EnteredDeclaredDegraded,
        "promoted" => CompatibilityEffectOutcome::Promoted,
        "rolled_back" => CompatibilityEffectOutcome::RolledBack,
        "revoked" => CompatibilityEffectOutcome::Revoked,
        "migrated" => CompatibilityEffectOutcome::Migrated,
        "recovered" => CompatibilityEffectOutcome::Recovered,
        "refused" => CompatibilityEffectOutcome::Refused,
        "cancelled" => CompatibilityEffectOutcome::Cancelled,
        "indeterminate" => CompatibilityEffectOutcome::Indeterminate,
        _ => {
            return Err(CompatibilityError::new(
                ERR_COMPAT_STORE_CORRUPT,
                "stored receipt has invalid effectOutcome",
                "run fss adapter-compat recover",
            ));
        }
    };
    let access_transform = match req_str(obj, "accessTransform")? {
        "unredacted_owner" => CompatibilityAccessTransform::UnredactedOwner,
        "redacted_operator" => CompatibilityAccessTransform::RedactedOperator,
        "denied" => CompatibilityAccessTransform::Denied,
        _ => {
            return Err(CompatibilityError::new(
                ERR_COMPAT_STORE_CORRUPT,
                "stored receipt has invalid accessTransform",
                "run fss adapter-compat recover",
            ));
        }
    };
    let generation_validity = match req_str(obj, "generationValidity")? {
        "current" => GenerationValidity::Current,
        "stale_generation" => GenerationValidity::StaleGeneration,
        "mixed_generations" => GenerationValidity::MixedGenerations,
        "contract_basis_drifted" => GenerationValidity::ContractBasisDrifted,
        "expired" => GenerationValidity::Expired,
        "not_yet_valid" => GenerationValidity::NotYetValid,
        "revoked" => GenerationValidity::Revoked,
        "tombstoned" => GenerationValidity::Tombstoned,
        "migration_required" => GenerationValidity::MigrationRequired,
        _ => {
            return Err(CompatibilityError::new(
                ERR_COMPAT_STORE_CORRUPT,
                "stored receipt has invalid generationValidity",
                "run fss adapter-compat recover",
            ));
        }
    };
    let coverage_impact = match req_str(obj, "coverageImpact")? {
        "unchanged" => CoverageValidityImpact::Unchanged,
        "downgraded_timestamp_uncertain" => CoverageValidityImpact::DowngradedTimestampUncertain,
        "downgraded_degraded_mode" => CoverageValidityImpact::DowngradedDegradedMode,
        "uncovered_quarantined" => CoverageValidityImpact::UncoveredQuarantined,
        _ => {
            return Err(CompatibilityError::new(
                ERR_COMPAT_STORE_CORRUPT,
                "stored receipt has invalid coverageImpact",
                "run fss adapter-compat recover",
            ));
        }
    };
    let pressure = match req_str(obj, "pressure")? {
        "nominal" => ResourcePressure::Nominal,
        "elevated" => ResourcePressure::Elevated,
        "constrained" => ResourcePressure::Constrained,
        "critical" => ResourcePressure::Critical,
        _ => ResourcePressure::Nominal,
    };
    let unc_obj = obj
        .get("uncertainty")
        .and_then(Value::object)
        .ok_or_else(|| {
            CompatibilityError::new(
                ERR_COMPAT_STORE_CORRUPT,
                "stored receipt missing uncertainty object",
                "run fss adapter-compat recover",
            )
        })?;
    let mut contradictions = Vec::new();
    if let Some(Value::Array(arr)) = obj.get("contradictions") {
        for item in arr {
            if let Some(m) = item.object() {
                contradictions.push(CompatibilityMismatch {
                    dimension: req_str(m, "dimension")?.to_owned(),
                    expected_sanitized: req_str(m, "expected")?.to_owned(),
                    observed_sanitized: req_str(m, "observed")?.to_owned(),
                    invalidator_triggered: req_str(m, "invalidator")?.to_owned(),
                    critical: opt_bool(m, "critical")?.unwrap_or(false),
                });
            }
        }
    }
    let mut alternatives = Vec::new();
    if let Some(Value::Array(arr)) = obj.get("standardsAlternatives") {
        for item in arr {
            if let Some(a) = item.object() {
                alternatives.push(SafeStandardsAlternative {
                    adapter_id: req_str(a, "adapterId")?.to_owned(),
                    tier: req_str(a, "tier")?.to_owned(),
                    surface: req_str(a, "surface")?.to_owned(),
                    promotion_gate: req_str(a, "promotionGate")?.to_owned(),
                    rationale: req_str(a, "rationale")?.to_owned(),
                    preserves_local_custody: opt_bool(a, "preservesLocalCustody")?.unwrap_or(true),
                });
            }
        }
    }
    let mut retained_evidence_roots = Vec::new();
    if let Some(Value::Array(arr)) = obj.get("retainedEvidenceRoots") {
        for item in arr {
            if let Some(s) = item.text() {
                retained_evidence_roots.push(parse_sha256_digest("retainedEvidenceRoots[]", s)?);
            }
        }
    }

    let parsed = CompatibilityDecisionReceipt {
        schema: ADAPTER_COMPAT_DECISION_SCHEMA.to_owned(),
        requirement_id: DOC_028_REQUIREMENT_ID.to_owned(),
        operation: req_str(obj, "operation")?.to_owned(),
        certificate_id: cert_id,
        certificate_digest: entry.certificate_digest,
        observed_tuple_digest: opt_nullable_digest(obj, "observedTupleDigest")?,
        adapter_id: entry.certificate.tuple.adapter_id.clone(),
        device_generation: entry.certificate.tuple.device_generation.clone(),
        firmware_generation: entry.certificate.tuple.firmware_generation.clone(),
        projected_account_generation: opt_nullable_str(obj, "projectedAccountGeneration")?,
        adapter_generation: entry.certificate.tuple.adapter_generation.clone(),
        policy_generation: entry.certificate.tuple.policy_generation.clone(),
        evidence_generation: entry.certificate.tuple.evidence_generation.clone(),
        principal_id: req_str(obj, "principalId")?.to_owned(),
        authority_anchor: req_digest(obj, "authorityAnchor")?,
        evaluated_at_ns: req_u64(obj, "evaluatedAtNs")?,
        lifecycle_state,
        knowledge_state,
        provenance_class,
        hypothesis_disposition,
        effect_outcome,
        access_transform,
        generation_validity,
        coverage_impact,
        uncertainty: CompatibilityUncertainty {
            clock_uncertainty_ns: req_u64(unc_obj, "clockUncertaintyNs")?,
            clock_basis: req_str(unc_obj, "clockBasis")?.to_owned(),
            ambiguous_version_reported: opt_bool(unc_obj, "ambiguousVersionReported")?
                .unwrap_or(false),
            unverified_dimensions: req_str_set_allow_empty(
                unc_obj,
                "unverifiedDimensions",
                MAX_COMPAT_INVALIDATORS,
            )?,
        },
        contradictions,
        error_id: opt_nullable_str(obj, "errorId")?,
        active_degraded_mode: opt_nullable_str(obj, "activeDegradedMode")?,
        allowed_capabilities: req_str_set_allow_empty(
            obj,
            "allowedCapabilities",
            MAX_COMPAT_CAPABILITIES,
        )?,
        denied_capabilities: req_str_set_allow_empty(
            obj,
            "deniedCapabilities",
            MAX_COMPAT_CAPABILITIES,
        )?,
        retained_evidence_roots,
        standards_alternatives: alternatives,
        safe_repair_guidance: req_str(obj, "safeRepairGuidance")?.to_owned(),
        replayed_idempotent: opt_bool(obj, "replayedIdempotent")?.unwrap_or(false),
        store_sequence: req_u64(obj, "storeSequence")?,
        store_root_digest: opt_nullable_digest(obj, "storeRootDigest")?,
        budget_used: req_u64(obj, "budgetUsed")?,
        budget_remaining: req_u64(obj, "budgetRemaining")?,
        pressure,
        degraded_dimensions: req_str_set_allow_empty(
            obj,
            "degradedDimensions",
            MAX_COMPAT_INVALIDATORS,
        )?,
        orphan_obligations: 0,
        grants_effect_authority: false,
        promotes_brand_family_claim: false,
        rewrites_retained_evidence: false,
        decision_digest: req_digest(obj, "decisionDigest")?,
    };
    if parsed.compute_digest() != parsed.decision_digest {
        return Err(CompatibilityError::new(
            ERR_COMPAT_STORE_CORRUPT,
            "stored idempotency receipt decisionDigest verification failed",
            "run fss adapter-compat recover",
        ));
    }
    Ok(parsed)
}

fn compute_request_digest(
    op: &str,
    authority: &CompatibilityAuthority,
    parts: &[&str],
) -> ContentDigest {
    let mut enc = CanonicalEncoder::new();
    enc.text("fss.adapter_compatibility_request.v1");
    enc.text(op);
    enc.text(&authority.principal_id);
    enc.text(authority.access_level.as_str());
    for p in parts {
        enc.text(p);
    }
    ContentDigest::sha256(&enc.finish())
}

fn write_atomic_file(dest: &Path, bytes: &[u8]) -> Result<(), CompatibilityError> {
    let tmp = dest.with_extension("tmp");
    reject_symlink_path(&tmp)?;
    let mut file = File::create(&tmp).map_err(|_| {
        CompatibilityError::new(
            ERR_COMPAT_STORE_CORRUPT,
            "failed creating staging tmp file in compat store",
            "verify filesystem permissions and available disk space",
        )
    })?;
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(|_| {
            let _ = fs::remove_file(&tmp);
            CompatibilityError::new(
                ERR_COMPAT_STORE_CORRUPT,
                "failed writing or fsyncing staging file in compat store",
                "verify disk space and run fss adapter-compat recover",
            )
        })?;
    drop(file);
    set_private_file_perms(&tmp)?;
    fs::rename(&tmp, dest).map_err(|_| {
        let _ = fs::remove_file(&tmp);
        CompatibilityError::new(
            ERR_COMPAT_STORE_CORRUPT,
            "failed atomically renaming staged file into compat store",
            "run fss adapter-compat recover",
        )
    })?;
    if let Some(parent) = dest.parent()
        && let Ok(dir) = File::open(parent)
    {
        let _ = dir.sync_all();
    }
    Ok(())
}

fn reject_symlink_path(path: &Path) -> Result<(), CompatibilityError> {
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(CompatibilityError::new(
            ERR_COMPAT_STORE_CORRUPT,
            "symlink refused inside compatibility store path",
            "use a regular local directory without symlinks",
        ));
    }
    Ok(())
}

#[cfg(unix)]
fn set_private_dir_perms(path: &Path) -> Result<(), CompatibilityError> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).map_err(|_| {
        CompatibilityError::new(
            ERR_COMPAT_STORE_CORRUPT,
            "failed enforcing 0700 permissions on compat directory",
            "verify directory ownership",
        )
    })
}

#[cfg(not(unix))]
fn set_private_dir_perms(_path: &Path) -> Result<(), CompatibilityError> {
    Ok(())
}

#[cfg(unix)]
fn set_private_file_perms(path: &Path) -> Result<(), CompatibilityError> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(|_| {
        CompatibilityError::new(
            ERR_COMPAT_STORE_CORRUPT,
            "failed enforcing 0600 permissions on compat file",
            "verify file ownership",
        )
    })
}

#[cfg(not(unix))]
fn set_private_file_perms(_path: &Path) -> Result<(), CompatibilityError> {
    Ok(())
}

/// Validates a bounded exact identifier/version field: non-empty, ASCII printable, no control chars,
/// no wildcards, no moving aliases (when `forbid_aliases`), and zero embedded secrets/PANs.
fn validate_exact_field(
    field_name: &'static str,
    value: &str,
    forbid_aliases: bool,
) -> Result<(), CompatibilityError> {
    let trimmed = value.trim();
    if trimmed.is_empty() || trimmed != value {
        return Err(CompatibilityError::new(
            ERR_COMPAT_INPUT,
            format!("{field_name} must be non-empty without leading/trailing whitespace"),
            format!("supply a trimmed canonical value for {field_name}"),
        ));
    }
    if value.len() > MAX_COMPAT_FIELD_BYTES {
        return Err(CompatibilityError::new(
            ERR_COMPAT_LIMIT,
            format!("{field_name} exceeded {MAX_COMPAT_FIELD_BYTES}-byte limit"),
            format!("shorten {field_name} to <= {MAX_COMPAT_FIELD_BYTES} bytes"),
        ));
    }
    if value.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(CompatibilityError::new(
            ERR_COMPAT_INPUT,
            format!("{field_name} contains forbidden control characters"),
            format!("remove control characters from {field_name}"),
        ));
    }
    reject_sensitive_material(field_name, value)?;

    let lower = value.to_ascii_lowercase();
    if WILDCARD_TOKENS.contains(&lower.as_str()) || value.contains('*') {
        return Err(CompatibilityError::new(
            ERR_COMPAT_INPUT,
            format!("{field_name} contains forbidden wildcard scope token"),
            "pin an exact concrete device/firmware/app/platform value; wildcards are forbidden",
        ));
    }
    if forbid_aliases {
        if MOVING_ALIAS_TOKENS.contains(&lower.as_str()) {
            return Err(CompatibilityError::new(
                ERR_COMPAT_INPUT,
                format!("{field_name} uses forbidden moving alias"),
                "replace moving alias (latest/nightly/auto/head/current) with an exact immutable pin",
            ));
        }
        for part in lower.split([':', '/', '@', '-', '_', ';', ' ']) {
            if matches!(part, "latest" | "nightly" | "unpinned" | "floating") {
                return Err(CompatibilityError::new(
                    ERR_COMPAT_INPUT,
                    format!("{field_name} embeds forbidden moving alias component"),
                    "pin exact immutable versions/generations rather than moving aliases",
                ));
            }
        }
    }
    Ok(())
}

fn validate_free_text(field_name: &'static str, value: &str) -> Result<(), CompatibilityError> {
    if value.len() > MAX_COMPAT_TEXT_BYTES {
        return Err(CompatibilityError::new(
            ERR_COMPAT_LIMIT,
            format!("{field_name} exceeded {MAX_COMPAT_TEXT_BYTES}-byte limit"),
            format!("keep {field_name} within {MAX_COMPAT_TEXT_BYTES} bytes"),
        ));
    }
    if value.bytes().any(|b| b < 0x20 && b != b'\n' && b != b'\t') {
        return Err(CompatibilityError::new(
            ERR_COMPAT_INPUT,
            format!("{field_name} contains forbidden control bytes"),
            "supply clean UTF-8 text",
        ));
    }
    reject_sensitive_material(field_name, value)?;
    Ok(())
}

/// Refuses credentials, bearer tokens, private key blocks, credentialed URIs, raw media data URIs,
/// and Luhn-valid payment card numbers with ZERO echo of the offending bytes.
pub fn reject_sensitive_material(
    field_name: &'static str,
    text: &str,
) -> Result<(), CompatibilityError> {
    let lower = text.to_ascii_lowercase();
    for marker in [
        "-----begin ",
        "password=",
        "passwd=",
        "\"password\"",
        "\"secret\"",
        "\"client_secret\"",
        "\"local_key\"",
        "\"access_token\"",
        "\"refresh_token\"",
        "\"api_key\"",
        "\"apikey\"",
        "bearer ",
        "data:image/",
        "data:video/",
        "data:audio/",
        "authorization: basic",
        "authorization: bearer",
    ] {
        if lower.contains(marker) {
            return Err(CompatibilityError::new(
                ERR_COMPAT_SENSITIVE,
                format!("sensitive credential or raw media material refused in {field_name}"),
                "remove raw credentials, keys, tokens, or media bytes; use opaque secret_ref handles only",
            ));
        }
    }
    for scheme in ["rtsp://", "rtsps://", "http://", "https://", "mqtt://"] {
        let mut search = lower.as_str();
        while let Some(idx) = search.find(scheme) {
            let after = &search[idx + scheme.len()..];
            let authority_end = after
                .find(['/', '?', '#', '"', '\'', ' ', '\n', '\r'])
                .unwrap_or(after.len());
            let authority = &after[..authority_end];
            if authority.contains('@') && authority.contains(':') {
                return Err(CompatibilityError::new(
                    ERR_COMPAT_SENSITIVE,
                    format!("credentialed URI userinfo refused in {field_name}"),
                    "strip username:password@ from URIs before submitting compatibility inputs",
                ));
            }
            search = &after[authority_end..];
        }
    }
    if contains_luhn_pan(text) {
        return Err(CompatibilityError::new(
            ERR_COMPAT_SENSITIVE,
            format!("Luhn-valid payment card number refused in {field_name}"),
            "remove payment card numbers from compatibility metadata; diagnostics echo zero raw bytes",
        ));
    }
    Ok(())
}

/// Scans text for any 13..=19-digit run (optionally separated by single spaces or hyphens)
/// that passes Luhn validation and is NOT part of a hex digest or timestamp.
fn contains_luhn_pan(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i].is_ascii_digit() {
            // Skip digits immediately preceded by hex/word letters, '_', or sha256:/blake3: prefixes.
            let prev_is_hex_or_word = i > 0
                && (bytes[i - 1].is_ascii_alphabetic()
                    || bytes[i - 1] == b'_'
                    || bytes[..i].ends_with(b"sha256:")
                    || bytes[..i].ends_with(b"blake3:"));
            let mut digits = Vec::new();
            let mut j = i;
            let mut has_separator = false;
            while j < bytes.len() && digits.len() <= 20 {
                if bytes[j].is_ascii_digit() {
                    digits.push(bytes[j] - b'0');
                    j += 1;
                } else if (bytes[j] == b'-' || bytes[j] == b' ')
                    && j + 1 < bytes.len()
                    && bytes[j + 1].is_ascii_digit()
                {
                    has_separator = true;
                    j += 1;
                } else {
                    break;
                }
            }
            let next_is_hex_or_word = j < bytes.len() && bytes[j].is_ascii_alphabetic();
            // Pure 19-digit nanosecond timestamps starting with 17..19 are excluded unless formatted with PAN separators.
            let looks_like_unix_ns = !has_separator
                && digits.len() == 19
                && digits[0] == 1
                && (digits[1] == 7 || digits[1] == 8 || digits[1] == 9);
            if !prev_is_hex_or_word
                && !next_is_hex_or_word
                && !looks_like_unix_ns
                && (13..=19).contains(&digits.len())
                && luhn_valid(&digits)
            {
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
    let mut sum: u32 = 0;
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

fn parse_valid_from(val: Option<&Value>) -> Result<ValidityInterval, CompatibilityError> {
    let obj = val.and_then(Value::object).ok_or_else(|| {
        CompatibilityError::new(
            ERR_COMPAT_INPUT,
            "validFrom must be an object with earliestNs, latestNs, clockBasis",
            "supply a valid SCHEMA-ADAPTER-CERT-001 validFrom object",
        )
    })?;
    reject_unknown_keys(
        obj,
        &["earliestNs", "latestNs", "clockBasis", "uncertaintyReason"],
    )?;
    let interval = ValidityInterval {
        earliest_ns: req_u64(obj, "earliestNs")?,
        latest_ns: req_u64(obj, "latestNs")?,
        clock_basis: req_str(obj, "clockBasis")?.to_owned(),
        uncertainty_reason: opt_nullable_str(obj, "uncertaintyReason")?,
    };
    interval.validate()?;
    Ok(interval)
}

fn reject_unknown_keys(
    obj: &BTreeMap<String, Value>,
    allowed: &[&str],
) -> Result<(), CompatibilityError> {
    for key in obj.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(CompatibilityError::new(
                ERR_COMPAT_INPUT,
                "JSON object contains an unrecognized field",
                "remove unknown fields so input strictly matches the registered schema",
            ));
        }
    }
    Ok(())
}

fn req_str<'a>(
    obj: &'a BTreeMap<String, Value>,
    key: &'static str,
) -> Result<&'a str, CompatibilityError> {
    obj.get(key).and_then(Value::text).ok_or_else(|| {
        CompatibilityError::new(
            ERR_COMPAT_INPUT,
            format!("missing or non-string required field {key}"),
            format!("supply a valid string for {key}"),
        )
    })
}

fn opt_nullable_str(
    obj: &BTreeMap<String, Value>,
    key: &'static str,
) -> Result<Option<String>, CompatibilityError> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Text(s)) => Ok(Some(s.clone())),
        Some(_) => Err(CompatibilityError::new(
            ERR_COMPAT_INPUT,
            format!("field {key} must be a string or null"),
            format!("supply a string or null for {key}"),
        )),
    }
}

fn opt_bool(
    obj: &BTreeMap<String, Value>,
    key: &'static str,
) -> Result<Option<bool>, CompatibilityError> {
    match obj.get(key) {
        None => Ok(None),
        Some(Value::Bool(b)) => Ok(Some(*b)),
        Some(_) => Err(CompatibilityError::new(
            ERR_COMPAT_INPUT,
            format!("field {key} must be a boolean"),
            format!("supply true or false for {key}"),
        )),
    }
}

fn req_u64(obj: &BTreeMap<String, Value>, key: &'static str) -> Result<u64, CompatibilityError> {
    let v = obj.get(key).and_then(Value::integer).ok_or_else(|| {
        CompatibilityError::new(
            ERR_COMPAT_INPUT,
            format!("missing or non-integer required field {key}"),
            format!("supply an exact non-negative integer for {key}"),
        )
    })?;
    u64::try_from(v).map_err(|_| {
        CompatibilityError::new(
            ERR_COMPAT_INPUT,
            format!("field {key} is outside u64 range"),
            format!("supply a non-negative 64-bit integer for {key}"),
        )
    })
}

fn req_digest(
    obj: &BTreeMap<String, Value>,
    key: &'static str,
) -> Result<ContentDigest, CompatibilityError> {
    let raw = req_str(obj, key)?;
    parse_sha256_digest(key, raw)
}

fn opt_nullable_digest(
    obj: &BTreeMap<String, Value>,
    key: &'static str,
) -> Result<Option<ContentDigest>, CompatibilityError> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Text(s)) => Ok(Some(parse_sha256_digest(key, s)?)),
        Some(_) => Err(CompatibilityError::new(
            ERR_COMPAT_INPUT,
            format!("field {key} must be a sha256 digest string or null"),
            format!("supply sha256:<64 lowercase hex> or null for {key}"),
        )),
    }
}

/// Parses an exact `sha256:<64 lowercase hex>` content digest fail-closed.
pub fn parse_sha256_digest(
    field_name: &'static str,
    raw: &str,
) -> Result<ContentDigest, CompatibilityError> {
    let digest = ContentDigest::parse(raw).map_err(|_| {
        CompatibilityError::new(
            ERR_COMPAT_INPUT,
            format!("field {field_name} is not a valid canonical content digest"),
            format!("supply sha256:<64 lowercase hex> for {field_name}"),
        )
    })?;
    if digest.algorithm() != DigestAlgorithm::Sha256 {
        return Err(CompatibilityError::new(
            ERR_COMPAT_INPUT,
            format!("field {field_name} must use sha256 algorithm"),
            format!("supply sha256:<64 lowercase hex> for {field_name}"),
        ));
    }
    Ok(digest)
}

fn req_str_set(
    obj: &BTreeMap<String, Value>,
    key: &'static str,
    max_len: usize,
) -> Result<BTreeSet<String>, CompatibilityError> {
    let set = req_str_set_allow_empty(obj, key, max_len)?;
    if set.is_empty() {
        return Err(CompatibilityError::new(
            ERR_COMPAT_INPUT,
            format!("field {key} must be a non-empty string array"),
            format!("supply at least one item in {key}"),
        ));
    }
    Ok(set)
}

fn req_str_set_allow_empty(
    obj: &BTreeMap<String, Value>,
    key: &'static str,
    max_len: usize,
) -> Result<BTreeSet<String>, CompatibilityError> {
    let arr = obj.get(key).and_then(Value::array).ok_or_else(|| {
        CompatibilityError::new(
            ERR_COMPAT_INPUT,
            format!("field {key} must be a JSON string array"),
            format!("supply an array of strings for {key}"),
        )
    })?;
    if arr.len() > max_len {
        return Err(CompatibilityError::new(
            ERR_COMPAT_LIMIT,
            format!("field {key} exceeded maximum item count {max_len}"),
            format!("bound {key} to <= {max_len} items"),
        ));
    }
    let mut out = BTreeSet::new();
    for item in arr {
        let s = item.text().ok_or_else(|| {
            CompatibilityError::new(
                ERR_COMPAT_INPUT,
                format!("item in {key} must be a string"),
                format!("supply strings only in {key}"),
            )
        })?;
        out.insert(s.to_owned());
    }
    Ok(out)
}

fn req_str_vec(
    obj: &BTreeMap<String, Value>,
    key: &'static str,
    max_len: usize,
) -> Result<Vec<String>, CompatibilityError> {
    let arr = obj.get(key).and_then(Value::array).ok_or_else(|| {
        CompatibilityError::new(
            ERR_COMPAT_INPUT,
            format!("field {key} must be a JSON string array"),
            format!("supply an array of strings for {key}"),
        )
    })?;
    if arr.len() > max_len {
        return Err(CompatibilityError::new(
            ERR_COMPAT_LIMIT,
            format!("field {key} exceeded maximum item count {max_len}"),
            format!("bound {key} to <= {max_len} items"),
        ));
    }
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let s = item.text().ok_or_else(|| {
            CompatibilityError::new(
                ERR_COMPAT_INPUT,
                format!("item in {key} must be a string"),
                format!("supply strings only in {key}"),
            )
        })?;
        out.push(s.to_owned());
    }
    Ok(out)
}

fn encode_opt_text(enc: &mut CanonicalEncoder, val: Option<&str>) {
    match val {
        Some(s) => {
            enc.bool(true);
            enc.text(s);
        }
        None => enc.bool(false),
    }
}

fn encode_opt_digest(enc: &mut CanonicalEncoder, val: Option<ContentDigest>) {
    match val {
        Some(d) => {
            enc.bool(true);
            enc.digest(d);
        }
        None => enc.bool(false),
    }
}

fn encode_text_set(enc: &mut CanonicalEncoder, values: &BTreeSet<String>) {
    enc.u64(values.len() as u64);
    for v in values {
        enc.text(v);
    }
}

fn escape_json(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = fmt::write(&mut out, format_args!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}

fn opt_str_json(val: Option<&str>) -> String {
    match val {
        Some(s) => format!("\"{}\"", escape_json(s)),
        None => "null".to_owned(),
    }
}

fn opt_digest_json(val: Option<ContentDigest>) -> String {
    match val {
        Some(d) => format!("\"{}\"", escape_json(&d.to_text())),
        None => "null".to_owned(),
    }
}

fn json_str_set(values: &BTreeSet<String>) -> String {
    json_array(values.iter().map(|s| format!("\"{}\"", escape_json(s))))
}

fn json_str_vec(values: &[String]) -> String {
    json_array(values.iter().map(|s| format!("\"{}\"", escape_json(s))))
}

fn json_array<I>(items: I) -> String
where
    I: IntoIterator<Item = String>,
{
    let mut out = String::from("[");
    for (idx, item) in items.into_iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str(&item);
    }
    out.push(']');
    out
}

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
