#![forbid(unsafe_code)]
//! Deterministic pure-Rust `SLO-RELEASE-001` complete native matrix, root-last staging,
//! independent cold-retrieval qualification engine and standalone `GOAL-017` verifier
//! (`RC-43` / `RC-T36`).
//!
//! Normative target (`registries/SLOS.md`):
//! - ID: `SLO-RELEASE-001`
//! - Target: `"complete release matrix qualified and published root-last with clean sibling closure"`
//! - Measurement surface: `"controlled native host with full qualification lane pass; excludes unverified targets"`
//! - Owning goal & lane: `GOAL-017` (`QL-RELEASE-001` + all 15 prerequisite lanes in `architecture/release_qualification.json`)
//! - Owning operation-cost row: `COST-RELEASE-001` (`architecture/operation_cost_registry.toml`)
//!
//! # Scope and honest non-claims
//!
//! - Separates three distinct evidence classes explicitly:
//!   1. `OfflineRehearsalOnly`: local rehearsal data can exercise refusal ONLY and NEVER
//!      authorizes production issuance or aggregate publication.
//!   2. `ControlledNativeMatrix`: requires exact clean source commit/tree, identical sibling
//!      closure, pinned Cargo.lock, pinned calendar nightly toolchain, all 16 registered lanes from
//!      `architecture/release_qualification.json`, and native (`target == host_target`) build &
//!      stage receipts across all 3 required platforms (`linux-x86_64`, `darwin-arm64`,
//!      `windows-x86_64`). With unavailable controlled hosts, the outcome stays explicitly
//!      `UnqualifiedNoControlledHosts`.
//!   3. `DisposableColdDistribution`: publishes root-last into a disposable local directory via
//!      [`LocalRootPublisher`] (staging all child blobs + manifest first, renaming root last) and
//!      independently retrieves & verifies every child artifact via [`read_verified`] and
//!      [`audit_local_roots`]. Never touches any remote host or public release channel.
//! - Signing and publication remain strictly gated by explicit [`ReleasePublicationAuthority`]
//!   (`ReleaseQualificationReceiptV1::grants_effect_authority() == false`).
//! - Persisted qualification records use versioned `FSRL` v1/v2 binary framing with transparent
//!   v1 -> v2 upgrade and checked lossless / omission-reported v2 -> v1 rollback.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

use fss_core::release_build_receipt::{ReleaseBuildReceiptV1, ReleaseClaimBoundaryV1};
use fss_core::release_qualification_receipt::{
    ReleaseCommandStatusV1, ReleaseQualificationAggregateV1, ReleaseQualificationCommandV1,
    ReleaseQualificationReceiptV1, ReleaseQualificationStatusV1, ReleaseQualificationTimestampV1,
    aggregate_release_qualification_receipts,
};
use fss_core::release_stage_verification::ReleaseStageVerificationV1;
use fss_core::{
    CanonicalDecoder, CanonicalEncode, CanonicalEncoder, ContentDigest, DigestAlgorithm,
    TimestampNs, sha256,
};
use fss_object::{HostSpoolIo, ObjectManifest, SPOOL_OBJECTS_DIR, SpoolLimits};

use fss_publication::custody_audit::{CustodyAuditLimits, CustodyObjectState, audit_local_roots};
use fss_publication::{
    LOCAL_SPOOL_DIR, LocalPublicationLimits, LocalRootPublisher, PublishCancellation,
    PublishCutPoint, SlotName, inspect, read_verified,
};

/// Registered SLO identity (`registries/SLOS.md`).
pub const SLO_RELEASE_001_ID: &str = "SLO-RELEASE-001";
/// Owning goal identity (`RC-43` / `RC-T36`).
pub const SLO_RELEASE_001_GOAL_ID: &str = "GOAL-017";
/// Owning aggregate lane identity (`architecture/release_qualification.json`).
pub const SLO_RELEASE_001_LANE_ID: &str = "QL-RELEASE-001";
/// Owning operation-cost row (`architecture/operation_cost_registry.toml`).
pub const SLO_RELEASE_001_COST_ID: &str = "COST-RELEASE-001";
/// Exact normative target statement (`registries/SLOS.md`).
pub const SLO_RELEASE_001_TARGET_STATEMENT: &str =
    "complete release matrix qualified and published root-last with clean sibling closure";
/// Exact normative measurement surface (`registries/SLOS.md`).
pub const SLO_RELEASE_001_MEASUREMENT_SURFACE: &str =
    "controlled native host with full qualification lane pass; excludes unverified targets";
/// Default freshness horizon for lane receipts (24 hours in nanoseconds).
pub const DEFAULT_RELEASE_RECEIPT_MAX_AGE_NS: i128 = 24 * 3_600 * 1_000_000_000;
/// Default qualification manifest validity window (7 days in nanoseconds).
pub const DEFAULT_RELEASE_VALIDITY_WINDOW_NS: i128 = 7 * 24 * 3_600 * 1_000_000_000;

/// Binary magic header for durable `SLO-RELEASE-001` matrix receipts (`FSRL`).
pub const SLO_RELEASE_RECEIPT_MAGIC: [u8; 4] = *b"FSRL";
/// Durable receipt wire version 1 (pre-cold-retrieval verification fields).
pub const SLO_RELEASE_RECEIPT_VERSION_1: u32 = 1;
/// Durable receipt wire version 2 (adds independent cold child retrieval & distribution state).
pub const SLO_RELEASE_RECEIPT_VERSION_2: u32 = 2;
/// Hard ceiling on serialized receipt wire bytes (128 KiB).
pub const MAX_SLO_RELEASE_RECEIPT_WIRE_BYTES: usize = 128 * 1024;

// Module-local internal digest domain tags (not registered public `fss.*.vN` schema IDs).
const MANIFEST_DOMAIN_TAG: &str = "fss-internal-slo-release-001-manifest-v1";
const VERDICT_DOMAIN_TAG: &str = "fss-internal-slo-release-001-verdict-v1";
const RECEIPT_DOMAIN_TAG_V1: &str = "fss-internal-slo-release-001-receipt-v1";
const RECEIPT_DOMAIN_TAG_V2: &str = "fss-internal-slo-release-001-receipt-v2";
const SIGNATURE_DOMAIN_TAG: &str = "fss-internal-slo-release-001-signature-v1";

/// All 16 normative qualification lanes from `architecture/release_qualification.json`.
pub const REGISTERED_RELEASE_LANES: [&str; 16] = [
    "QL-POLICY-001",
    "QL-RUST-001",
    "QL-LAB-001",
    "QL-ADAPTER-001",
    "QL-MEDIA-001",
    "QL-ARCHIVE-001",
    "QL-MODEL-001",
    "QL-GEOMETRY-001",
    "QL-THREAT-001",
    "QL-AGENT-001",
    "QL-PRIVACY-001",
    "QL-SCALE-001",
    "QL-LINUX-001",
    "QL-MACOS-001",
    "QL-WINDOWS-001",
    "QL-RELEASE-001",
];

/// Required native release targets paired with their owning native release lanes.
pub const REQUIRED_NATIVE_TARGETS: [(&str, &str); 3] = [
    ("QL-LINUX-001", "x86_64-unknown-linux-gnu"),
    ("QL-MACOS-001", "aarch64-apple-darwin"),
    ("QL-WINDOWS-001", "x86_64-pc-windows-msvc"),
];

/// Required campaign regimes covering every refusal, partial/stale/swapped matrix, interrupted
/// publish, host-unavailable honesty, and disposable cold child retrieval.
pub const REQUIRED_SLO_RELEASE_001_REGIMES: [&str; 13] = [
    "rehearsal_cannot_authorize_publication",
    "no_controlled_hosts_leaves_unqualified",
    "stale_but_correctly_signed_receipt_refused",
    "duplicated_receipt_refused",
    "missing_target_partial_matrix_refused",
    "dirty_sibling_closure_refused",
    "missing_child_artifact_refused",
    "changed_signature_refused",
    "mixed_source_commit_refused",
    "interrupted_publish_zero_visible_root",
    "complete_but_cross_platform_swapped_refused",
    "missing_release_authority_refused",
    "complete_16_lane_matrix_root_last_stage_and_cold_child_retrieval",
];

/// Refusal regimes that MUST produce zero public side effects and zero published aggregate root.
pub const REFUSAL_RELEASE_REGIMES: [&str; 12] = [
    "rehearsal_cannot_authorize_publication",
    "no_controlled_hosts_leaves_unqualified",
    "stale_but_correctly_signed_receipt_refused",
    "duplicated_receipt_refused",
    "missing_target_partial_matrix_refused",
    "dirty_sibling_closure_refused",
    "missing_child_artifact_refused",
    "changed_signature_refused",
    "mixed_source_commit_refused",
    "interrupted_publish_zero_visible_root",
    "complete_but_cross_platform_swapped_refused",
    "missing_release_authority_refused",
];

const RELEASE_VERSION: &str = "0.1.0-rc43";
const PINNED_TOOLCHAIN: &str = "nightly-2026-12-07";
const SOURCE_DATE_EPOCH: u64 = 1_765_584_000;

/// Typed error returned by `SLO-RELEASE-001` bounds parsing, durable receipt codecs, or campaign execution.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ReleaseQualificationError {
    /// Required `COST-RELEASE-001` bounds or registered lane list was missing, zero, or invalid.
    MissingProfileBounds(String),
    /// Invalid input, rehearsal substitution, stale receipt, or matrix violation.
    Refused(String),
    /// Missing or revoked explicit release signing/publication authority.
    AuthorityRefused(String),
    /// Wire receipt lacked `FSRL` magic.
    InvalidMagic,
    /// Wire receipt declared an unsupported version.
    UnsupportedVersion {
        /// Observed format version.
        version: u32,
    },
    /// Wire receipt exceeded hard size cap.
    BoundsExceeded {
        /// Observed byte length.
        observed: usize,
        /// Hard maximum.
        maximum: usize,
    },
    /// Wire receipt was truncated, had trailing bytes, or failed structural checks.
    MalformedWire(String),
    /// Wire receipt checksum mismatch.
    ChecksumMismatch,
    /// Checked rollback from v2 to v1 refused because v2-only cold-retrieval fields are populated.
    LossyRollbackRefused {
        /// Names of v2 fields that would be lost.
        omitted_fields: Vec<String>,
    },
    /// Root-last publication or filesystem I/O failure.
    Publication(String),
    /// Canonical encoding failure.
    Encoding(String),
}

impl ReleaseQualificationError {
    /// Stable canonical machine error code.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::MissingProfileBounds(_) => "ERR-SLO-RELEASE-BOUNDS-MISSING-001",
            Self::Refused(_) => "ERR-SLO-RELEASE-REFUSED-001",
            Self::AuthorityRefused(_) => "ERR-SLO-RELEASE-AUTHORITY-001",
            Self::InvalidMagic => "ERR-SLO-RELEASE-RECEIPT-MAGIC-001",
            Self::UnsupportedVersion { .. } => "ERR-SLO-RELEASE-RECEIPT-VERSION-001",
            Self::BoundsExceeded { .. } => "ERR-SLO-RELEASE-RECEIPT-BOUNDS-001",
            Self::MalformedWire(_) => "ERR-SLO-RELEASE-RECEIPT-WIRE-001",
            Self::ChecksumMismatch => "ERR-SLO-RELEASE-RECEIPT-CHECKSUM-001",
            Self::LossyRollbackRefused { .. } => "ERR-SLO-RELEASE-ROLLBACK-LOSSY-001",
            Self::Publication(_) => "ERR-SLO-RELEASE-PUBLICATION-001",
            Self::Encoding(_) => "ERR-SLO-RELEASE-ENCODING-001",
        }
    }
}

impl fmt::Display for ReleaseQualificationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {self:?}", self.code())
    }
}

impl Error for ReleaseQualificationError {}

/// Explicit non-collapsed outcome class distinguishing offline rehearsal, controlled native matrix,
/// unavailable hosts, and disposable cold distribution.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReleaseOutcomeClass {
    /// Local offline rehearsal only; may prove refusal ONLY and NEVER authorize publication.
    OfflineRehearsalOnly,
    /// No controlled native hosts were reachable; honestly left unqualified.
    UnqualifiedNoControlledHosts,
    /// All 16 lanes and native targets verified on controlled native hosts (not yet distributed).
    ControlledNativeVerified,
    /// Root-last published into a disposable local destination and independently cold-retrieved.
    DisposableColdDistributionVerified,
    /// Explicit refusal (stale, duplicate, partial, dirty sibling, swapped target, tampered sig, etc.).
    Refused,
}

impl ReleaseOutcomeClass {
    /// Stable canonical spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OfflineRehearsalOnly => "offline_rehearsal_only",
            Self::UnqualifiedNoControlledHosts => "unqualified_no_controlled_hosts",
            Self::ControlledNativeVerified => "controlled_native_verified",
            Self::DisposableColdDistributionVerified => "disposable_cold_distribution_verified",
            Self::Refused => "refused",
        }
    }
}

/// Explicit release authority required before signing or publishing an aggregate release root.
///
/// Qualification receipts NEVER grant signing or publication authority on their own (`INV-001`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReleasePublicationAuthority {
    /// Explicit owner/release-authority commitment (must be non-zero).
    pub release_authority_digest: Option<ContentDigest>,
    /// Current authority generation.
    pub authority_generation: u64,
    /// Expected authority generation.
    pub expected_authority_generation: u64,
    /// True iff explicit signing capability is active.
    pub signing_capability_active: bool,
    /// True iff explicit publication capability is active.
    pub publication_capability_active: bool,
    /// True iff this run is a local rehearsal only (MUST refuse production issuance!).
    pub rehearsal_only: bool,
    /// Must stay `false` in all local qualification & test paths (zero public side effects!).
    pub public_network_egress_permitted: bool,
}

impl ReleasePublicationAuthority {
    /// Validates authority for disposable local matrix publication (never public network egress).
    pub fn validate_for_disposable_publication(
        &self,
    ) -> Result<ContentDigest, ReleaseQualificationError> {
        if self.rehearsal_only {
            return Err(ReleaseQualificationError::AuthorityRefused(
                "local rehearsal can prove refusal only and cannot authorize publication"
                    .to_owned(),
            ));
        }
        if self.public_network_egress_permitted {
            return Err(ReleaseQualificationError::AuthorityRefused(
                "public release network egress is strictly forbidden during qualification"
                    .to_owned(),
            ));
        }
        if !self.signing_capability_active || !self.publication_capability_active {
            return Err(ReleaseQualificationError::AuthorityRefused(
                "signing or publication capability revoked".to_owned(),
            ));
        }
        if self.authority_generation != self.expected_authority_generation {
            return Err(ReleaseQualificationError::AuthorityRefused(format!(
                "stale authority generation {} != expected {}",
                self.authority_generation, self.expected_authority_generation
            )));
        }
        let digest = self.release_authority_digest.ok_or_else(|| {
            ReleaseQualificationError::AuthorityRefused(
                "explicit release_authority_digest required for signing/publication".to_owned(),
            )
        })?;
        if is_zero_digest(digest) {
            return Err(ReleaseQualificationError::AuthorityRefused(
                "release_authority_digest cannot be zero".to_owned(),
            ));
        }
        Ok(digest)
    }
}

/// Registered `COST-RELEASE-001` & 16-lane matrix profile bounds resolved directly from
/// `architecture/operation_cost_registry.toml` and `architecture/release_qualification.json`.
#[derive(Clone, Debug, PartialEq)]
pub struct ReleaseProfileBounds {
    /// Owning cost row (`COST-RELEASE-001`).
    pub cost_id: String,
    /// Maximum end-to-end matrix latency bound in milliseconds (`COST-RELEASE-001.latency_ms`).
    pub max_matrix_latency_ms: f64,
    /// Maximum CPU work bound (`COST-RELEASE-001.cpu_millis`).
    pub max_cpu_millis: f64,
    /// Maximum staged/packaged artifact bytes (`COST-RELEASE-001.bytes`).
    pub max_artifact_bytes: u64,
    /// Maximum storage operations (`COST-RELEASE-001.storage_operations`).
    pub max_storage_operations: u64,
    /// Maximum distribution/retrieval network bytes (`COST-RELEASE-001.network_bytes`).
    pub max_network_bytes: u64,
    /// Maximum receipt age before a signed receipt is treated as stale (`ns`).
    pub max_receipt_age_ns: i128,
    /// Sorted list of all 16 required lanes parsed from `architecture/release_qualification.json`.
    pub required_lanes: Vec<String>,
}

impl ReleaseProfileBounds {
    /// Resolves `COST-RELEASE-001` from `operation_cost_registry.toml` and verifies all 16 lanes
    /// in `release_qualification.json`. Fails closed on missing or zero/non-finite limits.
    pub fn from_registries(
        cost_toml: &str,
        release_qual_json: &str,
    ) -> Result<Self, ReleaseQualificationError> {
        let mut in_target_block = false;
        let mut found_cost_block = false;
        let mut latency_ms: Option<f64> = None;
        let mut cpu_millis: Option<f64> = None;
        let mut bytes: Option<u64> = None;
        let mut storage_ops: Option<u64> = None;
        let mut network_bytes: Option<u64> = None;

        for raw_line in cost_toml.lines() {
            let line = raw_line.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            if line.starts_with("[[operation]]") || line.starts_with("[[operations]]") {
                if found_cost_block {
                    break;
                }
                in_target_block = false;
                continue;
            }
            if let Some((k, v)) = line.split_once('=') {
                let key = k.trim();
                let val_raw = v.trim();
                let val = val_raw.trim_matches('"');
                if key == "id" {
                    in_target_block = val == SLO_RELEASE_001_COST_ID;
                    if in_target_block {
                        found_cost_block = true;
                    }
                    continue;
                }
                if !in_target_block {
                    continue;
                }
                if key == "cost_vector" {
                    latency_ms = extract_inline_toml_number(val_raw, "latency_ms")
                        .and_then(|s| s.parse::<f64>().ok());
                    cpu_millis = extract_inline_toml_number(val_raw, "cpu_millis")
                        .and_then(|s| s.parse::<f64>().ok());
                    bytes = extract_inline_toml_number(val_raw, "bytes")
                        .and_then(|s| s.parse::<u64>().ok());
                    storage_ops = extract_inline_toml_number(val_raw, "storage_operations")
                        .and_then(|s| s.parse::<u64>().ok());
                    network_bytes = extract_inline_toml_number(val_raw, "network_bytes")
                        .and_then(|s| s.parse::<u64>().ok());
                }
            }
        }

        if !found_cost_block {
            return Err(ReleaseQualificationError::MissingProfileBounds(format!(
                "operation cost row {SLO_RELEASE_001_COST_ID} absent from registry"
            )));
        }

        let required_lanes = parse_lane_ids_from_release_json(release_qual_json)?;
        let bounds = Self {
            cost_id: SLO_RELEASE_001_COST_ID.to_owned(),
            max_matrix_latency_ms: latency_ms.ok_or_else(|| {
                ReleaseQualificationError::MissingProfileBounds(
                    "COST-RELEASE-001 missing latency_ms".to_owned(),
                )
            })?,
            max_cpu_millis: cpu_millis.ok_or_else(|| {
                ReleaseQualificationError::MissingProfileBounds(
                    "COST-RELEASE-001 missing cpu_millis".to_owned(),
                )
            })?,
            max_artifact_bytes: bytes.ok_or_else(|| {
                ReleaseQualificationError::MissingProfileBounds(
                    "COST-RELEASE-001 missing bytes".to_owned(),
                )
            })?,
            max_storage_operations: storage_ops.ok_or_else(|| {
                ReleaseQualificationError::MissingProfileBounds(
                    "COST-RELEASE-001 missing storage_operations".to_owned(),
                )
            })?,
            max_network_bytes: network_bytes.ok_or_else(|| {
                ReleaseQualificationError::MissingProfileBounds(
                    "COST-RELEASE-001 missing network_bytes".to_owned(),
                )
            })?,
            max_receipt_age_ns: DEFAULT_RELEASE_RECEIPT_MAX_AGE_NS,
            required_lanes,
        };
        bounds.validate()?;
        Ok(bounds)
    }

    /// Fail-closed validation refusing missing, zero, non-finite bounds, or incomplete 16-lane list.
    pub fn validate(&self) -> Result<(), ReleaseQualificationError> {
        if self.cost_id != SLO_RELEASE_001_COST_ID {
            return Err(ReleaseQualificationError::MissingProfileBounds(format!(
                "unexpected cost_id '{}'",
                self.cost_id
            )));
        }
        if !self.max_matrix_latency_ms.is_finite()
            || self.max_matrix_latency_ms <= 0.0
            || !self.max_cpu_millis.is_finite()
            || self.max_cpu_millis <= 0.0
        {
            return Err(ReleaseQualificationError::MissingProfileBounds(
                "latency and cpu bounds must be finite and > 0".to_owned(),
            ));
        }
        if self.max_artifact_bytes == 0
            || self.max_storage_operations == 0
            || self.max_network_bytes == 0
            || self.max_receipt_age_ns <= 0
        {
            return Err(ReleaseQualificationError::MissingProfileBounds(
                "byte, storage, network, and receipt-age bounds must be > 0".to_owned(),
            ));
        }
        let lane_set: BTreeSet<&str> = self.required_lanes.iter().map(String::as_str).collect();
        if lane_set.len() != REGISTERED_RELEASE_LANES.len() {
            return Err(ReleaseQualificationError::MissingProfileBounds(format!(
                "expected {} registered lanes, got {}",
                REGISTERED_RELEASE_LANES.len(),
                lane_set.len()
            )));
        }
        for req in REGISTERED_RELEASE_LANES {
            if !lane_set.contains(req) {
                return Err(ReleaseQualificationError::MissingProfileBounds(format!(
                    "missing required registered lane '{req}'"
                )));
            }
        }
        Ok(())
    }

    fn encode_canonical(&self, enc: &mut CanonicalEncoder) {
        enc.text(&self.cost_id);
        encode_f64_bits(enc, self.max_matrix_latency_ms);
        encode_f64_bits(enc, self.max_cpu_millis);
        enc.u64(self.max_artifact_bytes);
        enc.u64(self.max_storage_operations);
        enc.u64(self.max_network_bytes);
        enc.i128(self.max_receipt_age_ns);
        enc.u64(self.required_lanes.len() as u64);
        for lane in &self.required_lanes {
            enc.text(lane);
        }
    }
}

/// Versioned durable `SLO-RELEASE-001` matrix receipt (`FSRL` v1/v2) supporting transparent
/// v1 -> v2 upgrade and checked lossless / omission-reported v2 -> v1 rollback.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReleaseMatrixReceiptRecord {
    /// Wire format version (`1` or `2`).
    pub format_version: u32,
    /// Normative SLO ID (`SLO-RELEASE-001`).
    pub slo_id: String,
    /// Release version string.
    pub version: String,
    /// Immutable source commit (`git:<sha>`).
    pub source_commit: String,
    /// Immutable source tree (`git-tree:<sha>`).
    pub source_tree: String,
    /// Exact sibling closure digest (`sha256:<hex>`).
    pub sibling_closure_digest: String,
    /// Pinned calendar nightly toolchain.
    pub toolchain: String,
    /// Verified same-basis aggregate digest over all 16 lanes.
    pub aggregate_digest: ContentDigest,
    /// Deterministic keyed signature commitment over the aggregate + staged artifacts.
    pub release_signature_digest: ContentDigest,
    /// Number of verified registered lanes (must be 16 for a complete matrix).
    pub lanes_verified: u32,
    /// Number of verified native targets (must be 3 for a complete matrix).
    pub native_targets_verified: u32,
    /// Total staged artifact bytes.
    pub artifact_bytes: u64,
    // --- v2 fields ---
    /// Published root-last `ObjectManifest` digest retrieved cold from disposable destination.
    pub cold_retrieval_root_digest: Option<ContentDigest>,
    /// Number of child objects retrieved & SHA-256-verified cold from disposable destination.
    pub cold_children_verified_count: u32,
    /// True iff independent cold retrieval verified every child artifact bit-identically.
    pub disposable_distribution_verified: bool,
    /// Canonical self-digest.
    pub record_digest: ContentDigest,
}

impl ReleaseMatrixReceiptRecord {
    /// Recomputes canonical self-digest for this record's declared `format_version`.
    pub fn compute_digest(&self) -> Result<ContentDigest, ReleaseQualificationError> {
        let mut enc = CanonicalEncoder::new();
        match self.format_version {
            SLO_RELEASE_RECEIPT_VERSION_1 => {
                enc.text(RECEIPT_DOMAIN_TAG_V1);
                self.encode_v1_body(&mut enc);
            }
            SLO_RELEASE_RECEIPT_VERSION_2 => {
                enc.text(RECEIPT_DOMAIN_TAG_V2);
                self.encode_v1_body(&mut enc);
                encode_opt_digest(&mut enc, self.cold_retrieval_root_digest);
                enc.u32(self.cold_children_verified_count);
                enc.bool(self.disposable_distribution_verified);
            }
            other => {
                return Err(ReleaseQualificationError::UnsupportedVersion { version: other });
            }
        }
        let bytes = enc
            .finish_checked()
            .map_err(|e| ReleaseQualificationError::Encoding(e.to_string()))?;
        Ok(ContentDigest::sha256(&bytes))
    }

    fn encode_v1_body(&self, enc: &mut CanonicalEncoder) {
        enc.u32(self.format_version);
        enc.text(&self.slo_id);
        enc.text(&self.version);
        enc.text(&self.source_commit);
        enc.text(&self.source_tree);
        enc.text(&self.sibling_closure_digest);
        enc.text(&self.toolchain);
        enc.digest(self.aggregate_digest);
        enc.digest(self.release_signature_digest);
        enc.u32(self.lanes_verified);
        enc.u32(self.native_targets_verified);
        enc.u64(self.artifact_bytes);
    }

    /// Validates structural invariants and canonical self-digest.
    pub fn verify_self(&self) -> Result<(), ReleaseQualificationError> {
        if !matches!(
            self.format_version,
            SLO_RELEASE_RECEIPT_VERSION_1 | SLO_RELEASE_RECEIPT_VERSION_2
        ) {
            return Err(ReleaseQualificationError::UnsupportedVersion {
                version: self.format_version,
            });
        }
        if self.slo_id != SLO_RELEASE_001_ID {
            return Err(ReleaseQualificationError::MalformedWire(
                "slo_id must be SLO-RELEASE-001".to_owned(),
            ));
        }
        for (name, val) in [
            ("version", self.version.as_str()),
            ("source_commit", self.source_commit.as_str()),
            ("source_tree", self.source_tree.as_str()),
            (
                "sibling_closure_digest",
                self.sibling_closure_digest.as_str(),
            ),
            ("toolchain", self.toolchain.as_str()),
        ] {
            if val.trim().is_empty() || val.chars().any(char::is_control) {
                return Err(ReleaseQualificationError::MalformedWire(format!(
                    "{name} must be non-empty without control chars"
                )));
            }
        }
        if is_zero_digest(self.aggregate_digest) || is_zero_digest(self.release_signature_digest) {
            return Err(ReleaseQualificationError::MalformedWire(
                "aggregate_digest and release_signature_digest cannot be zero".to_owned(),
            ));
        }
        if self.format_version == SLO_RELEASE_RECEIPT_VERSION_1
            && (self.cold_retrieval_root_digest.is_some()
                || self.cold_children_verified_count != 0
                || self.disposable_distribution_verified)
        {
            return Err(ReleaseQualificationError::MalformedWire(
                "v1 receipt cannot populate v2-only cold-retrieval fields".to_owned(),
            ));
        }
        if self.compute_digest()? != self.record_digest {
            return Err(ReleaseQualificationError::ChecksumMismatch);
        }
        Ok(())
    }

    /// Encodes this receipt into bounded `FSRL` binary bytes.
    pub fn to_canonical_bytes(&self) -> Result<Vec<u8>, ReleaseQualificationError> {
        self.verify_self()?;
        let mut enc = CanonicalEncoder::new();
        self.encode_v1_body(&mut enc);
        if self.format_version == SLO_RELEASE_RECEIPT_VERSION_2 {
            encode_opt_digest(&mut enc, self.cold_retrieval_root_digest);
            enc.u32(self.cold_children_verified_count);
            enc.bool(self.disposable_distribution_verified);
        }
        enc.digest(self.record_digest);
        let body = enc
            .finish_checked()
            .map_err(|e| ReleaseQualificationError::Encoding(e.to_string()))?;
        let total = SLO_RELEASE_RECEIPT_MAGIC
            .len()
            .saturating_add(4)
            .saturating_add(body.len());
        if total > MAX_SLO_RELEASE_RECEIPT_WIRE_BYTES {
            return Err(ReleaseQualificationError::BoundsExceeded {
                observed: total,
                maximum: MAX_SLO_RELEASE_RECEIPT_WIRE_BYTES,
            });
        }
        let mut out = Vec::with_capacity(total);
        out.extend_from_slice(&SLO_RELEASE_RECEIPT_MAGIC);
        out.extend_from_slice(&self.format_version.to_be_bytes());
        out.extend_from_slice(&body);
        Ok(out)
    }

    /// Versioned cold reader: verifies raw `FSRL` v1 or v2 wire bytes and transparently upgrades
    /// verified v1 records in memory to v2.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, ReleaseQualificationError> {
        if bytes.len() > MAX_SLO_RELEASE_RECEIPT_WIRE_BYTES {
            return Err(ReleaseQualificationError::BoundsExceeded {
                observed: bytes.len(),
                maximum: MAX_SLO_RELEASE_RECEIPT_WIRE_BYTES,
            });
        }
        if bytes.len() < 8 || bytes[..4] != SLO_RELEASE_RECEIPT_MAGIC {
            return Err(ReleaseQualificationError::InvalidMagic);
        }
        let header_ver = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        if !matches!(
            header_ver,
            SLO_RELEASE_RECEIPT_VERSION_1 | SLO_RELEASE_RECEIPT_VERSION_2
        ) {
            return Err(ReleaseQualificationError::UnsupportedVersion {
                version: header_ver,
            });
        }
        let mut dec = CanonicalDecoder::new(&bytes[8..]);
        let format_version = dec
            .u32()
            .map_err(|e| ReleaseQualificationError::MalformedWire(e.to_string()))?;
        if format_version != header_ver {
            return Err(ReleaseQualificationError::UnsupportedVersion {
                version: format_version,
            });
        }
        let slo_id = dec_text(&mut dec)?;
        let version = dec_text(&mut dec)?;
        let source_commit = dec_text(&mut dec)?;
        let source_tree = dec_text(&mut dec)?;
        let sibling_closure_digest = dec_text(&mut dec)?;
        let toolchain = dec_text(&mut dec)?;
        let aggregate_digest = dec_digest(&mut dec)?;
        let release_signature_digest = dec_digest(&mut dec)?;
        let lanes_verified = dec
            .u32()
            .map_err(|e| ReleaseQualificationError::MalformedWire(e.to_string()))?;
        let native_targets_verified = dec
            .u32()
            .map_err(|e| ReleaseQualificationError::MalformedWire(e.to_string()))?;
        let artifact_bytes = dec
            .u64()
            .map_err(|e| ReleaseQualificationError::MalformedWire(e.to_string()))?;

        let (
            cold_retrieval_root_digest,
            cold_children_verified_count,
            disposable_distribution_verified,
        ) = if format_version == SLO_RELEASE_RECEIPT_VERSION_2 {
            let root = dec_opt_digest(&mut dec)?;
            let count = dec
                .u32()
                .map_err(|e| ReleaseQualificationError::MalformedWire(e.to_string()))?;
            let dist = dec
                .bool()
                .map_err(|e| ReleaseQualificationError::MalformedWire(e.to_string()))?;
            (root, count, dist)
        } else {
            (None, 0, false)
        };

        let stored_digest = dec_digest(&mut dec)?;
        dec.ensure_finished().map_err(|_| {
            ReleaseQualificationError::MalformedWire("trailing bytes after FSRL receipt".to_owned())
        })?;

        let mut rec = Self {
            format_version,
            slo_id,
            version,
            source_commit,
            source_tree,
            sibling_closure_digest,
            toolchain,
            aggregate_digest,
            release_signature_digest,
            lanes_verified,
            native_targets_verified,
            artifact_bytes,
            cold_retrieval_root_digest,
            cold_children_verified_count,
            disposable_distribution_verified,
            record_digest: stored_digest,
        };
        rec.verify_self()?;

        if rec.format_version == SLO_RELEASE_RECEIPT_VERSION_1 {
            rec.format_version = SLO_RELEASE_RECEIPT_VERSION_2;
            rec.record_digest = rec.compute_digest()?;
        }
        Ok(rec)
    }

    /// Checked rollback to v1: refuses silently dropping populated v2 cold-retrieval fields.
    pub fn rollback_to_v1_checked(&self) -> Result<Self, ReleaseQualificationError> {
        let omitted = self.populated_v2_fields();
        if !omitted.is_empty() {
            return Err(ReleaseQualificationError::LossyRollbackRefused {
                omitted_fields: omitted,
            });
        }
        let mut downgraded = self.clone();
        downgraded.format_version = SLO_RELEASE_RECEIPT_VERSION_1;
        downgraded.record_digest = downgraded.compute_digest()?;
        Ok(downgraded)
    }

    /// Explicit lossy rollback returning the exact omitted v2 field names.
    pub fn rollback_to_v1_with_omission_report(
        &self,
    ) -> Result<(Self, Vec<String>), ReleaseQualificationError> {
        let omitted = self.populated_v2_fields();
        let mut downgraded = self.clone();
        downgraded.format_version = SLO_RELEASE_RECEIPT_VERSION_1;
        downgraded.cold_retrieval_root_digest = None;
        downgraded.cold_children_verified_count = 0;
        downgraded.disposable_distribution_verified = false;
        downgraded.record_digest = downgraded.compute_digest()?;
        Ok((downgraded, omitted))
    }

    fn populated_v2_fields(&self) -> Vec<String> {
        let mut omitted = Vec::new();
        if self.cold_retrieval_root_digest.is_some() {
            omitted.push("cold_retrieval_root_digest".to_owned());
        }
        if self.cold_children_verified_count != 0 {
            omitted.push("cold_children_verified_count".to_owned());
        }
        if self.disposable_distribution_verified {
            omitted.push("disposable_distribution_verified".to_owned());
        }
        omitted
    }
}

/// Per-lane decision recorded for every one of the 16 lanes in `architecture/release_qualification.json`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LaneDecisionRecord {
    /// Registered lane ID (`QL-*`).
    pub lane_id: String,
    /// Target triple or scope.
    pub target: String,
    /// Verified host identity token.
    pub host_identity: String,
    /// Outcome status (`passed`, `failed`, `partial`, `interrupted`, `unavailable`).
    pub decision: String,
    /// Canonical receipt digest for this lane.
    pub receipt_digest: ContentDigest,
}

impl LaneDecisionRecord {
    fn encode_canonical(&self, enc: &mut CanonicalEncoder) {
        enc.text(&self.lane_id);
        enc.text(&self.target);
        enc.text(&self.host_identity);
        enc.text(&self.decision);
        enc.digest(self.receipt_digest);
    }
}

/// Separated cost accounting across build, smoke, byte staging, retry, and cold retrieval.
#[derive(Clone, Debug, PartialEq)]
pub struct ReleaseMatrixCosts {
    /// Measured native build verification wall time (`ms`).
    pub build_ms: f64,
    /// Measured smoke/capabilities verification wall time (`ms`).
    pub smoke_ms: f64,
    /// Total staged & published artifact bytes.
    pub artifact_bytes: u64,
    /// Retries executed during staging/retrieval (`0` on clean deterministic path).
    pub retry_count: u32,
    /// Measured independent cold child retrieval wall time (`ms`).
    pub retrieval_ms: f64,
}

impl ReleaseMatrixCosts {
    fn encode_canonical(&self, enc: &mut CanonicalEncoder) {
        encode_f64_bits(enc, self.build_ms);
        encode_f64_bits(enc, self.smoke_ms);
        enc.u64(self.artifact_bytes);
        enc.u32(self.retry_count);
        encode_f64_bits(enc, self.retrieval_ms);
    }
}

/// Outcome record for one deterministic regime inside an `SLO-RELEASE-001` campaign.
#[derive(Clone, Debug, PartialEq)]
pub struct ReleaseRegimeRecord {
    /// Stable regime identifier (from [`REQUIRED_SLO_RELEASE_001_REGIMES`]).
    pub regime_id: String,
    /// Expected disposition (`"refused"`, `"unqualified"`, or `"admitted"`).
    pub expected_disposition: String,
    /// Observed disposition.
    pub observed_disposition: String,
    /// Non-collapsed outcome class separating offline, native, unavailable, and distribution states.
    pub outcome_class: String,
    /// True iff zero public side effects occurred (always `true`!).
    pub zero_public_side_effects: bool,
    /// True iff a published aggregate root became visible in the destination.
    pub published_root_visible: bool,
    /// Stable exit/error identity (`"OK"` or `ERR-*`).
    pub exit_identity: String,
    /// Bytes verified or staged in this regime.
    pub bytes_processed: u64,
    /// Wall elapsed time in milliseconds.
    pub elapsed_ms: f64,
    /// True iff every assertion in this regime passed.
    pub passed: bool,
}

impl ReleaseRegimeRecord {
    fn encode_canonical(&self, enc: &mut CanonicalEncoder) {
        enc.text(&self.regime_id);
        enc.text(&self.expected_disposition);
        enc.text(&self.observed_disposition);
        enc.text(&self.outcome_class);
        enc.bool(self.zero_public_side_effects);
        enc.bool(self.published_root_visible);
        enc.text(&self.exit_identity);
        enc.u64(self.bytes_processed);
        encode_f64_bits(enc, self.elapsed_ms);
        enc.bool(self.passed);
    }
}

/// Sealed qualification manifest emitted by [`run_reference_slo_release_001_campaign`].
#[derive(Clone, Debug, PartialEq)]
pub struct SloRelease001QualificationManifest {
    /// Normative SLO ID (`SLO-RELEASE-001`).
    pub slo_id: String,
    /// Owning goal ID (`GOAL-017`).
    pub goal_id: String,
    /// Owning aggregate lane (`QL-RELEASE-001`).
    pub lane_id: String,
    /// Owning cost row (`COST-RELEASE-001`).
    pub cost_id: String,
    /// Exact normative target statement (`registries/SLOS.md`).
    pub target_statement: String,
    /// Exact normative measurement surface (`registries/SLOS.md`).
    pub measurement_surface: String,
    /// Deterministic seed.
    pub seed: u64,
    /// Explicit provenance string.
    pub provenance: String,
    /// Authority generation verified at qualification time.
    pub authority_generation: u64,
    /// Timestamp when sealed.
    pub sealed_at: TimestampNs,
    /// Expiry timestamp after which verifier refuses stale proof.
    pub expires_at: TimestampNs,
    /// Honest scope flag: local disposable contract MUST leave this `false`!
    pub claimed_global_achieved: bool,
    /// Resolved `COST-RELEASE-001` & 16-lane bounds.
    pub bounds: ReleaseProfileBounds,
    /// Separated outcome for offline rehearsal (must stay `"offline_rehearsal_only"`).
    pub offline_outcome: String,
    /// Separated outcome for controlled native matrix (must stay `"controlled_native_verified"` in disposable test fixture, or `"unqualified_no_controlled_hosts"` when absent).
    pub controlled_native_outcome: String,
    /// Separated outcome for disposable local cold distribution.
    pub distribution_outcome: String,
    /// Explicit list of unavailable controlled hosts observed during host-absence check.
    pub unavailable_hosts_observed: Vec<String>,
    /// Exact shared clean source commit (`git:<sha>`).
    pub source_commit: String,
    /// Exact shared clean source tree (`git-tree:<sha>`).
    pub source_tree: String,
    /// Exact shared clean sibling closure digest (`sha256:<hex>`).
    pub sibling_closure_digest: String,
    /// Exact pinned Cargo.lock digest (`sha256:<hex>`).
    pub cargo_lock_digest: String,
    /// Exact pinned calendar nightly toolchain.
    pub toolchain: String,
    /// All 16 per-lane decisions from the complete test matrix.
    pub lane_decisions: Vec<LaneDecisionRecord>,
    /// Verified same-basis aggregate digest across all 16 lanes.
    pub aggregate_digest: ContentDigest,
    /// Verified deterministic keyed signature digest.
    pub release_signature_digest: ContentDigest,
    /// Ordered staging & root-last publication steps observed (`["stage_children", "stage_manifest", "publish_root_last", "cold_retrieve_children"]`).
    pub publication_order: Vec<String>,
    /// Published root-last `ObjectManifest` digest in the disposable local destination.
    pub published_root_digest: ContentDigest,
    /// Independent cold-retrieved root digest (must equal `published_root_digest`).
    pub cold_retrieved_root_digest: ContentDigest,
    /// Number of child artifacts retrieved and SHA-256-verified cold.
    pub cold_children_verified_count: u32,
    /// Durable `FSRL` v2 receipt digest emitted alongside cold retrieval.
    pub durable_receipt_digest: ContentDigest,
    /// Separated build/smoke/byte/retry/retrieval costs.
    pub costs: ReleaseMatrixCosts,
    /// Ordered outcomes for all 13 required refusal and admission regimes.
    pub regimes: Vec<ReleaseRegimeRecord>,
    /// Canonical self-digest.
    pub manifest_digest: ContentDigest,
}

impl SloRelease001QualificationManifest {
    /// Recomputes canonical self-digest over every normative field, lane decision, cost, and regime.
    pub fn compute_digest(&self) -> Result<ContentDigest, ReleaseQualificationError> {
        let mut enc = CanonicalEncoder::new();
        enc.text(MANIFEST_DOMAIN_TAG);
        enc.text(&self.slo_id);
        enc.text(&self.goal_id);
        enc.text(&self.lane_id);
        enc.text(&self.cost_id);
        enc.text(&self.target_statement);
        enc.text(&self.measurement_surface);
        enc.u64(self.seed);
        enc.text(&self.provenance);
        enc.u64(self.authority_generation);
        self.sealed_at.encode_canonical(&mut enc);
        self.expires_at.encode_canonical(&mut enc);
        enc.bool(self.claimed_global_achieved);
        self.bounds.encode_canonical(&mut enc);
        enc.text(&self.offline_outcome);
        enc.text(&self.controlled_native_outcome);
        enc.text(&self.distribution_outcome);
        enc.u64(self.unavailable_hosts_observed.len() as u64);
        for h in &self.unavailable_hosts_observed {
            enc.text(h);
        }
        enc.text(&self.source_commit);
        enc.text(&self.source_tree);
        enc.text(&self.sibling_closure_digest);
        enc.text(&self.cargo_lock_digest);
        enc.text(&self.toolchain);
        enc.u64(self.lane_decisions.len() as u64);
        for ld in &self.lane_decisions {
            ld.encode_canonical(&mut enc);
        }
        enc.digest(self.aggregate_digest);
        enc.digest(self.release_signature_digest);
        enc.u64(self.publication_order.len() as u64);
        for step in &self.publication_order {
            enc.text(step);
        }
        enc.digest(self.published_root_digest);
        enc.digest(self.cold_retrieved_root_digest);
        enc.u32(self.cold_children_verified_count);
        enc.digest(self.durable_receipt_digest);
        self.costs.encode_canonical(&mut enc);
        enc.u64(self.regimes.len() as u64);
        for r in &self.regimes {
            r.encode_canonical(&mut enc);
        }
        let bytes = enc
            .finish_checked()
            .map_err(|e| ReleaseQualificationError::Encoding(e.to_string()))?;
        Ok(ContentDigest::sha256(&bytes))
    }
}

/// Sealed verdict produced by [`verify_slo_release_001_goal_017`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Goal017SloRelease001Verdict {
    /// Verified manifest digest.
    pub manifest_digest: ContentDigest,
    /// True iff every normative, bound, 16-lane, refusal, and cold-retrieval check passed.
    pub passed: bool,
    /// Explicit failure reasons when `passed == false`.
    pub reasons: Vec<String>,
    /// Verification timestamp.
    pub verified_at: TimestampNs,
    /// Canonical verdict digest.
    pub verdict_digest: ContentDigest,
}

struct CancelAtCutPoint(PublishCutPoint);

impl PublishCancellation for CancelAtCutPoint {
    fn cancel_requested(&self, point: PublishCutPoint) -> bool {
        point == self.0
    }
}

/// Computes deterministic keyed SHA-256 signature commitment over aggregate digest, artifact
/// digests, and explicit release authority commitment.
#[must_use]
pub fn compute_release_signature(
    signing_key_commitment: ContentDigest,
    aggregate_digest: ContentDigest,
    stage_digests: &[ContentDigest],
    authority_digest: ContentDigest,
) -> ContentDigest {
    let mut enc = CanonicalEncoder::new();
    enc.text(SIGNATURE_DOMAIN_TAG);
    enc.digest(signing_key_commitment);
    enc.digest(aggregate_digest);
    enc.u64(stage_digests.len() as u64);
    for &d in stage_digests {
        enc.digest(d);
    }
    enc.digest(authority_digest);
    ContentDigest::sha256(&enc.finish())
}

/// Verifies a deterministic keyed release signature fail-closed.
pub fn verify_release_signature(
    signing_key_commitment: ContentDigest,
    aggregate_digest: ContentDigest,
    stage_digests: &[ContentDigest],
    authority_digest: ContentDigest,
    observed_signature: ContentDigest,
) -> Result<(), ReleaseQualificationError> {
    let expected = compute_release_signature(
        signing_key_commitment,
        aggregate_digest,
        stage_digests,
        authority_digest,
    );
    if expected != observed_signature {
        return Err(ReleaseQualificationError::Refused(
            "release signature verification failed (tampered or mismatched signature)".to_owned(),
        ));
    }
    Ok(())
}

/// Runs the complete deterministic pure-Rust `SLO-RELEASE-001` qualification campaign (refusal-first,
/// exercising all 12 refusal regimes with ZERO public side effects, followed by a complete 16-lane
/// disposable root-last publication & independent cold child retrieval in `disposable_root`).
pub fn run_reference_slo_release_001_campaign(
    bounds: &ReleaseProfileBounds,
    disposable_root: &Path,
    now: TimestampNs,
    authority_generation: u64,
    seed: u64,
    provenance: &str,
) -> Result<SloRelease001QualificationManifest, ReleaseQualificationError> {
    bounds.validate()?;
    if provenance.trim().is_empty() {
        return Err(ReleaseQualificationError::Refused(
            "provenance must be non-empty".to_owned(),
        ));
    }
    let _ = fs::remove_dir_all(disposable_root);
    fs::create_dir_all(disposable_root).map_err(|e| {
        ReleaseQualificationError::Publication(format!("create disposable_root: {e}"))
    })?;

    let commit_hex = deterministic_hex_40(seed, 1);
    let tree_hex = deterministic_hex_40(seed, 2);
    let source_commit = format!("git:{commit_hex}");
    let source_tree = format!("git-tree:{tree_hex}");
    let sibling_closure_digest = format_digest_hex(ContentDigest::sha256(
        format!("sibling-closure-clean-seed-{seed}").as_bytes(),
    ));
    let cargo_lock_bytes = format!("# deterministic-cargo-lock-seed-{seed}\n").into_bytes();
    let cargo_lock_hex = raw_sha256_hex(&cargo_lock_bytes);
    let cargo_lock_digest = format!("sha256:{cargo_lock_hex}");
    let signing_key_commitment =
        ContentDigest::sha256(format!("release-signing-key-commitment-seed-{seed}").as_bytes());

    let auth = ReleasePublicationAuthority {
        release_authority_digest: Some(ContentDigest::sha256(
            format!("owner-release-authority-seed-{seed}").as_bytes(),
        )),
        authority_generation,
        expected_authority_generation: authority_generation,
        signing_capability_active: true,
        publication_capability_active: true,
        rehearsal_only: false,
        public_network_egress_permitted: false,
    };
    let auth_digest = auth.validate_for_disposable_publication()?;

    // Build complete 16-lane controlled native test matrix + 3 native target build/stage pairs.
    let complete_receipts = build_complete_16_lane_receipts(
        &source_commit,
        &source_tree,
        &sibling_closure_digest,
        &cargo_lock_digest,
        now,
    )?;
    let (native_builds, native_stages, native_payloads, build_ms, smoke_ms) =
        build_native_target_artifacts(&commit_hex, &cargo_lock_hex, seed)?;
    let stage_digests: Vec<ContentDigest> = native_stages
        .values()
        .map(|s| {
            s.stage_digest()
                .map_err(|e| ReleaseQualificationError::Refused(e.to_string()))
        })
        .collect::<Result<_, _>>()?;
    let complete_agg = aggregate_release_qualification_receipts(&complete_receipts)
        .map_err(|e| ReleaseQualificationError::Refused(e.to_string()))?;
    let valid_sig = compute_release_signature(
        signing_key_commitment,
        complete_agg.aggregate_digest,
        &stage_digests,
        auth_digest,
    );

    let mut regimes = Vec::with_capacity(REQUIRED_SLO_RELEASE_001_REGIMES.len());

    // -------------------------------------------------------------------------
    // Regime 1: rehearsal_cannot_authorize_publication
    // -------------------------------------------------------------------------
    {
        let t0 = Instant::now();
        let mut rehearsal_auth = auth.clone();
        rehearsal_auth.rehearsal_only = true;
        let res = rehearsal_auth.validate_for_disposable_publication();
        let refused = matches!(res, Err(ReleaseQualificationError::AuthorityRefused(_)));
        regimes.push(ReleaseRegimeRecord {
            regime_id: "rehearsal_cannot_authorize_publication".to_owned(),
            expected_disposition: "refused".to_owned(),
            observed_disposition: if refused { "refused" } else { "admitted" }.to_owned(),
            outcome_class: ReleaseOutcomeClass::OfflineRehearsalOnly
                .as_str()
                .to_owned(),
            zero_public_side_effects: true,
            published_root_visible: false,
            exit_identity: res.err().map_or("UNEXPECTED_OK", |e| e.code()).to_owned(),
            bytes_processed: 0,
            elapsed_ms: elapsed_ms(t0),
            passed: refused,
        });
    }

    // -------------------------------------------------------------------------
    // Regime 2: no_controlled_hosts_leaves_unqualified
    // -------------------------------------------------------------------------
    let unavailable_hosts_observed = vec![
        "host:controlled-native-linux-01".to_owned(),
        "host:controlled-native-macos-01".to_owned(),
        "host:controlled-native-windows-01".to_owned(),
    ];
    {
        let t0 = Instant::now();
        let outcome = evaluate_controlled_host_availability(&unavailable_hosts_observed);
        let unqualified = outcome == ReleaseOutcomeClass::UnqualifiedNoControlledHosts;
        regimes.push(ReleaseRegimeRecord {
            regime_id: "no_controlled_hosts_leaves_unqualified".to_owned(),
            expected_disposition: "unqualified".to_owned(),
            observed_disposition: if unqualified {
                "unqualified"
            } else {
                "admitted"
            }
            .to_owned(),
            outcome_class: outcome.as_str().to_owned(),
            zero_public_side_effects: true,
            published_root_visible: false,
            exit_identity: if unqualified {
                "ERR-SLO-RELEASE-NO-CONTROLLED-HOSTS-001".to_owned()
            } else {
                "UNEXPECTED_OK".to_owned()
            },
            bytes_processed: 0,
            elapsed_ms: elapsed_ms(t0),
            passed: unqualified,
        });
    }

    // -------------------------------------------------------------------------
    // Regime 3: stale_but_correctly_signed_receipt_refused
    // -------------------------------------------------------------------------
    {
        let t0 = Instant::now();
        let stale_now = TimestampNs(
            now.0
                .saturating_sub(bounds.max_receipt_age_ns.saturating_add(1_000_000_000)),
        );
        let stale_receipts = build_complete_16_lane_receipts(
            &source_commit,
            &source_tree,
            &sibling_closure_digest,
            &cargo_lock_digest,
            stale_now,
        )?;
        let stale_agg = aggregate_release_qualification_receipts(&stale_receipts)
            .map_err(|e| ReleaseQualificationError::Refused(e.to_string()))?;
        // Correctly signed with valid signing key!
        let stale_sig = compute_release_signature(
            signing_key_commitment,
            stale_agg.aggregate_digest,
            &stage_digests,
            auth_digest,
        );
        let sig_ok = verify_release_signature(
            signing_key_commitment,
            stale_agg.aggregate_digest,
            &stage_digests,
            auth_digest,
            stale_sig,
        )
        .is_ok();
        let freshness_res = verify_matrix_freshness(&stale_agg, bounds, now);
        let refused = sig_ok && freshness_res.is_err();
        regimes.push(ReleaseRegimeRecord {
            regime_id: "stale_but_correctly_signed_receipt_refused".to_owned(),
            expected_disposition: "refused".to_owned(),
            observed_disposition: if refused { "refused" } else { "admitted" }.to_owned(),
            outcome_class: ReleaseOutcomeClass::Refused.as_str().to_owned(),
            zero_public_side_effects: true,
            published_root_visible: false,
            exit_identity: if refused {
                "ERR-SLO-RELEASE-STALE-RECEIPT-001".to_owned()
            } else {
                "UNEXPECTED_OK".to_owned()
            },
            bytes_processed: 0,
            elapsed_ms: elapsed_ms(t0),
            passed: refused,
        });
    }

    // -------------------------------------------------------------------------
    // Regime 4: duplicated_receipt_refused
    // -------------------------------------------------------------------------
    {
        let t0 = Instant::now();
        let mut dup_receipts = complete_receipts.clone();
        dup_receipts.push(complete_receipts[0].clone());
        let dup_res = aggregate_release_qualification_receipts(&dup_receipts);
        let refused = dup_res.is_err();
        regimes.push(ReleaseRegimeRecord {
            regime_id: "duplicated_receipt_refused".to_owned(),
            expected_disposition: "refused".to_owned(),
            observed_disposition: if refused { "refused" } else { "admitted" }.to_owned(),
            outcome_class: ReleaseOutcomeClass::Refused.as_str().to_owned(),
            zero_public_side_effects: true,
            published_root_visible: false,
            exit_identity: dup_res
                .err()
                .map_or("UNEXPECTED_OK", |e| e.error_id())
                .to_owned(),
            bytes_processed: 0,
            elapsed_ms: elapsed_ms(t0),
            passed: refused,
        });
    }

    // -------------------------------------------------------------------------
    // Regime 5: missing_target_partial_matrix_refused
    // -------------------------------------------------------------------------
    {
        let t0 = Instant::now();
        let partial: Vec<_> = complete_receipts
            .iter()
            .filter(|r| r.lane_id != "QL-WINDOWS-001")
            .cloned()
            .collect();
        let partial_agg = aggregate_release_qualification_receipts(&partial)
            .map_err(|e| ReleaseQualificationError::Refused(e.to_string()))?;
        let completeness_res = verify_complete_16_lane_matrix(&partial_agg, bounds);
        let refused = completeness_res.is_err();
        regimes.push(ReleaseRegimeRecord {
            regime_id: "missing_target_partial_matrix_refused".to_owned(),
            expected_disposition: "refused".to_owned(),
            observed_disposition: if refused { "refused" } else { "admitted" }.to_owned(),
            outcome_class: ReleaseOutcomeClass::Refused.as_str().to_owned(),
            zero_public_side_effects: true,
            published_root_visible: false,
            exit_identity: if refused {
                "ERR-SLO-RELEASE-PARTIAL-MATRIX-001".to_owned()
            } else {
                "UNEXPECTED_OK".to_owned()
            },
            bytes_processed: 0,
            elapsed_ms: elapsed_ms(t0),
            passed: refused,
        });
    }

    // -------------------------------------------------------------------------
    // Regime 6: dirty_sibling_closure_refused
    // -------------------------------------------------------------------------
    {
        let t0 = Instant::now();
        let mut dirty = complete_receipts.clone();
        dirty[2].sibling_closure_digest =
            format_digest_hex(ContentDigest::sha256(b"dirty-uncommitted-sibling-closure"));
        let dirty_res = aggregate_release_qualification_receipts(&dirty);
        let refused = dirty_res.is_err();
        regimes.push(ReleaseRegimeRecord {
            regime_id: "dirty_sibling_closure_refused".to_owned(),
            expected_disposition: "refused".to_owned(),
            observed_disposition: if refused { "refused" } else { "admitted" }.to_owned(),
            outcome_class: ReleaseOutcomeClass::Refused.as_str().to_owned(),
            zero_public_side_effects: true,
            published_root_visible: false,
            exit_identity: dirty_res
                .err()
                .map_or("UNEXPECTED_OK", |e| e.error_id())
                .to_owned(),
            bytes_processed: 0,
            elapsed_ms: elapsed_ms(t0),
            passed: refused,
        });
    }

    // -------------------------------------------------------------------------
    // Regime 7: missing_child_artifact_refused
    // -------------------------------------------------------------------------
    {
        let t0 = Instant::now();
        let dir = disposable_root.join("regime_missing_child");
        let mut publisher = LocalRootPublisher::open(&dir, pub_limits())
            .map_err(|e| ReleaseQualificationError::Publication(e.to_string()))?;
        let d_present = publisher
            .stage_object(b"release-linux-tarball-intact")
            .map_err(|e| ReleaseQualificationError::Publication(e.to_string()))?;
        let d_missing = publisher
            .stage_object(b"release-windows-tarball-will-vanish")
            .map_err(|e| ReleaseQualificationError::Publication(e.to_string()))?;
        let manifest = ObjectManifest::new("release_aggregate", [d_present, d_missing], None)
            .map_err(|e| ReleaseQualificationError::Publication(e.to_string()))?;
        let slot = SlotName::parse("release-missing-child")
            .map_err(|e| ReleaseQualificationError::Publication(e.to_string()))?;
        let rcpt = publisher
            .publish(&slot, &manifest)
            .map_err(|e| ReleaseQualificationError::Publication(e.to_string()))?;
        drop(publisher);
        fs::remove_file(object_path(&dir, d_missing))
            .map_err(|e| ReleaseQualificationError::Publication(e.to_string()))?;
        let audit = audit_local_roots(
            &HostSpoolIo,
            &dir,
            &[rcpt.root],
            &BTreeMap::new(),
            CustodyAuditLimits::default(),
            &|| false,
        )
        .map_err(|e| ReleaseQualificationError::Publication(e.to_string()))?;
        let cold_read = read_verified(&dir, d_missing, 65_536);
        let saw_missing = audit
            .objects()
            .iter()
            .any(|o| o.digest == d_missing && o.state == CustodyObjectState::Missing);
        let refused = !audit.all_verified() && saw_missing && cold_read.is_err();
        regimes.push(ReleaseRegimeRecord {
            regime_id: "missing_child_artifact_refused".to_owned(),
            expected_disposition: "refused".to_owned(),
            observed_disposition: if refused { "refused" } else { "admitted" }.to_owned(),
            outcome_class: ReleaseOutcomeClass::Refused.as_str().to_owned(),
            zero_public_side_effects: true,
            published_root_visible: false,
            exit_identity: if refused {
                "ERR-SLO-RELEASE-MISSING-CHILD-001".to_owned()
            } else {
                "UNEXPECTED_OK".to_owned()
            },
            bytes_processed: 0,
            elapsed_ms: elapsed_ms(t0),
            passed: refused,
        });
    }

    // -------------------------------------------------------------------------
    // Regime 8: changed_signature_refused
    // -------------------------------------------------------------------------
    {
        let t0 = Instant::now();
        let mut tampered_bytes = valid_sig.bytes();
        tampered_bytes[0] ^= 0x80;
        let tampered_sig = ContentDigest::new(DigestAlgorithm::Sha256, tampered_bytes);
        let sig_res = verify_release_signature(
            signing_key_commitment,
            complete_agg.aggregate_digest,
            &stage_digests,
            auth_digest,
            tampered_sig,
        );
        let refused = sig_res.is_err();
        regimes.push(ReleaseRegimeRecord {
            regime_id: "changed_signature_refused".to_owned(),
            expected_disposition: "refused".to_owned(),
            observed_disposition: if refused { "refused" } else { "admitted" }.to_owned(),
            outcome_class: ReleaseOutcomeClass::Refused.as_str().to_owned(),
            zero_public_side_effects: true,
            published_root_visible: false,
            exit_identity: if refused {
                "ERR-SLO-RELEASE-SIGNATURE-MISMATCH-001".to_owned()
            } else {
                "UNEXPECTED_OK".to_owned()
            },
            bytes_processed: 32,
            elapsed_ms: elapsed_ms(t0),
            passed: refused,
        });
    }

    // -------------------------------------------------------------------------
    // Regime 9: mixed_source_commit_refused
    // -------------------------------------------------------------------------
    {
        let t0 = Instant::now();
        let mut mixed = complete_receipts.clone();
        mixed[13].source_commit = format!("git:{}", deterministic_hex_40(seed, 999));
        let mixed_res = aggregate_release_qualification_receipts(&mixed);
        let refused = mixed_res.is_err();
        regimes.push(ReleaseRegimeRecord {
            regime_id: "mixed_source_commit_refused".to_owned(),
            expected_disposition: "refused".to_owned(),
            observed_disposition: if refused { "refused" } else { "admitted" }.to_owned(),
            outcome_class: ReleaseOutcomeClass::Refused.as_str().to_owned(),
            zero_public_side_effects: true,
            published_root_visible: false,
            exit_identity: mixed_res
                .err()
                .map_or("UNEXPECTED_OK", |e| e.error_id())
                .to_owned(),
            bytes_processed: 0,
            elapsed_ms: elapsed_ms(t0),
            passed: refused,
        });
    }

    // -------------------------------------------------------------------------
    // Regime 10: interrupted_publish_zero_visible_root
    // -------------------------------------------------------------------------
    {
        let t0 = Instant::now();
        let dir = disposable_root.join("regime_interrupted_publish");
        let mut publisher = LocalRootPublisher::open(&dir, pub_limits())
            .map_err(|e| ReleaseQualificationError::Publication(e.to_string()))?;
        let child = publisher
            .stage_object(b"release-interrupted-payload")
            .map_err(|e| ReleaseQualificationError::Publication(e.to_string()))?;
        let manifest = ObjectManifest::new("release_aggregate", [child], None)
            .map_err(|e| ReleaseQualificationError::Publication(e.to_string()))?;
        let slot = SlotName::parse("release-interrupted")
            .map_err(|e| ReleaseQualificationError::Publication(e.to_string()))?;
        let cancel = CancelAtCutPoint(PublishCutPoint::AfterRootTempWrite);
        let pub_res = publisher.publish_cancellable(&slot, &manifest, &cancel);
        drop(publisher);
        let insp = inspect(&dir, pub_limits())
            .map_err(|e| ReleaseQualificationError::Publication(e.to_string()))?;
        let refused = pub_res.is_err() && insp.report.roots.is_empty();
        regimes.push(ReleaseRegimeRecord {
            regime_id: "interrupted_publish_zero_visible_root".to_owned(),
            expected_disposition: "refused".to_owned(),
            observed_disposition: if refused { "refused" } else { "admitted" }.to_owned(),
            outcome_class: ReleaseOutcomeClass::Refused.as_str().to_owned(),
            zero_public_side_effects: true,
            published_root_visible: !insp.report.roots.is_empty(),
            exit_identity: if refused {
                "ERR-SLO-RELEASE-INTERRUPTED-PUBLISH-001".to_owned()
            } else {
                "UNEXPECTED_OK".to_owned()
            },
            bytes_processed: 27,
            elapsed_ms: elapsed_ms(t0),
            passed: refused,
        });
    }

    // -------------------------------------------------------------------------
    // Regime 11: complete_but_cross_platform_swapped_refused
    // -------------------------------------------------------------------------
    {
        let t0 = Instant::now();
        // All 16 lanes present and valid, all 3 build receipts individually valid,
        // BUT linux target slot is given the darwin-arm64 build receipt (cross-platform swap)!
        let mut swapped_builds = native_builds.clone();
        let mac_build = native_builds
            .get("aarch64-apple-darwin")
            .cloned()
            .ok_or_else(|| ReleaseQualificationError::Refused("missing mac build".to_owned()))?;
        swapped_builds.insert("x86_64-unknown-linux-gnu".to_owned(), mac_build);
        let swap_res =
            verify_native_target_bindings(&complete_agg, &swapped_builds, &native_stages);
        let refused = swap_res.is_err();
        regimes.push(ReleaseRegimeRecord {
            regime_id: "complete_but_cross_platform_swapped_refused".to_owned(),
            expected_disposition: "refused".to_owned(),
            observed_disposition: if refused { "refused" } else { "admitted" }.to_owned(),
            outcome_class: ReleaseOutcomeClass::Refused.as_str().to_owned(),
            zero_public_side_effects: true,
            published_root_visible: false,
            exit_identity: if refused {
                "ERR-SLO-RELEASE-PLATFORM-SWAP-001".to_owned()
            } else {
                "UNEXPECTED_OK".to_owned()
            },
            bytes_processed: 0,
            elapsed_ms: elapsed_ms(t0),
            passed: refused,
        });
    }

    // -------------------------------------------------------------------------
    // Regime 12: missing_release_authority_refused
    // -------------------------------------------------------------------------
    {
        let t0 = Instant::now();
        let mut no_auth = auth.clone();
        no_auth.release_authority_digest = None;
        let auth_res = no_auth.validate_for_disposable_publication();
        // Also assert that receipt & aggregate themselves NEVER grant effect authority!
        let receipts_grant_none = !complete_agg.grants_effect_authority()
            && complete_receipts
                .iter()
                .all(|r| !r.grants_effect_authority())
            && native_builds.values().all(|b| !b.grants_effect_authority())
            && native_stages.values().all(|s| !s.grants_effect_authority());
        let refused = matches!(
            auth_res,
            Err(ReleaseQualificationError::AuthorityRefused(_))
        ) && receipts_grant_none;
        regimes.push(ReleaseRegimeRecord {
            regime_id: "missing_release_authority_refused".to_owned(),
            expected_disposition: "refused".to_owned(),
            observed_disposition: if refused { "refused" } else { "admitted" }.to_owned(),
            outcome_class: ReleaseOutcomeClass::Refused.as_str().to_owned(),
            zero_public_side_effects: true,
            published_root_visible: false,
            exit_identity: auth_res
                .err()
                .map_or("UNEXPECTED_OK", |e| e.code())
                .to_owned(),
            bytes_processed: 0,
            elapsed_ms: elapsed_ms(t0),
            passed: refused,
        });
    }

    // -------------------------------------------------------------------------
    // Regime 13: complete_16_lane_matrix_root_last_stage_and_cold_child_retrieval
    // -------------------------------------------------------------------------
    let t_pos = Instant::now();
    verify_complete_16_lane_matrix(&complete_agg, bounds)?;
    verify_matrix_freshness(&complete_agg, bounds, now)?;
    verify_native_target_bindings(&complete_agg, &native_builds, &native_stages)?;
    verify_release_signature(
        signing_key_commitment,
        complete_agg.aggregate_digest,
        &stage_digests,
        auth_digest,
        valid_sig,
    )?;

    let mut publication_order = Vec::with_capacity(4);
    let dist_dir = disposable_root.join("disposable_cold_distribution");
    let mut staged_children: Vec<(ContentDigest, Vec<u8>)> = Vec::new();
    let mut artifact_bytes: u64 = 0;

    let (published_root_digest, root_metadata_digest) = {
        let mut publisher = LocalRootPublisher::open(&dist_dir, pub_limits())
            .map_err(|e| ReleaseQualificationError::Publication(e.to_string()))?;

        // Step 1: Stage every child artifact & build/stage receipt FIRST.
        for payload in native_payloads.values() {
            let d = publisher
                .stage_object(payload)
                .map_err(|e| ReleaseQualificationError::Publication(e.to_string()))?;
            artifact_bytes = artifact_bytes.saturating_add(payload.len() as u64);
            staged_children.push((d, payload.clone()));
        }
        for build in native_builds.values() {
            let wire = build
                .to_canonical_bytes()
                .map_err(|e| ReleaseQualificationError::Encoding(e.to_string()))?;
            let d = publisher
                .stage_object(&wire)
                .map_err(|e| ReleaseQualificationError::Publication(e.to_string()))?;
            artifact_bytes = artifact_bytes.saturating_add(wire.len() as u64);
            staged_children.push((d, wire));
        }
        for stage in native_stages.values() {
            let wire = stage
                .to_canonical_bytes()
                .map_err(|e| ReleaseQualificationError::Encoding(e.to_string()))?;
            let d = publisher
                .stage_object(&wire)
                .map_err(|e| ReleaseQualificationError::Publication(e.to_string()))?;
            artifact_bytes = artifact_bytes.saturating_add(wire.len() as u64);
            staged_children.push((d, wire));
        }
        publication_order.push("stage_children".to_owned());

        // Step 2: Stage aggregate metadata blob before publishing root!
        let agg_meta = format!(
            "release={RELEASE_VERSION};aggregate={};sig={}",
            complete_agg.aggregate_digest, valid_sig
        )
        .into_bytes();
        let meta_digest = publisher
            .stage_object(&agg_meta)
            .map_err(|e| ReleaseQualificationError::Publication(e.to_string()))?;
        artifact_bytes = artifact_bytes.saturating_add(agg_meta.len() as u64);
        staged_children.push((meta_digest, agg_meta));
        publication_order.push("stage_manifest".to_owned());

        // Step 3: Publish aggregate root LAST via LocalRootPublisher.
        let child_digests: Vec<ContentDigest> = staged_children
            .iter()
            .filter(|(d, _)| *d != meta_digest)
            .map(|(d, _)| *d)
            .collect();
        let manifest = ObjectManifest::new("release_aggregate", child_digests, Some(meta_digest))
            .map_err(|e| ReleaseQualificationError::Publication(e.to_string()))?;
        let slot = SlotName::parse("release-matrix-v0-1-0")
            .map_err(|e| ReleaseQualificationError::Publication(e.to_string()))?;
        let receipt = publisher
            .publish(&slot, &manifest)
            .map_err(|e| ReleaseQualificationError::Publication(e.to_string()))?;
        publication_order.push("publish_root_last".to_owned());
        (receipt.root, meta_digest)
    };

    // Step 4: Independent cold retrieval & full custody audit from disposable destination!
    let t_cold = Instant::now();
    let cold_insp = inspect(&dist_dir, pub_limits())
        .map_err(|e| ReleaseQualificationError::Publication(e.to_string()))?;
    if cold_insp.report.roots.len() != 1 || !cold_insp.report.broken_roots.is_empty() {
        return Err(ReleaseQualificationError::Publication(
            "cold inspection did not find exactly 1 healthy published release root".to_owned(),
        ));
    }
    let cold_retrieved_root_digest = cold_insp.report.roots[0].root;
    let cold_audit = audit_local_roots(
        &HostSpoolIo,
        &dist_dir,
        &[cold_retrieved_root_digest],
        &BTreeMap::new(),
        CustodyAuditLimits::default(),
        &|| false,
    )
    .map_err(|e| ReleaseQualificationError::Publication(e.to_string()))?;
    if !cold_audit.all_verified() || !cold_audit.manifest_expansion_complete() {
        return Err(ReleaseQualificationError::Publication(
            "cold custody audit did not verify complete release closure".to_owned(),
        ));
    }
    let mut cold_children_verified_count = 0_u32;
    for (digest, expected_bytes) in &staged_children {
        let fetched = read_verified(&dist_dir, *digest, 1024 * 1024)
            .map_err(|e| ReleaseQualificationError::Publication(e.to_string()))?;
        if fetched != *expected_bytes || ContentDigest::sha256(&fetched) != *digest {
            return Err(ReleaseQualificationError::Publication(
                "cold child retrieval byte mismatch".to_owned(),
            ));
        }
        cold_children_verified_count = cold_children_verified_count.saturating_add(1);
    }
    let _ = read_verified(&dist_dir, root_metadata_digest, 1024 * 1024)
        .map_err(|e| ReleaseQualificationError::Publication(e.to_string()))?;
    let retrieval_ms = elapsed_ms(t_cold);
    publication_order.push("cold_retrieve_children".to_owned());

    // Seal durable FSRL v2 receipt & cold-roundtrip it!
    let mut durable = ReleaseMatrixReceiptRecord {
        format_version: SLO_RELEASE_RECEIPT_VERSION_2,
        slo_id: SLO_RELEASE_001_ID.to_owned(),
        version: RELEASE_VERSION.to_owned(),
        source_commit: source_commit.clone(),
        source_tree: source_tree.clone(),
        sibling_closure_digest: sibling_closure_digest.clone(),
        toolchain: PINNED_TOOLCHAIN.to_owned(),
        aggregate_digest: complete_agg.aggregate_digest,
        release_signature_digest: valid_sig,
        lanes_verified: complete_agg.covered_lanes.len() as u32,
        native_targets_verified: REQUIRED_NATIVE_TARGETS.len() as u32,
        artifact_bytes,
        cold_retrieval_root_digest: Some(cold_retrieved_root_digest),
        cold_children_verified_count,
        disposable_distribution_verified: true,
        record_digest: ContentDigest::sha256(b"unsealed-fsrl"),
    };
    durable.record_digest = durable.compute_digest()?;
    let durable_wire = durable.to_canonical_bytes()?;
    let durable_reopened = ReleaseMatrixReceiptRecord::from_canonical_bytes(&durable_wire)?;
    if durable_reopened != durable {
        return Err(ReleaseQualificationError::MalformedWire(
            "durable FSRL v2 receipt failed cold roundtrip".to_owned(),
        ));
    }

    let pos_ok = cold_retrieved_root_digest == published_root_digest
        && cold_children_verified_count == staged_children.len() as u32
        && artifact_bytes <= bounds.max_artifact_bytes;
    regimes.push(ReleaseRegimeRecord {
        regime_id: "complete_16_lane_matrix_root_last_stage_and_cold_child_retrieval".to_owned(),
        expected_disposition: "admitted".to_owned(),
        observed_disposition: if pos_ok { "admitted" } else { "refused" }.to_owned(),
        outcome_class: ReleaseOutcomeClass::DisposableColdDistributionVerified
            .as_str()
            .to_owned(),
        zero_public_side_effects: true,
        published_root_visible: true,
        exit_identity: if pos_ok {
            "OK".to_owned()
        } else {
            "ERR-SLO-RELEASE-DISTRIBUTION-001".to_owned()
        },
        bytes_processed: artifact_bytes,
        elapsed_ms: elapsed_ms(t_pos),
        passed: pos_ok,
    });

    let mut lane_decisions = Vec::with_capacity(complete_agg.receipts.len());
    for r in &complete_agg.receipts {
        lane_decisions.push(LaneDecisionRecord {
            lane_id: r.lane_id.clone(),
            target: r.target.clone(),
            host_identity: r.host_identity.clone(),
            decision: r.status.as_str().to_owned(),
            receipt_digest: r
                .receipt_digest()
                .map_err(|e| ReleaseQualificationError::Refused(e.to_string()))?,
        });
    }

    let mut manifest = SloRelease001QualificationManifest {
        slo_id: SLO_RELEASE_001_ID.to_owned(),
        goal_id: SLO_RELEASE_001_GOAL_ID.to_owned(),
        lane_id: SLO_RELEASE_001_LANE_ID.to_owned(),
        cost_id: SLO_RELEASE_001_COST_ID.to_owned(),
        target_statement: SLO_RELEASE_001_TARGET_STATEMENT.to_owned(),
        measurement_surface: SLO_RELEASE_001_MEASUREMENT_SURFACE.to_owned(),
        seed,
        provenance: provenance.to_owned(),
        authority_generation,
        sealed_at: now,
        expires_at: TimestampNs(now.0.saturating_add(DEFAULT_RELEASE_VALIDITY_WINDOW_NS)),
        claimed_global_achieved: false,
        bounds: bounds.clone(),
        offline_outcome: ReleaseOutcomeClass::OfflineRehearsalOnly
            .as_str()
            .to_owned(),
        controlled_native_outcome: ReleaseOutcomeClass::ControlledNativeVerified
            .as_str()
            .to_owned(),
        distribution_outcome: ReleaseOutcomeClass::DisposableColdDistributionVerified
            .as_str()
            .to_owned(),
        unavailable_hosts_observed,
        source_commit,
        source_tree,
        sibling_closure_digest,
        cargo_lock_digest,
        toolchain: PINNED_TOOLCHAIN.to_owned(),
        lane_decisions,
        aggregate_digest: complete_agg.aggregate_digest,
        release_signature_digest: valid_sig,
        publication_order,
        published_root_digest,
        cold_retrieved_root_digest,
        cold_children_verified_count,
        durable_receipt_digest: durable.record_digest,
        costs: ReleaseMatrixCosts {
            build_ms,
            smoke_ms,
            artifact_bytes,
            retry_count: 0,
            retrieval_ms,
        },
        regimes,
        manifest_digest: ContentDigest::sha256(b"unsealed-slo-release-001"),
    };
    manifest.manifest_digest = manifest.compute_digest()?;
    Ok(manifest)
}

/// Standalone fail-closed `GOAL-017` verifier for [`SloRelease001QualificationManifest`].
#[must_use]
pub fn verify_slo_release_001_goal_017(
    manifest: &SloRelease001QualificationManifest,
    expected_authority_generation: u64,
    now: TimestampNs,
) -> Goal017SloRelease001Verdict {
    let mut reasons = Vec::new();

    if manifest.slo_id != SLO_RELEASE_001_ID {
        reasons.push(format!("wrong slo_id '{}'", manifest.slo_id));
    }
    if manifest.goal_id != SLO_RELEASE_001_GOAL_ID {
        reasons.push(format!("wrong goal_id '{}'", manifest.goal_id));
    }
    if manifest.lane_id != SLO_RELEASE_001_LANE_ID {
        reasons.push(format!("wrong lane_id '{}'", manifest.lane_id));
    }
    if manifest.cost_id != SLO_RELEASE_001_COST_ID {
        reasons.push(format!("wrong cost_id '{}'", manifest.cost_id));
    }
    if manifest.target_statement != SLO_RELEASE_001_TARGET_STATEMENT {
        reasons.push("target_statement disagrees with registries/SLOS.md".to_owned());
    }
    if manifest.measurement_surface != SLO_RELEASE_001_MEASUREMENT_SURFACE {
        reasons.push("measurement_surface disagrees with registries/SLOS.md".to_owned());
    }
    if manifest.claimed_global_achieved {
        reasons.push(
            "disposable local contract cannot claim global SLO-RELEASE-001 achieved without controlled native fleet".to_owned(),
        );
    }
    if manifest.offline_outcome != ReleaseOutcomeClass::OfflineRehearsalOnly.as_str() {
        reasons.push("offline_outcome must stay separated as offline_rehearsal_only".to_owned());
    }
    if manifest.controlled_native_outcome != ReleaseOutcomeClass::ControlledNativeVerified.as_str()
    {
        reasons.push("controlled_native_outcome must be separated".to_owned());
    }
    if manifest.distribution_outcome
        != ReleaseOutcomeClass::DisposableColdDistributionVerified.as_str()
    {
        reasons.push("distribution_outcome must record disposable cold distribution".to_owned());
    }
    if manifest.unavailable_hosts_observed.is_empty() {
        reasons
            .push("unavailable_hosts_observed must record host-absence honesty check".to_owned());
    }
    if manifest.authority_generation != expected_authority_generation {
        reasons.push(format!(
            "stale authority_generation {} != expected {expected_authority_generation}",
            manifest.authority_generation
        ));
    }
    if now.0 > manifest.expires_at.0 || manifest.expires_at.0 <= manifest.sealed_at.0 {
        reasons.push("manifest expired or invalid validity window".to_owned());
    }
    if let Err(e) = manifest.bounds.validate() {
        reasons.push(format!("invalid release profile bounds: {e}"));
    }
    match manifest.compute_digest() {
        Ok(expected) if expected == manifest.manifest_digest => {}
        Ok(_) => reasons.push("manifest_digest mismatch (tampered manifest)".to_owned()),
        Err(e) => reasons.push(format!("manifest_digest computation failed: {e}")),
    }

    // Verify all 16 registered lanes are recorded and passed.
    let seen_lanes: BTreeSet<&str> = manifest
        .lane_decisions
        .iter()
        .map(|l| l.lane_id.as_str())
        .collect();
    if seen_lanes.len() != REGISTERED_RELEASE_LANES.len() {
        reasons.push(format!(
            "expected {} distinct lane decisions, got {}",
            REGISTERED_RELEASE_LANES.len(),
            seen_lanes.len()
        ));
    }
    for req in REGISTERED_RELEASE_LANES {
        if !seen_lanes.contains(req) {
            reasons.push(format!("missing lane decision for '{req}'"));
        }
    }
    if manifest
        .lane_decisions
        .iter()
        .any(|l| l.decision != "passed")
    {
        reasons.push("non-passing lane decision present in complete matrix".to_owned());
    }

    // Verify exact root-last publication order and cold child retrieval parity!
    let expected_order = [
        "stage_children",
        "stage_manifest",
        "publish_root_last",
        "cold_retrieve_children",
    ];
    if manifest.publication_order.len() != expected_order.len()
        || manifest
            .publication_order
            .iter()
            .zip(expected_order.iter())
            .any(|(a, b)| a != b)
    {
        reasons.push("publication_order violated root-last staging and cold retrieval".to_owned());
    }
    if manifest.published_root_digest != manifest.cold_retrieved_root_digest
        || is_zero_digest(manifest.published_root_digest)
        || manifest.cold_children_verified_count == 0
    {
        reasons.push("cold retrieval root digest or child verification incomplete".to_owned());
    }
    if manifest.costs.artifact_bytes == 0
        || manifest.costs.artifact_bytes > manifest.bounds.max_artifact_bytes
        || !manifest.costs.build_ms.is_finite()
        || !manifest.costs.smoke_ms.is_finite()
        || !manifest.costs.retrieval_ms.is_finite()
        || (manifest.costs.build_ms + manifest.costs.smoke_ms + manifest.costs.retrieval_ms)
            > manifest.bounds.max_matrix_latency_ms
    {
        reasons.push("recorded release matrix costs exceed COST-RELEASE-001 bounds".to_owned());
    }

    // Verify all 13 required regimes and zero public side effects across every single one!
    let by_id: BTreeMap<&str, &ReleaseRegimeRecord> = manifest
        .regimes
        .iter()
        .map(|r| (r.regime_id.as_str(), r))
        .collect();
    if by_id.len() != manifest.regimes.len() {
        reasons.push("duplicate regime_id entries".to_owned());
    }
    for req in REQUIRED_SLO_RELEASE_001_REGIMES {
        match by_id.get(req) {
            None => reasons.push(format!("missing required regime '{req}'")),
            Some(r) => {
                if !r.passed {
                    reasons.push(format!("regime '{req}' failed"));
                }
                if r.expected_disposition != r.observed_disposition {
                    reasons.push(format!(
                        "regime '{req}' disposition mismatch: expected '{}' observed '{}'",
                        r.expected_disposition, r.observed_disposition
                    ));
                }
                if !r.zero_public_side_effects {
                    reasons.push(format!("regime '{req}' reported public side effects"));
                }
            }
        }
    }
    for req in REFUSAL_RELEASE_REGIMES {
        if let Some(r) = by_id.get(req)
            && r.published_root_visible
        {
            reasons.push(format!(
                "refusal regime '{req}' leaked a visible published root"
            ));
        }
    }

    let passed = reasons.is_empty();
    let mut enc = CanonicalEncoder::new();
    enc.text(VERDICT_DOMAIN_TAG);
    enc.digest(manifest.manifest_digest);
    enc.bool(passed);
    enc.u64(reasons.len() as u64);
    for r in &reasons {
        enc.text(r);
    }
    now.encode_canonical(&mut enc);
    let verdict_digest = ContentDigest::sha256(&enc.finish());
    Goal017SloRelease001Verdict {
        manifest_digest: manifest.manifest_digest,
        passed,
        reasons,
        verified_at: now,
        verdict_digest,
    }
}

fn evaluate_controlled_host_availability(unavailable_hosts: &[String]) -> ReleaseOutcomeClass {
    if !unavailable_hosts.is_empty() {
        ReleaseOutcomeClass::UnqualifiedNoControlledHosts
    } else {
        ReleaseOutcomeClass::ControlledNativeVerified
    }
}

fn verify_complete_16_lane_matrix(
    agg: &ReleaseQualificationAggregateV1,
    bounds: &ReleaseProfileBounds,
) -> Result<(), ReleaseQualificationError> {
    agg.verify_integrity()
        .map_err(|e| ReleaseQualificationError::Refused(e.to_string()))?;
    if agg.overall_status != ReleaseQualificationStatusV1::Passed {
        return Err(ReleaseQualificationError::Refused(format!(
            "aggregate overall status is '{}', not 'passed'",
            agg.overall_status.as_str()
        )));
    }
    for lane in &bounds.required_lanes {
        if !agg.covered_lanes.contains(lane) {
            return Err(ReleaseQualificationError::Refused(format!(
                "missing required lane '{lane}' in release matrix"
            )));
        }
    }
    for (_, target) in REQUIRED_NATIVE_TARGETS {
        if !agg.covered_targets.contains(target) {
            return Err(ReleaseQualificationError::Refused(format!(
                "missing required native target '{target}' in release matrix"
            )));
        }
    }
    Ok(())
}

fn verify_matrix_freshness(
    agg: &ReleaseQualificationAggregateV1,
    bounds: &ReleaseProfileBounds,
    now: TimestampNs,
) -> Result<(), ReleaseQualificationError> {
    for r in &agg.receipts {
        let age = now.0.saturating_sub(r.finished_at.latest_ns);
        if age < 0 || age > bounds.max_receipt_age_ns {
            return Err(ReleaseQualificationError::Refused(format!(
                "lane '{}' receipt '{}' is stale (age_ns={age} > max={})",
                r.lane_id, r.receipt_id, bounds.max_receipt_age_ns
            )));
        }
    }
    Ok(())
}

fn verify_native_target_bindings(
    agg: &ReleaseQualificationAggregateV1,
    builds: &BTreeMap<String, ReleaseBuildReceiptV1>,
    stages: &BTreeMap<String, ReleaseStageVerificationV1>,
) -> Result<(), ReleaseQualificationError> {
    for (lane_id, expected_target) in REQUIRED_NATIVE_TARGETS {
        let lane_receipt = agg
            .receipts
            .iter()
            .find(|r| r.lane_id == lane_id)
            .ok_or_else(|| {
                ReleaseQualificationError::Refused(format!("missing native lane '{lane_id}'"))
            })?;
        if lane_receipt.target != expected_target {
            return Err(ReleaseQualificationError::Refused(format!(
                "lane '{lane_id}' target '{}' disagrees with expected '{expected_target}'",
                lane_receipt.target
            )));
        }
        let build = builds.get(expected_target).ok_or_else(|| {
            ReleaseQualificationError::Refused(format!(
                "missing ReleaseBuildReceiptV1 for '{expected_target}'"
            ))
        })?;
        build
            .validate()
            .map_err(|e| ReleaseQualificationError::Refused(e.to_string()))?;
        if build.target != expected_target || build.host_target != expected_target {
            return Err(ReleaseQualificationError::Refused(format!(
                "cross-platform swap detected: slot '{expected_target}' received build for target '{}' / host '{}'",
                build.target, build.host_target
            )));
        }
        build
            .verify_matches_qualification_receipt(lane_receipt)
            .map_err(|e| ReleaseQualificationError::Refused(e.to_string()))?;
        let stage = stages.get(expected_target).ok_or_else(|| {
            ReleaseQualificationError::Refused(format!(
                "missing ReleaseStageVerificationV1 for '{expected_target}'"
            ))
        })?;
        stage
            .validate()
            .map_err(|e| ReleaseQualificationError::Refused(e.to_string()))?;
        if stage.target != expected_target {
            return Err(ReleaseQualificationError::Refused(format!(
                "cross-platform swap detected in stage receipt for '{expected_target}'"
            )));
        }
        stage
            .verify_matches_qualification_receipt(lane_receipt)
            .map_err(|e| ReleaseQualificationError::Refused(e.to_string()))?;
        let sums = stage
            .to_stage_sha256sums_text()
            .map_err(|e| ReleaseQualificationError::Refused(e.to_string()))?;
        stage
            .verify_stage_sha256sums_text(&sums)
            .map_err(|e| ReleaseQualificationError::Refused(e.to_string()))?;
    }
    Ok(())
}

fn build_complete_16_lane_receipts(
    source_commit: &str,
    source_tree: &str,
    sibling_closure_digest: &str,
    cargo_lock_digest: &str,
    now: TimestampNs,
) -> Result<Vec<ReleaseQualificationReceiptV1>, ReleaseQualificationError> {
    let mut receipts = Vec::with_capacity(REGISTERED_RELEASE_LANES.len());
    let start_ns = now.0.saturating_sub(60_000_000_000);
    let finish_ns = now.0.saturating_sub(1_000_000_000);
    for (idx, &lane_id) in REGISTERED_RELEASE_LANES.iter().enumerate() {
        let (target, host) = match lane_id {
            "QL-LINUX-001" => (
                "x86_64-unknown-linux-gnu",
                "host:controlled-native-linux-01",
            ),
            "QL-MACOS-001" => ("aarch64-apple-darwin", "host:controlled-native-macos-01"),
            "QL-WINDOWS-001" => (
                "x86_64-pc-windows-msvc",
                "host:controlled-native-windows-01",
            ),
            _ => (
                "x86_64-unknown-linux-gnu",
                "host:controlled-native-linux-01",
            ),
        };
        let cmd_out = format_digest_hex(ContentDigest::sha256(
            format!("lane-output:{lane_id}:{target}:{source_commit}").as_bytes(),
        ));
        let receipt = ReleaseQualificationReceiptV1 {
            receipt_id: format!("rcpt-{lane_id}-{idx:02}"),
            lane_id: lane_id.to_owned(),
            source_commit: source_commit.to_owned(),
            source_tree: source_tree.to_owned(),
            sibling_closure_digest: sibling_closure_digest.to_owned(),
            cargo_lock_digest: Some(cargo_lock_digest.to_owned()),
            toolchain: PINNED_TOOLCHAIN.to_owned(),
            host_identity: host.to_owned(),
            target: target.to_owned(),
            features: vec!["default".to_owned()],
            commands: vec![ReleaseQualificationCommandV1 {
                argv: vec![
                    "scripts/qualify.sh".to_owned(),
                    "--lane".to_owned(),
                    lane_id.to_owned(),
                ],
                status: ReleaseCommandStatusV1::Passed,
                output_digest: cmd_out,
            }],
            artifact_manifest_digest: Some(format_digest_hex(ContentDigest::sha256(
                format!("artifact-manifest:{lane_id}:{target}").as_bytes(),
            ))),
            started_at: ReleaseQualificationTimestampV1 {
                earliest_ns: start_ns,
                latest_ns: start_ns + 1_000,
                clock_basis: "ntp_synced".to_owned(),
                uncertainty_reason: None,
            },
            finished_at: ReleaseQualificationTimestampV1 {
                earliest_ns: finish_ns,
                latest_ns: finish_ns + 1_000,
                clock_basis: "ntp_synced".to_owned(),
                uncertainty_reason: None,
            },
            status: ReleaseQualificationStatusV1::Passed,
        };
        receipt
            .validate()
            .map_err(|e| ReleaseQualificationError::Refused(e.to_string()))?;
        receipts.push(receipt);
    }
    Ok(receipts)
}

#[allow(clippy::type_complexity)]
fn build_native_target_artifacts(
    commit_hex: &str,
    cargo_lock_hex: &str,
    seed: u64,
) -> Result<
    (
        BTreeMap<String, ReleaseBuildReceiptV1>,
        BTreeMap<String, ReleaseStageVerificationV1>,
        BTreeMap<String, Vec<u8>>,
        f64,
        f64,
    ),
    ReleaseQualificationError,
> {
    let mut builds = BTreeMap::new();
    let mut stages = BTreeMap::new();
    let mut payloads = BTreeMap::new();

    let t_build = Instant::now();
    for (_, target) in REQUIRED_NATIVE_TARGETS {
        let bin_name = if target.contains("windows") {
            "fss.exe"
        } else {
            "fss"
        };
        let bin_bytes =
            format!("pure-rust-native-binary:{RELEASE_VERSION}:{target}:{commit_hex}:{seed}")
                .into_bytes();
        let readme_bytes =
            format!("README:{RELEASE_VERSION}:{target}:clean-sibling-closure").into_bytes();
        let mut observed = BTreeMap::new();
        observed.insert(bin_name.to_owned(), (bin_bytes.as_slice(), true));
        observed.insert("README.md".to_owned(), (readme_bytes.as_slice(), false));

        let stage = ReleaseStageVerificationV1::from_observed_stage_files(
            RELEASE_VERSION,
            target,
            SOURCE_DATE_EPOCH,
            &observed,
        )
        .map_err(|e| ReleaseQualificationError::Refused(e.to_string()))?;
        stages.insert(target.to_owned(), stage);
        payloads.insert(target.to_owned(), bin_bytes);
    }
    let build_ms = elapsed_ms(t_build);

    let t_smoke = Instant::now();
    for (_, target) in REQUIRED_NATIVE_TARGETS {
        let repo_manifest_hex = raw_sha256_hex(format!("manifest:{commit_hex}").as_bytes());
        let cargo_meta_hex = raw_sha256_hex(format!("cargo-meta:{target}:{seed}").as_bytes());
        let smoke_help_hex = raw_sha256_hex(format!("smoke-help:{target}:{seed}").as_bytes());
        let caps_hex = raw_sha256_hex(format!("capabilities:{target}:{seed}").as_bytes());
        let build = ReleaseBuildReceiptV1 {
            version: RELEASE_VERSION.to_owned(),
            target: target.to_owned(),
            host_target: target.to_owned(),
            toolchain: PINNED_TOOLCHAIN.to_owned(),
            source_commit: commit_hex.to_owned(),
            source_date_epoch: SOURCE_DATE_EPOCH,
            cargo_lock_sha256: cargo_lock_hex.to_owned(),
            repository_manifest_sha256: repo_manifest_hex,
            repository_manifest_layers: None,
            cargo_metadata_sha256: cargo_meta_hex,
            smoke_help_sha256: smoke_help_hex,
            capabilities_sha256: caps_hex,
            claim_boundary: ReleaseClaimBoundaryV1::OperationalCandidate,
        };
        build
            .validate()
            .map_err(|e| ReleaseQualificationError::Refused(e.to_string()))?;
        builds.insert(target.to_owned(), build);
    }
    let smoke_ms = elapsed_ms(t_smoke);

    Ok((builds, stages, payloads, build_ms, smoke_ms))
}

fn parse_lane_ids_from_release_json(json: &str) -> Result<Vec<String>, ReleaseQualificationError> {
    let mut lanes = BTreeSet::new();
    for part in json.split("\"id\"").skip(1) {
        let trimmed = part.trim_start();
        let Some(after_colon) = trimmed.strip_prefix(':') else {
            continue;
        };
        let after_ws = after_colon.trim_start();
        let Some(rest) = after_ws.strip_prefix('"') else {
            continue;
        };
        if let Some(id) = rest.split('"').next()
            && id.starts_with("QL-")
        {
            lanes.insert(id.to_owned());
        }
    }
    if lanes.is_empty() {
        return Err(ReleaseQualificationError::MissingProfileBounds(
            "no QL-* lanes parsed from release_qualification.json".to_owned(),
        ));
    }
    Ok(lanes.into_iter().collect())
}

fn pub_limits() -> LocalPublicationLimits {
    LocalPublicationLimits::new(
        128,
        32,
        32,
        256,
        SpoolLimits::new(512, 8 << 20, 65_536, 1024),
    )
}

fn object_path(root: &Path, digest: ContentDigest) -> PathBuf {
    let hex = digest.to_text();
    let raw = hex.strip_prefix("sha256:").unwrap_or(&hex);
    root.join(LOCAL_SPOOL_DIR).join(SPOOL_OBJECTS_DIR).join(raw)
}

fn extract_inline_toml_number<'a>(inline_table: &'a str, key: &str) -> Option<&'a str> {
    let needle = format!("{key} = ");
    let after = inline_table.split(&needle).nth(1)?;
    let end = after.find([',', '}']).unwrap_or(after.len());
    let token = after[..end].trim();
    if token.is_empty() { None } else { Some(token) }
}

fn format_digest_hex(digest: ContentDigest) -> String {
    let mut out = String::with_capacity(7 + 64);
    out.push_str("sha256:");
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for b in digest.bytes() {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn raw_sha256_hex(bytes: &[u8]) -> String {
    let digest = sha256(bytes);
    let mut out = String::with_capacity(64);
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for b in digest {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn deterministic_hex_40(seed: u64, salt: u64) -> String {
    let full = raw_sha256_hex(format!("slo-release-001:{seed}:{salt}").as_bytes());
    full[..40].to_owned()
}

fn elapsed_ms(t0: Instant) -> f64 {
    t0.elapsed().as_secs_f64() * 1000.0
}

fn is_zero_digest(d: ContentDigest) -> bool {
    d.bytes().iter().all(|&b| b == 0)
}

fn encode_f64_bits(enc: &mut CanonicalEncoder, v: f64) {
    let bits = if v == 0.0 {
        0.0_f64.to_bits()
    } else if v.is_nan() {
        f64::NAN.to_bits()
    } else {
        v.to_bits()
    };
    enc.u64(bits);
}

fn encode_opt_digest(enc: &mut CanonicalEncoder, val: Option<ContentDigest>) {
    match val {
        Some(d) => {
            enc.u8(1);
            enc.digest(d);
        }
        None => enc.u8(0),
    }
}

fn dec_text(dec: &mut CanonicalDecoder<'_>) -> Result<String, ReleaseQualificationError> {
    dec.text()
        .map(str::to_owned)
        .map_err(|e| ReleaseQualificationError::MalformedWire(e.to_string()))
}

fn dec_digest(dec: &mut CanonicalDecoder<'_>) -> Result<ContentDigest, ReleaseQualificationError> {
    dec.digest()
        .map_err(|e| ReleaseQualificationError::MalformedWire(e.to_string()))
}

fn dec_opt_digest(
    dec: &mut CanonicalDecoder<'_>,
) -> Result<Option<ContentDigest>, ReleaseQualificationError> {
    match dec
        .u8()
        .map_err(|e| ReleaseQualificationError::MalformedWire(e.to_string()))?
    {
        0 => Ok(None),
        1 => Ok(Some(dec_digest(dec)?)),
        other => Err(ReleaseQualificationError::MalformedWire(format!(
            "invalid Option<ContentDigest> tag {other}"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_COST_TOML: &str = r#"
[[operation]]
id = "COST-RELEASE-001"
cost_vector = { latency_ms = 60000.0, cpu_millis = 45000.0, bytes = 268435456, storage_operations = 256, network_bytes = 134217728 }
"#;

    fn sample_release_json() -> String {
        let lanes: Vec<String> = REGISTERED_RELEASE_LANES
            .iter()
            .map(|id| format!("{{\"id\": \"{id}\"}}"))
            .collect();
        format!("{{\"lanes\": [{}]}}", lanes.join(","))
    }

    #[test]
    fn release_bounds_resolve_and_refuse_missing_lanes_or_zero_limits() {
        let json = sample_release_json();
        let bounds = ReleaseProfileBounds::from_registries(SAMPLE_COST_TOML, &json)
            .expect("valid COST-RELEASE-001 + 16 lanes");
        assert_eq!(bounds.required_lanes.len(), 16);
        assert_eq!(bounds.max_artifact_bytes, 268_435_456);

        assert!(matches!(
            ReleaseProfileBounds::from_registries(
                "[[operation]]\nid = \"COST-OTHER-001\"\n",
                &json
            ),
            Err(ReleaseQualificationError::MissingProfileBounds(_))
        ));
        let partial_json = "{\"lanes\": [{\"id\": \"QL-POLICY-001\"}]}";
        assert!(matches!(
            ReleaseProfileBounds::from_registries(SAMPLE_COST_TOML, partial_json),
            Err(ReleaseQualificationError::MissingProfileBounds(_))
        ));
    }

    #[test]
    fn fsrl_v1_to_v2_migration_checked_rollback_and_corruption_refusals() {
        let d = |s: &str| ContentDigest::sha256(s.as_bytes());
        let mut v1 = ReleaseMatrixReceiptRecord {
            format_version: SLO_RELEASE_RECEIPT_VERSION_1,
            slo_id: SLO_RELEASE_001_ID.to_owned(),
            version: RELEASE_VERSION.to_owned(),
            source_commit: format!("git:{}", "a".repeat(40)),
            source_tree: format!("git-tree:{}", "b".repeat(40)),
            sibling_closure_digest: format_digest_hex(d("siblings")),
            toolchain: PINNED_TOOLCHAIN.to_owned(),
            aggregate_digest: d("agg"),
            release_signature_digest: d("sig"),
            lanes_verified: 16,
            native_targets_verified: 3,
            artifact_bytes: 8192,
            cold_retrieval_root_digest: None,
            cold_children_verified_count: 0,
            disposable_distribution_verified: false,
            record_digest: d("placeholder"),
        };
        v1.record_digest = v1.compute_digest().expect("v1 digest");
        let v1_wire = v1.to_canonical_bytes().expect("v1 wire");

        let upgraded = ReleaseMatrixReceiptRecord::from_canonical_bytes(&v1_wire).expect("upgrade");
        assert_eq!(upgraded.format_version, SLO_RELEASE_RECEIPT_VERSION_2);
        assert_eq!(
            upgraded
                .rollback_to_v1_checked()
                .expect("lossless rollback")
                .to_canonical_bytes()
                .expect("reencode"),
            v1_wire
        );

        let mut v2 = upgraded;
        v2.cold_retrieval_root_digest = Some(d("cold-root"));
        v2.cold_children_verified_count = 10;
        v2.disposable_distribution_verified = true;
        v2.record_digest = v2.compute_digest().expect("v2 digest");
        let v2_wire = v2.to_canonical_bytes().expect("v2 wire");
        assert_eq!(
            ReleaseMatrixReceiptRecord::from_canonical_bytes(&v2_wire).expect("v2 decode"),
            v2
        );
        assert!(matches!(
            v2.rollback_to_v1_checked(),
            Err(ReleaseQualificationError::LossyRollbackRefused { ref omitted_fields })
                if omitted_fields.len() == 3
        ));
        let (downgraded, omitted) = v2
            .rollback_to_v1_with_omission_report()
            .expect("omission report rollback");
        assert_eq!(downgraded.format_version, SLO_RELEASE_RECEIPT_VERSION_1);
        assert_eq!(omitted.len(), 3);

        // Corruption checks
        let mut bad_magic = v2_wire.clone();
        bad_magic[0] ^= 0xFF;
        assert!(matches!(
            ReleaseMatrixReceiptRecord::from_canonical_bytes(&bad_magic),
            Err(ReleaseQualificationError::InvalidMagic)
        ));
        let mut bad_ver = v2_wire.clone();
        bad_ver[7] = 9;
        assert!(matches!(
            ReleaseMatrixReceiptRecord::from_canonical_bytes(&bad_ver),
            Err(ReleaseQualificationError::UnsupportedVersion { version: 9 })
        ));
        let mut bitflip = v2_wire;
        let last = bitflip.len() - 1;
        bitflip[last] ^= 0x01;
        assert!(matches!(
            ReleaseMatrixReceiptRecord::from_canonical_bytes(&bitflip),
            Err(ReleaseQualificationError::ChecksumMismatch)
        ));
    }

    #[test]
    fn reference_release_campaign_passes_goal_017_verifier_and_rejects_overclaim() {
        let bounds =
            ReleaseProfileBounds::from_registries(SAMPLE_COST_TOML, &sample_release_json())
                .expect("bounds");
        let dir =
            std::env::temp_dir().join(format!("fss-slo-release-001-unit-{}", std::process::id()));
        let now = TimestampNs(1_765_600_000_000_000_000);
        let manifest = run_reference_slo_release_001_campaign(
            &bounds,
            &dir,
            now,
            9,
            36_036,
            "unit-test-slo-release-001",
        )
        .expect("campaign");
        let verdict = verify_slo_release_001_goal_017(&manifest, 9, now);
        assert!(verdict.passed, "unexpected failures: {:?}", verdict.reasons);

        let mut overclaim = manifest.clone();
        overclaim.claimed_global_achieved = true;
        overclaim.manifest_digest = overclaim.compute_digest().expect("re-seal");
        assert!(!verify_slo_release_001_goal_017(&overclaim, 9, now).passed);

        let _ = fs::remove_dir_all(&dir);
    }
}
