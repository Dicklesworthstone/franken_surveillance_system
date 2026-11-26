#![forbid(unsafe_code)]
//! FLDT-shaped `ClockEvidence` projection, long-session heartbeat discontinuity reporting,
//! and labeled camera/NVR clock disagreement detection (`VIT-019` / `fss-vit019-clock-witness-r6d9t`).
//!
//! ## Contract (`docs/VITTLES_FOOTAGE_PLANE_PLAN.md` §4b "Time")
//!
//! 1. **Node-owned witness:** Every probe receipt and multi-segment retained window is mapped
//!    to a widened UTC interval `[earliest_ns, latest_ns]` derived strictly from the site node's
//!    own `CLOCK_REALTIME`/`CLOCK_MONOTONIC` brackets and local NTP/chrony offset/uncertainty
//!    via [`ClockCorrelation`] and [`LocalNtpExchange`].
//! 2. **Vendor claims stay separate and unverified:** Camera and NVR timestamps
//!    ([`VendorClockClaim`]) remain explicitly tagged `ProvenanceClass::VendorClaimed`. They
//!    NEVER tighten, narrow, or override the node's own witness window. A camera or NVR lying
//!    about its clock surfaces as an explicit [`ClockAlignmentDisposition::VendorClockDisagreement`]
//!    with `KnowledgeState::Conflicted` and the exact out-of-window offset in nanoseconds.
//! 3. **Steps are reported, never absorbed:** The site node clock must slew rather than step
//!    after boot. A simulated wall-clock step or monotonic regression at any heartbeat emits a
//!    typed [`ClockDiscontinuityReport`] (`lease_fencing_required = true`), permanently fences
//!    the [`SiteClockSession`], and refuses all subsequent window mappings fail-closed.
//! 4. **Bounded & hygienic:** Bounded heartbeat and claim counts, zero DNS, zero ambient clock
//!    or network calls, and strict secret/PAN rejection with redacted `Debug` output.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use fss_core::json_input::{self, Value};
use fss_core::{CanonicalEncoder, ContentDigest, KnowledgeState, ProvenanceClass};

use super::clock::{
    ClockCorrelation, ClockCorrelationError, ClockSampleCheck, HostClockSample, UtcInterval,
};
use super::clock_proof::LocalNtpExchange;
use super::payment_zone::contains_pan_or_secret;
use super::{
    ClockOffsetDirection, ClockWitness, MAX_SITE_INPUT_BYTES, MAX_SITE_SOURCES,
    MIN_PLAUSIBLE_WALL_CLOCK_UNIX_NS, SiteManifest, SiteProbeReceipt, digest, identifier,
};

/// Canonical digest domain for an FLDT-shaped `ClockEvidence` record (`VIT-019`).
pub const SITE_CLOCK_EVIDENCE_DOMAIN: &str = "fss.site_clock_evidence.v1";

/// Canonical digest domain for an explicit site-node clock discontinuity report (`VIT-019`).
pub const SITE_CLOCK_DISCONTINUITY_DOMAIN: &str = "fss.site_clock_discontinuity.v1";

/// Canonical digest domain for a site-level clock-witness admission report (`fss site check-clock`, `VIT-019`).
pub const SITE_CLOCK_ADMISSION_DOMAIN: &str = "fss.site_clock_admission.v1";

/// Default POS-to-video join clock uncertainty bound (2.0 s per plan §5.2).
pub const DEFAULT_MAX_CLOCK_UNCERTAINTY_NS: u64 = 2_000_000_000;

/// Maximum heartbeats recorded in one bounded [`SiteClockSession`].
pub const MAX_SESSION_HEARTBEATS: usize = 256;

/// Maximum unverified vendor clock claims attached to one [`ClockEvidence`] evaluation.
pub const MAX_VENDOR_CLOCK_CLAIMS: usize = 8;

/// Maximum retained-window idempotency entries tracked inside one [`SiteClockSession`].
pub const MAX_SESSION_WINDOW_RECORDS: usize = 256;

/// Which upstream unverified device supplied a vendor-claimed timestamp.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VendorClockOrigin {
    /// Camera-reported wall clock (for example RTCP SR NTP, ONVIF `GetSystemDateAndTime`, or OSD).
    CameraClaim,
    /// Customer NVR or console reported wall clock (for example Profile G recording timestamp).
    NvrClaim,
}

impl VendorClockOrigin {
    /// Stable canonical machine spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CameraClaim => "camera_claim",
            Self::NvrClaim => "nvr_claim",
        }
    }

    /// Parses exact lowercase canonical vendor clock origin spelling.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "camera_claim" => Some(Self::CameraClaim),
            "nvr_claim" => Some(Self::NvrClaim),
            _ => None,
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::CameraClaim => 1,
            Self::NvrClaim => 2,
        }
    }
}

/// Separate, labeled, unverified camera or NVR clock claim. Never promoted to node witness truth.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VendorClockClaim {
    /// Whether this claim came from a camera or an upstream NVR/console.
    pub origin: VendorClockOrigin,
    /// Stable opaque claim label (e.g. `"onvif:system_datetime"`, `"rtcp:sr"`, `"nvr:segment_meta"`).
    pub label: String,
    /// Unverified Unix nanoseconds claimed by the camera or NVR.
    pub claimed_utc_ns: u64,
    /// Optional content digest of the raw upstream message carrying this claim (never raw media).
    pub raw_claim_digest: Option<ContentDigest>,
}

/// Direction of an unverified vendor clock claim relative to the node's own widened witness window.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VendorClockSkewDirection {
    /// Vendor clock lies inside the node's widened witness interval (no proven disagreement).
    WithinNodeWindow,
    /// Vendor clock claims an instant strictly earlier than `node_window.earliest_ns`.
    BehindNodeWindow,
    /// Vendor clock claims an instant strictly later than `node_window.latest_ns`.
    AheadOfNodeWindow,
}

impl VendorClockSkewDirection {
    /// Stable canonical machine spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::WithinNodeWindow => "within_node_window",
            Self::BehindNodeWindow => "behind_node_window",
            Self::AheadOfNodeWindow => "ahead_of_node_window",
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::WithinNodeWindow => 1,
            Self::BehindNodeWindow => 2,
            Self::AheadOfNodeWindow => 3,
        }
    }
}

/// Alignment disposition between one unverified vendor claim and the node's own witness window.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ClockAlignmentDisposition {
    /// Vendor claim falls inside the node's widened witness window; still NOT verified truth.
    ConsistentWithinWitness,
    /// Vendor claim contradicts the node's widened witness window; surfaced as labeled disagreement.
    VendorClockDisagreement,
}

impl ClockAlignmentDisposition {
    /// Stable canonical machine spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ConsistentWithinWitness => "consistent_within_witness",
            Self::VendorClockDisagreement => "vendor_clock_disagreement",
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::ConsistentWithinWitness => 1,
            Self::VendorClockDisagreement => 2,
        }
    }
}

/// Labeled comparison of one unverified camera/NVR clock claim against the site node's witness.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VendorClockComparison {
    /// Original unverified vendor claim (preserved verbatim).
    pub claim: VendorClockClaim,
    /// Explicit provenance of the vendor claim (always [`ProvenanceClass::VendorClaimed`]).
    pub vendor_provenance: ProvenanceClass,
    /// Comparison disposition (`ConsistentWithinWitness` or `VendorClockDisagreement`).
    pub disposition: ClockAlignmentDisposition,
    /// Skew direction relative to the node's widened window.
    pub skew_direction: VendorClockSkewDirection,
    /// Exact nanosecond distance outside the node's widened witness window (`0` iff within window).
    pub offset_outside_witness_ns: u64,
    /// Orthogonal knowledge state (`Estimated` if within window, `Conflicted` on disagreement).
    pub knowledge_state: KnowledgeState,
    /// Explicit invariant lock: vendor claims NEVER tighten or alter the node's witness window.
    pub narrowed_node_window: bool,
    /// Explicit invariant lock: vendor claims are NEVER promoted to node witness confidence.
    pub promoted_to_node_witness: bool,
}

/// Which FSS artifact carries an FLDT-shaped [`ClockEvidence`] record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ClockEvidenceTarget {
    /// One bounded `VIT-003` [`SiteProbeReceipt`].
    ProbeReceipt,
    /// One multi-segment or single-segment retained recording window.
    RetainedWindow,
}

impl ClockEvidenceTarget {
    /// Stable canonical machine spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ProbeReceipt => "probe_receipt",
            Self::RetainedWindow => "retained_window",
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::ProbeReceipt => 1,
            Self::RetainedWindow => 2,
        }
    }
}

/// FLDT-shaped `ClockEvidence` witness binding a probe receipt or retained window to a
/// widened UTC interval derived strictly from the site node's own clock correlation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ClockEvidence {
    /// Governing site identity.
    pub site_id: String,
    /// Governing source identity.
    pub source_id: String,
    /// Governing immutable source configuration generation.
    pub source_generation: u64,
    /// Canonical SHA-256 digest of the governing [`SiteManifest`].
    pub manifest_digest: ContentDigest,
    /// Whether this evidence annotates a probe receipt or a retained recording window.
    pub target: ClockEvidenceTarget,
    /// Canonical SHA-256 digest of the target probe receipt or retained window manifest root.
    pub target_digest: ContentDigest,
    /// Inclusive UTC interval widened by the node witness uncertainty (never narrowed by camera claims).
    pub utc_interval: UtcInterval,
    /// Anchor node [`ClockWitness`] carrying nominal wall time, monotonic anchor, NTP offset & uncertainty.
    pub witness: ClockWitness,
    /// Canonical SHA-256 digest of the local NTP/chrony synchronization exchange evidence.
    pub synchronization_source_digest: ContentDigest,
    /// Number of checked slewed heartbeats covering this session (`0` for a single probe receipt).
    pub heartbeat_count: u32,
    /// Labeled comparisons against any separate unverified camera or NVR clock claims.
    pub vendor_clock_comparisons: Vec<VendorClockComparison>,
    /// True iff any attached camera or NVR claim disagreed with the node's widened witness window.
    pub has_vendor_clock_disagreement: bool,
    /// Orthogonal knowledge state (`Estimated` nominal, `Conflicted` when vendor disagrees).
    pub knowledge_state: KnowledgeState,
    /// Provenance of the node's own witness (`ProvenanceClass::Observed`).
    pub node_witness_provenance: ProvenanceClass,
    /// Explicit invariant lock: camera/NVR claims are NEVER promoted to node witness truth (`false`).
    pub camera_clock_promoted: bool,
    /// Explicit invariant lock: this witness describes node observation time, not camera exposure (`false`).
    pub certifies_camera_exposure_time: bool,
    /// Canonical SHA-256 digest of this FLDT `ClockEvidence` record (`fss.site_clock_evidence.v1`).
    pub evidence_digest: ContentDigest,
}

impl ClockEvidence {
    /// Recomputes the canonical domain-separated SHA-256 identity of this `ClockEvidence`.
    #[must_use]
    pub fn compute_digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text(SITE_CLOCK_EVIDENCE_DOMAIN);
        enc.text(&self.site_id);
        enc.text(&self.source_id);
        enc.u64(self.source_generation);
        enc.digest(self.manifest_digest);
        enc.u8(self.target.tag());
        enc.digest(self.target_digest);
        enc.u64(self.utc_interval.earliest_ns);
        enc.u64(self.utc_interval.latest_ns);
        enc.u64(self.witness.wall_clock_unix_ns);
        enc.u64(self.witness.monotonic_ns);
        enc.u64(self.witness.ntp_offset_ns);
        enc.text(self.witness.ntp_offset_direction.as_str());
        enc.u64(self.witness.ntp_uncertainty_ns);
        enc.digest(self.synchronization_source_digest);
        enc.u32(self.heartbeat_count);
        enc.u64(self.vendor_clock_comparisons.len() as u64);
        for cmp in &self.vendor_clock_comparisons {
            enc.u8(cmp.claim.origin.tag());
            enc.text(&cmp.claim.label);
            enc.u64(cmp.claim.claimed_utc_ns);
            match cmp.claim.raw_claim_digest {
                Some(d) => {
                    enc.bool(true);
                    enc.digest(d);
                }
                None => enc.bool(false),
            }
            enc.text(cmp.vendor_provenance.as_str());
            enc.u8(cmp.disposition.tag());
            enc.u8(cmp.skew_direction.tag());
            enc.u64(cmp.offset_outside_witness_ns);
            enc.text(cmp.knowledge_state.as_str());
            enc.bool(cmp.narrowed_node_window);
            enc.bool(cmp.promoted_to_node_witness);
        }
        enc.bool(self.has_vendor_clock_disagreement);
        enc.text(self.knowledge_state.as_str());
        enc.text(self.node_witness_provenance.as_str());
        enc.bool(self.camera_clock_promoted);
        enc.bool(self.certifies_camera_exposure_time);
        ContentDigest::sha256(&enc.finish())
    }

    /// Secret-free, media-free single-line JSONL representation for audit and E2E logs.
    #[must_use]
    pub fn to_jsonl_line(&self) -> String {
        format!(
            "{{\"schema\":\"{SITE_CLOCK_EVIDENCE_DOMAIN}\",\"site_id\":\"{}\",\"source_id\":\"{}\",\"source_generation\":{},\"target\":\"{}\",\"earliest_ns\":{},\"latest_ns\":{},\"ntp_offset_ns\":{},\"ntp_offset_direction\":\"{}\",\"ntp_uncertainty_ns\":{},\"heartbeat_count\":{},\"vendor_claims\":{},\"has_vendor_clock_disagreement\":{},\"knowledge_state\":\"{}\",\"node_witness_provenance\":\"{}\",\"camera_clock_promoted\":{},\"certifies_camera_exposure_time\":{},\"evidence_digest\":\"{}\"}}",
            self.site_id,
            self.source_id,
            self.source_generation,
            self.target.as_str(),
            self.utc_interval.earliest_ns,
            self.utc_interval.latest_ns,
            self.witness.ntp_offset_ns,
            self.witness.ntp_offset_direction.as_str(),
            self.witness.ntp_uncertainty_ns,
            self.heartbeat_count,
            self.vendor_clock_comparisons.len(),
            self.has_vendor_clock_disagreement,
            self.knowledge_state.as_str(),
            self.node_witness_provenance.as_str(),
            self.camera_clock_promoted,
            self.certifies_camera_exposure_time,
            self.evidence_digest.to_text(),
        )
    }
}

/// Classification of a detected host-clock discontinuity (never silently absorbed).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ClockDiscontinuityKind {
    /// Local wall clock jumped outside the declared `max_drift_ppb` slew envelope.
    WallClockStep,
    /// Monotonic clock moved backwards or overlapped the previous sample bracket.
    MonotonicRegression,
}

impl ClockDiscontinuityKind {
    /// Stable canonical machine spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::WallClockStep => "wall_clock_step",
            Self::MonotonicRegression => "monotonic_regression",
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::WallClockStep => 1,
            Self::MonotonicRegression => 2,
        }
    }
}

/// Explicit, digest-bound discontinuity report emitted whenever a simulated or observed clock
/// step occurs. Signals FLDT's lease model to fence immediately rather than absorbing the jump.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ClockDiscontinuityReport {
    /// Governing site identity.
    pub site_id: String,
    /// Governing source identity.
    pub source_id: String,
    /// Governing immutable source configuration generation.
    pub source_generation: u64,
    /// Canonical SHA-256 digest of the governing [`SiteManifest`].
    pub manifest_digest: ContentDigest,
    /// Discontinuity class (`WallClockStep` or `MonotonicRegression`).
    pub kind: ClockDiscontinuityKind,
    /// Last accepted host sample prior to the discontinuity.
    pub previous_sample: HostClockSample,
    /// Offending host sample that contradicted continuity.
    pub offending_sample: HostClockSample,
    /// Signed wall-clock delta `offending.wall - previous.wall` in nanoseconds.
    pub signed_wall_delta_ns: i128,
    /// Signed monotonic-bracket delta `offending.mono_before - previous.mono_after` in nanoseconds.
    pub signed_monotonic_gap_ns: i128,
    /// Total valid heartbeats observed prior to the discontinuity.
    pub heartbeats_before_discontinuity: u32,
    /// Explicit fencing lock: FLDT leases MUST fence on a clock step (`true`).
    pub lease_fencing_required: bool,
    /// Explicit lock: this session is permanently invalidated and cannot be revived (`true`).
    pub session_permanently_invalidated: bool,
    /// Orthogonal knowledge state (`KnowledgeState::Stale`).
    pub knowledge_state: KnowledgeState,
    /// Canonical SHA-256 digest of this discontinuity report (`fss.site_clock_discontinuity.v1`).
    pub report_digest: ContentDigest,
}

impl ClockDiscontinuityReport {
    /// Recomputes the canonical domain-separated SHA-256 identity of this discontinuity report.
    #[must_use]
    pub fn compute_digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text(SITE_CLOCK_DISCONTINUITY_DOMAIN);
        enc.text(&self.site_id);
        enc.text(&self.source_id);
        enc.u64(self.source_generation);
        enc.digest(self.manifest_digest);
        enc.u8(self.kind.tag());
        enc.u64(self.previous_sample.monotonic_before_ns);
        enc.u64(self.previous_sample.wall_clock_unix_ns);
        enc.u64(self.previous_sample.monotonic_after_ns);
        enc.u64(self.offending_sample.monotonic_before_ns);
        enc.u64(self.offending_sample.wall_clock_unix_ns);
        enc.u64(self.offending_sample.monotonic_after_ns);
        enc.bytes(&self.signed_wall_delta_ns.to_be_bytes());
        enc.bytes(&self.signed_monotonic_gap_ns.to_be_bytes());
        enc.u32(self.heartbeats_before_discontinuity);
        enc.bool(self.lease_fencing_required);
        enc.bool(self.session_permanently_invalidated);
        enc.text(self.knowledge_state.as_str());
        ContentDigest::sha256(&enc.finish())
    }

    /// Secret-free, media-free single-line JSONL representation for audit and E2E logs.
    #[must_use]
    pub fn to_jsonl_line(&self) -> String {
        format!(
            "{{\"schema\":\"{SITE_CLOCK_DISCONTINUITY_DOMAIN}\",\"site_id\":\"{}\",\"source_id\":\"{}\",\"source_generation\":{},\"kind\":\"{}\",\"signed_wall_delta_ns\":{},\"signed_monotonic_gap_ns\":{},\"heartbeats_before_discontinuity\":{},\"lease_fencing_required\":{},\"session_permanently_invalidated\":{},\"knowledge_state\":\"{}\",\"report_digest\":\"{}\"}}",
            self.site_id,
            self.source_id,
            self.source_generation,
            self.kind.as_str(),
            self.signed_wall_delta_ns,
            self.signed_monotonic_gap_ns,
            self.heartbeats_before_discontinuity,
            self.lease_fencing_required,
            self.session_permanently_invalidated,
            self.knowledge_state.as_str(),
            self.report_digest.to_text(),
        )
    }
}

/// Non-collapsing outcome of recording a session heartbeat on [`SiteClockSession`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum HeartbeatOutcome {
    /// Sample remained inside the declared `max_drift_ppb` slew envelope.
    SlewedWithinPolicy(ClockSampleCheck),
    /// A wall-clock step or monotonic regression was detected; session is permanently fenced.
    DiscontinuityDetected(ClockDiscontinuityReport),
}

/// Typed, payload-free errors for FLDT `ClockEvidence` and `SiteClockSession` operations.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ClockEvidenceError {
    /// Governing `SiteManifest` failed validation.
    InvalidManifest,
    /// Supplied receipt or session does not match manifest site/digest.
    StaleManifest,
    /// Target `source_id` is absent from the governing manifest.
    UnknownSource,
    /// Supplied `source_generation` does not match `SiteSource::generation`.
    StaleGeneration,
    /// Receipt has no attached `clock_evidence` witness (`None` is an explicit gap).
    MissingClockWitness,
    /// Receipt failed validation or `utc_window()` refused overflow/bounds.
    InvalidProbeReceipt,
    /// Malformed vendor claim, invalid identifier, or reversed window coordinates.
    InvalidInput(&'static str),
    /// Sensitive data (PAN, credential URI, private key, or secret marker) rejected.
    SensitiveDataRejected,
    /// Count ceiling exceeded (vendor claims, heartbeats, or window records).
    LimitExceeded,
    /// Duplicate `idempotency_key` submitted with different window coordinates or root digest.
    IdempotencyConflict,
    /// Underlying local-daemon NTP exchange validation failed.
    InvalidExchange,
    /// Underlying [`ClockCorrelation`] rejected sample/bounds/expiration/invalidation.
    Correlation(ClockCorrelationError),
}

impl ClockEvidenceError {
    /// Stable diagnostic code without echoing untrusted text.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::InvalidManifest | Self::StaleManifest => "ERR-SITE-CLOCK-STALE-MANIFEST-001",
            Self::UnknownSource => "ERR-SITE-CLOCK-UNKNOWN-SOURCE-001",
            Self::StaleGeneration => "ERR-SITE-CLOCK-STALE-GENERATION-001",
            Self::MissingClockWitness => "ERR-SITE-CLOCK-MISSING-WITNESS-001",
            Self::InvalidProbeReceipt => "ERR-SITE-CLOCK-PROBE-RECEIPT-001",
            Self::InvalidInput(_) => "ERR-SITE-CLOCK-INPUT-001",
            Self::SensitiveDataRejected => "ERR-SITE-CLOCK-SENSITIVE-001",
            Self::LimitExceeded => "ERR-SITE-CLOCK-LIMIT-001",
            Self::IdempotencyConflict => "ERR-SITE-CLOCK-IDEMPOTENCY-001",
            Self::InvalidExchange => "ERR-SITE-CLOCK-EXCHANGE-001",
            Self::Correlation(_) => "ERR-SITE-CLOCK-CORRELATION-001",
        }
    }
}

impl fmt::Display for ClockEvidenceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {self:?}", self.code())
    }
}

impl std::error::Error for ClockEvidenceError {}

impl From<ClockCorrelationError> for ClockEvidenceError {
    fn from(err: ClockCorrelationError) -> Self {
        Self::Correlation(err)
    }
}

/// Evaluates one separate unverified camera or NVR clock claim against a node's widened UTC window.
///
/// The node's `node_window` is NEVER tightened or altered. Any claim outside `[earliest_ns, latest_ns]`
/// is explicitly labeled [`ClockAlignmentDisposition::VendorClockDisagreement`] with
/// `KnowledgeState::Conflicted` and the exact out-of-window nanosecond offset.
pub fn evaluate_vendor_clock_claim(
    node_window: UtcInterval,
    claim: VendorClockClaim,
) -> Result<VendorClockComparison, ClockEvidenceError> {
    if node_window.earliest_ns > node_window.latest_ns {
        return Err(ClockEvidenceError::InvalidInput("node_window"));
    }
    if contains_pan_or_secret(&claim.label) {
        return Err(ClockEvidenceError::SensitiveDataRejected);
    }
    identifier(&claim.label, "label")
        .map_err(|_| ClockEvidenceError::InvalidInput("claim_label"))?;
    if let Some(d) = claim.raw_claim_digest {
        digest(d).map_err(|_| ClockEvidenceError::InvalidInput("raw_claim_digest"))?;
    }
    let (disposition, skew_direction, offset_outside_witness_ns, knowledge_state) =
        if claim.claimed_utc_ns < node_window.earliest_ns {
            (
                ClockAlignmentDisposition::VendorClockDisagreement,
                VendorClockSkewDirection::BehindNodeWindow,
                node_window.earliest_ns - claim.claimed_utc_ns,
                KnowledgeState::Conflicted,
            )
        } else if claim.claimed_utc_ns > node_window.latest_ns {
            (
                ClockAlignmentDisposition::VendorClockDisagreement,
                VendorClockSkewDirection::AheadOfNodeWindow,
                claim.claimed_utc_ns - node_window.latest_ns,
                KnowledgeState::Conflicted,
            )
        } else {
            (
                ClockAlignmentDisposition::ConsistentWithinWitness,
                VendorClockSkewDirection::WithinNodeWindow,
                0,
                KnowledgeState::Estimated,
            )
        };
    Ok(VendorClockComparison {
        claim,
        vendor_provenance: ProvenanceClass::VendorClaimed,
        disposition,
        skew_direction,
        offset_outside_witness_ns,
        knowledge_state,
        narrowed_node_window: false,
        promoted_to_node_witness: false,
    })
}

/// Maps a validated [`SiteProbeReceipt`] carrying `clock_evidence` to an FLDT-shaped [`ClockEvidence`],
/// preserving any separate unverified camera/NVR clock claims without tightening the witness window.
pub fn build_probe_clock_evidence(
    manifest: &SiteManifest,
    receipt: &SiteProbeReceipt,
    vendor_claims: &[VendorClockClaim],
) -> Result<ClockEvidence, ClockEvidenceError> {
    manifest
        .validate()
        .map_err(|_| ClockEvidenceError::InvalidManifest)?;
    let manifest_digest = manifest
        .digest()
        .map_err(|_| ClockEvidenceError::InvalidManifest)?;
    if receipt.site_id != manifest.site_id || receipt.manifest_digest != manifest_digest {
        return Err(ClockEvidenceError::StaleManifest);
    }
    let source = manifest
        .sources
        .iter()
        .find(|s| s.source_id == receipt.source_id)
        .ok_or(ClockEvidenceError::UnknownSource)?;
    if receipt.source_generation != source.generation {
        return Err(ClockEvidenceError::StaleGeneration);
    }
    receipt
        .validate_for(manifest)
        .map_err(|_| ClockEvidenceError::InvalidProbeReceipt)?;
    let witness = receipt
        .clock_evidence
        .ok_or(ClockEvidenceError::MissingClockWitness)?;
    let (earliest_ns, latest_ns) = receipt
        .utc_window()
        .ok_or(ClockEvidenceError::InvalidProbeReceipt)?;
    let utc_interval = UtcInterval {
        earliest_ns,
        latest_ns,
    };
    let receipt_digest = receipt
        .digest()
        .map_err(|_| ClockEvidenceError::InvalidProbeReceipt)?;
    let sync_source_digest = match &receipt.clock_observation {
        Some(obs) => obs
            .source_digest()
            .map_err(|_| ClockEvidenceError::InvalidProbeReceipt)?,
        None => {
            // Legacy supplied witness without embedded raw SNTP bytes: bind deterministically to witness fields.
            let mut enc = CanonicalEncoder::new();
            enc.text("fss.site_clock_witness_legacy_anchor.v1");
            enc.u64(witness.wall_clock_unix_ns);
            enc.u64(witness.monotonic_ns);
            enc.u64(witness.ntp_offset_ns);
            enc.text(witness.ntp_offset_direction.as_str());
            enc.u64(witness.ntp_uncertainty_ns);
            ContentDigest::sha256(&enc.finish())
        }
    };
    assemble_clock_evidence(
        manifest.site_id.clone(),
        source.source_id.clone(),
        source.generation,
        manifest_digest,
        ClockEvidenceTarget::ProbeReceipt,
        receipt_digest,
        utc_interval,
        witness,
        sync_source_digest,
        0,
        vendor_claims,
    )
}

/// Bounded session-scoped site clock monitor pairing session start, periodic heartbeats, session end,
/// and multi-segment retained-window UTC mappings with immediate discontinuity fencing.
pub struct SiteClockSession {
    site_id: String,
    source_id: String,
    source_generation: u64,
    manifest_digest: ContentDigest,
    correlation: ClockCorrelation,
    heartbeats: Vec<HostClockSample>,
    discontinuity: Option<ClockDiscontinuityReport>,
    ended: bool,
    window_records: BTreeMap<String, (ContentDigest, ClockEvidence)>,
}

impl fmt::Debug for SiteClockSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SiteClockSession")
            .field("source_generation", &self.source_generation)
            .field("heartbeats", &self.heartbeats.len())
            .field("invalidated", &self.correlation.is_invalidated())
            .field("ended", &self.ended)
            .finish_non_exhaustive()
    }
}

impl SiteClockSession {
    /// Starts a site clock session from a verified local-daemon [`LocalNtpExchange`] bound to an
    /// immutable `(site_id, source_id, source_generation, manifest_digest)` tuple.
    pub fn from_local_ntp_exchange(
        manifest: &SiteManifest,
        source_id: &str,
        expected_source_generation: u64,
        exchange: &LocalNtpExchange,
    ) -> Result<Self, ClockEvidenceError> {
        let correlation = exchange
            .correlation()
            .map_err(|_| ClockEvidenceError::InvalidExchange)?;
        Self::new(manifest, source_id, expected_source_generation, correlation)
    }

    /// Starts a site clock session from an already-checked [`ClockCorrelation`].
    pub fn new(
        manifest: &SiteManifest,
        source_id: &str,
        expected_source_generation: u64,
        correlation: ClockCorrelation,
    ) -> Result<Self, ClockEvidenceError> {
        manifest
            .validate()
            .map_err(|_| ClockEvidenceError::InvalidManifest)?;
        if contains_pan_or_secret(source_id) {
            return Err(ClockEvidenceError::SensitiveDataRejected);
        }
        let manifest_digest = manifest
            .digest()
            .map_err(|_| ClockEvidenceError::InvalidManifest)?;
        let source = manifest
            .sources
            .iter()
            .find(|s| s.source_id == source_id)
            .ok_or(ClockEvidenceError::UnknownSource)?;
        if source.generation != expected_source_generation {
            return Err(ClockEvidenceError::StaleGeneration);
        }
        Ok(Self {
            site_id: manifest.site_id.clone(),
            source_id: source.source_id.clone(),
            source_generation: source.generation,
            manifest_digest,
            correlation,
            heartbeats: Vec::new(),
            discontinuity: None,
            ended: false,
            window_records: BTreeMap::new(),
        })
    }

    /// Number of valid slewed heartbeats recorded so far.
    #[must_use]
    pub fn heartbeat_count(&self) -> u32 {
        self.heartbeats.len() as u32
    }

    /// Returns `true` if a discontinuity permanently fenced this session.
    #[must_use]
    pub const fn is_fenced(&self) -> bool {
        self.discontinuity.is_some() || self.correlation.is_invalidated()
    }

    /// Returns the discontinuity report if this session was fenced by a clock step or regression.
    #[must_use]
    pub fn discontinuity_report(&self) -> Option<&ClockDiscontinuityReport> {
        self.discontinuity.as_ref()
    }

    /// Records a periodic heartbeat or session-end host clock sample.
    ///
    /// Slews within `max_drift_ppb` return [`HeartbeatOutcome::SlewedWithinPolicy`].
    /// A simulated or real wall-clock step or monotonic regression is NEVER silently absorbed:
    /// it permanently invalidates the session and returns [`HeartbeatOutcome::DiscontinuityDetected`]
    /// with a signed [`ClockDiscontinuityReport`] (`lease_fencing_required = true`).
    pub fn record_heartbeat(
        &mut self,
        sample: HostClockSample,
    ) -> Result<HeartbeatOutcome, ClockEvidenceError> {
        if self.ended {
            return Err(ClockEvidenceError::InvalidInput("session_ended"));
        }
        if let Some(existing) = &self.discontinuity {
            return Ok(HeartbeatOutcome::DiscontinuityDetected(existing.clone()));
        }
        if self.heartbeats.len() >= MAX_SESSION_HEARTBEATS {
            return Err(ClockEvidenceError::LimitExceeded);
        }
        let previous = self.correlation.last_sample();
        match self.correlation.observe_later_sample(sample) {
            Ok(check) => {
                self.heartbeats.push(sample);
                Ok(HeartbeatOutcome::SlewedWithinPolicy(check))
            }
            Err(ClockCorrelationError::WallClockDiscontinuity) => {
                let report = self.build_discontinuity_report(
                    ClockDiscontinuityKind::WallClockStep,
                    previous,
                    sample,
                );
                self.discontinuity = Some(report.clone());
                Ok(HeartbeatOutcome::DiscontinuityDetected(report))
            }
            Err(ClockCorrelationError::MonotonicDiscontinuity) => {
                let report = self.build_discontinuity_report(
                    ClockDiscontinuityKind::MonotonicRegression,
                    previous,
                    sample,
                );
                self.discontinuity = Some(report.clone());
                Ok(HeartbeatOutcome::DiscontinuityDetected(report))
            }
            Err(other) => Err(ClockEvidenceError::Correlation(other)),
        }
    }

    /// Records the final session-end host clock sample and closes the session to further heartbeats.
    pub fn finish_session(
        &mut self,
        terminal_sample: HostClockSample,
    ) -> Result<HeartbeatOutcome, ClockEvidenceError> {
        let outcome = self.record_heartbeat(terminal_sample)?;
        self.ended = true;
        Ok(outcome)
    }

    /// Maps a retained multi-segment recording window `[window_start_monotonic_ns, window_end_monotonic_ns]`
    /// to an FLDT-shaped [`ClockEvidence`] widened by the session's uncertainty and drift envelope.
    ///
    /// Enforces manifest/generation freshness, idempotency on `idempotency_key`, and fails closed
    /// with `ClockCorrelationError::Invalidated` if any discontinuity fenced this session!
    #[allow(clippy::too_many_arguments)]
    pub fn map_retained_window(
        &mut self,
        manifest: &SiteManifest,
        expected_source_generation: u64,
        window_manifest_root: ContentDigest,
        window_start_monotonic_ns: u64,
        window_end_monotonic_ns: u64,
        vendor_claims: &[VendorClockClaim],
        idempotency_key: &str,
    ) -> Result<ClockEvidence, ClockEvidenceError> {
        manifest
            .validate()
            .map_err(|_| ClockEvidenceError::InvalidManifest)?;
        let manifest_digest = manifest
            .digest()
            .map_err(|_| ClockEvidenceError::InvalidManifest)?;
        if manifest.site_id != self.site_id || manifest_digest != self.manifest_digest {
            return Err(ClockEvidenceError::StaleManifest);
        }
        let source = manifest
            .sources
            .iter()
            .find(|s| s.source_id == self.source_id)
            .ok_or(ClockEvidenceError::UnknownSource)?;
        if source.generation != self.source_generation
            || expected_source_generation != self.source_generation
        {
            return Err(ClockEvidenceError::StaleGeneration);
        }
        if contains_pan_or_secret(idempotency_key) {
            return Err(ClockEvidenceError::SensitiveDataRejected);
        }
        identifier(idempotency_key, "idempotency_key")
            .map_err(|_| ClockEvidenceError::InvalidInput("idempotency_key"))?;
        digest(window_manifest_root)
            .map_err(|_| ClockEvidenceError::InvalidInput("window_manifest_root"))?;
        if window_start_monotonic_ns > window_end_monotonic_ns {
            return Err(ClockEvidenceError::InvalidInput("window_monotonic_order"));
        }

        // Compute deterministic request fingerprint for idempotency fencing.
        let req_fp = window_request_fingerprint(
            window_manifest_root,
            window_start_monotonic_ns,
            window_end_monotonic_ns,
            vendor_claims,
        );
        if let Some((recorded_fp, existing)) = self.window_records.get(idempotency_key) {
            if *recorded_fp != req_fp {
                return Err(ClockEvidenceError::IdempotencyConflict);
            }
            return Ok(existing.clone());
        }
        if self.window_records.len() >= MAX_SESSION_WINDOW_RECORDS {
            return Err(ClockEvidenceError::LimitExceeded);
        }

        // Project both endpoints conservatively through the live correlation (fails closed if fenced!).
        let start_interval = self.correlation.project(window_start_monotonic_ns)?;
        let end_interval = self.correlation.project(window_end_monotonic_ns)?;
        let anchor_witness = self.correlation.witness_at(window_start_monotonic_ns)?;
        let utc_interval = UtcInterval {
            earliest_ns: start_interval.earliest_ns,
            latest_ns: end_interval.latest_ns,
        };
        if utc_interval.earliest_ns < MIN_PLAUSIBLE_WALL_CLOCK_UNIX_NS
            || utc_interval.earliest_ns > utc_interval.latest_ns
        {
            return Err(ClockEvidenceError::Correlation(
                ClockCorrelationError::UncertaintyLimit,
            ));
        }

        let evidence = assemble_clock_evidence(
            self.site_id.clone(),
            self.source_id.clone(),
            self.source_generation,
            self.manifest_digest,
            ClockEvidenceTarget::RetainedWindow,
            window_manifest_root,
            utc_interval,
            anchor_witness,
            self.correlation.source_digest(),
            self.heartbeat_count(),
            vendor_claims,
        )?;
        self.window_records
            .insert(idempotency_key.to_owned(), (req_fp, evidence.clone()));
        Ok(evidence)
    }

    fn build_discontinuity_report(
        &self,
        kind: ClockDiscontinuityKind,
        previous_sample: HostClockSample,
        offending_sample: HostClockSample,
    ) -> ClockDiscontinuityReport {
        let signed_wall_delta_ns = i128::from(offending_sample.wall_clock_unix_ns)
            - i128::from(previous_sample.wall_clock_unix_ns);
        let signed_monotonic_gap_ns = i128::from(offending_sample.monotonic_before_ns)
            - i128::from(previous_sample.monotonic_after_ns);
        let heartbeats_before = self.heartbeat_count();

        let mut report = ClockDiscontinuityReport {
            site_id: self.site_id.clone(),
            source_id: self.source_id.clone(),
            source_generation: self.source_generation,
            manifest_digest: self.manifest_digest,
            kind,
            previous_sample,
            offending_sample,
            signed_wall_delta_ns,
            signed_monotonic_gap_ns,
            heartbeats_before_discontinuity: heartbeats_before,
            lease_fencing_required: true,
            session_permanently_invalidated: true,
            knowledge_state: KnowledgeState::Stale,
            report_digest: ContentDigest::sha256(b"pending"),
        };
        report.report_digest = report.compute_digest();
        report
    }
}

#[allow(clippy::too_many_arguments)]
fn assemble_clock_evidence(
    site_id: String,
    source_id: String,
    source_generation: u64,
    manifest_digest: ContentDigest,
    target: ClockEvidenceTarget,
    target_digest: ContentDigest,
    utc_interval: UtcInterval,
    witness: ClockWitness,
    synchronization_source_digest: ContentDigest,
    heartbeat_count: u32,
    vendor_claims: &[VendorClockClaim],
) -> Result<ClockEvidence, ClockEvidenceError> {
    if vendor_claims.len() > MAX_VENDOR_CLOCK_CLAIMS {
        return Err(ClockEvidenceError::LimitExceeded);
    }
    let mut comparisons = Vec::with_capacity(vendor_claims.len());
    let mut has_disagreement = false;
    for claim in vendor_claims {
        let cmp = evaluate_vendor_clock_claim(utc_interval, claim.clone())?;
        if cmp.disposition == ClockAlignmentDisposition::VendorClockDisagreement {
            has_disagreement = true;
        }
        comparisons.push(cmp);
    }
    let knowledge_state = if has_disagreement {
        KnowledgeState::Conflicted
    } else {
        KnowledgeState::Estimated
    };
    let mut evidence = ClockEvidence {
        site_id,
        source_id,
        source_generation,
        manifest_digest,
        target,
        target_digest,
        utc_interval,
        witness,
        synchronization_source_digest,
        heartbeat_count,
        vendor_clock_comparisons: comparisons,
        has_vendor_clock_disagreement: has_disagreement,
        knowledge_state,
        node_witness_provenance: ProvenanceClass::Observed,
        camera_clock_promoted: false,
        certifies_camera_exposure_time: false,
        evidence_digest: ContentDigest::sha256(b"pending"),
    };
    evidence.evidence_digest = evidence.compute_digest();
    Ok(evidence)
}

fn window_request_fingerprint(
    window_manifest_root: ContentDigest,
    start_mono: u64,
    end_mono: u64,
    vendor_claims: &[VendorClockClaim],
) -> ContentDigest {
    let mut enc = CanonicalEncoder::new();
    enc.text("fss.site_clock_window_req_fp.v1");
    enc.digest(window_manifest_root);
    enc.u64(start_mono);
    enc.u64(end_mono);
    enc.u64(vendor_claims.len() as u64);
    for c in vendor_claims {
        enc.u8(c.origin.tag());
        enc.text(&c.label);
        enc.u64(c.claimed_utc_ns);
        match c.raw_claim_digest {
            Some(d) => {
                enc.bool(true);
                enc.digest(d);
            }
            None => enc.bool(false),
        }
    }
    ContentDigest::sha256(&enc.finish())
}

/// Convenience helper verifying whether a [`ClockWitness`]'s stated offset direction and uncertainty
/// satisfy the POS-to-video join bound (for example, `<= 2_000_000_000` ns per plan §5.2).
#[must_use]
pub const fn witness_meets_uncertainty_bound(
    witness: &ClockWitness,
    max_uncertainty_ns: u64,
) -> bool {
    let _ = match witness.ntp_offset_direction {
        ClockOffsetDirection::Ahead => 0u8,
        ClockOffsetDirection::Behind => 1u8,
    };
    witness.ntp_uncertainty_ns > 0 && witness.ntp_uncertainty_ns <= max_uncertainty_ns
}

/// Site-level clock-witness admission report produced by [`evaluate_site_clock_admission`] (`VIT-019`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SiteClockAdmissionReport {
    /// Governing site identity.
    pub site_id: String,
    /// Governing manifest generation.
    pub manifest_generation: u64,
    /// Canonical SHA-256 digest of the governing [`SiteManifest`].
    pub manifest_digest: ContentDigest,
    /// Maximum NTP witness uncertainty enforced across every admitted source (nanoseconds).
    pub max_uncertainty_ns: u64,
    /// True iff any evaluated source carried a labeled camera/NVR clock disagreement.
    pub has_vendor_clock_disagreement: bool,
    /// Aggregate orthogonal knowledge state (`Estimated` or `Conflicted` on vendor disagreement).
    pub knowledge_state: KnowledgeState,
    /// Ordered per-source FLDT-shaped [`ClockEvidence`] records (in manifest order).
    pub admitted_sources: Vec<ClockEvidence>,
    /// Canonical SHA-256 decision digest (`fss.site_clock_admission.v1`).
    pub decision_digest: ContentDigest,
}

/// Parses a bounded JSON array of separate unverified camera/NVR clock claims grouped by `source_id`.
///
/// Rejects unknown fields, malformed integers or digests, excessive per-source counts, and
/// embedded credentials or PANs without echoing untrusted text.
pub fn parse_vendor_clock_claims(
    bytes: &[u8],
) -> Result<BTreeMap<String, Vec<VendorClockClaim>>, ClockEvidenceError> {
    if bytes.len() > MAX_SITE_INPUT_BYTES {
        return Err(ClockEvidenceError::LimitExceeded);
    }
    let raw = std::str::from_utf8(bytes).map_err(|_| ClockEvidenceError::InvalidInput("utf8"))?;
    let value = json_input::parse(raw).map_err(|_| ClockEvidenceError::InvalidInput("json"))?;
    let items = value
        .array()
        .ok_or(ClockEvidenceError::InvalidInput("vendor_claims"))?;
    if items.len() > MAX_SITE_SOURCES.saturating_mul(MAX_VENDOR_CLOCK_CLAIMS) {
        return Err(ClockEvidenceError::LimitExceeded);
    }
    let allowed = [
        "source_id",
        "origin",
        "label",
        "claimed_utc_ns",
        "raw_claim_digest",
    ];
    let mut grouped: BTreeMap<String, Vec<VendorClockClaim>> = BTreeMap::new();
    for item in items {
        let fields = item
            .object()
            .ok_or(ClockEvidenceError::InvalidInput("vendor_claim_object"))?;
        if fields.keys().any(|k| !allowed.contains(&k.as_str())) {
            return Err(ClockEvidenceError::InvalidInput("unknown_field"));
        }
        let source_id = fields
            .get("source_id")
            .and_then(Value::text)
            .ok_or(ClockEvidenceError::InvalidInput("source_id"))?;
        if contains_pan_or_secret(source_id) {
            return Err(ClockEvidenceError::SensitiveDataRejected);
        }
        identifier(source_id, "source_id")
            .map_err(|_| ClockEvidenceError::InvalidInput("source_id"))?;

        let origin_raw = fields
            .get("origin")
            .and_then(Value::text)
            .ok_or(ClockEvidenceError::InvalidInput("origin"))?;
        if contains_pan_or_secret(origin_raw) {
            return Err(ClockEvidenceError::SensitiveDataRejected);
        }
        let origin = VendorClockOrigin::parse(origin_raw)
            .ok_or(ClockEvidenceError::InvalidInput("origin"))?;

        let label = fields
            .get("label")
            .and_then(Value::text)
            .ok_or(ClockEvidenceError::InvalidInput("label"))?;
        if contains_pan_or_secret(label) {
            return Err(ClockEvidenceError::SensitiveDataRejected);
        }
        identifier(label, "label").map_err(|_| ClockEvidenceError::InvalidInput("label"))?;

        let claimed_utc_ns = parse_canonical_u64(fields, "claimed_utc_ns")?;

        let raw_claim_digest = match fields.get("raw_claim_digest") {
            None | Some(Value::Null) => None,
            Some(v) => {
                let text = v
                    .text()
                    .ok_or(ClockEvidenceError::InvalidInput("raw_claim_digest"))?;
                if contains_pan_or_secret(text) {
                    return Err(ClockEvidenceError::SensitiveDataRejected);
                }
                let parsed = ContentDigest::parse(text)
                    .map_err(|_| ClockEvidenceError::InvalidInput("raw_claim_digest"))?;
                if parsed.to_text() != text {
                    return Err(ClockEvidenceError::InvalidInput("raw_claim_digest"));
                }
                digest(parsed).map_err(|_| ClockEvidenceError::InvalidInput("raw_claim_digest"))?;
                Some(parsed)
            }
        };

        let entry = grouped.entry(source_id.to_owned()).or_default();
        if entry.len() >= MAX_VENDOR_CLOCK_CLAIMS {
            return Err(ClockEvidenceError::LimitExceeded);
        }
        entry.push(VendorClockClaim {
            origin,
            label: label.to_owned(),
            claimed_utc_ns,
            raw_claim_digest,
        });
    }
    Ok(grouped)
}

fn parse_canonical_u64(
    fields: &BTreeMap<String, Value>,
    name: &'static str,
) -> Result<u64, ClockEvidenceError> {
    let Some(Value::Number(raw)) = fields.get(name) else {
        return Err(ClockEvidenceError::InvalidInput(name));
    };
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ClockEvidenceError::InvalidInput(name));
    }
    let parsed: u64 = raw
        .parse()
        .map_err(|_| ClockEvidenceError::InvalidInput(name))?;
    if parsed.to_string() != *raw {
        return Err(ClockEvidenceError::InvalidInput(name));
    }
    Ok(parsed)
}

/// Evaluates clock-witness admission atomically across the manifest (or an explicit `--source`
/// subset), enforcing non-missing node clock witnesses, `max_uncertainty_ns`, manifest/generation
/// bindings, and separate labeled vendor-clock comparisons without tightening node bounds.
pub fn evaluate_site_clock_admission(
    manifest: &SiteManifest,
    receipts: &[SiteProbeReceipt],
    vendor_claims: &BTreeMap<String, Vec<VendorClockClaim>>,
    max_uncertainty_ns: u64,
    source_ids: Option<&[String]>,
) -> Result<SiteClockAdmissionReport, (Option<usize>, ClockEvidenceError)> {
    manifest
        .validate()
        .map_err(|_| (None, ClockEvidenceError::InvalidManifest))?;
    let manifest_digest = manifest
        .digest()
        .map_err(|_| (None, ClockEvidenceError::InvalidManifest))?;
    if max_uncertainty_ns == 0 {
        return Err((None, ClockEvidenceError::InvalidInput("max_uncertainty_ns")));
    }

    let manifest_indices: BTreeMap<&str, usize> = manifest
        .sources
        .iter()
        .enumerate()
        .map(|(idx, src)| (src.source_id.as_str(), idx))
        .collect();

    for claim_source in vendor_claims.keys() {
        if !manifest_indices.contains_key(claim_source.as_str()) {
            return Err((None, ClockEvidenceError::UnknownSource));
        }
    }

    if receipts.len() > MAX_SITE_SOURCES {
        return Err((None, ClockEvidenceError::LimitExceeded));
    }
    let mut receipts_by_source: BTreeMap<&str, &SiteProbeReceipt> = BTreeMap::new();
    for receipt in receipts {
        if receipt.site_id != manifest.site_id || receipt.manifest_digest != manifest_digest {
            return Err((None, ClockEvidenceError::StaleManifest));
        }
        if !manifest_indices.contains_key(receipt.source_id.as_str()) {
            return Err((None, ClockEvidenceError::UnknownSource));
        }
        if receipts_by_source
            .insert(receipt.source_id.as_str(), receipt)
            .is_some()
        {
            return Err((None, ClockEvidenceError::InvalidProbeReceipt));
        }
    }

    let selected_indices: Vec<usize> = match source_ids {
        None => (0..manifest.sources.len()).collect(),
        Some(requested) => {
            if requested.is_empty() || requested.len() > MAX_SITE_SOURCES {
                return Err((None, ClockEvidenceError::InvalidInput("source_ids")));
            }
            let mut seen = BTreeSet::new();
            let mut indices = Vec::with_capacity(requested.len());
            for id in requested {
                if !seen.insert(id.as_str()) {
                    return Err((None, ClockEvidenceError::InvalidInput("duplicate_source")));
                }
                let idx = *manifest_indices
                    .get(id.as_str())
                    .ok_or((None, ClockEvidenceError::UnknownSource))?;
                indices.push(idx);
            }
            indices.sort_unstable();
            indices
        }
    };

    let mut admitted_sources = Vec::with_capacity(selected_indices.len());
    let mut has_disagreement = false;
    for idx in selected_indices {
        let source = &manifest.sources[idx];
        let receipt = receipts_by_source
            .get(source.source_id.as_str())
            .copied()
            .ok_or((Some(idx), ClockEvidenceError::InvalidProbeReceipt))?;
        let claims = vendor_claims
            .get(source.source_id.as_str())
            .map_or(&[][..], Vec::as_slice);
        let evidence =
            build_probe_clock_evidence(manifest, receipt, claims).map_err(|e| (Some(idx), e))?;
        if !witness_meets_uncertainty_bound(&evidence.witness, max_uncertainty_ns) {
            return Err((
                Some(idx),
                ClockEvidenceError::Correlation(ClockCorrelationError::UncertaintyLimit),
            ));
        }
        if evidence.has_vendor_clock_disagreement {
            has_disagreement = true;
        }
        admitted_sources.push(evidence);
    }

    let knowledge_state = if has_disagreement {
        KnowledgeState::Conflicted
    } else {
        KnowledgeState::Estimated
    };

    let mut enc = CanonicalEncoder::new();
    enc.text(SITE_CLOCK_ADMISSION_DOMAIN);
    enc.text(&manifest.site_id);
    enc.u64(manifest.generation);
    enc.digest(manifest_digest);
    enc.u64(max_uncertainty_ns);
    enc.bool(has_disagreement);
    enc.text(knowledge_state.as_str());
    enc.u64(admitted_sources.len() as u64);
    for ev in &admitted_sources {
        enc.digest(ev.evidence_digest);
    }
    let decision_digest = ContentDigest::sha256(&enc.finish());

    Ok(SiteClockAdmissionReport {
        site_id: manifest.site_id.clone(),
        manifest_generation: manifest.generation,
        manifest_digest,
        max_uncertainty_ns,
        has_vendor_clock_disagreement: has_disagreement,
        knowledge_state,
        admitted_sources,
        decision_digest,
    })
}
