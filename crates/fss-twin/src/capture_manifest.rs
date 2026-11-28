#![forbid(unsafe_code)]
//! Drone and manual property-capture mission manifest (`FSS-093` / `fss-x4a.18.1`;
//! `INV-016`, `INV-019`, `INV-054`, `INV-056`, `INV-064`).
//!
//! ## Architectural guarantees
//!
//! - **Hand-audited canonical binary wire format (zero Serde!):** Length-prefixed big-endian
//!   encoding with explicit magic header `FSSCMAN1` and pinned `format_version = 1`. Unknown
//!   future versions, trailing bytes, out-of-range fields, and digest tampering fail closed.
//! - **Measured scale anchors required (`INV-019`):** Sealing a capture manifest requires at
//!   least one explicit physical [`ScaleAnchorSpec`] with millimeter distance and uncertainty
//!   bounds so downstream reconstruction never silently guesses metric scale.
//! - **Privacy exclusion enforcement (`INV-054`, `INV-056`):** Owner-declared
//!   [`PrivacyExclusionZone`]s (neighbor property, private interiors) are canonically sorted
//!   and MUST be attested as masked (`privacy_masks_applied = true`) on every completed media
//!   binding before completion succeeds.
//! - **Tombstoned immutability:** Stable `manifest_id`s are never renumbered; superseded or
//!   revoked manifests transition to explicit `Superseded` or `Tombstoned` terminal records.
//! - **Zero flight-control or coverage authority:** A capture manifest plans human/manual
//!   property capture only (`grants_flight_control_authority = false`, `certifies_coverage = false`).

use std::collections::BTreeSet;
use std::fmt;

use fss_core::{CanonicalEncoder, ContentDigest, DigestAlgorithm, TimestampNs};

/// Registered digest domain for drone/manual capture mission manifests
/// (`SCHEMA-DOMAIN-TWIN-CAPTURE-MANIFEST-001`).
pub const CAPTURE_MISSION_MANIFEST_DOMAIN: &str = "fss.twin.capture_mission_manifest.v1";

/// Exact binary wire magic prefix for hand-audited canonical encoding.
pub const CAPTURE_MANIFEST_WIRE_MAGIC: &[u8; 8] = b"FSSCMAN1";

/// Current canonical format version (unknown versions fail closed!).
pub const CAPTURE_MANIFEST_FORMAT_VERSION: u16 = 1;

/// Maximum serialized canonical manifest size (256 KiB).
pub const MAX_MANIFEST_WIRE_BYTES: usize = 256 * 1024;

/// Hard maximum number of capture segments per mission manifest.
pub const MAX_MANIFEST_SEGMENTS: usize = 64;
/// Hard maximum number of measured physical scale anchors per mission manifest.
pub const MAX_MANIFEST_SCALE_ANCHORS: usize = 32;
/// Hard maximum number of owner-declared privacy exclusion zones per mission manifest.
pub const MAX_MANIFEST_PRIVACY_ZONES: usize = 32;
/// Hard maximum number of completed media bindings per mission manifest.
pub const MAX_MANIFEST_MEDIA_BINDINGS: usize = 256;
/// Hard maximum UTF-8 byte length for segment, anchor, and zone labels.
pub const MAX_MANIFEST_LABEL_BYTES: usize = 128;
/// Hard maximum UTF-8 byte length for lifecycle transition or revocation reasons.
pub const MAX_MANIFEST_REASON_BYTES: usize = 512;

/// Owner-operated physical capture platform class (never autonomous flight control!).
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum CapturePlatformKind {
    /// Handheld phone/camera walkthrough around the property.
    HandheldWalkthrough,
    /// Fixed tripod survey sweep from discrete ground stations.
    FixedTripodSweep,
    /// Owner-piloted manual drone flight under explicit property authorization.
    ManualDroneFlight,
    /// Elevated telescoping pole-mounted camera rig.
    PoleMountedRig,
}

impl CapturePlatformKind {
    /// Canonical tag byte.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::HandheldWalkthrough => 1,
            Self::FixedTripodSweep => 2,
            Self::ManualDroneFlight => 3,
            Self::PoleMountedRig => 4,
        }
    }

    /// Decodes a canonical tag byte.
    pub fn from_tag(tag: u8) -> Result<Self, CaptureManifestError> {
        match tag {
            1 => Ok(Self::HandheldWalkthrough),
            2 => Ok(Self::FixedTripodSweep),
            3 => Ok(Self::ManualDroneFlight),
            4 => Ok(Self::PoleMountedRig),
            _ => Err(CaptureManifestError::InvalidWireFormat(
                "unknown platform tag",
            )),
        }
    }
}

/// Immutable lifecycle state of a capture mission manifest (superseded entries remain tombstoned).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ManifestLifecycleState {
    /// Editable planning draft prior to owner sealing.
    Draft,
    /// Sealed immutable plan authorized for manual capture acquisition.
    SealedForAcquisition,
    /// Completed capture linked to immutable retained source media roots.
    CompletedWithEvidence,
    /// Permanently superseded by a newer generation manifest (ID never renumbered!).
    Superseded {
        /// Canonical digest of the superseding manifest generation.
        replaced_by: ContentDigest,
    },
    /// Permanently tombstoned / withdrawn (retained for auditability).
    Tombstoned {
        /// Secret-free withdrawal reason.
        reason: String,
    },
}

impl ManifestLifecycleState {
    /// Canonical discriminant byte.
    #[must_use]
    pub const fn tag(&self) -> u8 {
        match self {
            Self::Draft => 1,
            Self::SealedForAcquisition => 2,
            Self::CompletedWithEvidence => 3,
            Self::Superseded { .. } => 4,
            Self::Tombstoned { .. } => 5,
        }
    }
}

/// Measured physical scale reference anchor preventing silent metric guessing (`INV-019`).
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct ScaleAnchorSpec {
    /// Stable anchor identifier (e.g. `"anchor:driveway-width"`).
    pub anchor_id: String,
    /// Physical description label.
    pub label: String,
    /// Measured physical distance in millimeters (`10..=1_000_000`, i.e. 1 cm..1 km).
    pub distance_mm: u32,
    /// Declared measurement uncertainty in millimeters (`1..=distance_mm / 2`).
    pub uncertainty_mm: u32,
}

impl ScaleAnchorSpec {
    /// Validates scale anchor bounds.
    pub fn validate(&self) -> Result<(), CaptureManifestError> {
        validate_label("anchor_id", &self.anchor_id)?;
        validate_label("anchor_label", &self.label)?;
        if !(10..=1_000_000).contains(&self.distance_mm) {
            return Err(CaptureManifestError::InvalidField(
                "distance_mm must be in 10..=1_000_000",
            ));
        }
        if self.uncertainty_mm == 0 || self.uncertainty_mm > self.distance_mm / 2 {
            return Err(CaptureManifestError::InvalidField(
                "uncertainty_mm must be in 1..=distance_mm/2",
            ));
        }
        Ok(())
    }
}

/// Owner-declared privacy exclusion zone (neighbor lots, windows, private interiors; `INV-054`).
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct PrivacyExclusionZone {
    /// Stable zone identifier (e.g. `"excl:neighbor-west-yard"`).
    pub zone_id: String,
    /// Human-readable rationale.
    pub reason: String,
    /// Must always be `true` to force masking/cropping before reconstruction admission.
    pub mask_required: bool,
}

impl PrivacyExclusionZone {
    /// Validates privacy exclusion zone invariants.
    pub fn validate(&self) -> Result<(), CaptureManifestError> {
        validate_label("zone_id", &self.zone_id)?;
        validate_reason("exclusion_reason", &self.reason)?;
        if !self.mask_required {
            return Err(CaptureManifestError::PrivacyConstraintViolation(
                "privacy exclusion zone cannot set mask_required=false",
            ));
        }
        Ok(())
    }
}

/// Planned capture route segment specifying overlap, keyframe density, and elevation envelope.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct CaptureSegmentPlan {
    /// Stable segment identifier (e.g. `"seg:01-front-perimeter"`).
    pub segment_id: String,
    /// Logical property zone covered by this segment.
    pub zone_label: String,
    /// Minimum planned image overlap in parts-per-million (`500_000..=950_000`, i.e. 50%–95%).
    pub min_overlap_ppm: u32,
    /// Minimum target keyframes for reconstruction stability (`3..=10_000`).
    pub min_keyframes: u32,
    /// Minimum planned camera elevation in millimeters relative to site datum.
    pub min_elevation_mm: i32,
    /// Maximum planned camera elevation in millimeters (`>= min_elevation_mm`, `<= 120_000` = 120m).
    pub max_elevation_mm: i32,
    /// Declared camera/lens profile label (e.g. `"wide-24mm-fixed-focus"`).
    pub camera_profile: String,
}

impl CaptureSegmentPlan {
    /// Validates physical and reconstruction-stability bounds.
    pub fn validate(&self) -> Result<(), CaptureManifestError> {
        validate_label("segment_id", &self.segment_id)?;
        validate_label("zone_label", &self.zone_label)?;
        validate_label("camera_profile", &self.camera_profile)?;
        if !(500_000..=950_000).contains(&self.min_overlap_ppm) {
            return Err(CaptureManifestError::InvalidField(
                "min_overlap_ppm must be in 500_000..=950_000",
            ));
        }
        if !(3..=10_000).contains(&self.min_keyframes) {
            return Err(CaptureManifestError::InvalidField(
                "min_keyframes must be in 3..=10_000",
            ));
        }
        if self.min_elevation_mm < -50_000
            || self.max_elevation_mm > 120_000
            || self.min_elevation_mm > self.max_elevation_mm
        {
            return Err(CaptureManifestError::InvalidField(
                "elevation bounds outside -50m..=120m or inverted",
            ));
        }
        Ok(())
    }
}

/// Content-addressed link binding a completed capture segment to retained source media (`INV-016`).
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct CapturedMediaBinding {
    /// Planned segment ID this media satisfies.
    pub segment_id: String,
    /// Immutable SHA-256 content root of the retained source import.
    pub media_root_digest: ContentDigest,
    /// Retained frame/keyframe count (`>= 1`).
    pub frame_count: u32,
    /// Declared capture start timestamp (monotonic `<= captured_end_ns`).
    pub captured_start_ns: TimestampNs,
    /// Declared capture end timestamp.
    pub captured_end_ns: TimestampNs,
    /// Explicit attestation that all declared [`PrivacyExclusionZone`] masks were applied.
    pub privacy_masks_applied: bool,
}

/// Canonical drone / manual capture mission manifest (`SCHEMA-DOMAIN-TWIN-CAPTURE-MANIFEST-001`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CaptureMissionManifest {
    /// Pinned format version (`CAPTURE_MANIFEST_FORMAT_VERSION == 1`).
    pub format_version: u16,
    /// Stable immutable manifest ID (never renumbered!).
    pub manifest_id: String,
    /// Monotone generation (`>= 1`).
    pub manifest_generation: u64,
    /// Owning property site ID.
    pub site_id: String,
    /// Acting owner/operator principal label.
    pub principal: String,
    /// Manual/drone capture platform class.
    pub platform: CapturePlatformKind,
    /// Explicit lifecycle state.
    pub lifecycle: ManifestLifecycleState,
    /// Non-zero SHA-256 owner property-capture authorization digest.
    pub owner_authorization_digest: ContentDigest,
    /// Canonically sorted privacy exclusion zones (`INV-054`).
    pub privacy_exclusions: Vec<PrivacyExclusionZone>,
    /// Canonically sorted physical scale anchors (`INV-019`).
    pub scale_anchors: Vec<ScaleAnchorSpec>,
    /// Canonically sorted capture route segments (`1..=64`).
    pub segments: Vec<CaptureSegmentPlan>,
    /// Canonically sorted retained media bindings (populated on completion).
    pub captured_bindings: Vec<CapturedMediaBinding>,
    /// Creation timestamp.
    pub created_at: TimestampNs,
    /// Last lifecycle transition timestamp (`>= created_at`).
    pub updated_at: TimestampNs,
    /// Always `false`: manifests NEVER grant autonomous flight control authority.
    pub grants_flight_control_authority: bool,
    /// Always `false`: manifests NEVER certify surveillance coverage.
    pub certifies_coverage: bool,
    /// Canonical SHA-256 digest under [`CAPTURE_MISSION_MANIFEST_DOMAIN`].
    pub manifest_digest: ContentDigest,
}

/// Parameters for drafting a new [`CaptureMissionManifest`].
#[derive(Clone, Debug)]
pub struct DraftCaptureManifestParams {
    /// Stable immutable manifest ID.
    pub manifest_id: String,
    /// Monotone generation (`>= 1`).
    pub manifest_generation: u64,
    /// Owning property site ID.
    pub site_id: String,
    /// Acting principal label.
    pub principal: String,
    /// Capture platform kind.
    pub platform: CapturePlatformKind,
    /// Non-zero owner property-capture authorization digest.
    pub owner_authorization_digest: ContentDigest,
    /// Owner-declared privacy exclusion zones.
    pub privacy_exclusions: Vec<PrivacyExclusionZone>,
    /// Measured physical scale anchors.
    pub scale_anchors: Vec<ScaleAnchorSpec>,
    /// Planned capture route segments.
    pub segments: Vec<CaptureSegmentPlan>,
    /// Creation timestamp.
    pub created_at: TimestampNs,
}

/// Typed fail-closed errors emitted by [`CaptureMissionManifest`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CaptureManifestError {
    /// Structural field validation error.
    InvalidField(&'static str),
    /// Duplicate segment, scale anchor, or privacy exclusion ID.
    DuplicateIdentifier(&'static str),
    /// Owner authorization digest was zero or missing.
    MissingOwnerAuthorization,
    /// Privacy exclusion mask requirement violated (`INV-054`).
    PrivacyConstraintViolation(&'static str),
    /// Scale anchor requirement missing (`INV-019`).
    MissingScaleAnchor,
    /// Invalid lifecycle state transition.
    InvalidLifecycleTransition(&'static str),
    /// Media binding referenced an unknown segment or failed temporal/keyframe checks.
    InvalidMediaBinding(&'static str),
    /// Unknown/unsupported binary format version (forward compatibility fails closed!).
    UnsupportedVersion(u16),
    /// Canonical binary wire format malformed or trailing bytes present.
    InvalidWireFormat(&'static str),
    /// Digest mismatch or constitutional authority-flag tampering detected.
    DigestTampered,
}

impl CaptureManifestError {
    /// Registered stable error identity.
    #[must_use]
    pub const fn stable_id(&self) -> &'static str {
        match self {
            Self::MissingOwnerAuthorization | Self::PrivacyConstraintViolation(_) => {
                "ERR-AUTH-DENIED-001"
            }
            Self::UnsupportedVersion(_) => "ERR-SCHEMA-VERSION-UNSUPPORTED-001",
            Self::InvalidField(_)
            | Self::DuplicateIdentifier(_)
            | Self::MissingScaleAnchor
            | Self::InvalidLifecycleTransition(_)
            | Self::InvalidMediaBinding(_)
            | Self::InvalidWireFormat(_)
            | Self::DigestTampered => "ERR-OP-EXECUTION-FAILED-001",
        }
    }
}

impl fmt::Display for CaptureManifestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {:?}", self.stable_id(), self)
    }
}

impl std::error::Error for CaptureManifestError {}

impl CaptureMissionManifest {
    /// Creates and canonicalizes a new `Draft` capture mission manifest.
    pub fn draft(params: DraftCaptureManifestParams) -> Result<Self, CaptureManifestError> {
        let mut manifest = Self {
            format_version: CAPTURE_MANIFEST_FORMAT_VERSION,
            manifest_id: params.manifest_id,
            manifest_generation: params.manifest_generation,
            site_id: params.site_id,
            principal: params.principal,
            platform: params.platform,
            lifecycle: ManifestLifecycleState::Draft,
            owner_authorization_digest: params.owner_authorization_digest,
            privacy_exclusions: params.privacy_exclusions,
            scale_anchors: params.scale_anchors,
            segments: params.segments,
            captured_bindings: Vec::new(),
            created_at: params.created_at,
            updated_at: params.created_at,
            grants_flight_control_authority: false,
            certifies_coverage: false,
            manifest_digest: ContentDigest::sha256(b""),
        };
        manifest.privacy_exclusions.sort();
        manifest.scale_anchors.sort();
        manifest.segments.sort();
        manifest.validate_structure()?;
        manifest.manifest_digest = compute_manifest_digest(&manifest);
        Ok(manifest)
    }

    /// Transitions `Draft -> SealedForAcquisition` after checking scale anchors and owner authorization.
    pub fn seal_for_acquisition(&self, now: TimestampNs) -> Result<Self, CaptureManifestError> {
        if self.lifecycle != ManifestLifecycleState::Draft {
            return Err(CaptureManifestError::InvalidLifecycleTransition(
                "only Draft manifests can be sealed for acquisition",
            ));
        }
        if now < self.updated_at {
            return Err(CaptureManifestError::InvalidField("timestamp regressed"));
        }
        if self.scale_anchors.is_empty() {
            return Err(CaptureManifestError::MissingScaleAnchor);
        }
        let mut next = self.clone();
        next.lifecycle = ManifestLifecycleState::SealedForAcquisition;
        next.updated_at = now;
        next.validate_structure()?;
        next.manifest_digest = compute_manifest_digest(&next);
        Ok(next)
    }

    /// Transitions `SealedForAcquisition -> CompletedWithEvidence`, verifying every media binding
    /// against declared segments, keyframe minimums, and privacy-exclusion mask attestations.
    pub fn record_completion(
        &self,
        mut bindings: Vec<CapturedMediaBinding>,
        now: TimestampNs,
    ) -> Result<Self, CaptureManifestError> {
        if self.lifecycle != ManifestLifecycleState::SealedForAcquisition {
            return Err(CaptureManifestError::InvalidLifecycleTransition(
                "only SealedForAcquisition manifests can record completion",
            ));
        }
        if now < self.updated_at {
            return Err(CaptureManifestError::InvalidField("timestamp regressed"));
        }
        if bindings.is_empty() || bindings.len() > MAX_MANIFEST_MEDIA_BINDINGS {
            return Err(CaptureManifestError::InvalidMediaBinding(
                "bindings must contain 1..=256 entries",
            ));
        }
        bindings.sort();
        let zero = ContentDigest::new(DigestAlgorithm::Sha256, [0_u8; 32]);
        let has_exclusions = !self.privacy_exclusions.is_empty();

        for b in &bindings {
            let Some(seg) = self.segments.iter().find(|s| s.segment_id == b.segment_id) else {
                return Err(CaptureManifestError::InvalidMediaBinding(
                    "binding references undeclared segment_id",
                ));
            };
            if b.media_root_digest == zero {
                return Err(CaptureManifestError::InvalidMediaBinding(
                    "zero media_root_digest forbidden",
                ));
            }
            if b.frame_count < seg.min_keyframes {
                return Err(CaptureManifestError::InvalidMediaBinding(
                    "captured frame_count below segment min_keyframes",
                ));
            }
            if b.captured_end_ns < b.captured_start_ns {
                return Err(CaptureManifestError::InvalidMediaBinding(
                    "captured_end_ns precedes captured_start_ns",
                ));
            }
            if has_exclusions && !b.privacy_masks_applied {
                return Err(CaptureManifestError::PrivacyConstraintViolation(
                    "privacy exclusion zones require privacy_masks_applied=true",
                ));
            }
        }

        let mut next = self.clone();
        next.lifecycle = ManifestLifecycleState::CompletedWithEvidence;
        next.captured_bindings = bindings;
        next.updated_at = now;
        next.validate_structure()?;
        next.manifest_digest = compute_manifest_digest(&next);
        Ok(next)
    }

    /// Transitions a non-tombstoned manifest to `Superseded`, preserving its stable ID as tombstoned.
    pub fn supersede(
        &self,
        replaced_by: ContentDigest,
        now: TimestampNs,
    ) -> Result<Self, CaptureManifestError> {
        if matches!(
            self.lifecycle,
            ManifestLifecycleState::Superseded { .. } | ManifestLifecycleState::Tombstoned { .. }
        ) {
            return Err(CaptureManifestError::InvalidLifecycleTransition(
                "already superseded or tombstoned",
            ));
        }
        if replaced_by == ContentDigest::new(DigestAlgorithm::Sha256, [0_u8; 32])
            || replaced_by == self.manifest_digest
        {
            return Err(CaptureManifestError::InvalidField(
                "replacement digest must be non-zero and distinct",
            ));
        }
        if now < self.updated_at {
            return Err(CaptureManifestError::InvalidField("timestamp regressed"));
        }
        let mut next = self.clone();
        next.lifecycle = ManifestLifecycleState::Superseded { replaced_by };
        next.updated_at = now;
        next.manifest_digest = compute_manifest_digest(&next);
        Ok(next)
    }

    /// Permanently tombstones a manifest while preserving its immutable audit record.
    pub fn tombstone(
        &self,
        reason: impl Into<String>,
        now: TimestampNs,
    ) -> Result<Self, CaptureManifestError> {
        let reason = reason.into();
        validate_reason("tombstone_reason", &reason)?;
        if matches!(self.lifecycle, ManifestLifecycleState::Tombstoned { .. }) {
            return Err(CaptureManifestError::InvalidLifecycleTransition(
                "already tombstoned",
            ));
        }
        if now < self.updated_at {
            return Err(CaptureManifestError::InvalidField("timestamp regressed"));
        }
        let mut next = self.clone();
        next.lifecycle = ManifestLifecycleState::Tombstoned { reason };
        next.updated_at = now;
        next.manifest_digest = compute_manifest_digest(&next);
        Ok(next)
    }

    /// Independently verifies structural invariants, anti-laundering flags, and canonical digest.
    pub fn verify(&self) -> Result<(), CaptureManifestError> {
        self.validate_structure()?;
        if self.grants_flight_control_authority || self.certifies_coverage {
            return Err(CaptureManifestError::DigestTampered);
        }
        if compute_manifest_digest(self) != self.manifest_digest {
            return Err(CaptureManifestError::DigestTampered);
        }
        Ok(())
    }

    /// Encodes this manifest into the hand-audited canonical binary wire format (zero Serde!).
    pub fn to_canonical_bytes(&self) -> Result<Vec<u8>, CaptureManifestError> {
        self.verify()?;
        let mut out = Vec::with_capacity(512);
        out.extend_from_slice(CAPTURE_MANIFEST_WIRE_MAGIC);
        out.extend_from_slice(&self.format_version.to_be_bytes());
        put_str(&mut out, &self.manifest_id);
        out.extend_from_slice(&self.manifest_generation.to_be_bytes());
        put_str(&mut out, &self.site_id);
        put_str(&mut out, &self.principal);
        out.push(self.platform.tag());
        out.push(self.lifecycle.tag());
        match &self.lifecycle {
            ManifestLifecycleState::Superseded { replaced_by } => {
                out.extend_from_slice(&replaced_by.bytes());
            }
            ManifestLifecycleState::Tombstoned { reason } => put_str(&mut out, reason),
            _ => {}
        }
        out.extend_from_slice(&self.owner_authorization_digest.bytes());
        put_len(&mut out, self.privacy_exclusions.len());
        for z in &self.privacy_exclusions {
            put_str(&mut out, &z.zone_id);
            put_str(&mut out, &z.reason);
            out.push(u8::from(z.mask_required));
        }
        put_len(&mut out, self.scale_anchors.len());
        for a in &self.scale_anchors {
            put_str(&mut out, &a.anchor_id);
            put_str(&mut out, &a.label);
            out.extend_from_slice(&a.distance_mm.to_be_bytes());
            out.extend_from_slice(&a.uncertainty_mm.to_be_bytes());
        }
        put_len(&mut out, self.segments.len());
        for s in &self.segments {
            put_str(&mut out, &s.segment_id);
            put_str(&mut out, &s.zone_label);
            out.extend_from_slice(&s.min_overlap_ppm.to_be_bytes());
            out.extend_from_slice(&s.min_keyframes.to_be_bytes());
            out.extend_from_slice(&s.min_elevation_mm.to_be_bytes());
            out.extend_from_slice(&s.max_elevation_mm.to_be_bytes());
            put_str(&mut out, &s.camera_profile);
        }
        put_len(&mut out, self.captured_bindings.len());
        for b in &self.captured_bindings {
            put_str(&mut out, &b.segment_id);
            out.extend_from_slice(&b.media_root_digest.bytes());
            out.extend_from_slice(&b.frame_count.to_be_bytes());
            out.extend_from_slice(&b.captured_start_ns.0.to_be_bytes());
            out.extend_from_slice(&b.captured_end_ns.0.to_be_bytes());
            out.push(u8::from(b.privacy_masks_applied));
        }
        out.extend_from_slice(&self.created_at.0.to_be_bytes());
        out.extend_from_slice(&self.updated_at.0.to_be_bytes());
        out.push(u8::from(self.grants_flight_control_authority));
        out.push(u8::from(self.certifies_coverage));
        out.extend_from_slice(&self.manifest_digest.bytes());

        if out.len() > MAX_MANIFEST_WIRE_BYTES {
            return Err(CaptureManifestError::InvalidWireFormat(
                "encoded manifest exceeds 256 KiB bound",
            ));
        }
        Ok(out)
    }

    /// Decodes and verifies a canonical binary manifest, refusing unknown format versions,
    /// trailing bytes, unsorted lists, or tampered digests fail-closed.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, CaptureManifestError> {
        if bytes.len() > MAX_MANIFEST_WIRE_BYTES || bytes.len() < 10 {
            return Err(CaptureManifestError::InvalidWireFormat(
                "wire buffer length out of bounds",
            ));
        }
        if &bytes[..8] != CAPTURE_MANIFEST_WIRE_MAGIC {
            return Err(CaptureManifestError::InvalidWireFormat(
                "invalid magic header",
            ));
        }
        let mut cursor = WireCursor { bytes, pos: 8 };
        let format_version = cursor.read_u16()?;
        if format_version != CAPTURE_MANIFEST_FORMAT_VERSION {
            return Err(CaptureManifestError::UnsupportedVersion(format_version));
        }
        let manifest_id = cursor.read_str(MAX_MANIFEST_LABEL_BYTES)?;
        let manifest_generation = cursor.read_u64()?;
        let site_id = cursor.read_str(MAX_MANIFEST_LABEL_BYTES)?;
        let principal = cursor.read_str(MAX_MANIFEST_LABEL_BYTES)?;
        let platform = CapturePlatformKind::from_tag(cursor.read_u8()?)?;
        let lifecycle = match cursor.read_u8()? {
            1 => ManifestLifecycleState::Draft,
            2 => ManifestLifecycleState::SealedForAcquisition,
            3 => ManifestLifecycleState::CompletedWithEvidence,
            4 => ManifestLifecycleState::Superseded {
                replaced_by: cursor.read_digest()?,
            },
            5 => ManifestLifecycleState::Tombstoned {
                reason: cursor.read_str(MAX_MANIFEST_REASON_BYTES)?,
            },
            _ => {
                return Err(CaptureManifestError::InvalidWireFormat(
                    "unknown lifecycle tag",
                ));
            }
        };
        let owner_authorization_digest = cursor.read_digest()?;

        let excl_len = cursor.read_len(MAX_MANIFEST_PRIVACY_ZONES)?;
        let mut privacy_exclusions = Vec::with_capacity(excl_len.min(cursor.remaining() / 9));
        for _ in 0..excl_len {
            privacy_exclusions.push(PrivacyExclusionZone {
                zone_id: cursor.read_str(MAX_MANIFEST_LABEL_BYTES)?,
                reason: cursor.read_str(MAX_MANIFEST_REASON_BYTES)?,
                mask_required: cursor.read_bool()?,
            });
        }
        let anchor_len = cursor.read_len(MAX_MANIFEST_SCALE_ANCHORS)?;
        let mut scale_anchors = Vec::with_capacity(anchor_len.min(cursor.remaining() / 16));
        for _ in 0..anchor_len {
            scale_anchors.push(ScaleAnchorSpec {
                anchor_id: cursor.read_str(MAX_MANIFEST_LABEL_BYTES)?,
                label: cursor.read_str(MAX_MANIFEST_LABEL_BYTES)?,
                distance_mm: cursor.read_u32()?,
                uncertainty_mm: cursor.read_u32()?,
            });
        }
        let seg_len = cursor.read_len(MAX_MANIFEST_SEGMENTS)?;
        let mut segments = Vec::with_capacity(seg_len.min(cursor.remaining() / 28));
        for _ in 0..seg_len {
            segments.push(CaptureSegmentPlan {
                segment_id: cursor.read_str(MAX_MANIFEST_LABEL_BYTES)?,
                zone_label: cursor.read_str(MAX_MANIFEST_LABEL_BYTES)?,
                min_overlap_ppm: cursor.read_u32()?,
                min_keyframes: cursor.read_u32()?,
                min_elevation_mm: cursor.read_i32()?,
                max_elevation_mm: cursor.read_i32()?,
                camera_profile: cursor.read_str(MAX_MANIFEST_LABEL_BYTES)?,
            });
        }
        let bind_len = cursor.read_len(MAX_MANIFEST_MEDIA_BINDINGS)?;
        let mut captured_bindings = Vec::with_capacity(bind_len.min(cursor.remaining() / 73));
        for _ in 0..bind_len {
            captured_bindings.push(CapturedMediaBinding {
                segment_id: cursor.read_str(MAX_MANIFEST_LABEL_BYTES)?,
                media_root_digest: cursor.read_digest()?,
                frame_count: cursor.read_u32()?,
                captured_start_ns: TimestampNs(cursor.read_i128()?),
                captured_end_ns: TimestampNs(cursor.read_i128()?),
                privacy_masks_applied: cursor.read_bool()?,
            });
        }
        let created_at = TimestampNs(cursor.read_i128()?);
        let updated_at = TimestampNs(cursor.read_i128()?);
        let grants_flight_control_authority = cursor.read_bool()?;
        let certifies_coverage = cursor.read_bool()?;
        let manifest_digest = cursor.read_digest()?;

        if cursor.pos != bytes.len() {
            return Err(CaptureManifestError::InvalidWireFormat(
                "trailing bytes after canonical manifest",
            ));
        }

        let manifest = Self {
            format_version,
            manifest_id,
            manifest_generation,
            site_id,
            principal,
            platform,
            lifecycle,
            owner_authorization_digest,
            privacy_exclusions,
            scale_anchors,
            segments,
            captured_bindings,
            created_at,
            updated_at,
            grants_flight_control_authority,
            certifies_coverage,
            manifest_digest,
        };
        manifest.verify()?;
        Ok(manifest)
    }

    fn validate_structure(&self) -> Result<(), CaptureManifestError> {
        if self.format_version != CAPTURE_MANIFEST_FORMAT_VERSION {
            return Err(CaptureManifestError::UnsupportedVersion(
                self.format_version,
            ));
        }
        validate_label("manifest_id", &self.manifest_id)?;
        validate_label("site_id", &self.site_id)?;
        validate_label("principal", &self.principal)?;
        if self.manifest_generation == 0 {
            return Err(CaptureManifestError::InvalidField(
                "manifest_generation must be >= 1",
            ));
        }
        if self.owner_authorization_digest
            == ContentDigest::new(DigestAlgorithm::Sha256, [0_u8; 32])
        {
            return Err(CaptureManifestError::MissingOwnerAuthorization);
        }
        if self.updated_at < self.created_at {
            return Err(CaptureManifestError::InvalidField(
                "updated_at precedes created_at",
            ));
        }
        if self.segments.is_empty() || self.segments.len() > MAX_MANIFEST_SEGMENTS {
            return Err(CaptureManifestError::InvalidField(
                "segments must contain 1..=64 entries",
            ));
        }
        if self.scale_anchors.len() > MAX_MANIFEST_SCALE_ANCHORS {
            return Err(CaptureManifestError::InvalidField(
                "scale_anchors exceeds bound",
            ));
        }
        if self.privacy_exclusions.len() > MAX_MANIFEST_PRIVACY_ZONES {
            return Err(CaptureManifestError::InvalidField(
                "privacy_exclusions exceeds bound",
            ));
        }

        let mut seen_excl = BTreeSet::new();
        for (i, z) in self.privacy_exclusions.iter().enumerate() {
            z.validate()?;
            if !seen_excl.insert(z.zone_id.as_str()) {
                return Err(CaptureManifestError::DuplicateIdentifier("zone_id"));
            }
            if i > 0 && self.privacy_exclusions[i - 1] >= *z {
                return Err(CaptureManifestError::InvalidWireFormat(
                    "privacy_exclusions not in canonical order",
                ));
            }
        }
        let mut seen_anchors = BTreeSet::new();
        for (i, a) in self.scale_anchors.iter().enumerate() {
            a.validate()?;
            if !seen_anchors.insert(a.anchor_id.as_str()) {
                return Err(CaptureManifestError::DuplicateIdentifier("anchor_id"));
            }
            if i > 0 && self.scale_anchors[i - 1] >= *a {
                return Err(CaptureManifestError::InvalidWireFormat(
                    "scale_anchors not in canonical order",
                ));
            }
        }
        let mut seen_segs = BTreeSet::new();
        for (i, s) in self.segments.iter().enumerate() {
            s.validate()?;
            if !seen_segs.insert(s.segment_id.as_str()) {
                return Err(CaptureManifestError::DuplicateIdentifier("segment_id"));
            }
            if i > 0 && self.segments[i - 1] >= *s {
                return Err(CaptureManifestError::InvalidWireFormat(
                    "segments not in canonical order",
                ));
            }
        }
        Ok(())
    }
}

fn validate_label(field: &'static str, s: &str) -> Result<(), CaptureManifestError> {
    if s.is_empty() || s.len() > MAX_MANIFEST_LABEL_BYTES || s.chars().any(char::is_control) {
        return Err(CaptureManifestError::InvalidField(field));
    }
    Ok(())
}

fn validate_reason(field: &'static str, s: &str) -> Result<(), CaptureManifestError> {
    if s.is_empty() || s.len() > MAX_MANIFEST_REASON_BYTES || s.chars().any(char::is_control) {
        return Err(CaptureManifestError::InvalidField(field));
    }
    Ok(())
}

fn compute_manifest_digest(m: &CaptureMissionManifest) -> ContentDigest {
    let mut e = CanonicalEncoder::new();
    e.text(CAPTURE_MISSION_MANIFEST_DOMAIN);
    e.u32(u32::from(m.format_version));
    e.text(&m.manifest_id);
    e.u64(m.manifest_generation);
    e.text(&m.site_id);
    e.text(&m.principal);
    e.u8(m.platform.tag());
    e.u8(m.lifecycle.tag());
    match &m.lifecycle {
        ManifestLifecycleState::Superseded { replaced_by } => e.digest(*replaced_by),
        ManifestLifecycleState::Tombstoned { reason } => e.text(reason),
        _ => {}
    }
    e.digest(m.owner_authorization_digest);
    e.u64(m.privacy_exclusions.len() as u64);
    for z in &m.privacy_exclusions {
        e.text(&z.zone_id);
        e.text(&z.reason);
        e.bool(z.mask_required);
    }
    e.u64(m.scale_anchors.len() as u64);
    for a in &m.scale_anchors {
        e.text(&a.anchor_id);
        e.text(&a.label);
        e.u32(a.distance_mm);
        e.u32(a.uncertainty_mm);
    }
    e.u64(m.segments.len() as u64);
    for s in &m.segments {
        e.text(&s.segment_id);
        e.text(&s.zone_label);
        e.u32(s.min_overlap_ppm);
        e.u32(s.min_keyframes);
        e.i128(i128::from(s.min_elevation_mm));
        e.i128(i128::from(s.max_elevation_mm));
        e.text(&s.camera_profile);
    }
    e.u64(m.captured_bindings.len() as u64);
    for b in &m.captured_bindings {
        e.text(&b.segment_id);
        e.digest(b.media_root_digest);
        e.u32(b.frame_count);
        e.i128(b.captured_start_ns.0);
        e.i128(b.captured_end_ns.0);
        e.bool(b.privacy_masks_applied);
    }
    e.i128(m.created_at.0);
    e.i128(m.updated_at.0);
    e.bool(m.grants_flight_control_authority);
    e.bool(m.certifies_coverage);
    ContentDigest::sha256(&e.finish())
}

fn put_len(out: &mut Vec<u8>, len: usize) {
    out.extend_from_slice(&(len as u32).to_be_bytes());
}

fn put_str(out: &mut Vec<u8>, s: &str) {
    put_len(out, s.len());
    out.extend_from_slice(s.as_bytes());
}

struct WireCursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> WireCursor<'a> {
    const fn remaining(&self) -> usize {
        self.bytes.len().saturating_sub(self.pos)
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], CaptureManifestError> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or(CaptureManifestError::InvalidWireFormat("offset overflow"))?;
        if end > self.bytes.len() {
            return Err(CaptureManifestError::InvalidWireFormat("unexpected EOF"));
        }
        let slice = &self.bytes[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn read_u8(&mut self) -> Result<u8, CaptureManifestError> {
        Ok(self.take(1)?[0])
    }

    fn read_bool(&mut self) -> Result<bool, CaptureManifestError> {
        match self.read_u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(CaptureManifestError::InvalidWireFormat("invalid bool byte")),
        }
    }

    fn read_u16(&mut self) -> Result<u16, CaptureManifestError> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    fn read_u32(&mut self) -> Result<u32, CaptureManifestError> {
        let b = self.take(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn read_i32(&mut self) -> Result<i32, CaptureManifestError> {
        let b = self.take(4)?;
        Ok(i32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn read_u64(&mut self) -> Result<u64, CaptureManifestError> {
        let b = self.take(8)?;
        Ok(u64::from_be_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    fn read_i128(&mut self) -> Result<i128, CaptureManifestError> {
        let b = self.take(16)?;
        let mut arr = [0_u8; 16];
        arr.copy_from_slice(b);
        Ok(i128::from_be_bytes(arr))
    }

    fn read_digest(&mut self) -> Result<ContentDigest, CaptureManifestError> {
        let b = self.take(32)?;
        let mut arr = [0_u8; 32];
        arr.copy_from_slice(b);
        Ok(ContentDigest::new(DigestAlgorithm::Sha256, arr))
    }

    fn read_len(&mut self, max: usize) -> Result<usize, CaptureManifestError> {
        let n = self.read_u32()? as usize;
        if n > max {
            return Err(CaptureManifestError::InvalidWireFormat(
                "collection length exceeds bound",
            ));
        }
        Ok(n)
    }

    fn read_str(&mut self, max_bytes: usize) -> Result<String, CaptureManifestError> {
        let len = self.read_len(max_bytes)?;
        let raw = self.take(len)?;
        std::str::from_utf8(raw)
            .map(ToOwned::to_owned)
            .map_err(|_| CaptureManifestError::InvalidWireFormat("invalid UTF-8 string"))
    }
}
