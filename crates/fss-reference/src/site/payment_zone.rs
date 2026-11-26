#![forbid(unsafe_code)]
//! Source-side payment-zone mask attestation and defense-in-depth decode masking (`VIT-011` / `fss-vit-je36t.11`).
//!
//! ## Safety contract (`docs/VITTLES_FOOTAGE_PLANE_PLAN.md` §5.2 & §7 invariant 5)
//!
//! 1. **Source-side floor is mandatory:** Any site source declaring a payment zone
//!    (`payment`, `payment_terminal`, `lane_pay`) or `payment_masks` MUST present a
//!    current, route-bound, generation-bound source-side [`PaymentZoneAttestation`]
//!    covering ALL SIX fixed-camera surfaces (`main_stream`, `substream`, `snapshot`,
//!    `recorder_export`, `local_recording`, `failover`), each backed by physical
//!    placement or a permanent camera-side/recorder-side mask, an approved probe
//!    snapshot digest (never raw probe frame bytes), and a passing card-sized-text
//!    optical check.
//! 2. **UI-only overlays fail closed:** [`SourceMaskMechanism::UiOverlayOnly`] is
//!    unconditionally refused; an overlay existing only in a UI never protects
//!    original RTSP custody.
//! 3. **No fallback to decode masking:** A source with a missing, expired, stale,
//!    route-mismatched, or partial attestation is ALWAYS refused — even when valid
//!    manifest `payment_masks` exist. Decode masks are strictly defense in depth
//!    applied on top of an already-verified source-side attestation.
//! 4. **Zero PAN / secret / media leakage:** Raw PANs (Luhn-checked 13..=19 digit
//!    card sequences), credentials, stream URIs with passwords, and raw probe frame
//!    bytes are rejected fail-closed and never echoed in diagnostics or receipts.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::SocketAddr;

use fss_core::json_input::{self, Value};
use fss_core::{CanonicalEncoder, ContentDigest};

use super::{
    MAX_SITE_INPUT_BYTES, MAX_SITE_SOURCES, MIN_PLAUSIBLE_WALL_CLOCK_UNIX_NS, PaymentMask,
    SITE_COORDINATE_SCALE, SiteManifest, SiteSource, SourceKind, bound_authority, digest,
    identifier, peer,
};

/// Input JSON schema for one payment-zone attestation document (`VIT-011`).
pub const PAYMENT_ZONE_ATTESTATION_SCHEMA: &str = "fss.payment_zone_attestation.v1";

/// Canonical digest domain for one validated payment-zone attestation.
pub const PAYMENT_ZONE_ATTESTATION_DOMAIN: &str = "fss.payment_zone_attestation.v1";

/// Canonical digest domain for a defense-in-depth decode mask receipt.
pub const PAYMENT_ZONE_DECODE_MASK_RECEIPT_DOMAIN: &str = "fss.payment_zone_decode_mask_receipt.v1";

/// Canonical digest domain for a site-level payment admission evaluation receipt.
pub const PAYMENT_ZONE_SITE_ADMISSION_DOMAIN: &str = "fss.payment_zone_site_admission.v1";

/// Minimum card-sized test text height in tenths of a millimeter (1.0 mm).
pub const MIN_CARD_TEXT_HEIGHT_TENTHS_MM: u32 = 10;

/// Maximum card-sized test text height in tenths of a millimeter (10.0 mm).
pub const MAX_CARD_TEXT_HEIGHT_TENTHS_MM: u32 = 100;

/// Maximum image dimension accepted for integer decode-mask rasterization.
pub const MAX_DECODE_MASK_DIMENSION: u32 = 16_384;

/// Maximum pixel count accepted for integer decode-mask rasterization (64 megapixels).
pub const MAX_DECODE_MASK_PIXELS: usize = 64 * 1024 * 1024;

/// Every fixed-camera surface a source can produce (`PaymentZoneVideoFloor`).
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum PaymentSurfaceKind {
    /// Primary high-resolution stream.
    MainStream,
    /// Secondary/low-resolution stream.
    Substream,
    /// HTTP/ONVIF/camera still snapshot surface.
    Snapshot,
    /// NVR or recorder clip export surface.
    RecorderExport,
    /// Local SD card or recorder local recording surface.
    LocalRecording,
    /// Failover or backup recording/stream path.
    Failover,
}

impl PaymentSurfaceKind {
    /// Exact ordered list of all six surfaces required for payment-zone admission.
    pub const ALL: [Self; 6] = [
        Self::MainStream,
        Self::Substream,
        Self::Snapshot,
        Self::RecorderExport,
        Self::LocalRecording,
        Self::Failover,
    ];

    /// Stable machine spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MainStream => "main_stream",
            Self::Substream => "substream",
            Self::Snapshot => "snapshot",
            Self::RecorderExport => "recorder_export",
            Self::LocalRecording => "local_recording",
            Self::Failover => "failover",
        }
    }

    /// Parses exact lowercase surface spelling.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "main_stream" => Some(Self::MainStream),
            "substream" => Some(Self::Substream),
            "snapshot" => Some(Self::Snapshot),
            "recorder_export" => Some(Self::RecorderExport),
            "local_recording" => Some(Self::LocalRecording),
            "failover" => Some(Self::Failover),
            _ => None,
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::MainStream => 1,
            Self::Substream => 2,
            Self::Snapshot => 3,
            Self::RecorderExport => 4,
            Self::LocalRecording => 5,
            Self::Failover => 6,
        }
    }
}

/// Source-side protection mechanism attested for one fixed-camera surface.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SourceMaskMechanism {
    /// Physical camera placement/shielding excludes the payment terminal from field of view.
    PhysicalPlacement,
    /// Permanent camera-side firmware/ISP privacy mask baked into encoded output.
    CameraPermanentMask,
    /// Permanent recorder/NVR-side burn-in mask applied before any stream/export output.
    RecorderPermanentMask,
    /// UI-only overlay — ALWAYS REFUSED by FLDT `PaymentZoneVideoFloor`.
    UiOverlayOnly,
}

impl SourceMaskMechanism {
    /// Stable machine spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PhysicalPlacement => "physical_placement",
            Self::CameraPermanentMask => "camera_permanent_mask",
            Self::RecorderPermanentMask => "recorder_permanent_mask",
            Self::UiOverlayOnly => "ui_overlay_only",
        }
    }

    /// Parses exact lowercase mechanism spelling.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "physical_placement" => Some(Self::PhysicalPlacement),
            "camera_permanent_mask" => Some(Self::CameraPermanentMask),
            "recorder_permanent_mask" => Some(Self::RecorderPermanentMask),
            "ui_overlay_only" => Some(Self::UiOverlayOnly),
            _ => None,
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::PhysicalPlacement => 1,
            Self::CameraPermanentMask => 2,
            Self::RecorderPermanentMask => 3,
            Self::UiOverlayOnly => 4,
        }
    }
}

/// Typed refusal for payment-zone attestation parsing, verification, and decode masking.
/// Never echoes untrusted input values, URIs, credentials, PANs, or raw media bytes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PaymentZoneError {
    /// Input exceeded hard byte or count ceiling.
    Limit,
    /// Invalid UTF-8, JSON syntax, or duplicate key.
    Json,
    /// Wrong JSON shape, missing required field, unknown field, or invalid field value.
    InvalidField(&'static str),
    /// Raw PAN (Luhn-valid card number) or credential/secret material rejected.
    SensitiveDataRejected,
    /// Attestation array repeated a `(site_id, source_id)` pair.
    DuplicateAttestation,
    /// One attestation repeated the same surface entry.
    DuplicateSurface(PaymentSurfaceKind),
    /// Site manifest itself failed validation.
    InvalidManifest,
    /// Source declares a payment zone/mask with no matching attestation.
    MissingAttestation,
    /// Attestation site or manifest digest does not match current manifest.
    StaleManifest,
    /// Attestation names a source absent from the manifest.
    UnknownSource,
    /// Attestation generation does not match manifest source generation.
    StaleGeneration,
    /// Attestation peer, authority, or presentation does not match manifest route.
    RouteMismatch,
    /// Attestation is not yet valid at the caller-supplied UTC timestamp.
    NotYetValid,
    /// Attestation has expired at the caller-supplied UTC timestamp.
    Expired,
    /// Required fixed-camera surface is absent from the attestation.
    MissingSurface(PaymentSurfaceKind),
    /// Surface relies on a UI-only overlay rather than permanent source-side protection.
    UiOverlayOnlyRefused(PaymentSurfaceKind),
    /// Surface failed the card-sized-text optical verification check.
    OpticalCheckFailed(PaymentSurfaceKind),
    /// Surface optical check timestamp falls outside the attestation validity window.
    SurfaceTimestampInvalid(PaymentSurfaceKind),
    /// Caller supplied a mismatched attestation or invalid image dimensions for decode masking.
    DecodeMaskInvalid(&'static str),
}

impl PaymentZoneError {
    /// Stable diagnostic identity.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Limit => "ERR-SITE-PAYMENT-LIMIT-001",
            Self::Json | Self::InvalidField(_) | Self::InvalidManifest => {
                "ERR-SITE-PAYMENT-SCHEMA-001"
            }
            Self::SensitiveDataRejected => "ERR-SITE-PAYMENT-SENSITIVE-001",
            Self::DuplicateAttestation | Self::DuplicateSurface(_) => {
                "ERR-SITE-PAYMENT-DUPLICATE-001"
            }
            Self::MissingAttestation => "ERR-SITE-PAYMENT-MISSING-ATTESTATION-001",
            Self::StaleManifest => "ERR-SITE-PAYMENT-STALE-MANIFEST-001",
            Self::UnknownSource => "ERR-SITE-PAYMENT-UNKNOWN-SOURCE-001",
            Self::StaleGeneration => "ERR-SITE-PAYMENT-STALE-GENERATION-001",
            Self::RouteMismatch => "ERR-SITE-PAYMENT-ROUTE-MISMATCH-001",
            Self::NotYetValid => "ERR-SITE-PAYMENT-NOT-YET-VALID-001",
            Self::Expired => "ERR-SITE-PAYMENT-EXPIRED-001",
            Self::MissingSurface(_) => "ERR-SITE-PAYMENT-SURFACE-001",
            Self::UiOverlayOnlyRefused(_) => "ERR-SITE-PAYMENT-UI-OVERLAY-001",
            Self::OpticalCheckFailed(_) => "ERR-SITE-PAYMENT-OPTICAL-001",
            Self::SurfaceTimestampInvalid(_) => "ERR-SITE-PAYMENT-SURFACE-TIME-001",
            Self::DecodeMaskInvalid(_) => "ERR-SITE-PAYMENT-DECODE-MASK-001",
        }
    }

    /// Names the offending fixed-camera surface when a surface check failed.
    #[must_use]
    pub const fn surface(&self) -> Option<PaymentSurfaceKind> {
        match self {
            Self::DuplicateSurface(s)
            | Self::MissingSurface(s)
            | Self::UiOverlayOnlyRefused(s)
            | Self::OpticalCheckFailed(s)
            | Self::SurfaceTimestampInvalid(s) => Some(*s),
            _ => None,
        }
    }
}

impl fmt::Display for PaymentZoneError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingSurface(s) => write!(
                f,
                "{}: required payment surface '{}' is missing from source-side attestation",
                self.code(),
                s.as_str()
            ),
            Self::UiOverlayOnlyRefused(s) => write!(
                f,
                "{}: payment surface '{}' uses forbidden ui_overlay_only mechanism",
                self.code(),
                s.as_str()
            ),
            Self::OpticalCheckFailed(s) => write!(
                f,
                "{}: payment surface '{}' failed card-sized-text optical check",
                self.code(),
                s.as_str()
            ),
            Self::SurfaceTimestampInvalid(s) => write!(
                f,
                "{}: payment surface '{}' check timestamp is invalid or outside attestation window",
                self.code(),
                s.as_str()
            ),
            Self::DuplicateSurface(s) => write!(
                f,
                "{}: duplicate surface attestation for '{}'",
                self.code(),
                s.as_str()
            ),
            Self::InvalidField(field) => {
                write!(f, "{}: invalid or missing field '{field}'", self.code())
            }
            Self::DecodeMaskInvalid(reason) => {
                write!(f, "{}: decode mask refused ({reason})", self.code())
            }
            _ => write!(f, "{}: {self:?}", self.code()),
        }
    }
}

impl std::error::Error for PaymentZoneError {}

/// Source-side mask attestation for one fixed-camera surface.
/// Records pass/fail and approved probe snapshot SHA-256 digest only — never raw frame bytes or PANs.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SurfacePaymentAttestation {
    /// Fixed-camera surface attested.
    pub surface: PaymentSurfaceKind,
    /// Source-side protection mechanism (`UiOverlayOnly` always fails admission).
    pub mechanism: SourceMaskMechanism,
    /// SHA-256 digest of the approved probe snapshot (frame bytes are never retained here).
    pub probe_snapshot_digest: ContentDigest,
    /// Result of the adversarial card-sized-text optical check on this surface.
    pub card_text_check_passed: bool,
    /// Test card font height in tenths of a millimeter (10..=100, i.e. 1.0..=10.0 mm).
    pub card_text_height_tenths_mm: u32,
    /// Explicit UTC Unix nanoseconds when this surface check was completed.
    pub checked_at_unix_ns: u64,
}

/// Complete per-source, per-route payment-zone attestation matching FLDT `PaymentZoneVideoFloor`.
#[derive(Clone, Eq, PartialEq)]
pub struct PaymentZoneAttestation {
    /// Site identity matching [`SiteManifest::site_id`].
    pub site_id: String,
    /// Source identity matching [`SiteSource::source_id`].
    pub source_id: String,
    /// Canonical SHA-256 digest of the exact [`SiteManifest`].
    pub manifest_digest: ContentDigest,
    /// Immutable source configuration generation.
    pub source_generation: u64,
    /// Literal IP:port bound to this source route.
    pub peer: SocketAddr,
    /// Authority label bound to this source route.
    pub authority: String,
    /// Exact RTSP presentation path for RTSP/NVR sources (`None` for ONVIF/UniFi before route pin).
    pub presentation: Option<String>,
    /// Opaque FLDT `PaymentZonePermit` reference (never contains PAN or credentials).
    pub fldt_permit_id: String,
    /// Acting human/installer principal who attested the physical/camera-side mask.
    pub attester_principal: String,
    /// UTC Unix nanoseconds when the attestation took effect.
    pub attested_at_unix_ns: u64,
    /// UTC Unix nanoseconds when the attestation expires (`now >= expires` refuses).
    pub expires_at_unix_ns: u64,
    /// Per-surface attestations (must cover all six [`PaymentSurfaceKind::ALL`] surfaces).
    pub surfaces: Vec<SurfacePaymentAttestation>,
}

impl fmt::Debug for PaymentZoneAttestation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PaymentZoneAttestation")
            .field("source_generation", &self.source_generation)
            .field("surface_count", &self.surfaces.len())
            .finish_non_exhaustive()
    }
}

impl PaymentZoneAttestation {
    /// Validates internal structure, bounds, PAN/secret hygiene, and surface uniqueness.
    pub fn validate(&self) -> Result<(), PaymentZoneError> {
        if contains_pan_or_secret(&self.site_id)
            || contains_pan_or_secret(&self.source_id)
            || contains_pan_or_secret(&self.authority)
            || self
                .presentation
                .as_deref()
                .is_some_and(contains_pan_or_secret)
            || contains_pan_or_secret(&self.fldt_permit_id)
            || contains_pan_or_secret(&self.attester_principal)
        {
            return Err(PaymentZoneError::SensitiveDataRejected);
        }
        identifier(&self.site_id, "site_id")
            .map_err(|_| PaymentZoneError::InvalidField("site_id"))?;
        identifier(&self.source_id, "source_id")
            .map_err(|_| PaymentZoneError::InvalidField("source_id"))?;
        identifier(&self.fldt_permit_id, "fldt_permit_id")
            .map_err(|_| PaymentZoneError::InvalidField("fldt_permit_id"))?;
        identifier(&self.attester_principal, "attester_principal")
            .map_err(|_| PaymentZoneError::InvalidField("attester_principal"))?;
        digest(self.manifest_digest)
            .map_err(|_| PaymentZoneError::InvalidField("manifest_digest"))?;
        if self.source_generation == 0 {
            return Err(PaymentZoneError::InvalidField("source_generation"));
        }
        peer(self.peer).map_err(|_| PaymentZoneError::InvalidField("peer"))?;
        bound_authority(self.peer, &self.authority)
            .map_err(|_| PaymentZoneError::InvalidField("authority"))?;
        if let Some(pres) = &self.presentation
            && (pres.is_empty() || pres.len() > 512 || !pres.starts_with('/'))
        {
            return Err(PaymentZoneError::InvalidField("presentation"));
        }
        if self.attested_at_unix_ns < MIN_PLAUSIBLE_WALL_CLOCK_UNIX_NS
            || self.expires_at_unix_ns <= self.attested_at_unix_ns
        {
            return Err(PaymentZoneError::InvalidField("validity_window"));
        }
        if self.surfaces.len() > PaymentSurfaceKind::ALL.len() {
            return Err(PaymentZoneError::Limit);
        }
        let mut seen = BTreeSet::new();
        for entry in &self.surfaces {
            if !seen.insert(entry.surface) {
                return Err(PaymentZoneError::DuplicateSurface(entry.surface));
            }
            digest(entry.probe_snapshot_digest)
                .map_err(|_| PaymentZoneError::InvalidField("probe_snapshot_digest"))?;
            if !(MIN_CARD_TEXT_HEIGHT_TENTHS_MM..=MAX_CARD_TEXT_HEIGHT_TENTHS_MM)
                .contains(&entry.card_text_height_tenths_mm)
            {
                return Err(PaymentZoneError::InvalidField("card_text_height_tenths_mm"));
            }
            if entry.checked_at_unix_ns < MIN_PLAUSIBLE_WALL_CLOCK_UNIX_NS
                || entry.checked_at_unix_ns > self.expires_at_unix_ns
            {
                return Err(PaymentZoneError::SurfaceTimestampInvalid(entry.surface));
            }
        }
        Ok(())
    }

    /// Computes canonical SHA-256 identity over all validated fields (surface-order-independent).
    pub fn digest(&self) -> Result<ContentDigest, PaymentZoneError> {
        self.validate()?;
        let mut ordered = self.surfaces.clone();
        ordered.sort_by_key(|s| s.surface);
        let mut enc = CanonicalEncoder::new();
        enc.text(PAYMENT_ZONE_ATTESTATION_DOMAIN);
        enc.text(&self.site_id);
        enc.text(&self.source_id);
        enc.digest(self.manifest_digest);
        enc.u64(self.source_generation);
        enc.text(&self.peer.to_string());
        enc.text(&self.authority);
        match &self.presentation {
            Some(p) => {
                enc.bool(true);
                enc.text(p);
            }
            None => enc.bool(false),
        }
        enc.text(&self.fldt_permit_id);
        enc.text(&self.attester_principal);
        enc.u64(self.attested_at_unix_ns);
        enc.u64(self.expires_at_unix_ns);
        enc.u64(ordered.len() as u64);
        for s in &ordered {
            enc.u8(s.surface.tag());
            enc.u8(s.mechanism.tag());
            enc.digest(s.probe_snapshot_digest);
            enc.bool(s.card_text_check_passed);
            enc.u32(s.card_text_height_tenths_mm);
            enc.u64(s.checked_at_unix_ns);
        }
        Ok(ContentDigest::sha256(&enc.finish()))
    }
}

/// Returns true when a site source requires the FLDT payment-zone source-side floor.
#[must_use]
pub fn source_requires_payment_floor(source: &SiteSource) -> bool {
    !source.payment_masks.is_empty()
        || source
            .zones
            .iter()
            .any(|z| matches!(z.kind.as_str(), "payment" | "payment_terminal" | "lane_pay"))
}

/// Proof token returned ONLY after a source clears the mandatory source-side payment-zone floor.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AdmittedPaymentSource {
    /// Source identity in the governing manifest.
    pub source_id: String,
    /// Source configuration generation.
    pub source_generation: u64,
    /// Whether this source had a payment zone requiring attestation.
    pub payment_floor_required: bool,
    /// Verified attestation digest (`Some` iff `payment_floor_required == true`).
    pub attestation_digest: Option<ContentDigest>,
    /// Verified FLDT `PaymentZonePermit` reference (`Some` iff `payment_floor_required == true`).
    pub fldt_permit_id: Option<String>,
    /// Number of manifest-declared defense-in-depth decode masks.
    pub decode_mask_count: usize,
    /// Attestation expiry timestamp (`Some` iff `payment_floor_required == true`).
    pub expires_at_unix_ns: Option<u64>,
}

/// Site-wide payment-zone admission decision (atomic: all selected sources pass or entire call refuses).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SitePaymentAdmissionReport {
    /// Governing site identity.
    pub site_id: String,
    /// Governing manifest generation.
    pub manifest_generation: u64,
    /// Canonical digest of the governing manifest.
    pub manifest_digest: ContentDigest,
    /// Explicit caller timestamp used for expiry checks.
    pub evaluated_at_unix_ns: u64,
    /// Ordered per-source admission results (in manifest order).
    pub admitted_sources: Vec<AdmittedPaymentSource>,
    /// Explicit non-authority marker: admission verification never grants capture/effect authority.
    pub grants_capture_authority: bool,
    /// Explicit non-authority marker: decode masks never satisfy the source-side payment floor.
    pub decode_masks_satisfy_floor: bool,
    /// Canonical SHA-256 digest of this admission decision.
    pub decision_digest: ContentDigest,
}

/// Verifies one source against `manifest` and an optional supplied attestation at explicit `now_unix_ns`.
///
/// A source with any declared payment zone or `payment_masks` is ALWAYS refused when its
/// source-side attestation is absent, stale, expired, route-mismatched, missing ANY of
/// the 6 required surfaces, using `ui_overlay_only`, or failing the card-text optical check —
/// EVEN WHEN its manifest-declared decode masks are present and well-formed.
pub fn verify_source_payment_admission(
    manifest: &SiteManifest,
    source: &SiteSource,
    attestation: Option<&PaymentZoneAttestation>,
    now_unix_ns: u64,
) -> Result<AdmittedPaymentSource, PaymentZoneError> {
    manifest
        .validate()
        .map_err(|_| PaymentZoneError::InvalidManifest)?;
    if now_unix_ns < MIN_PLAUSIBLE_WALL_CLOCK_UNIX_NS {
        return Err(PaymentZoneError::InvalidField("now_unix_ns"));
    }
    let manifest_digest = manifest
        .digest()
        .map_err(|_| PaymentZoneError::InvalidManifest)?;

    let requires_floor = source_requires_payment_floor(source);
    let Some(att) = attestation else {
        if requires_floor {
            return Err(PaymentZoneError::MissingAttestation);
        }
        return Ok(AdmittedPaymentSource {
            source_id: source.source_id.clone(),
            source_generation: source.generation,
            payment_floor_required: false,
            attestation_digest: None,
            fldt_permit_id: None,
            decode_mask_count: 0,
            expires_at_unix_ns: None,
        });
    };

    att.validate()?;
    if att.site_id != manifest.site_id || att.manifest_digest != manifest_digest {
        return Err(PaymentZoneError::StaleManifest);
    }
    if att.source_id != source.source_id {
        return Err(PaymentZoneError::UnknownSource);
    }
    if att.source_generation != source.generation {
        return Err(PaymentZoneError::StaleGeneration);
    }
    if att.peer != source.peer || att.authority != source.authority {
        return Err(PaymentZoneError::RouteMismatch);
    }
    if matches!(source.kind, SourceKind::Rtsp | SourceKind::NvrChannel)
        && att.presentation != source.presentation
    {
        return Err(PaymentZoneError::RouteMismatch);
    }
    if now_unix_ns < att.attested_at_unix_ns {
        return Err(PaymentZoneError::NotYetValid);
    }
    if now_unix_ns >= att.expires_at_unix_ns {
        return Err(PaymentZoneError::Expired);
    }

    // Check EVERY required fixed-camera surface in deterministic canonical order.
    let by_surface: BTreeMap<PaymentSurfaceKind, &SurfacePaymentAttestation> =
        att.surfaces.iter().map(|s| (s.surface, s)).collect();
    for required in PaymentSurfaceKind::ALL {
        let Some(entry) = by_surface.get(&required) else {
            return Err(PaymentZoneError::MissingSurface(required));
        };
        if entry.mechanism == SourceMaskMechanism::UiOverlayOnly {
            return Err(PaymentZoneError::UiOverlayOnlyRefused(required));
        }
        if !entry.card_text_check_passed {
            return Err(PaymentZoneError::OpticalCheckFailed(required));
        }
        if entry.checked_at_unix_ns > now_unix_ns {
            return Err(PaymentZoneError::SurfaceTimestampInvalid(required));
        }
    }

    let att_digest = att.digest()?;
    Ok(AdmittedPaymentSource {
        source_id: source.source_id.clone(),
        source_generation: source.generation,
        payment_floor_required: requires_floor,
        attestation_digest: Some(att_digest),
        fldt_permit_id: Some(att.fldt_permit_id.clone()),
        decode_mask_count: source.payment_masks.len(),
        expires_at_unix_ns: Some(att.expires_at_unix_ns),
    })
}

/// Evaluates payment-zone floor admission across all sources (or an explicit subset) atomically.
pub fn evaluate_site_payment_admission(
    manifest: &SiteManifest,
    attestations: &[PaymentZoneAttestation],
    now_unix_ns: u64,
    selected_sources: Option<&[String]>,
) -> Result<SitePaymentAdmissionReport, (Option<usize>, PaymentZoneError)> {
    manifest
        .validate()
        .map_err(|_| (None, PaymentZoneError::InvalidManifest))?;
    if now_unix_ns < MIN_PLAUSIBLE_WALL_CLOCK_UNIX_NS {
        return Err((None, PaymentZoneError::InvalidField("now_unix_ns")));
    }
    if attestations.len() > MAX_SITE_SOURCES {
        return Err((None, PaymentZoneError::Limit));
    }

    let manifest_digest = manifest
        .digest()
        .map_err(|_| (None, PaymentZoneError::InvalidManifest))?;

    let mut by_source: BTreeMap<&str, &PaymentZoneAttestation> = BTreeMap::new();
    for att in attestations {
        att.validate().map_err(|e| (None, e))?;
        if att.site_id != manifest.site_id || att.manifest_digest != manifest_digest {
            return Err((None, PaymentZoneError::StaleManifest));
        }
        if !manifest
            .sources
            .iter()
            .any(|s| s.source_id == att.source_id)
        {
            return Err((None, PaymentZoneError::UnknownSource));
        }
        if by_source.insert(att.source_id.as_str(), att).is_some() {
            return Err((None, PaymentZoneError::DuplicateAttestation));
        }
    }

    let selected_indices: Vec<usize> = if let Some(ids) = selected_sources {
        if ids.is_empty() || ids.len() > manifest.sources.len() {
            return Err((None, PaymentZoneError::InvalidField("source_ids")));
        }
        let mut set = BTreeSet::new();
        for id in ids {
            let idx = manifest
                .sources
                .iter()
                .position(|s| s.source_id == *id)
                .ok_or((None, PaymentZoneError::UnknownSource))?;
            if !set.insert(idx) {
                return Err((Some(idx), PaymentZoneError::DuplicateAttestation));
            }
        }
        set.into_iter().collect()
    } else {
        (0..manifest.sources.len()).collect()
    };

    let mut admitted_sources = Vec::with_capacity(selected_indices.len());
    for idx in selected_indices {
        let source = &manifest.sources[idx];
        let att = by_source.get(source.source_id.as_str()).copied();
        let admitted = verify_source_payment_admission(manifest, source, att, now_unix_ns)
            .map_err(|e| (Some(idx), e))?;
        admitted_sources.push(admitted);
    }

    let mut enc = CanonicalEncoder::new();
    enc.text(PAYMENT_ZONE_SITE_ADMISSION_DOMAIN);
    enc.text(&manifest.site_id);
    enc.u64(manifest.generation);
    enc.digest(manifest_digest);
    enc.u64(now_unix_ns);
    enc.u64(admitted_sources.len() as u64);
    for a in &admitted_sources {
        enc.text(&a.source_id);
        enc.u64(a.source_generation);
        enc.bool(a.payment_floor_required);
        match a.attestation_digest {
            Some(d) => {
                enc.bool(true);
                enc.digest(d);
            }
            None => enc.bool(false),
        }
        enc.u64(a.decode_mask_count as u64);
    }
    let decision_digest = ContentDigest::sha256(&enc.finish());

    Ok(SitePaymentAdmissionReport {
        site_id: manifest.site_id.clone(),
        manifest_generation: manifest.generation,
        manifest_digest,
        evaluated_at_unix_ns: now_unix_ns,
        admitted_sources,
        grants_capture_authority: false,
        decode_masks_satisfy_floor: false,
        decision_digest,
    })
}

/// Integer pixel-space rectangle `[x0, x1) x [y0, y1)` derived with conservative outward rounding.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PixelMaskRect {
    /// Inclusive left pixel column.
    pub x0: u32,
    /// Inclusive top pixel row.
    pub y0: u32,
    /// Exclusive right pixel column.
    pub x1: u32,
    /// Exclusive bottom pixel row.
    pub y1: u32,
}

/// Projects a normalized millionths [`PaymentMask`] onto conservative integer pixel coordinates.
///
/// Uses floor on `(x, y)` and ceiling on `(x + width, y + height)` so fractional pixel
/// boundaries are always rounded OUTWARD (never exposing unmasked boundary pixels).
pub fn project_payment_mask_to_pixels(
    mask: &PaymentMask,
    img_width: u32,
    img_height: u32,
) -> Result<PixelMaskRect, PaymentZoneError> {
    if img_width == 0
        || img_height == 0
        || img_width > MAX_DECODE_MASK_DIMENSION
        || img_height > MAX_DECODE_MASK_DIMENSION
    {
        return Err(PaymentZoneError::DecodeMaskInvalid(
            "invalid image dimensions",
        ));
    }
    if mask.width == 0
        || mask.height == 0
        || mask
            .x
            .checked_add(mask.width)
            .is_none_or(|e| e > SITE_COORDINATE_SCALE)
        || mask
            .y
            .checked_add(mask.height)
            .is_none_or(|e| e > SITE_COORDINATE_SCALE)
    {
        return Err(PaymentZoneError::DecodeMaskInvalid(
            "invalid normalized payment mask",
        ));
    }
    let scale = u64::from(SITE_COORDINATE_SCALE);
    let w = u64::from(img_width);
    let h = u64::from(img_height);
    let x0 = ((u64::from(mask.x) * w) / scale) as u32;
    let y0 = ((u64::from(mask.y) * h) / scale) as u32;
    let x1 = ((u64::from(mask.x + mask.width) * w).div_ceil(scale)).min(w) as u32;
    let y1 = ((u64::from(mask.y + mask.height) * h).div_ceil(scale)).min(h) as u32;
    Ok(PixelMaskRect { x0, y0, x1, y1 })
}

/// Receipt proving defense-in-depth decode masking was applied on top of a verified source attestation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DecodeMaskDefenseReceipt {
    /// Source identity.
    pub source_id: String,
    /// Immutable source configuration generation.
    pub source_generation: u64,
    /// Mandatory verified source-side payment attestation digest.
    pub source_attestation_digest: ContentDigest,
    /// Image width in pixels.
    pub width: u32,
    /// Image height in pixels.
    pub height: u32,
    /// Channel count (1 = Luma8, 3 = Rgb8).
    pub channels: u8,
    /// Applied integer pixel-space rectangles (outward-rounded).
    pub pixel_rects: Vec<PixelMaskRect>,
    /// Total distinct pixels overwritten with the opaque mask fill.
    pub masked_pixels: u64,
    /// SHA-256 of decoded buffer BEFORE defense-in-depth masking.
    pub input_digest: ContentDigest,
    /// SHA-256 of decoded buffer AFTER defense-in-depth masking.
    pub output_digest: ContentDigest,
    /// Explicit invariant marker: decode masking NEVER satisfies the FLDT source-side floor.
    pub satisfies_source_payment_floor: bool,
    /// Explicit non-authority marker.
    pub grants_capture_authority: bool,
    /// Canonical SHA-256 receipt digest.
    pub receipt_digest: ContentDigest,
}

fn apply_decode_masks_inner(
    admitted: &AdmittedPaymentSource,
    source: &SiteSource,
    width: u32,
    height: u32,
    channels: u8,
    fill: &[u8],
    pixels: &mut [u8],
) -> Result<DecodeMaskDefenseReceipt, PaymentZoneError> {
    if admitted.source_id != source.source_id || admitted.source_generation != source.generation {
        return Err(PaymentZoneError::DecodeMaskInvalid(
            "admitted source handle does not match target SiteSource",
        ));
    }
    let Some(att_digest) = admitted.attestation_digest else {
        return Err(PaymentZoneError::MissingAttestation);
    };
    if width == 0
        || height == 0
        || width > MAX_DECODE_MASK_DIMENSION
        || height > MAX_DECODE_MASK_DIMENSION
    {
        return Err(PaymentZoneError::DecodeMaskInvalid(
            "image dimensions out of bounds",
        ));
    }
    let total_pixels = (width as usize)
        .checked_mul(height as usize)
        .ok_or(PaymentZoneError::DecodeMaskInvalid("pixel count overflow"))?;
    if total_pixels > MAX_DECODE_MASK_PIXELS {
        return Err(PaymentZoneError::DecodeMaskInvalid(
            "pixel count exceeds ceiling",
        ));
    }
    let expected_len = total_pixels.checked_mul(usize::from(channels)).ok_or(
        PaymentZoneError::DecodeMaskInvalid("buffer length overflow"),
    )?;
    if pixels.len() != expected_len || fill.len() != usize::from(channels) {
        return Err(PaymentZoneError::DecodeMaskInvalid(
            "buffer length does not match width * height * channels",
        ));
    }

    let input_digest = ContentDigest::sha256(pixels);
    let mut pixel_rects = Vec::with_capacity(source.payment_masks.len());
    for mask in &source.payment_masks {
        pixel_rects.push(project_payment_mask_to_pixels(mask, width, height)?);
    }

    let mut masked_bitmap = vec![false; total_pixels];
    let mut masked_pixels: u64 = 0;
    let w_usize = width as usize;
    let ch = usize::from(channels);
    for rect in &pixel_rects {
        for y in (rect.y0 as usize)..(rect.y1 as usize) {
            let row_base = y * w_usize;
            for x in (rect.x0 as usize)..(rect.x1 as usize) {
                let px_idx = row_base + x;
                let byte_idx = px_idx * ch;
                pixels[byte_idx..byte_idx + ch].copy_from_slice(fill);
                if !masked_bitmap[px_idx] {
                    masked_bitmap[px_idx] = true;
                    masked_pixels += 1;
                }
            }
        }
    }

    let output_digest = ContentDigest::sha256(pixels);
    let mut enc = CanonicalEncoder::new();
    enc.text(PAYMENT_ZONE_DECODE_MASK_RECEIPT_DOMAIN);
    enc.text(&source.source_id);
    enc.u64(source.generation);
    enc.digest(att_digest);
    enc.u32(width);
    enc.u32(height);
    enc.u8(channels);
    enc.u64(pixel_rects.len() as u64);
    for r in &pixel_rects {
        enc.u32(r.x0);
        enc.u32(r.y0);
        enc.u32(r.x1);
        enc.u32(r.y1);
    }
    enc.u64(masked_pixels);
    enc.digest(input_digest);
    enc.digest(output_digest);
    enc.bool(false); // satisfies_source_payment_floor
    enc.bool(false); // grants_capture_authority
    let receipt_digest = ContentDigest::sha256(&enc.finish());

    Ok(DecodeMaskDefenseReceipt {
        source_id: source.source_id.clone(),
        source_generation: source.generation,
        source_attestation_digest: att_digest,
        width,
        height,
        channels,
        pixel_rects,
        masked_pixels,
        input_digest,
        output_digest,
        satisfies_source_payment_floor: false,
        grants_capture_authority: false,
        receipt_digest,
    })
}

/// Applies manifest-declared `payment_masks` onto a decoded RGB8 buffer as defense in depth.
/// Requires an already-verified [`AdmittedPaymentSource`] with source-side attestation.
pub fn apply_payment_decode_masks_rgb8(
    admitted: &AdmittedPaymentSource,
    source: &SiteSource,
    width: u32,
    height: u32,
    rgb8: &mut [u8],
    fill_rgb: [u8; 3],
) -> Result<DecodeMaskDefenseReceipt, PaymentZoneError> {
    apply_decode_masks_inner(admitted, source, width, height, 3, &fill_rgb, rgb8)
}

/// Applies manifest-declared `payment_masks` onto a decoded Luma8 buffer as defense in depth.
/// Requires an already-verified [`AdmittedPaymentSource`] with source-side attestation.
pub fn apply_payment_decode_masks_luma8(
    admitted: &AdmittedPaymentSource,
    source: &SiteSource,
    width: u32,
    height: u32,
    luma8: &mut [u8],
    fill_luma: u8,
) -> Result<DecodeMaskDefenseReceipt, PaymentZoneError> {
    apply_decode_masks_inner(admitted, source, width, height, 1, &[fill_luma], luma8)
}

/// Parses a strict bounded JSON array of [`PaymentZoneAttestation`] objects without I/O.
pub fn parse_payment_zone_attestations(
    bytes: &[u8],
) -> Result<Vec<PaymentZoneAttestation>, PaymentZoneError> {
    if bytes.len() > MAX_SITE_INPUT_BYTES {
        return Err(PaymentZoneError::Limit);
    }
    let raw = std::str::from_utf8(bytes).map_err(|_| PaymentZoneError::Json)?;
    let value = json_input::parse(raw).map_err(|_| PaymentZoneError::Json)?;
    let items = value
        .array()
        .ok_or(PaymentZoneError::InvalidField("attestations"))?;
    if items.len() > MAX_SITE_SOURCES {
        return Err(PaymentZoneError::Limit);
    }
    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let att = parse_one_attestation(item)?;
        if !seen.insert((att.site_id.clone(), att.source_id.clone())) {
            return Err(PaymentZoneError::DuplicateAttestation);
        }
        out.push(att);
    }
    Ok(out)
}

fn parse_one_attestation(value: &Value) -> Result<PaymentZoneAttestation, PaymentZoneError> {
    let fields = obj(
        value,
        &[
            "schema",
            "site_id",
            "source_id",
            "manifest_digest",
            "source_generation",
            "peer",
            "authority",
            "presentation",
            "fldt_permit_id",
            "attester_principal",
            "attested_at_unix_ns",
            "expires_at_unix_ns",
            "surfaces",
        ],
    )?;
    if req_text(fields, "schema")? != PAYMENT_ZONE_ATTESTATION_SCHEMA {
        return Err(PaymentZoneError::InvalidField("schema"));
    }
    let peer_raw = req_text(fields, "peer")?;
    let parsed_peer: SocketAddr = peer_raw
        .parse()
        .map_err(|_| PaymentZoneError::InvalidField("peer"))?;
    if parsed_peer.to_string() != peer_raw {
        return Err(PaymentZoneError::InvalidField("peer"));
    }
    let md_raw = req_text(fields, "manifest_digest")?;
    let manifest_digest = ContentDigest::parse(md_raw)
        .map_err(|_| PaymentZoneError::InvalidField("manifest_digest"))?;
    if manifest_digest.to_text() != md_raw {
        return Err(PaymentZoneError::InvalidField("manifest_digest"));
    }
    let presentation = match fields.get("presentation") {
        None | Some(Value::Null) => None,
        Some(Value::Text(s)) => Some(s.clone()),
        _ => return Err(PaymentZoneError::InvalidField("presentation")),
    };
    let surf_vals = fields
        .get("surfaces")
        .and_then(Value::array)
        .ok_or(PaymentZoneError::InvalidField("surfaces"))?;
    if surf_vals.len() > PaymentSurfaceKind::ALL.len() {
        return Err(PaymentZoneError::Limit);
    }
    let mut surfaces = Vec::with_capacity(surf_vals.len());
    for sv in surf_vals {
        surfaces.push(parse_one_surface(sv)?);
    }
    let att = PaymentZoneAttestation {
        site_id: req_text(fields, "site_id")?.to_owned(),
        source_id: req_text(fields, "source_id")?.to_owned(),
        manifest_digest,
        source_generation: req_u64(fields, "source_generation")?,
        peer: parsed_peer,
        authority: req_text(fields, "authority")?.to_owned(),
        presentation,
        fldt_permit_id: req_text(fields, "fldt_permit_id")?.to_owned(),
        attester_principal: req_text(fields, "attester_principal")?.to_owned(),
        attested_at_unix_ns: req_u64(fields, "attested_at_unix_ns")?,
        expires_at_unix_ns: req_u64(fields, "expires_at_unix_ns")?,
        surfaces,
    };
    att.validate()?;
    Ok(att)
}

fn parse_one_surface(value: &Value) -> Result<SurfacePaymentAttestation, PaymentZoneError> {
    let fields = obj(
        value,
        &[
            "surface",
            "mechanism",
            "probe_snapshot_digest",
            "card_text_check_passed",
            "card_text_height_tenths_mm",
            "checked_at_unix_ns",
        ],
    )?;
    let surface = PaymentSurfaceKind::parse(req_text(fields, "surface")?)
        .ok_or(PaymentZoneError::InvalidField("surface"))?;
    let mechanism = SourceMaskMechanism::parse(req_text(fields, "mechanism")?)
        .ok_or(PaymentZoneError::InvalidField("mechanism"))?;
    let snap_raw = req_text(fields, "probe_snapshot_digest")?;
    let probe_snapshot_digest = ContentDigest::parse(snap_raw)
        .map_err(|_| PaymentZoneError::InvalidField("probe_snapshot_digest"))?;
    if probe_snapshot_digest.to_text() != snap_raw {
        return Err(PaymentZoneError::InvalidField("probe_snapshot_digest"));
    }
    let card_text_check_passed = fields
        .get("card_text_check_passed")
        .and_then(Value::boolean)
        .ok_or(PaymentZoneError::InvalidField("card_text_check_passed"))?;
    let height_u64 = req_u64(fields, "card_text_height_tenths_mm")?;
    let card_text_height_tenths_mm = u32::try_from(height_u64)
        .map_err(|_| PaymentZoneError::InvalidField("card_text_height_tenths_mm"))?;
    let checked_at_unix_ns = req_u64(fields, "checked_at_unix_ns")?;
    Ok(SurfacePaymentAttestation {
        surface,
        mechanism,
        probe_snapshot_digest,
        card_text_check_passed,
        card_text_height_tenths_mm,
        checked_at_unix_ns,
    })
}

fn obj<'a>(
    value: &'a Value,
    allowed: &[&str],
) -> Result<&'a BTreeMap<String, Value>, PaymentZoneError> {
    let map = value
        .object()
        .ok_or(PaymentZoneError::InvalidField("object"))?;
    if map.keys().any(|k| !allowed.contains(&k.as_str())) {
        return Err(PaymentZoneError::InvalidField("unknown_field"));
    }
    Ok(map)
}

fn req_text<'a>(
    fields: &'a BTreeMap<String, Value>,
    name: &'static str,
) -> Result<&'a str, PaymentZoneError> {
    fields
        .get(name)
        .and_then(Value::text)
        .ok_or(PaymentZoneError::InvalidField(name))
}

fn req_u64(fields: &BTreeMap<String, Value>, name: &'static str) -> Result<u64, PaymentZoneError> {
    let Some(Value::Number(raw)) = fields.get(name) else {
        return Err(PaymentZoneError::InvalidField(name));
    };
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(PaymentZoneError::InvalidField(name));
    }
    let parsed: u64 = raw
        .parse()
        .map_err(|_| PaymentZoneError::InvalidField(name))?;
    if parsed.to_string() != *raw {
        return Err(PaymentZoneError::InvalidField(name));
    }
    Ok(parsed)
}

/// Detects both Luhn-valid 13..=19 digit PAN card sequences and credential/secret patterns.
#[must_use]
pub fn contains_pan_or_secret(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    if lower.contains("-----begin ") && lower.contains("private key-----") {
        return true;
    }
    for prefix in ["ghp_", "gho_", "ghu_", "ghs_", "ghr_"] {
        if text.contains(prefix) {
            return true;
        }
    }
    for scheme in ["rtsp://", "rtsps://", "http://", "https://"] {
        if let Some(idx) = lower.find(scheme) {
            let after = &lower[idx + scheme.len()..];
            let end = after.find('/').unwrap_or(after.len());
            let auth = &after[..end];
            if let Some(at) = auth.find('@')
                && auth[..at].contains(':')
            {
                return true;
            }
        }
    }
    for marker in [
        "password=",
        "password:",
        "secret=",
        "secret:",
        "apikey=",
        "apikey:",
        "bearer ",
        "token=",
        "token:",
    ] {
        if lower.contains(marker) {
            return true;
        }
    }
    // Scan maximal runs of digits/spaces/hyphens for 13..=19-digit Luhn-valid PANs.
    let mut digits = Vec::new();
    for ch in text.chars() {
        if ch.is_ascii_digit() {
            digits.push((ch as u8) - b'0');
        } else if ch == ' ' || ch == '-' {
            continue;
        } else {
            if (13..=19).contains(&digits.len()) && luhn_valid(&digits) {
                return true;
            }
            digits.clear();
        }
    }
    (13..=19).contains(&digits.len()) && luhn_valid(&digits)
}

fn luhn_valid(digits: &[u8]) -> bool {
    let mut sum: u32 = 0;
    let mut double = false;
    for &d in digits.iter().rev() {
        let mut val = u32::from(d);
        if double {
            val *= 2;
            if val > 9 {
                val -= 9;
            }
        }
        sum += val;
        double = !double;
    }
    sum.is_multiple_of(10)
}
