#![forbid(unsafe_code)]
//! Read-only recorder-of-record window retrieval (`VIT-022` / `fss-vit022-recorder-retrieval-5js5o`).
//!
//! ## Architectural contract (`docs/VITTLES_FOOTAGE_PLANE_PLAN.md` §2, §5.2, §7)
//!
//! When a customer site runs an existing NVR or console as `RecorderOfRecord`, FSS continuously
//! records only the substream and captures main-stream windows forward-only. Late-arriving
//! POS exceptions (hours to ~2 days later) require asking the upstream recorder of record for
//! a named past interval on one channel.
//!
//! This module implements that bounded, strictly read-only retrieval plane across two standards
//! and documented-vendor lanes:
//!
//! 1. **ONVIF Profile G replay (`RetrievalProtocol::OnvifProfileG`):**
//!    Composes FSS's existing bounded read-only ONVIF HTTP/SOAP transport (`crate::onvif::http` +
//!    `crate::onvif::wire::recording`) for `GetServices -> GetRecordingInformation -> GetReplayUri`,
//!    followed by bounded RTSP/1.0 `PLAY` with `Range: clock=YYYYMMDDTHHMMSSZ-YYYYMMDDTHHMMSSZ`,
//!    `Require: onvif-replay`, `Rate-Control: no`, and strict [`ReplayAcceptance`] containment
//!    checking over interleaved TCP on the pinned literal peer.
//! 2. **Documented vendor read-only playback/export (`RetrievalProtocol::VendorPlaybackExport`):**
//!    Bounded HTTP/1.1 `GET` to an explicit pinned catalog path and allowlisted read-only export
//!    path prefix on the pinned literal peer (zero DNS, zero redirects, zero cookies, zero
//!    mutation verbs).
//!
//! ## Safety & custody invariants
//!
//! - **Strictly read-only toward customer devices:** No PTZ, preset, relay, alarm, trigger,
//!   reboot, config, delete, or PullPoint mutation path exists. Any request path or action
//!   referencing control/mutation semantics is refused before opening a socket.
//! - **Site gates before I/O:** Validates [`SiteManifest`], exact manifest digest, immutable
//!   `source_generation`, owner authorization, explicit plaintext LAN/VPN consent, `VIT-010`
//!   signed FLDT [`FootageRightsVerdictLease`] for BOTH `collect` and `persist` (plus `audio`
//!   only if explicitly requested; audio is hard-off by default under `INV-008`), and `VIT-011`
//!   source-side [`PaymentZoneAttestation`] covering all six surfaces including
//!   `PaymentSurfaceKind::RecorderExport` for any payment-zone camera.
//! - **Honest upstream retention bounds:** Requests outside the recorder's advertised retention
//!   interval (or against `Removing`/`Removed` recordings) return typed
//!   [`RecorderRetrievalOutcome::NotRetainedUpstream`] carrying the recorder's stated bounds and
//!   exact uncovered UTC intervals (`KnowledgeState::NotObservable`, `ProvenanceClass::VendorClaimed`),
//!   never a silent empty clip or fabricated guess.
//! - **Root-last recorder-sourced custody:** Retrieved bytes are verified for exact byte length
//!   and optional recorder-advertised SHA-256 before staging into [`InMemoryObjectStore`], then
//!   bound to a canonical [`CustodyTransferReceipt`] explicitly naming
//!   `custody_origin = CustodyOrigin::RecorderOfRecord` (never FSS-sourced) and published
//!   root-last via [`ObjectManifest`]. Truncated or corrupt transfers leave zero visible manifest.
//! - **Zero secret / credential-URI / PAN / raw-media leakage:** Redacted `Debug` impls on all
//!   routes, requests, errors, and receipts; strict sensitive-data refusal on all text inputs.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::time::Duration;

use fss_core::json_input::{self, Value};
use fss_core::{
    CanonicalDecoder, CanonicalEncoder, ContentDigest, KnowledgeState, ProvenanceClass,
};
use fss_object::{InMemoryObjectStore, ObjectError, ObjectManifest};

use crate::onvif::http::{
    HttpAuthority, HttpError, HttpExchange, HttpLimits, HttpProgress, HttpRoute,
};
use crate::onvif::wire::{
    self, RecordingCheckError, RecordingInformation, RecordingRangeAssessment, RecordingStatus,
    SoapRequest,
};
use crate::rtsp::client::replay::{ReplayAcceptance, ReplayTimestamp, ReplayWindow};
use crate::rtsp::uri::validated_uri_parts;

use super::payment_zone::{
    AdmittedPaymentSource, PaymentZoneAttestation, PaymentZoneError, contains_pan_or_secret,
    verify_source_payment_admission,
};
use super::rights_lease::{
    FootageRightsVerdictLease, MAX_RIGHTS_LEASES, RightsEvidenceBinding, RightsLeaseError,
    RightsUseContext, RightsVerifyingKeyring, bind_evidence_object, verify_source_context_rights,
};
use super::{
    MAX_SITE_INPUT_BYTES, MAX_SITE_SOURCES, MIN_PLAUSIBLE_WALL_CLOCK_UNIX_NS, SiteManifest,
    SiteSource, digest, identifier,
};

/// Canonical digest domain for one validated recorder-window retrieval request (`VIT-022`).
pub const RECORDER_RETRIEVAL_REQUEST_DOMAIN: &str = "fss.recorder_retrieval_request.v1";

/// Canonical digest domain for one root-last recorder-sourced custody transfer receipt (`VIT-022`).
pub const CUSTODY_TRANSFER_RECEIPT_DOMAIN: &str = "fss.custody_transfer_receipt.v1";

/// Canonical digest domain for one terminal or `NotRetainedUpstream` retrieval audit (`VIT-022`).
pub const RECORDER_RETRIEVAL_AUDIT_DOMAIN: &str = "fss.recorder_retrieval_audit.v1";

/// Canonical `ObjectManifest` kind for a retrieved recorder window published root-last.
pub const RECORDER_WINDOW_MANIFEST_KIND: &str = "recorder_window_custody_v1";

/// Maximum catalog JSON response bytes in the vendor playback lane (64 KiB).
pub const MAX_VENDOR_CATALOG_BYTES: usize = 64 * 1024;

/// Maximum media payload bytes retrieved in one bounded window (32 MiB ceiling).
pub const MAX_RETRIEVED_MEDIA_BYTES: usize = 32 * 1024 * 1024;

/// Maximum HTTP/RTSP header bytes accepted per response (16 KiB).
pub const MAX_TRANSPORT_HEADER_BYTES: usize = 16 * 1024;

/// Maximum entries retained in one in-memory [`RecorderRetrievalLedger`].
pub const MAX_LEDGER_ENTRIES: usize = 1024;

/// Maximum interleaved RTSP media frames accepted in one bounded replay exchange.
pub const MAX_RTSP_INTERLEAVED_FRAMES: u32 = 16_384;

/// Maximum HTTP/RTSP socket I/O read/write steps per retrieval session.
pub const MAX_RETRIEVAL_IO_STEPS: u32 = 65_536;

/// Explicit custody origin distinguishing upstream recorder transfers from FSS live captures.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CustodyOrigin {
    /// Bytes were retrieved from the customer's existing NVR/console (`RecorderOfRecord`),
    /// NOT recorded independently by FSS.
    RecorderOfRecord,
}

impl CustodyOrigin {
    /// Stable canonical machine spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RecorderOfRecord => "recorder_of_record",
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::RecorderOfRecord => 1,
        }
    }

    fn from_tag(tag: u8) -> Option<Self> {
        match tag {
            1 => Some(Self::RecorderOfRecord),
            _ => None,
        }
    }
}

/// Supported strictly read-only recorder retrieval protocol families.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RetrievalProtocolKind {
    /// ONVIF Profile G read-only `GetServices -> GetRecordingInformation -> GetReplayUri`
    /// plus RTSP/1.0 `PLAY` with `Range: clock=...` over interleaved TCP.
    OnvifProfileG,
    /// Documented vendor read-only HTTP `GET` catalog and playback/export URI.
    VendorPlaybackExport,
}

impl RetrievalProtocolKind {
    /// Stable canonical machine spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OnvifProfileG => "onvif_profile_g",
            Self::VendorPlaybackExport => "vendor_playback_export",
        }
    }

    /// Parses exact lowercase protocol spelling.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "onvif_profile_g" => Some(Self::OnvifProfileG),
            "vendor_playback_export" => Some(Self::VendorPlaybackExport),
            _ => None,
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::OnvifProfileG => 1,
            Self::VendorPlaybackExport => 2,
        }
    }

    fn from_tag(tag: u8) -> Option<Self> {
        match tag {
            1 => Some(Self::OnvifProfileG),
            2 => Some(Self::VendorPlaybackExport),
            _ => None,
        }
    }
}

/// Documented read-only vendor playback/export profile identifiers (no mutation operations).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VendorPlaybackProfile {
    /// Hanwha Wisenet SUNAPI read-only recording playback export.
    HanwhaSunapiReadOnly,
    /// Hikvision ISAPI read-only playback/download export.
    HikvisionIsapiReadOnly,
    /// Axis VAPIX read-only edge-storage export.
    AxisVapixReadOnly,
    /// Dahua / Lorex CGI read-only playback export.
    DahuaCgiReadOnly,
    /// Generic owner-pinned read-only HTTP playback export.
    GenericReadOnlyExport,
}

impl VendorPlaybackProfile {
    /// Stable canonical machine spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HanwhaSunapiReadOnly => "hanwha_sunapi_read_only",
            Self::HikvisionIsapiReadOnly => "hikvision_isapi_read_only",
            Self::AxisVapixReadOnly => "axis_vapix_read_only",
            Self::DahuaCgiReadOnly => "dahua_cgi_read_only",
            Self::GenericReadOnlyExport => "generic_read_only_export",
        }
    }

    /// Parses exact lowercase read-only vendor playback profile spelling.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "hanwha_sunapi_read_only" => Some(Self::HanwhaSunapiReadOnly),
            "hikvision_isapi_read_only" => Some(Self::HikvisionIsapiReadOnly),
            "axis_vapix_read_only" => Some(Self::AxisVapixReadOnly),
            "dahua_cgi_read_only" => Some(Self::DahuaCgiReadOnly),
            "generic_read_only_export" => Some(Self::GenericReadOnlyExport),
            _ => None,
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::HanwhaSunapiReadOnly => 1,
            Self::HikvisionIsapiReadOnly => 2,
            Self::AxisVapixReadOnly => 3,
            Self::DahuaCgiReadOnly => 4,
            Self::GenericReadOnlyExport => 5,
        }
    }
}

/// Media container/stream framing format reported by the recorder for the retrieved window.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RetrievedMediaFormat {
    /// Interleaved RTP/TCP media payload frames from ONVIF Profile G RTSP replay.
    OnvifRtspInterleavedRtp,
    /// Fragmented or standard MP4 clip exported read-only by a recorder.
    Mp4Clip,
    /// MPEG-TS clip exported read-only by a recorder.
    MpegTsClip,
    /// Raw Annex-B H.264/H.265 elementary stream clip exported read-only.
    AnnexBElementary,
}

impl RetrievedMediaFormat {
    /// Stable canonical machine spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OnvifRtspInterleavedRtp => "onvif_rtsp_interleaved_rtp",
            Self::Mp4Clip => "mp4_clip",
            Self::MpegTsClip => "mpeg_ts_clip",
            Self::AnnexBElementary => "annex_b_elementary",
        }
    }

    /// Parses exact lowercase spelling.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "onvif_rtsp_interleaved_rtp" => Some(Self::OnvifRtspInterleavedRtp),
            "mp4_clip" => Some(Self::Mp4Clip),
            "mpeg_ts_clip" => Some(Self::MpegTsClip),
            "annex_b_elementary" => Some(Self::AnnexBElementary),
            _ => None,
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::OnvifRtspInterleavedRtp => 1,
            Self::Mp4Clip => 2,
            Self::MpegTsClip => 3,
            Self::AnnexBElementary => 4,
        }
    }

    fn from_tag(tag: u8) -> Option<Self> {
        match tag {
            1 => Some(Self::OnvifRtspInterleavedRtp),
            2 => Some(Self::Mp4Clip),
            3 => Some(Self::MpegTsClip),
            4 => Some(Self::AnnexBElementary),
            _ => None,
        }
    }
}

/// Protocol-specific pinned read-only endpoint coordinates. Debug redacts private paths and tokens.
#[derive(Clone, Eq, PartialEq)]
pub enum RetrievalProtocol {
    /// ONVIF Profile G SOAP discovery + RTSP/1.0 `Range: clock=...` interleaved TCP playback.
    OnvifProfileG {
        /// Exact pinned ONVIF device-service HTTP path (e.g. `"/onvif/device_service"`).
        device_service_path: String,
        /// Exact pinned ONVIF service subtree (e.g. `"/onvif"`).
        service_root: String,
        /// Exact owner-selected ONVIF recording token (never auto-guessed).
        recording_token: String,
        /// Independently approved literal RTSP replay peer (`SocketAddr`).
        rtsp_peer: SocketAddr,
        /// Independently approved exact RTSP authority spelling matching `rtsp_peer`.
        rtsp_authority: String,
        /// Expected credential-free RTSP replay path prefix (e.g. `"/replay"`).
        expected_replay_path_prefix: String,
        /// Explicit owner plaintext consent digest (required for LAN/VPN plaintext HTTP/RTSP).
        plaintext_approval: ContentDigest,
    },
    /// Documented vendor read-only HTTP `GET` catalog + clip export route.
    VendorPlaybackExport {
        /// Documented read-only vendor profile tag.
        vendor_profile: VendorPlaybackProfile,
        /// Exact pinned HTTP `GET` path for the recorder's retention catalog.
        catalog_path: String,
        /// Allowed read-only HTTP `GET` path prefix for the clip export endpoint.
        export_path_prefix: String,
        /// Explicit owner plaintext consent digest (required for LAN/VPN plaintext HTTP).
        plaintext_approval: ContentDigest,
    },
}

impl RetrievalProtocol {
    /// Returns the protocol family kind.
    #[must_use]
    pub const fn kind(&self) -> RetrievalProtocolKind {
        match self {
            Self::OnvifProfileG { .. } => RetrievalProtocolKind::OnvifProfileG,
            Self::VendorPlaybackExport { .. } => RetrievalProtocolKind::VendorPlaybackExport,
        }
    }
}

impl fmt::Debug for RetrievalProtocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OnvifProfileG { .. } => f
                .debug_struct("RetrievalProtocol::OnvifProfileG")
                .field("paths_and_tokens", &"<redacted>")
                .finish_non_exhaustive(),
            Self::VendorPlaybackExport { vendor_profile, .. } => f
                .debug_struct("RetrievalProtocol::VendorPlaybackExport")
                .field("vendor_profile", vendor_profile)
                .field("paths", &"<redacted>")
                .finish_non_exhaustive(),
        }
    }
}

/// Explicit bounded resource ceilings for one recorder window retrieval.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RecorderRetrievalLimits {
    /// Maximum media payload bytes accepted (`1..=MAX_RETRIEVED_MEDIA_BYTES`).
    pub max_media_bytes: usize,
    /// Maximum HTTP/RTSP response header bytes (`256..=MAX_TRANSPORT_HEADER_BYTES`).
    pub max_header_bytes: usize,
    /// Maximum single socket read/write slice (`256..=16_384`).
    pub io_chunk_bytes: usize,
    /// Maximum total socket/protocol steps (`1..=MAX_RETRIEVAL_IO_STEPS`).
    pub max_steps: u32,
    /// Maximum connect timeout in nanoseconds (`1..=5_000_000_000`).
    pub connect_timeout_ns: u64,
    /// Absolute monotonic deadline in the caller's clock domain.
    pub deadline_ns: u64,
}

impl RecorderRetrievalLimits {
    /// Hardened bounded default ceilings for pre-flight request planning.
    #[must_use]
    pub const fn reference_default() -> Self {
        Self {
            max_media_bytes: 16 * 1024 * 1024,
            max_header_bytes: MAX_TRANSPORT_HEADER_BYTES,
            io_chunk_bytes: 8 * 1024,
            max_steps: 4_096,
            connect_timeout_ns: 2_000_000_000,
            deadline_ns: u64::MAX,
        }
    }

    /// Validates static byte, header, chunk, step, and connect-timeout ceilings fail-closed.
    pub fn validate_bounds(&self) -> Result<(), RecorderRetrievalError> {
        if self.max_media_bytes == 0
            || self.max_media_bytes > MAX_RETRIEVED_MEDIA_BYTES
            || !(256..=MAX_TRANSPORT_HEADER_BYTES).contains(&self.max_header_bytes)
            || !(256..=16_384).contains(&self.io_chunk_bytes)
            || self.max_steps == 0
            || self.max_steps > MAX_RETRIEVAL_IO_STEPS
            || self.connect_timeout_ns == 0
            || self.connect_timeout_ns > 5_000_000_000
        {
            return Err(RecorderRetrievalError::InvalidRequest("limits"));
        }
        Ok(())
    }

    /// Validates all static resource bounds plus the live monotonic deadline fail-closed.
    pub fn validate(&self, now_ns: u64) -> Result<(), RecorderRetrievalError> {
        self.validate_bounds()?;
        if now_ns >= self.deadline_ns {
            return Err(RecorderRetrievalError::DeadlineExceeded);
        }
        Ok(())
    }
}

/// Complete, explicitly scoped read-only request for one past interval from one recorder channel.
#[derive(Clone, Eq, PartialEq)]
pub struct RecorderWindowRequest {
    /// Site identity matching [`SiteManifest::site_id`].
    pub site_id: String,
    /// Source identity matching [`SiteSource::source_id`].
    pub source_id: String,
    /// Expected canonical SHA-256 digest of the governing [`SiteManifest`].
    pub expected_manifest_digest: ContentDigest,
    /// Expected immutable [`SiteSource::generation`] (refuses stale generation before I/O).
    pub expected_source_generation: u64,
    /// Closed, forward UTC window (`start < end`, `<= 7 days`) requested from the recorder.
    pub window: ReplayWindow,
    /// Read-only retrieval protocol configuration (ONVIF Profile G or vendor HTTP export).
    pub protocol: RetrievalProtocol,
    /// Whether caller explicitly requests audio retention (hard-off default `false`; requires
    /// verified `RightsUseContext::Audio` lease if `true`).
    pub allow_audio: bool,
    /// Caller-supplied stable idempotency identity for duplicate-request fencing.
    pub idempotency_key: String,
    /// Bounded byte, step, and monotonic deadline ceilings.
    pub limits: RecorderRetrievalLimits,
}

impl fmt::Debug for RecorderWindowRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecorderWindowRequest")
            .field("source_generation", &self.expected_source_generation)
            .field("protocol", &self.protocol)
            .field("allow_audio", &self.allow_audio)
            .finish_non_exhaustive()
    }
}

impl RecorderWindowRequest {
    /// Computes canonical domain-separated SHA-256 identity (`fss.recorder_retrieval_request.v1`)
    /// after validating syntax, bounds, read-only path safety, and secret/PAN hygiene.
    pub fn request_digest(&self) -> Result<ContentDigest, RecorderRetrievalError> {
        self.validate_syntax()?;
        let start_ns = u64::try_from(self.window.start().unix_nanoseconds())
            .map_err(|_| RecorderRetrievalError::InvalidRequest("window_start"))?;
        let end_ns = u64::try_from(self.window.end().unix_nanoseconds())
            .map_err(|_| RecorderRetrievalError::InvalidRequest("window_end"))?;

        let mut enc = CanonicalEncoder::new();
        enc.text(RECORDER_RETRIEVAL_REQUEST_DOMAIN);
        enc.text(&self.site_id);
        enc.text(&self.source_id);
        enc.digest(self.expected_manifest_digest);
        enc.u64(self.expected_source_generation);
        enc.u64(start_ns);
        enc.u64(end_ns);
        enc.u8(self.protocol.kind().tag());
        match &self.protocol {
            RetrievalProtocol::OnvifProfileG {
                device_service_path,
                service_root,
                recording_token,
                rtsp_peer,
                rtsp_authority,
                expected_replay_path_prefix,
                plaintext_approval,
            } => {
                enc.text(device_service_path);
                enc.text(service_root);
                enc.digest(ContentDigest::sha256(recording_token.as_bytes()));
                enc.text(&rtsp_peer.to_string());
                enc.text(rtsp_authority);
                enc.text(expected_replay_path_prefix);
                enc.digest(*plaintext_approval);
            }
            RetrievalProtocol::VendorPlaybackExport {
                vendor_profile,
                catalog_path,
                export_path_prefix,
                plaintext_approval,
            } => {
                enc.u8(vendor_profile.tag());
                enc.text(catalog_path);
                enc.text(export_path_prefix);
                enc.digest(*plaintext_approval);
            }
        }
        enc.bool(self.allow_audio);
        enc.text(&self.idempotency_key);
        enc.u64(self.limits.max_media_bytes as u64);
        enc.u64(self.limits.max_header_bytes as u64);
        enc.u32(self.limits.max_steps);
        Ok(ContentDigest::sha256(&enc.finish()))
    }

    fn validate_syntax(&self) -> Result<(), RecorderRetrievalError> {
        for field in [&self.site_id, &self.source_id, &self.idempotency_key] {
            if contains_pan_or_secret(field) {
                return Err(RecorderRetrievalError::SensitiveDataRejected);
            }
        }
        identifier(&self.site_id, "site_id")
            .map_err(|_| RecorderRetrievalError::InvalidRequest("site_id"))?;
        identifier(&self.source_id, "source_id")
            .map_err(|_| RecorderRetrievalError::InvalidRequest("source_id"))?;
        identifier(&self.idempotency_key, "idempotency_key")
            .map_err(|_| RecorderRetrievalError::InvalidRequest("idempotency_key"))?;
        digest(self.expected_manifest_digest)
            .map_err(|_| RecorderRetrievalError::InvalidRequest("expected_manifest_digest"))?;
        if self.expected_source_generation == 0 {
            return Err(RecorderRetrievalError::InvalidRequest(
                "expected_source_generation",
            ));
        }
        let start_ns = u64::try_from(self.window.start().unix_nanoseconds())
            .map_err(|_| RecorderRetrievalError::InvalidRequest("window_start"))?;
        let end_ns = u64::try_from(self.window.end().unix_nanoseconds())
            .map_err(|_| RecorderRetrievalError::InvalidRequest("window_end"))?;
        if start_ns < MIN_PLAUSIBLE_WALL_CLOCK_UNIX_NS || start_ns >= end_ns {
            return Err(RecorderRetrievalError::InvalidRequest("window"));
        }
        match &self.protocol {
            RetrievalProtocol::OnvifProfileG {
                device_service_path,
                service_root,
                recording_token,
                rtsp_peer,
                rtsp_authority,
                expected_replay_path_prefix,
                plaintext_approval,
            } => {
                for txt in [
                    device_service_path.as_str(),
                    service_root.as_str(),
                    recording_token.as_str(),
                    rtsp_authority.as_str(),
                    expected_replay_path_prefix.as_str(),
                ] {
                    if contains_pan_or_secret(txt) {
                        return Err(RecorderRetrievalError::SensitiveDataRejected);
                    }
                }
                ensure_read_only_http_path(device_service_path)?;
                ensure_read_only_http_path(service_root)?;
                ensure_read_only_http_path(expected_replay_path_prefix)?;
                if recording_token.is_empty()
                    || recording_token.len() > 64
                    || !recording_token
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-._:".contains(&b))
                {
                    return Err(RecorderRetrievalError::InvalidRequest("recording_token"));
                }
                super::peer(*rtsp_peer)
                    .map_err(|_| RecorderRetrievalError::InvalidRequest("rtsp_peer"))?;
                super::bound_authority(*rtsp_peer, rtsp_authority)
                    .map_err(|_| RecorderRetrievalError::InvalidRequest("rtsp_authority"))?;
                digest(*plaintext_approval)
                    .map_err(|_| RecorderRetrievalError::InvalidRequest("plaintext_approval"))?;
            }
            RetrievalProtocol::VendorPlaybackExport {
                catalog_path,
                export_path_prefix,
                plaintext_approval,
                ..
            } => {
                if contains_pan_or_secret(catalog_path)
                    || contains_pan_or_secret(export_path_prefix)
                {
                    return Err(RecorderRetrievalError::SensitiveDataRejected);
                }
                ensure_read_only_http_path(catalog_path)?;
                ensure_read_only_http_path(export_path_prefix)?;
                digest(*plaintext_approval)
                    .map_err(|_| RecorderRetrievalError::InvalidRequest("plaintext_approval"))?;
            }
        }
        Ok(())
    }
}

/// Explicit caller-owned monotonic clock, cancellation, and live HTTP authority boundary.
/// No ambient clock, sleep, DNS, or background task is ever invoked inside retrieval.
pub trait RecorderRetrievalContext: HttpAuthority {
    /// Current monotonic timestamp in nanoseconds.
    fn now_ns(&self) -> Result<u64, RecorderRetrievalError>;
    /// Whether cooperative cancellation has been requested by the owning region/task.
    fn is_cancelled(&self) -> bool;
    /// Bounded cooperative wait between nonblocking I/O steps.
    fn wait_io(&self, deadline_ns: u64) -> Result<(), RecorderRetrievalError>;
}

/// Complete capability and policy inputs verified before contacting the upstream recorder.
pub struct RecorderRetrievalGates<'a> {
    /// Governing complete site manifest (`VIT-001`).
    pub manifest: &'a SiteManifest,
    /// Trusted FLDT Ed25519 verifying keyring (`VIT-010`).
    pub rights_keyring: &'a RightsVerifyingKeyring,
    /// Signed FLDT rights verdict lease for `RightsUseContext::Collect` (`VIT-010`).
    pub collect_lease: Option<&'a FootageRightsVerdictLease>,
    /// Signed FLDT rights verdict lease for `RightsUseContext::Persist` (`VIT-010`).
    pub persist_lease: Option<&'a FootageRightsVerdictLease>,
    /// Signed FLDT rights verdict lease for `RightsUseContext::Audio` (required only when
    /// `request.allow_audio == true`; audio is hard-off by default under `INV-008`).
    pub audio_lease: Option<&'a FootageRightsVerdictLease>,
    /// Source-side payment-zone mask attestation (`VIT-011`, mandatory for any payment camera;
    /// enforces `PaymentSurfaceKind::RecorderExport` plus all other 5 fixed surfaces).
    pub payment_attestation: Option<&'a PaymentZoneAttestation>,
    /// Explicit caller wall-clock UTC nanoseconds used for lease & attestation expiry checks.
    pub now_utc_ns: u64,
}

/// One half-open/closed UTC interval `[start_utc_ns, end_utc_ns]` not covered by upstream retention.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UncoveredUtcInterval {
    /// Earliest uncovered requested UTC nanosecond.
    pub start_utc_ns: u64,
    /// Latest uncovered requested UTC nanosecond.
    pub end_utc_ns: u64,
}

/// Typed, honest refusal outcome when the requested window falls outside the recorder's stated
/// retention or the recording is `Removing`/`Removed` upstream. Never a silent empty clip.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NotRetainedUpstreamReport {
    /// Canonical request identity (`fss.recorder_retrieval_request.v1`).
    pub request_digest: ContentDigest,
    /// Governing site identity.
    pub site_id: String,
    /// Governing source identity.
    pub source_id: String,
    /// Governing immutable source generation.
    pub source_generation: u64,
    /// Protocol lane queried.
    pub protocol: RetrievalProtocolKind,
    /// Requested window start UTC ns.
    pub requested_start_utc_ns: u64,
    /// Requested window end UTC ns.
    pub requested_end_utc_ns: u64,
    /// Recorder-stated earliest retained UTC ns, if supplied by upstream.
    pub advertised_earliest_utc_ns: Option<u64>,
    /// Recorder-stated latest retained UTC ns, if supplied by upstream.
    pub advertised_latest_utc_ns: Option<u64>,
    /// Exact requested sub-intervals outside stated upstream retention.
    pub uncovered_intervals: Vec<UncoveredUtcInterval>,
    /// Stable reason code (`"outside_stated_retention"` or `"recording_removed_upstream"`).
    pub reason: String,
    /// Orthogonal knowledge state (always `KnowledgeState::NotObservable`).
    pub knowledge_state: KnowledgeState,
    /// Orthogonal provenance class (always `ProvenanceClass::VendorClaimed`).
    pub provenance_class: ProvenanceClass,
    /// Optional digest of the upstream ONVIF/catalog response body that stated the retention.
    pub upstream_response_digest: ContentDigest,
    /// Canonical SHA-256 audit digest (`fss.recorder_retrieval_audit.v1`).
    pub audit_digest: ContentDigest,
}

impl NotRetainedUpstreamReport {
    /// Secret-free, raw-media-free single-line JSONL representation for audit/E2E logs.
    #[must_use]
    pub fn to_jsonl_line(&self) -> String {
        format!(
            "{{\"schema\":\"{RECORDER_RETRIEVAL_AUDIT_DOMAIN}\",\"outcome\":\"not_retained_upstream\",\"site_id\":\"{}\",\"source_id\":\"{}\",\"source_generation\":{},\"protocol\":\"{}\",\"requested_start_utc_ns\":{},\"requested_end_utc_ns\":{},\"uncovered_count\":{},\"reason\":\"{}\",\"knowledge_state\":\"{}\",\"provenance_class\":\"{}\",\"request_digest\":\"{}\",\"audit_digest\":\"{}\"}}",
            self.site_id,
            self.source_id,
            self.source_generation,
            self.protocol.as_str(),
            self.requested_start_utc_ns,
            self.requested_end_utc_ns,
            self.uncovered_intervals.len(),
            self.reason,
            self.knowledge_state.as_str(),
            self.provenance_class.as_str(),
            self.request_digest.to_text(),
            self.audit_digest.to_text(),
        )
    }
}

/// Digest-only ONVIF Profile G provenance (zero raw tokens or URIs retained in public receipts).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OnvifRetrievalProvenance {
    /// SHA-256 of the complete `GetServices` SOAP response body.
    pub services_body_digest: ContentDigest,
    /// SHA-256 of the complete `GetRecordingInformation` SOAP response body.
    pub info_body_digest: ContentDigest,
    /// SHA-256 of the complete `GetReplayUri` SOAP response body.
    pub replay_uri_body_digest: ContentDigest,
    /// SHA-256 of the selected recording token (raw token never logged).
    pub recording_token_digest: ContentDigest,
    /// SHA-256 of the validated replay URI (raw URI never logged).
    pub replay_uri_digest: ContentDigest,
    /// Whether the recorder advertised both bounds covering the request or left bounds unknown.
    pub range_assessment: RecordingRangeAssessment,
    /// Exact RTSP `PLAY` CSeq acknowledged by the recorder.
    pub rtsp_play_cseq: u32,
    /// Recorder-acknowledged RTSP `Range` start UTC ns (contained within requested window).
    pub rtsp_acknowledged_start_utc_ns: u64,
    /// Recorder-acknowledged RTSP `Range` end UTC ns (contained within requested window).
    pub rtsp_acknowledged_end_utc_ns: u64,
}

/// Canonical root-last custody transfer receipt (`fss.custody_transfer_receipt.v1`) published
/// alongside retrieved recorder bytes inside [`ObjectManifest`].
///
/// Explicitly names `custody_origin = CustodyOrigin::RecorderOfRecord` (recorder-sourced, never
/// FSS-sourced) and preserves `ProvenanceClass::VendorClaimed` for upstream recorder timestamps.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CustodyTransferReceipt {
    /// Explicit custody origin (always [`CustodyOrigin::RecorderOfRecord`]).
    pub custody_origin: CustodyOrigin,
    /// Read-only retrieval protocol family used.
    pub protocol: RetrievalProtocolKind,
    /// Governing site identity.
    pub site_id: String,
    /// Governing source identity.
    pub source_id: String,
    /// Governing immutable source generation.
    pub source_generation: u64,
    /// Canonical SHA-256 digest of the governing [`SiteManifest`].
    pub manifest_digest: ContentDigest,
    /// Caller idempotency key.
    pub idempotency_key: String,
    /// Canonical SHA-256 digest of the [`RecorderWindowRequest`].
    pub request_digest: ContentDigest,
    /// Requested closed UTC interval start (ns).
    pub requested_start_utc_ns: u64,
    /// Requested closed UTC interval end (ns).
    pub requested_end_utc_ns: u64,
    /// Upstream recorder-stated earliest retention UTC ns, if advertised.
    pub recorder_advertised_earliest_utc_ns: Option<u64>,
    /// Upstream recorder-stated latest retention UTC ns, if advertised.
    pub recorder_advertised_latest_utc_ns: Option<u64>,
    /// Provenance of recorder-reported timestamps (always [`ProvenanceClass::VendorClaimed`]).
    pub recorder_clock_provenance: ProvenanceClass,
    /// Epistemic status of upstream coverage assessment (`Estimated` when within extrema since
    /// internal holes are unobservable; `Unknown` when recorder omitted extrema).
    pub coverage_knowledge_state: KnowledgeState,
    /// Byte-exact SHA-256 digest of the retrieved media payload stored in `fss-object`.
    pub payload_digest: ContentDigest,
    /// Exact byte length of the retrieved media payload.
    pub payload_bytes: u64,
    /// Container/stream format of the retrieved media payload.
    pub media_format: RetrievedMediaFormat,
    /// Whether audio was confirmed absent (`true` when `allow_audio == false`).
    pub audio_absent_verified: bool,
    /// Optional ONVIF Profile G digest-only provenance.
    pub onvif_provenance: Option<OnvifRetrievalProvenance>,
    /// Optional vendor catalog response digest (for `VendorPlaybackExport` lane).
    pub vendor_catalog_digest: Option<ContentDigest>,
    /// Bound `VIT-010` FLDT `policy_epoch` from verified `Collect` lease.
    pub collect_policy_epoch: u64,
    /// Bound `VIT-010` FLDT `decision_key` from verified `Collect` lease.
    pub collect_decision_key: String,
    /// Bound `VIT-010` `BoundRightsEvidence::bound_evidence_digest` for `Collect`.
    pub collect_bound_evidence_digest: ContentDigest,
    /// Bound `VIT-010` FLDT `policy_epoch` from verified `Persist` lease.
    pub persist_policy_epoch: u64,
    /// Bound `VIT-010` FLDT `decision_key` from verified `Persist` lease.
    pub persist_decision_key: String,
    /// Bound `VIT-010` `BoundRightsEvidence::bound_evidence_digest` for `Persist`.
    pub persist_bound_evidence_digest: ContentDigest,
    /// Optional bound `VIT-010` `BoundRightsEvidence::bound_evidence_digest` for `Audio`.
    pub audio_bound_evidence_digest: Option<ContentDigest>,
    /// Verified `VIT-011` source-side [`PaymentZoneAttestation`] digest when payment floor applies.
    pub payment_attestation_digest: Option<ContentDigest>,
    /// Explicit non-authority lock: retrieval NEVER grants camera/NVR control authority (`false`).
    pub grants_control_authority: bool,
    /// Explicit non-coverage lock: extrema NEVER prove hole-free continuous coverage (`false`).
    pub proves_continuous_coverage: bool,
    /// Explicit non-clock lock: recorder timestamps NEVER calibrate camera capture time (`false`).
    pub proves_calibrated_camera_clock: bool,
    /// Explicit custody lock: this window is recorder-sourced, NOT FSS live capture (`false`).
    pub is_fss_independent_recording: bool,
    /// Canonical SHA-256 digest of this custody transfer receipt (`fss.custody_transfer_receipt.v1`).
    pub receipt_digest: ContentDigest,
}

impl CustodyTransferReceipt {
    fn encode_body(&self, enc: &mut CanonicalEncoder) {
        enc.text(CUSTODY_TRANSFER_RECEIPT_DOMAIN);
        enc.u8(self.custody_origin.tag());
        enc.u8(self.protocol.tag());
        enc.text(&self.site_id);
        enc.text(&self.source_id);
        enc.u64(self.source_generation);
        enc.digest(self.manifest_digest);
        enc.text(&self.idempotency_key);
        enc.digest(self.request_digest);
        enc.u64(self.requested_start_utc_ns);
        enc.u64(self.requested_end_utc_ns);
        encode_opt_u64(enc, self.recorder_advertised_earliest_utc_ns);
        encode_opt_u64(enc, self.recorder_advertised_latest_utc_ns);
        enc.text(self.recorder_clock_provenance.as_str());
        enc.text(self.coverage_knowledge_state.as_str());
        enc.digest(self.payload_digest);
        enc.u64(self.payload_bytes);
        enc.u8(self.media_format.tag());
        enc.bool(self.audio_absent_verified);
        match &self.onvif_provenance {
            Some(p) => {
                enc.bool(true);
                enc.digest(p.services_body_digest);
                enc.digest(p.info_body_digest);
                enc.digest(p.replay_uri_body_digest);
                enc.digest(p.recording_token_digest);
                enc.digest(p.replay_uri_digest);
                enc.text(p.range_assessment.as_str());
                enc.u32(p.rtsp_play_cseq);
                enc.u64(p.rtsp_acknowledged_start_utc_ns);
                enc.u64(p.rtsp_acknowledged_end_utc_ns);
            }
            None => enc.bool(false),
        }
        encode_opt_digest(enc, self.vendor_catalog_digest);
        enc.u64(self.collect_policy_epoch);
        enc.text(&self.collect_decision_key);
        enc.digest(self.collect_bound_evidence_digest);
        enc.u64(self.persist_policy_epoch);
        enc.text(&self.persist_decision_key);
        enc.digest(self.persist_bound_evidence_digest);
        encode_opt_digest(enc, self.audio_bound_evidence_digest);
        encode_opt_digest(enc, self.payment_attestation_digest);
        enc.bool(self.grants_control_authority);
        enc.bool(self.proves_continuous_coverage);
        enc.bool(self.proves_calibrated_camera_clock);
        enc.bool(self.is_fss_independent_recording);
    }

    /// Recomputes the canonical SHA-256 digest of all receipt fields.
    #[must_use]
    pub fn compute_digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        self.encode_body(&mut enc);
        ContentDigest::sha256(&enc.finish())
    }

    /// Serializes this receipt into canonical metadata bytes for root-last `ObjectManifest` storage.
    #[must_use]
    pub fn encode_canonical_bytes(&self) -> Vec<u8> {
        let mut enc = CanonicalEncoder::new();
        self.encode_body(&mut enc);
        enc.digest(self.receipt_digest);
        enc.finish()
    }

    /// Decodes and verifies a canonical [`CustodyTransferReceipt`] from `ObjectManifest` metadata.
    pub fn decode_canonical_bytes(bytes: &[u8]) -> Result<Self, RecorderRetrievalError> {
        let mut dec = CanonicalDecoder::new(bytes);
        let domain = dec
            .text()
            .map_err(|_| RecorderRetrievalError::CorruptCustody)?;
        if domain != CUSTODY_TRANSFER_RECEIPT_DOMAIN {
            return Err(RecorderRetrievalError::CorruptCustody);
        }
        let custody_origin = CustodyOrigin::from_tag(
            dec.u8()
                .map_err(|_| RecorderRetrievalError::CorruptCustody)?,
        )
        .ok_or(RecorderRetrievalError::CorruptCustody)?;
        let protocol = RetrievalProtocolKind::from_tag(
            dec.u8()
                .map_err(|_| RecorderRetrievalError::CorruptCustody)?,
        )
        .ok_or(RecorderRetrievalError::CorruptCustody)?;
        let site_id = dec
            .text()
            .map_err(|_| RecorderRetrievalError::CorruptCustody)?
            .to_owned();
        let source_id = dec
            .text()
            .map_err(|_| RecorderRetrievalError::CorruptCustody)?
            .to_owned();
        let source_generation = dec
            .u64()
            .map_err(|_| RecorderRetrievalError::CorruptCustody)?;
        let manifest_digest = dec
            .digest()
            .map_err(|_| RecorderRetrievalError::CorruptCustody)?;
        let idempotency_key = dec
            .text()
            .map_err(|_| RecorderRetrievalError::CorruptCustody)?
            .to_owned();
        let request_digest = dec
            .digest()
            .map_err(|_| RecorderRetrievalError::CorruptCustody)?;
        let requested_start_utc_ns = dec
            .u64()
            .map_err(|_| RecorderRetrievalError::CorruptCustody)?;
        let requested_end_utc_ns = dec
            .u64()
            .map_err(|_| RecorderRetrievalError::CorruptCustody)?;
        let recorder_advertised_earliest_utc_ns = decode_opt_u64(&mut dec)?;
        let recorder_advertised_latest_utc_ns = decode_opt_u64(&mut dec)?;
        let prov_str = dec
            .text()
            .map_err(|_| RecorderRetrievalError::CorruptCustody)?;
        let recorder_clock_provenance = match prov_str {
            "vendor_claimed" => ProvenanceClass::VendorClaimed,
            _ => return Err(RecorderRetrievalError::CorruptCustody),
        };
        let ks_str = dec
            .text()
            .map_err(|_| RecorderRetrievalError::CorruptCustody)?;
        let coverage_knowledge_state = match ks_str {
            "estimated" => KnowledgeState::Estimated,
            "unknown" => KnowledgeState::Unknown,
            "not_observable" => KnowledgeState::NotObservable,
            _ => return Err(RecorderRetrievalError::CorruptCustody),
        };
        let payload_digest = dec
            .digest()
            .map_err(|_| RecorderRetrievalError::CorruptCustody)?;
        let payload_bytes = dec
            .u64()
            .map_err(|_| RecorderRetrievalError::CorruptCustody)?;
        let media_format = RetrievedMediaFormat::from_tag(
            dec.u8()
                .map_err(|_| RecorderRetrievalError::CorruptCustody)?,
        )
        .ok_or(RecorderRetrievalError::CorruptCustody)?;
        let audio_absent_verified = dec
            .bool()
            .map_err(|_| RecorderRetrievalError::CorruptCustody)?;
        let has_onvif = dec
            .bool()
            .map_err(|_| RecorderRetrievalError::CorruptCustody)?;
        let onvif_provenance = if has_onvif {
            let services_body_digest = dec
                .digest()
                .map_err(|_| RecorderRetrievalError::CorruptCustody)?;
            let info_body_digest = dec
                .digest()
                .map_err(|_| RecorderRetrievalError::CorruptCustody)?;
            let replay_uri_body_digest = dec
                .digest()
                .map_err(|_| RecorderRetrievalError::CorruptCustody)?;
            let recording_token_digest = dec
                .digest()
                .map_err(|_| RecorderRetrievalError::CorruptCustody)?;
            let replay_uri_digest = dec
                .digest()
                .map_err(|_| RecorderRetrievalError::CorruptCustody)?;
            let range_assessment = match dec
                .text()
                .map_err(|_| RecorderRetrievalError::CorruptCustody)?
            {
                "within_advertised_bounds" => RecordingRangeAssessment::WithinAdvertisedBounds,
                "unknown" => RecordingRangeAssessment::Unknown,
                _ => return Err(RecorderRetrievalError::CorruptCustody),
            };
            let rtsp_play_cseq = dec
                .u32()
                .map_err(|_| RecorderRetrievalError::CorruptCustody)?;
            let rtsp_acknowledged_start_utc_ns = dec
                .u64()
                .map_err(|_| RecorderRetrievalError::CorruptCustody)?;
            let rtsp_acknowledged_end_utc_ns = dec
                .u64()
                .map_err(|_| RecorderRetrievalError::CorruptCustody)?;
            Some(OnvifRetrievalProvenance {
                services_body_digest,
                info_body_digest,
                replay_uri_body_digest,
                recording_token_digest,
                replay_uri_digest,
                range_assessment,
                rtsp_play_cseq,
                rtsp_acknowledged_start_utc_ns,
                rtsp_acknowledged_end_utc_ns,
            })
        } else {
            None
        };
        let vendor_catalog_digest = decode_opt_digest(&mut dec)?;
        let collect_policy_epoch = dec
            .u64()
            .map_err(|_| RecorderRetrievalError::CorruptCustody)?;
        let collect_decision_key = dec
            .text()
            .map_err(|_| RecorderRetrievalError::CorruptCustody)?
            .to_owned();
        let collect_bound_evidence_digest = dec
            .digest()
            .map_err(|_| RecorderRetrievalError::CorruptCustody)?;
        let persist_policy_epoch = dec
            .u64()
            .map_err(|_| RecorderRetrievalError::CorruptCustody)?;
        let persist_decision_key = dec
            .text()
            .map_err(|_| RecorderRetrievalError::CorruptCustody)?
            .to_owned();
        let persist_bound_evidence_digest = dec
            .digest()
            .map_err(|_| RecorderRetrievalError::CorruptCustody)?;
        let audio_bound_evidence_digest = decode_opt_digest(&mut dec)?;
        let payment_attestation_digest = decode_opt_digest(&mut dec)?;
        let grants_control_authority = dec
            .bool()
            .map_err(|_| RecorderRetrievalError::CorruptCustody)?;
        let proves_continuous_coverage = dec
            .bool()
            .map_err(|_| RecorderRetrievalError::CorruptCustody)?;
        let proves_calibrated_camera_clock = dec
            .bool()
            .map_err(|_| RecorderRetrievalError::CorruptCustody)?;
        let is_fss_independent_recording = dec
            .bool()
            .map_err(|_| RecorderRetrievalError::CorruptCustody)?;
        let stored_digest = dec
            .digest()
            .map_err(|_| RecorderRetrievalError::CorruptCustody)?;
        dec.ensure_finished()
            .map_err(|_| RecorderRetrievalError::CorruptCustody)?;

        let receipt = Self {
            custody_origin,
            protocol,
            site_id,
            source_id,
            source_generation,
            manifest_digest,
            idempotency_key,
            request_digest,
            requested_start_utc_ns,
            requested_end_utc_ns,
            recorder_advertised_earliest_utc_ns,
            recorder_advertised_latest_utc_ns,
            recorder_clock_provenance,
            coverage_knowledge_state,
            payload_digest,
            payload_bytes,
            media_format,
            audio_absent_verified,
            onvif_provenance,
            vendor_catalog_digest,
            collect_policy_epoch,
            collect_decision_key,
            collect_bound_evidence_digest,
            persist_policy_epoch,
            persist_decision_key,
            persist_bound_evidence_digest,
            audio_bound_evidence_digest,
            payment_attestation_digest,
            grants_control_authority,
            proves_continuous_coverage,
            proves_calibrated_camera_clock,
            is_fss_independent_recording,
            receipt_digest: stored_digest,
        };
        if receipt.compute_digest() != stored_digest
            || receipt.grants_control_authority
            || receipt.proves_continuous_coverage
            || receipt.proves_calibrated_camera_clock
            || receipt.is_fss_independent_recording
        {
            return Err(RecorderRetrievalError::CorruptCustody);
        }
        Ok(receipt)
    }

    /// Secret-free, raw-media-free single-line JSONL record for audit and E2E logs.
    #[must_use]
    pub fn to_jsonl_line(&self, manifest_root: ContentDigest) -> String {
        format!(
            "{{\"schema\":\"{CUSTODY_TRANSFER_RECEIPT_DOMAIN}\",\"custody_origin\":\"{}\",\"protocol\":\"{}\",\"site_id\":\"{}\",\"source_id\":\"{}\",\"source_generation\":{},\"requested_start_utc_ns\":{},\"requested_end_utc_ns\":{},\"payload_bytes\":{},\"media_format\":\"{}\",\"recorder_clock_provenance\":\"{}\",\"coverage_knowledge_state\":\"{}\",\"audio_absent_verified\":{},\"grants_control_authority\":{},\"proves_continuous_coverage\":{},\"proves_calibrated_camera_clock\":{},\"is_fss_independent_recording\":{},\"payload_digest\":\"{}\",\"manifest_root\":\"{}\",\"receipt_digest\":\"{}\"}}",
            self.custody_origin.as_str(),
            self.protocol.as_str(),
            self.site_id,
            self.source_id,
            self.source_generation,
            self.requested_start_utc_ns,
            self.requested_end_utc_ns,
            self.payload_bytes,
            self.media_format.as_str(),
            self.recorder_clock_provenance.as_str(),
            self.coverage_knowledge_state.as_str(),
            self.audio_absent_verified,
            self.grants_control_authority,
            self.proves_continuous_coverage,
            self.proves_calibrated_camera_clock,
            self.is_fss_independent_recording,
            self.payload_digest.to_text(),
            manifest_root.to_text(),
            self.receipt_digest.to_text(),
        )
    }
}

/// Sealed root-last handle returned when a recorder window was retrieved, verified, and published.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RetrievedWindowCustody {
    /// Root-last `ObjectManifest` digest in the object store.
    pub manifest_root: ContentDigest,
    /// Total verified object count in the published closure (`manifest + payload + receipt_meta = 3`).
    pub closure_object_count: usize,
    /// Canonical custody transfer receipt naming `CustodyOrigin::RecorderOfRecord`.
    pub receipt: CustodyTransferReceipt,
    /// `true` if returned idempotently from the retrieval ledger without re-contacting the NVR.
    pub idempotent_replay: bool,
}

/// Non-collapsing outcome of one bounded recorder-of-record window retrieval.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RecorderRetrievalOutcome {
    /// Window bytes were retrieved, verified byte-identically, and published root-last.
    Retrieved(Box<RetrievedWindowCustody>),
    /// Requested interval fell outside the recorder's stated retention (or was removed upstream).
    /// Zero empty clip is fabricated and zero manifest is published.
    NotRetainedUpstream(Box<NotRetainedUpstreamReport>),
}

/// Typed, payload-free retrieval refusals. Never echoes credentials, URIs, PANs, or media bytes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RecorderRetrievalError {
    /// Malformed request identifier, window, protocol path, or limits.
    InvalidRequest(&'static str),
    /// Sensitive data (PAN, credential URI, private key, or secret token) rejected.
    SensitiveDataRejected,
    /// Attempted mutating/control/PTZ/config/delete/PullPoint path or verb refused before I/O.
    ReadOnlyControlPathRefused,
    /// Governing `SiteManifest` failed validation.
    InvalidManifest,
    /// Supplied `expected_manifest_digest` or `site_id` does not match the current manifest.
    StaleManifest,
    /// Requested `source_id` is absent from the manifest.
    UnknownSource,
    /// Supplied `expected_source_generation` does not match `SiteSource::generation`.
    StaleGeneration,
    /// Source is not marked `owner_authorized` in the manifest.
    OwnerNotAuthorized,
    /// Plaintext LAN/VPN consent is not enabled for this source.
    PlaintextNotConsented,
    /// `VIT-010` FLDT rights verdict lease verification failed for `collect`, `persist`, or `audio`.
    RightsDenied(RightsUseContext, RightsLeaseError),
    /// `VIT-011` source-side payment-zone mask attestation floor failed.
    PaymentFloorDenied(PaymentZoneError),
    /// Upstream recorder advertised or returned audio when `allow_audio == false` (`INV-008`).
    AudioTrackRefused,
    /// Duplicate `idempotency_key` submitted with a conflicting request payload.
    IdempotencyConflict,
    /// Ledger entry ceiling reached.
    LedgerCapacityExceeded,
    /// Cooperative cancellation requested before/during/after I/O.
    Cancelled,
    /// Monotonic deadline exceeded.
    DeadlineExceeded,
    /// Step or byte budget exhausted.
    BudgetExceeded,
    /// Underlying ONVIF HTTP/SOAP transport or wire parsing refused the response.
    OnvifProtocol(&'static str),
    /// Recorder advertised contradictory, missing-video, or mismatched recording metadata.
    RecordingMetadataInvalid(RecordingCheckError),
    /// Advertised replay URI or vendor export path escaped pinned peer/authority/prefix scope.
    RouteScopeViolation,
    /// HTTP redirect (`3xx`) or unsupported status refused (never follows redirects).
    HttpStatusRefused(u16),
    /// Malformed HTTP/RTSP response framing, JSON catalog, or server-widened `Range`.
    MalformedResponse(&'static str),
    /// Transfer ended early or byte length disagreed with declared `Content-Length`.
    TruncatedTransfer,
    /// Retrieved bytes did not match recorder-declared SHA-256 integrity digest.
    IntegrityMismatch,
    /// Recorder returned zero media bytes without declaring `NotRetainedUpstream`.
    EmptyPayloadRefused,
    /// Payload-free socket I/O failure classification.
    Io(io::ErrorKind),
    /// Root-last `fss-object` staging/verification/publication error.
    Storage(ObjectError),
    /// Stored custody manifest or receipt failed cold verification.
    CorruptCustody,
}

impl RecorderRetrievalError {
    /// Stable payload-free diagnostic code suitable for structured logs and operator errors.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::InvalidRequest(_) => "ERR-RECORDER-REQUEST-001",
            Self::SensitiveDataRejected => "ERR-RECORDER-SENSITIVE-001",
            Self::ReadOnlyControlPathRefused => "ERR-RECORDER-READONLY-001",
            Self::InvalidManifest | Self::StaleManifest => "ERR-RECORDER-STALE-MANIFEST-001",
            Self::UnknownSource => "ERR-RECORDER-UNKNOWN-SOURCE-001",
            Self::StaleGeneration => "ERR-RECORDER-STALE-GENERATION-001",
            Self::OwnerNotAuthorized => "ERR-RECORDER-OWNER-UNAUTHORIZED-001",
            Self::PlaintextNotConsented => "ERR-RECORDER-PLAINTEXT-001",
            Self::RightsDenied(_, _) => "ERR-RECORDER-RIGHTS-001",
            Self::PaymentFloorDenied(_) => "ERR-RECORDER-PAYMENT-FLOOR-001",
            Self::AudioTrackRefused => "ERR-RECORDER-AUDIO-REFUSED-001",
            Self::IdempotencyConflict => "ERR-RECORDER-IDEMPOTENCY-CONFLICT-001",
            Self::LedgerCapacityExceeded => "ERR-RECORDER-LEDGER-LIMIT-001",
            Self::Cancelled => "ERR-RECORDER-CANCELLED-001",
            Self::DeadlineExceeded => "ERR-RECORDER-DEADLINE-001",
            Self::BudgetExceeded => "ERR-RECORDER-BUDGET-001",
            Self::OnvifProtocol(_) => "ERR-RECORDER-ONVIF-001",
            Self::RecordingMetadataInvalid(_) => "ERR-RECORDER-METADATA-001",
            Self::RouteScopeViolation => "ERR-RECORDER-SCOPE-001",
            Self::HttpStatusRefused(_) => "ERR-RECORDER-HTTP-STATUS-001",
            Self::MalformedResponse(_) => "ERR-RECORDER-MALFORMED-001",
            Self::TruncatedTransfer => "ERR-RECORDER-TRUNCATED-001",
            Self::IntegrityMismatch => "ERR-RECORDER-INTEGRITY-001",
            Self::EmptyPayloadRefused => "ERR-RECORDER-EMPTY-PAYLOAD-001",
            Self::Io(_) => "ERR-RECORDER-IO-001",
            Self::Storage(_) => "ERR-RECORDER-STORAGE-001",
            Self::CorruptCustody => "ERR-RECORDER-CORRUPT-CUSTODY-001",
        }
    }

    /// Returns any cited FLDT legal/contract/policy constraints when a rights gate refused.
    #[must_use]
    pub fn cited_constraints(&self) -> Vec<String> {
        match self {
            Self::RightsDenied(_, err) => err.cited_constraints(),
            _ => Vec::new(),
        }
    }
}

impl fmt::Display for RecorderRetrievalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {self:?}", self.code())
    }
}

impl std::error::Error for RecorderRetrievalError {}

impl From<ObjectError> for RecorderRetrievalError {
    fn from(err: ObjectError) -> Self {
        Self::Storage(err)
    }
}

/// Bounded idempotency ledger fencing duplicate or conflicting recorder window requests.
#[derive(Clone, Debug, Default)]
pub struct RecorderRetrievalLedger {
    entries: BTreeMap<String, (ContentDigest, RecorderRetrievalOutcome)>,
}

impl RecorderRetrievalLedger {
    /// Creates an empty bounded retrieval ledger.
    #[must_use]
    pub fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
        }
    }

    /// Number of recorded idempotency entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` when no entries are recorded.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    fn lookup(
        &self,
        idempotency_key: &str,
        request_digest: ContentDigest,
    ) -> Result<Option<RecorderRetrievalOutcome>, RecorderRetrievalError> {
        let Some((recorded_digest, outcome)) = self.entries.get(idempotency_key) else {
            return Ok(None);
        };
        if *recorded_digest != request_digest {
            return Err(RecorderRetrievalError::IdempotencyConflict);
        }
        let replayed = match outcome.clone() {
            RecorderRetrievalOutcome::Retrieved(mut custody) => {
                custody.idempotent_replay = true;
                RecorderRetrievalOutcome::Retrieved(custody)
            }
            RecorderRetrievalOutcome::NotRetainedUpstream(report) => {
                RecorderRetrievalOutcome::NotRetainedUpstream(report)
            }
        };
        Ok(Some(replayed))
    }

    fn record(
        &mut self,
        idempotency_key: String,
        request_digest: ContentDigest,
        outcome: RecorderRetrievalOutcome,
    ) -> Result<(), RecorderRetrievalError> {
        if let Some((existing_digest, _)) = self.entries.get(&idempotency_key) {
            if *existing_digest != request_digest {
                return Err(RecorderRetrievalError::IdempotencyConflict);
            }
            return Ok(());
        }
        if self.entries.len() >= MAX_LEDGER_ENTRIES {
            return Err(RecorderRetrievalError::LedgerCapacityExceeded);
        }
        self.entries
            .insert(idempotency_key, (request_digest, outcome));
        Ok(())
    }
}

/// Complete pre-I/O admission decision for one [`RecorderWindowRequest`] (`VIT-022`).
///
/// Proves request syntax, read-only path safety, manifest & generation freshness, owner
/// authorization, plaintext consent, `VIT-010` signed FLDT `Collect` + `Persist` (+ optional
/// `Audio`) rights leases, and `VIT-011` six-surface payment-zone admission (`RecorderExport`).
/// Contacted zero devices and read zero credentials.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AdmittedRecorderRetrieval {
    /// Canonical SHA-256 digest of the admitted request (`fss.recorder_retrieval_request.v1`).
    pub request_digest: ContentDigest,
    /// Governing site identity.
    pub site_id: String,
    /// Governing source identity.
    pub source_id: String,
    /// Governing immutable source generation.
    pub source_generation: u64,
    /// Canonical SHA-256 digest of the governing [`SiteManifest`].
    pub manifest_digest: ContentDigest,
    /// Read-only retrieval protocol family.
    pub protocol: RetrievalProtocolKind,
    /// Requested closed UTC window start (ns).
    pub requested_start_utc_ns: u64,
    /// Requested closed UTC window end (ns).
    pub requested_end_utc_ns: u64,
    /// Whether audio was explicitly requested and authorized by a verified `Audio` lease.
    pub allow_audio: bool,
    /// Verified `VIT-010` FLDT `Collect` rights binding.
    pub collect_binding: RightsEvidenceBinding,
    /// Verified `VIT-010` FLDT `Persist` rights binding.
    pub persist_binding: RightsEvidenceBinding,
    /// Optional verified `VIT-010` FLDT `Audio` rights binding (`Some` iff `allow_audio`).
    pub audio_binding: Option<RightsEvidenceBinding>,
    /// Verified `VIT-011` payment-zone admission record (`payment_floor_required` + attestation digest).
    pub payment_admission: AdmittedPaymentSource,
    /// Explicit caller-supplied UTC Unix nanoseconds used for lease & attestation validity checks.
    pub evaluated_at_unix_ns: u64,
    /// Explicit non-authority lock (`false`).
    pub grants_control_authority: bool,
    /// Explicit non-capture lock (`false`).
    pub grants_capture_authority: bool,
}

/// Validates all pre-I/O syntax, read-only path, manifest/generation, owner-consent,
/// `VIT-010` FLDT rights lease, and `VIT-011` payment-zone gates for one recorder retrieval
/// request without opening any socket or reading credentials.
pub fn admit_recorder_window_request(
    request: &RecorderWindowRequest,
    gates: &RecorderRetrievalGates<'_>,
) -> Result<AdmittedRecorderRetrieval, RecorderRetrievalError> {
    let request_digest = request.request_digest()?;
    request.limits.validate_bounds()?;

    gates
        .manifest
        .validate()
        .map_err(|_| RecorderRetrievalError::InvalidManifest)?;
    let manifest_digest = gates
        .manifest
        .digest()
        .map_err(|_| RecorderRetrievalError::InvalidManifest)?;
    if gates.manifest.site_id != request.site_id
        || manifest_digest != request.expected_manifest_digest
    {
        return Err(RecorderRetrievalError::StaleManifest);
    }
    let source = gates
        .manifest
        .sources
        .iter()
        .find(|s| s.source_id == request.source_id)
        .ok_or(RecorderRetrievalError::UnknownSource)?;
    if source.generation != request.expected_source_generation {
        return Err(RecorderRetrievalError::StaleGeneration);
    }
    if !source.owner_authorized {
        return Err(RecorderRetrievalError::OwnerNotAuthorized);
    }
    if !source.plaintext {
        return Err(RecorderRetrievalError::PlaintextNotConsented);
    }

    let collect_binding = verify_source_context_rights(
        gates.manifest,
        source,
        RightsUseContext::Collect,
        gates.collect_lease,
        gates.rights_keyring,
        gates.now_utc_ns,
    )
    .map_err(|e| RecorderRetrievalError::RightsDenied(RightsUseContext::Collect, e))?;

    let persist_binding = verify_source_context_rights(
        gates.manifest,
        source,
        RightsUseContext::Persist,
        gates.persist_lease,
        gates.rights_keyring,
        gates.now_utc_ns,
    )
    .map_err(|e| RecorderRetrievalError::RightsDenied(RightsUseContext::Persist, e))?;

    let audio_binding = if request.allow_audio {
        Some(
            verify_source_context_rights(
                gates.manifest,
                source,
                RightsUseContext::Audio,
                gates.audio_lease,
                gates.rights_keyring,
                gates.now_utc_ns,
            )
            .map_err(|e| RecorderRetrievalError::RightsDenied(RightsUseContext::Audio, e))?,
        )
    } else {
        None
    };

    let payment_admission = verify_source_payment_admission(
        gates.manifest,
        source,
        gates.payment_attestation,
        gates.now_utc_ns,
    )
    .map_err(RecorderRetrievalError::PaymentFloorDenied)?;

    let requested_start_utc_ns = u64::try_from(request.window.start().unix_nanoseconds())
        .map_err(|_| RecorderRetrievalError::InvalidRequest("window_start"))?;
    let requested_end_utc_ns = u64::try_from(request.window.end().unix_nanoseconds())
        .map_err(|_| RecorderRetrievalError::InvalidRequest("window_end"))?;

    Ok(AdmittedRecorderRetrieval {
        request_digest,
        site_id: request.site_id.clone(),
        source_id: source.source_id.clone(),
        source_generation: source.generation,
        manifest_digest,
        protocol: request.protocol.kind(),
        requested_start_utc_ns,
        requested_end_utc_ns,
        allow_audio: request.allow_audio,
        collect_binding,
        persist_binding,
        audio_binding,
        payment_admission,
        evaluated_at_unix_ns: gates.now_utc_ns,
        grants_control_authority: false,
        grants_capture_authority: false,
    })
}

/// Evaluates `VIT-022` pre-I/O admission from parsed site-wide FLDT rights lease and optional
/// payment-zone attestation bundles (used by `fss site check-retrieval`).
pub fn evaluate_site_recorder_retrieval_admission(
    manifest: &SiteManifest,
    request: &RecorderWindowRequest,
    leases: &[FootageRightsVerdictLease],
    keyring: &RightsVerifyingKeyring,
    attestations: &[PaymentZoneAttestation],
    now_utc_ns: u64,
) -> Result<AdmittedRecorderRetrieval, RecorderRetrievalError> {
    // Validate request syntax, read-only paths, bounds, manifest, and source freshness BEFORE
    // scanning site-wide lease/attestation bundles so control-path and stale-anchor refusals
    // always take strict precedence.
    let _ = request.request_digest()?;
    request.limits.validate_bounds()?;
    manifest
        .validate()
        .map_err(|_| RecorderRetrievalError::InvalidManifest)?;
    let manifest_digest = manifest
        .digest()
        .map_err(|_| RecorderRetrievalError::InvalidManifest)?;
    if manifest.site_id != request.site_id || manifest_digest != request.expected_manifest_digest {
        return Err(RecorderRetrievalError::StaleManifest);
    }
    let source = manifest
        .sources
        .iter()
        .find(|s| s.source_id == request.source_id)
        .ok_or(RecorderRetrievalError::UnknownSource)?;
    if source.generation != request.expected_source_generation {
        return Err(RecorderRetrievalError::StaleGeneration);
    }
    if !source.owner_authorized {
        return Err(RecorderRetrievalError::OwnerNotAuthorized);
    }
    if !source.plaintext {
        return Err(RecorderRetrievalError::PlaintextNotConsented);
    }
    if leases.len() > MAX_RIGHTS_LEASES {
        return Err(RecorderRetrievalError::RightsDenied(
            RightsUseContext::Collect,
            RightsLeaseError::Limit,
        ));
    }
    if attestations.len() > MAX_SITE_SOURCES {
        return Err(RecorderRetrievalError::PaymentFloorDenied(
            PaymentZoneError::Limit,
        ));
    }

    let mut seen_lease_ids: BTreeSet<&str> = BTreeSet::new();
    let mut collect_lease: Option<&FootageRightsVerdictLease> = None;
    let mut persist_lease: Option<&FootageRightsVerdictLease> = None;
    let mut audio_lease: Option<&FootageRightsVerdictLease> = None;
    for lease in leases {
        if !seen_lease_ids.insert(lease.payload.lease_id.as_str()) {
            return Err(RecorderRetrievalError::RightsDenied(
                lease.payload.use_context,
                RightsLeaseError::DuplicateLease,
            ));
        }
        if lease.payload.source_id != request.source_id {
            continue;
        }
        let slot = match lease.payload.use_context {
            RightsUseContext::Collect => &mut collect_lease,
            RightsUseContext::Persist => &mut persist_lease,
            RightsUseContext::Audio => &mut audio_lease,
            _ => continue,
        };
        if slot.replace(lease).is_some() {
            return Err(RecorderRetrievalError::RightsDenied(
                lease.payload.use_context,
                RightsLeaseError::DuplicateLease,
            ));
        }
    }

    let mut payment_attestation: Option<&PaymentZoneAttestation> = None;
    for att in attestations {
        if att.source_id != request.source_id {
            continue;
        }
        if payment_attestation.replace(att).is_some() {
            return Err(RecorderRetrievalError::PaymentFloorDenied(
                PaymentZoneError::DuplicateAttestation,
            ));
        }
    }

    let gates = RecorderRetrievalGates {
        manifest,
        rights_keyring: keyring,
        collect_lease,
        persist_lease,
        audio_lease,
        payment_attestation,
        now_utc_ns,
    };
    admit_recorder_window_request(request, &gates)
}

/// Strictly parses and validates a bounded JSON [`RecorderWindowRequest`] without ambient I/O.
///
/// Rejects unknown fields at every nesting level, non-canonical integers, invalid UTC window
/// coordinates, PTZ/control/delete/config/PullPoint paths, out-of-range limits, and embedded
/// secrets/PANs without echoing untrusted text.
pub fn parse_recorder_window_request_json(
    bytes: &[u8],
) -> Result<RecorderWindowRequest, RecorderRetrievalError> {
    if bytes.is_empty() || bytes.len() > MAX_SITE_INPUT_BYTES {
        return Err(RecorderRetrievalError::InvalidRequest("request_size"));
    }
    let raw = std::str::from_utf8(bytes)
        .map_err(|_| RecorderRetrievalError::InvalidRequest("request_utf8"))?;
    let val = json_input::parse(raw)
        .map_err(|_| RecorderRetrievalError::InvalidRequest("request_json"))?;
    let obj = val
        .object()
        .ok_or(RecorderRetrievalError::InvalidRequest("request_object"))?;

    const ROOT_ALLOWED: &[&str] = &[
        "schema",
        "site_id",
        "source_id",
        "expected_manifest_digest",
        "expected_source_generation",
        "window_start_utc",
        "window_end_utc",
        "protocol",
        "allow_audio",
        "idempotency_key",
        "limits",
    ];
    if obj.keys().any(|k| !ROOT_ALLOWED.contains(&k.as_str())) {
        return Err(RecorderRetrievalError::InvalidRequest("unknown_field"));
    }
    let schema = req_json_clean_str(obj, "schema")?;
    if schema != RECORDER_RETRIEVAL_REQUEST_DOMAIN {
        return Err(RecorderRetrievalError::InvalidRequest("schema"));
    }

    let site_id = req_json_clean_str(obj, "site_id")?.to_owned();
    let source_id = req_json_clean_str(obj, "source_id")?.to_owned();
    let expected_manifest_digest = req_json_digest(obj, "expected_manifest_digest")?;
    let expected_source_generation = req_json_canonical_u64(obj, "expected_source_generation")?;
    let start_str = req_json_clean_str(obj, "window_start_utc")?;
    let end_str = req_json_clean_str(obj, "window_end_utc")?;
    let start_ts = ReplayTimestamp::parse(start_str)
        .map_err(|_| RecorderRetrievalError::InvalidRequest("window_start_utc"))?;
    let end_ts = ReplayTimestamp::parse(end_str)
        .map_err(|_| RecorderRetrievalError::InvalidRequest("window_end_utc"))?;
    let window = ReplayWindow::new(start_ts, end_ts)
        .map_err(|_| RecorderRetrievalError::InvalidRequest("window"))?;

    let protocol_obj = obj
        .get("protocol")
        .and_then(Value::object)
        .ok_or(RecorderRetrievalError::InvalidRequest("protocol"))?;
    let proto_kind_raw = req_json_clean_str(protocol_obj, "kind")?;
    let proto_kind = RetrievalProtocolKind::parse(proto_kind_raw)
        .ok_or(RecorderRetrievalError::InvalidRequest("protocol.kind"))?;
    let protocol = match proto_kind {
        RetrievalProtocolKind::OnvifProfileG => {
            const ALLOWED: &[&str] = &[
                "kind",
                "device_service_path",
                "service_root",
                "recording_token",
                "rtsp_peer",
                "rtsp_authority",
                "expected_replay_path_prefix",
                "plaintext_approval",
            ];
            if protocol_obj.keys().any(|k| !ALLOWED.contains(&k.as_str())) {
                return Err(RecorderRetrievalError::InvalidRequest(
                    "protocol.unknown_field",
                ));
            }
            let rtsp_peer_raw = req_json_clean_str(protocol_obj, "rtsp_peer")?;
            let rtsp_peer: SocketAddr = rtsp_peer_raw
                .parse()
                .map_err(|_| RecorderRetrievalError::InvalidRequest("rtsp_peer"))?;
            RetrievalProtocol::OnvifProfileG {
                device_service_path: req_json_clean_str(protocol_obj, "device_service_path")?
                    .to_owned(),
                service_root: req_json_clean_str(protocol_obj, "service_root")?.to_owned(),
                recording_token: req_json_clean_str(protocol_obj, "recording_token")?.to_owned(),
                rtsp_peer,
                rtsp_authority: req_json_clean_str(protocol_obj, "rtsp_authority")?.to_owned(),
                expected_replay_path_prefix: req_json_clean_str(
                    protocol_obj,
                    "expected_replay_path_prefix",
                )?
                .to_owned(),
                plaintext_approval: req_json_digest(protocol_obj, "plaintext_approval")?,
            }
        }
        RetrievalProtocolKind::VendorPlaybackExport => {
            const ALLOWED: &[&str] = &[
                "kind",
                "vendor_profile",
                "catalog_path",
                "export_path_prefix",
                "plaintext_approval",
            ];
            if protocol_obj.keys().any(|k| !ALLOWED.contains(&k.as_str())) {
                return Err(RecorderRetrievalError::InvalidRequest(
                    "protocol.unknown_field",
                ));
            }
            let profile_raw = req_json_clean_str(protocol_obj, "vendor_profile")?;
            let vendor_profile = VendorPlaybackProfile::parse(profile_raw)
                .ok_or(RecorderRetrievalError::InvalidRequest("vendor_profile"))?;
            RetrievalProtocol::VendorPlaybackExport {
                vendor_profile,
                catalog_path: req_json_clean_str(protocol_obj, "catalog_path")?.to_owned(),
                export_path_prefix: req_json_clean_str(protocol_obj, "export_path_prefix")?
                    .to_owned(),
                plaintext_approval: req_json_digest(protocol_obj, "plaintext_approval")?,
            }
        }
    };

    let allow_audio = match obj.get("allow_audio") {
        None => false,
        Some(v) => v
            .boolean()
            .ok_or(RecorderRetrievalError::InvalidRequest("allow_audio"))?,
    };
    let idempotency_key = req_json_clean_str(obj, "idempotency_key")?.to_owned();

    let mut limits = RecorderRetrievalLimits::reference_default();
    if let Some(lim_val) = obj.get("limits") {
        let lim_obj = lim_val
            .object()
            .ok_or(RecorderRetrievalError::InvalidRequest("limits"))?;
        const LIM_ALLOWED: &[&str] = &[
            "max_media_bytes",
            "max_header_bytes",
            "io_chunk_bytes",
            "max_steps",
            "connect_timeout_ns",
            "deadline_ns",
        ];
        if lim_obj.keys().any(|k| !LIM_ALLOWED.contains(&k.as_str())) {
            return Err(RecorderRetrievalError::InvalidRequest(
                "limits.unknown_field",
            ));
        }
        if lim_obj.contains_key("max_media_bytes") {
            limits.max_media_bytes =
                usize::try_from(req_json_canonical_u64(lim_obj, "max_media_bytes")?)
                    .map_err(|_| RecorderRetrievalError::InvalidRequest("max_media_bytes"))?;
        }
        if lim_obj.contains_key("max_header_bytes") {
            limits.max_header_bytes =
                usize::try_from(req_json_canonical_u64(lim_obj, "max_header_bytes")?)
                    .map_err(|_| RecorderRetrievalError::InvalidRequest("max_header_bytes"))?;
        }
        if lim_obj.contains_key("io_chunk_bytes") {
            limits.io_chunk_bytes =
                usize::try_from(req_json_canonical_u64(lim_obj, "io_chunk_bytes")?)
                    .map_err(|_| RecorderRetrievalError::InvalidRequest("io_chunk_bytes"))?;
        }
        if lim_obj.contains_key("max_steps") {
            limits.max_steps = u32::try_from(req_json_canonical_u64(lim_obj, "max_steps")?)
                .map_err(|_| RecorderRetrievalError::InvalidRequest("max_steps"))?;
        }
        if lim_obj.contains_key("connect_timeout_ns") {
            limits.connect_timeout_ns = req_json_canonical_u64(lim_obj, "connect_timeout_ns")?;
        }
        if lim_obj.contains_key("deadline_ns") {
            limits.deadline_ns = req_json_canonical_u64(lim_obj, "deadline_ns")?;
        }
    }

    let request = RecorderWindowRequest {
        site_id,
        source_id,
        expected_manifest_digest,
        expected_source_generation,
        window,
        protocol,
        allow_audio,
        idempotency_key,
        limits,
    };
    request.limits.validate_bounds()?;
    let _ = request.request_digest()?;
    Ok(request)
}

fn req_json_clean_str<'a>(
    obj: &'a BTreeMap<String, Value>,
    field: &'static str,
) -> Result<&'a str, RecorderRetrievalError> {
    let text = obj
        .get(field)
        .and_then(Value::text)
        .ok_or(RecorderRetrievalError::InvalidRequest(field))?;
    if contains_pan_or_secret(text) {
        return Err(RecorderRetrievalError::SensitiveDataRejected);
    }
    Ok(text)
}

fn req_json_canonical_u64(
    obj: &BTreeMap<String, Value>,
    field: &'static str,
) -> Result<u64, RecorderRetrievalError> {
    let Some(Value::Number(raw)) = obj.get(field) else {
        return Err(RecorderRetrievalError::InvalidRequest(field));
    };
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(RecorderRetrievalError::InvalidRequest(field));
    }
    let parsed = raw
        .parse::<u64>()
        .map_err(|_| RecorderRetrievalError::InvalidRequest(field))?;
    if parsed.to_string() != *raw {
        return Err(RecorderRetrievalError::InvalidRequest(field));
    }
    Ok(parsed)
}

fn req_json_digest(
    obj: &BTreeMap<String, Value>,
    field: &'static str,
) -> Result<ContentDigest, RecorderRetrievalError> {
    let text = req_json_clean_str(obj, field)?;
    let parsed =
        ContentDigest::parse(text).map_err(|_| RecorderRetrievalError::InvalidRequest(field))?;
    if parsed.to_text() != text {
        return Err(RecorderRetrievalError::InvalidRequest(field));
    }
    digest(parsed).map_err(|_| RecorderRetrievalError::InvalidRequest(field))?;
    Ok(parsed)
}

/// Executes one strictly read-only, gated, bounded recorder-of-record window retrieval and
/// publishes verified bytes root-last into `store` with a `CustodyTransferReceipt`.
pub fn retrieve_recorder_window(
    request: &RecorderWindowRequest,
    gates: &RecorderRetrievalGates<'_>,
    cx: &impl RecorderRetrievalContext,
    store: &mut InMemoryObjectStore,
    ledger: &mut RecorderRetrievalLedger,
) -> Result<RecorderRetrievalOutcome, RecorderRetrievalError> {
    // 1. Validate request syntax, read-only paths, secret/PAN hygiene, limits, and cancellation BEFORE I/O.
    let _ = request.request_digest()?;
    let now_ns = cx.now_ns()?;
    request.limits.validate(now_ns)?;
    if cx.is_cancelled() {
        return Err(RecorderRetrievalError::Cancelled);
    }

    // 2-4. Enforce manifest, generation, owner consent, VIT-010 rights leases, and VIT-011 payment floor.
    let admitted = admit_recorder_window_request(request, gates)?;
    let request_digest = admitted.request_digest;
    let manifest_digest = admitted.manifest_digest;
    let source = gates
        .manifest
        .sources
        .iter()
        .find(|s| s.source_id == request.source_id)
        .ok_or(RecorderRetrievalError::UnknownSource)?;
    let collect_binding = admitted.collect_binding;
    let persist_binding = admitted.persist_binding;
    let audio_binding = admitted.audio_binding;
    let admitted_payment = admitted.payment_admission;

    // 5. Idempotency & capacity fence AFTER authority/generation/rights/payment admission, BEFORE network I/O!
    if let Some(replayed) = ledger.lookup(&request.idempotency_key, request_digest)? {
        return Ok(replayed);
    }
    if ledger.len() >= MAX_LEDGER_ENTRIES {
        return Err(RecorderRetrievalError::LedgerCapacityExceeded);
    }
    if cx.is_cancelled() {
        return Err(RecorderRetrievalError::Cancelled);
    }

    // 6. Execute strictly read-only retrieval lane.
    let fetched = match &request.protocol {
        RetrievalProtocol::OnvifProfileG {
            device_service_path,
            service_root,
            recording_token,
            rtsp_peer,
            rtsp_authority,
            expected_replay_path_prefix,
            plaintext_approval,
        } => execute_onvif_profile_g(
            request,
            request_digest,
            source,
            device_service_path,
            service_root,
            recording_token,
            *rtsp_peer,
            rtsp_authority,
            expected_replay_path_prefix,
            *plaintext_approval,
            cx,
        )?,
        RetrievalProtocol::VendorPlaybackExport {
            catalog_path,
            export_path_prefix,
            ..
        } => execute_vendor_playback_export(
            request,
            request_digest,
            source,
            catalog_path,
            export_path_prefix,
            cx,
        )?,
    };

    let outcome = match fetched {
        LaneFetchResult::NotRetained(report) => {
            RecorderRetrievalOutcome::NotRetainedUpstream(Box::new(report))
        }
        LaneFetchResult::Payload(fetched_payload) => {
            if cx.is_cancelled() {
                return Err(RecorderRetrievalError::Cancelled);
            }
            if fetched_payload.contains_audio && !request.allow_audio {
                return Err(RecorderRetrievalError::AudioTrackRefused);
            }
            if fetched_payload.bytes.is_empty() {
                return Err(RecorderRetrievalError::EmptyPayloadRefused);
            }
            if fetched_payload.bytes.len() > request.limits.max_media_bytes {
                return Err(RecorderRetrievalError::BudgetExceeded);
            }
            let payload_digest = ContentDigest::sha256(&fetched_payload.bytes);
            if let Some(expected) = fetched_payload.expected_sha256
                && payload_digest != expected
            {
                return Err(RecorderRetrievalError::IntegrityMismatch);
            }

            // 7. Root-last publication: stage/verify payload -> bind VIT-010 evidence ->
            // stage/verify CustodyTransferReceipt metadata -> publish ObjectManifest root LAST!
            let stored_payload_digest = store.put_verified(&fetched_payload.bytes)?;
            if stored_payload_digest != payload_digest {
                return Err(RecorderRetrievalError::IntegrityMismatch);
            }

            let bound_collect = bind_evidence_object(&collect_binding, payload_digest)
                .map_err(|e| RecorderRetrievalError::RightsDenied(RightsUseContext::Collect, e))?;
            let bound_persist = bind_evidence_object(&persist_binding, payload_digest)
                .map_err(|e| RecorderRetrievalError::RightsDenied(RightsUseContext::Persist, e))?;
            let bound_audio = match &audio_binding {
                Some(binding) => {
                    Some(bind_evidence_object(binding, payload_digest).map_err(|e| {
                        RecorderRetrievalError::RightsDenied(RightsUseContext::Audio, e)
                    })?)
                }
                None => None,
            };

            let req_start_ns = u64::try_from(request.window.start().unix_nanoseconds())
                .map_err(|_| RecorderRetrievalError::InvalidRequest("window_start"))?;
            let req_end_ns = u64::try_from(request.window.end().unix_nanoseconds())
                .map_err(|_| RecorderRetrievalError::InvalidRequest("window_end"))?;

            let mut receipt = CustodyTransferReceipt {
                custody_origin: CustodyOrigin::RecorderOfRecord,
                protocol: request.protocol.kind(),
                site_id: request.site_id.clone(),
                source_id: request.source_id.clone(),
                source_generation: source.generation,
                manifest_digest,
                idempotency_key: request.idempotency_key.clone(),
                request_digest,
                requested_start_utc_ns: req_start_ns,
                requested_end_utc_ns: req_end_ns,
                recorder_advertised_earliest_utc_ns: fetched_payload.advertised_earliest_utc_ns,
                recorder_advertised_latest_utc_ns: fetched_payload.advertised_latest_utc_ns,
                recorder_clock_provenance: ProvenanceClass::VendorClaimed,
                coverage_knowledge_state: fetched_payload.coverage_knowledge_state,
                payload_digest,
                payload_bytes: fetched_payload.bytes.len() as u64,
                media_format: fetched_payload.media_format,
                audio_absent_verified: !fetched_payload.contains_audio,
                onvif_provenance: fetched_payload.onvif_provenance,
                vendor_catalog_digest: fetched_payload.vendor_catalog_digest,
                collect_policy_epoch: collect_binding.policy_epoch,
                collect_decision_key: collect_binding.decision_key.clone(),
                collect_bound_evidence_digest: bound_collect.bound_evidence_digest,
                persist_policy_epoch: persist_binding.policy_epoch,
                persist_decision_key: persist_binding.decision_key.clone(),
                persist_bound_evidence_digest: bound_persist.bound_evidence_digest,
                audio_bound_evidence_digest: bound_audio.map(|b| b.bound_evidence_digest),
                payment_attestation_digest: admitted_payment.attestation_digest,
                grants_control_authority: false,
                proves_continuous_coverage: false,
                proves_calibrated_camera_clock: false,
                is_fss_independent_recording: false,
                receipt_digest: ContentDigest::sha256(b"pending"),
            };
            receipt.receipt_digest = receipt.compute_digest();

            let receipt_bytes = receipt.encode_canonical_bytes();
            let meta_digest = store.put_verified(&receipt_bytes)?;
            let manifest = ObjectManifest::new(
                RECORDER_WINDOW_MANIFEST_KIND,
                [payload_digest],
                Some(meta_digest),
            )?;
            let pub_receipt = store.publish_manifest(manifest)?;

            RecorderRetrievalOutcome::Retrieved(Box::new(RetrievedWindowCustody {
                manifest_root: pub_receipt.root,
                closure_object_count: pub_receipt.closure_object_count,
                receipt,
                idempotent_replay: false,
            }))
        }
    };

    ledger.record(
        request.idempotency_key.clone(),
        request_digest,
        outcome.clone(),
    )?;
    Ok(outcome)
}

/// Cold verifier proving root-last closure, canonical `CustodyTransferReceipt` integrity,
/// `CustodyOrigin::RecorderOfRecord` origin tagging, and byte-for-byte payload SHA-256 identity.
pub fn verify_retrieved_window_custody(
    store: &InMemoryObjectStore,
    manifest_root: ContentDigest,
) -> Result<(CustodyTransferReceipt, &[u8]), RecorderRetrievalError> {
    store.verify_closure(manifest_root)?;
    let manifest = store.published_manifest(manifest_root)?;
    if manifest.kind() != RECORDER_WINDOW_MANIFEST_KIND {
        return Err(RecorderRetrievalError::CorruptCustody);
    }
    let meta_digest = manifest
        .metadata_digest()
        .ok_or(RecorderRetrievalError::CorruptCustody)?;
    let meta_bytes = store.read_verified(meta_digest)?;
    let receipt = CustodyTransferReceipt::decode_canonical_bytes(meta_bytes)?;
    if receipt.custody_origin != CustodyOrigin::RecorderOfRecord
        || !manifest.children().contains(&receipt.payload_digest)
    {
        return Err(RecorderRetrievalError::CorruptCustody);
    }
    let payload_bytes = store.read_verified(receipt.payload_digest)?;
    if payload_bytes.len() as u64 != receipt.payload_bytes
        || ContentDigest::sha256(payload_bytes) != receipt.payload_digest
    {
        return Err(RecorderRetrievalError::IntegrityMismatch);
    }
    Ok((receipt, payload_bytes))
}

// ---------------------------------------------------------------------------
// Internal lane implementations (strictly read-only, bounded, zero-redirect)
// ---------------------------------------------------------------------------

struct FetchedPayload {
    bytes: Vec<u8>,
    expected_sha256: Option<ContentDigest>,
    media_format: RetrievedMediaFormat,
    contains_audio: bool,
    advertised_earliest_utc_ns: Option<u64>,
    advertised_latest_utc_ns: Option<u64>,
    coverage_knowledge_state: KnowledgeState,
    onvif_provenance: Option<OnvifRetrievalProvenance>,
    vendor_catalog_digest: Option<ContentDigest>,
}

enum LaneFetchResult {
    NotRetained(NotRetainedUpstreamReport),
    Payload(FetchedPayload),
}

#[allow(clippy::too_many_arguments)]
fn execute_onvif_profile_g(
    request: &RecorderWindowRequest,
    request_digest: ContentDigest,
    source: &SiteSource,
    device_service_path: &str,
    service_root: &str,
    recording_token: &str,
    rtsp_peer: SocketAddr,
    rtsp_authority: &str,
    expected_replay_path_prefix: &str,
    plaintext_approval: ContentDigest,
    cx: &impl RecorderRetrievalContext,
) -> Result<LaneFetchResult, RecorderRetrievalError> {
    let device_route = HttpRoute::new(
        source.peer,
        &source.authority,
        device_service_path,
        source.generation,
        plaintext_approval,
    )
    .map_err(|_| RecorderRetrievalError::RouteScopeViolation)?;

    let http_limits = HttpLimits {
        request_bytes: 32_768,
        header_bytes: request.limits.max_header_bytes.min(32_768),
        body_bytes: 262_144,
        wire_bytes: 524_288,
        io_bytes: request.limits.io_chunk_bytes.min(16_384),
        io_calls: u64::from(request.limits.max_steps),
        connect_timeout_ns: request.limits.connect_timeout_ns,
    };

    // Step 1: ONVIF GetServices (read-only).
    let services_body = run_soap_exchange(
        device_route.clone(),
        &wire::get_services_request(),
        http_limits,
        request.limits.deadline_ns,
        request.limits.max_steps,
        cx,
    )?;
    let services = wire::parse_recording_services(&services_body)
        .map_err(|_| RecorderRetrievalError::OnvifProtocol("parse_recording_services"))?;
    let search = services
        .search
        .as_ref()
        .ok_or(RecorderRetrievalError::OnvifProtocol(
            "missing_search_service",
        ))?;
    let replay = services
        .replay
        .as_ref()
        .ok_or(RecorderRetrievalError::OnvifProtocol(
            "missing_replay_service",
        ))?;

    let search_route = scope_onvif_service_route(&device_route, service_root, &search.xaddr)?;
    let replay_route = scope_onvif_service_route(&device_route, service_root, &replay.xaddr)?;

    // Step 2: ONVIF GetRecordingInformation (read-only) — enforce retention bounds!
    let info_req = wire::get_recording_information_request(recording_token)
        .map_err(|_| RecorderRetrievalError::InvalidRequest("recording_token"))?;
    let info_body = run_soap_exchange(
        search_route,
        &info_req,
        http_limits,
        request.limits.deadline_ns,
        request.limits.max_steps,
        cx,
    )?;
    let info = wire::parse_recording_information(&info_body)
        .map_err(|_| RecorderRetrievalError::OnvifProtocol("parse_recording_information"))?;
    if info.token != recording_token {
        return Err(RecorderRetrievalError::RecordingMetadataInvalid(
            RecordingCheckError::TokenMismatch,
        ));
    }

    let (adv_earliest, adv_latest) = effective_advertised_bounds(&info);
    let range_assessment = match info.validate_requested_window(request.window) {
        Ok(assessment) => assessment,
        Err(RecordingCheckError::OutsideAdvertisedBounds) => {
            return Ok(LaneFetchResult::NotRetained(build_not_retained_report(
                request,
                request_digest,
                adv_earliest,
                adv_latest,
                "outside_stated_retention",
                info.response_body_digest,
            )?));
        }
        Err(RecordingCheckError::RecordingUnavailable) => {
            return Ok(LaneFetchResult::NotRetained(build_not_retained_report(
                request,
                request_digest,
                adv_earliest,
                adv_latest,
                "recording_removed_upstream",
                info.response_body_digest,
            )?));
        }
        Err(other) => {
            return Err(RecorderRetrievalError::RecordingMetadataInvalid(other));
        }
    };

    // Step 3: ONVIF GetReplayUri (read-only).
    let uri_req = wire::get_replay_uri_request(recording_token)
        .map_err(|_| RecorderRetrievalError::InvalidRequest("recording_token"))?;
    let uri_body = run_soap_exchange(
        replay_route,
        &uri_req,
        http_limits,
        request.limits.deadline_ns,
        request.limits.max_steps,
        cx,
    )?;
    let replay_uri = wire::parse_replay_uri(&uri_body)
        .map_err(|_| RecorderRetrievalError::OnvifProtocol("parse_replay_uri"))?;

    if contains_pan_or_secret(&replay_uri.uri) {
        return Err(RecorderRetrievalError::SensitiveDataRejected);
    }
    let (uri_authority, uri_presentation) = validated_uri_parts(&replay_uri.uri)
        .map_err(|_| RecorderRetrievalError::RouteScopeViolation)?;
    if uri_authority != rtsp_authority {
        return Err(RecorderRetrievalError::RouteScopeViolation);
    }
    let uri_path_only = uri_presentation.split('?').next().unwrap_or("");
    ensure_read_only_http_path(uri_path_only)?;
    if !path_within_prefix(uri_path_only, expected_replay_path_prefix) {
        return Err(RecorderRetrievalError::RouteScopeViolation);
    }
    validate_optional_query(uri_presentation)?;

    // Step 4: Bounded RTSP/1.0 PLAY with Range: clock=START-END over pinned literal TCP peer.
    let rtsp_result = execute_bounded_rtsp_replay(
        rtsp_peer,
        &replay_uri.uri,
        request.window,
        request.limits,
        cx,
    )?;

    let coverage_ks = match range_assessment {
        RecordingRangeAssessment::WithinAdvertisedBounds => KnowledgeState::Estimated,
        RecordingRangeAssessment::Unknown => KnowledgeState::Unknown,
    };

    let onvif_prov = OnvifRetrievalProvenance {
        services_body_digest: services.response_body_digest,
        info_body_digest: info.response_body_digest,
        replay_uri_body_digest: replay_uri.response_body_digest,
        recording_token_digest: ContentDigest::sha256(recording_token.as_bytes()),
        replay_uri_digest: ContentDigest::sha256(replay_uri.uri.as_bytes()),
        range_assessment,
        rtsp_play_cseq: rtsp_result.acceptance.cseq(),
        rtsp_acknowledged_start_utc_ns: u64::try_from(
            rtsp_result
                .acceptance
                .acknowledged()
                .start()
                .unix_nanoseconds(),
        )
        .map_err(|_| RecorderRetrievalError::MalformedResponse("acknowledged_start"))?,
        rtsp_acknowledged_end_utc_ns: u64::try_from(
            rtsp_result
                .acceptance
                .acknowledged()
                .end()
                .unix_nanoseconds(),
        )
        .map_err(|_| RecorderRetrievalError::MalformedResponse("acknowledged_end"))?,
    };

    Ok(LaneFetchResult::Payload(FetchedPayload {
        bytes: rtsp_result.payload,
        expected_sha256: rtsp_result.declared_sha256,
        media_format: RetrievedMediaFormat::OnvifRtspInterleavedRtp,
        contains_audio: rtsp_result.contains_audio,
        advertised_earliest_utc_ns: adv_earliest,
        advertised_latest_utc_ns: adv_latest,
        coverage_knowledge_state: coverage_ks,
        onvif_provenance: Some(onvif_prov),
        vendor_catalog_digest: None,
    }))
}

fn scope_onvif_service_route(
    device_route: &HttpRoute,
    service_root: &str,
    xaddr: &str,
) -> Result<HttpRoute, RecorderRetrievalError> {
    if contains_pan_or_secret(xaddr) {
        return Err(RecorderRetrievalError::SensitiveDataRejected);
    }
    let rest = xaddr
        .strip_prefix("http://")
        .ok_or(RecorderRetrievalError::RouteScopeViolation)?;
    let slash = rest
        .find('/')
        .ok_or(RecorderRetrievalError::RouteScopeViolation)?;
    let (authority, target) = rest.split_at(slash);
    if authority != device_route.authority() || target.contains('?') {
        return Err(RecorderRetrievalError::RouteScopeViolation);
    }
    ensure_read_only_http_path(target)?;
    if !path_within_prefix(target, service_root) {
        return Err(RecorderRetrievalError::RouteScopeViolation);
    }
    device_route
        .with_target(target)
        .map_err(|_| RecorderRetrievalError::RouteScopeViolation)
}

fn run_soap_exchange(
    route: HttpRoute,
    soap: &SoapRequest,
    limits: HttpLimits,
    deadline_ns: u64,
    max_steps: u32,
    cx: &impl RecorderRetrievalContext,
) -> Result<Vec<u8>, RecorderRetrievalError> {
    let now = cx.now_ns()?;
    if cx.is_cancelled() {
        return Err(RecorderRetrievalError::Cancelled);
    }
    let mut exchange = HttpExchange::connect(route, soap, None, limits, now, deadline_ns, cx)
        .map_err(map_http_err)?;
    let mut steps = 0u32;
    loop {
        if cx.is_cancelled() {
            return Err(RecorderRetrievalError::Cancelled);
        }
        steps = steps.saturating_add(1);
        if steps > max_steps {
            return Err(RecorderRetrievalError::BudgetExceeded);
        }
        let now = cx.now_ns()?;
        match exchange.step(now, cx).map_err(map_http_err)? {
            HttpProgress::Advanced => {}
            HttpProgress::Pending => cx.wait_io(deadline_ns)?,
            HttpProgress::Complete => break,
        }
    }
    let now = cx.now_ns()?;
    let response = exchange.take_response(now, cx).map_err(map_http_err)?;
    if response.status() != 200 {
        return Err(RecorderRetrievalError::HttpStatusRefused(response.status()));
    }
    Ok(response.into_body())
}

fn map_http_err(err: HttpError) -> RecorderRetrievalError {
    match err {
        HttpError::Deadline => RecorderRetrievalError::DeadlineExceeded,
        HttpError::Denied(crate::onvif::http::HttpDenial::Cancelled) => {
            RecorderRetrievalError::Cancelled
        }
        HttpError::Denied(crate::onvif::http::HttpDenial::Budget) | HttpError::Limit => {
            RecorderRetrievalError::BudgetExceeded
        }
        HttpError::Truncated => RecorderRetrievalError::TruncatedTransfer,
        HttpError::Io { kind, .. } => RecorderRetrievalError::Io(kind),
        _ => RecorderRetrievalError::OnvifProtocol("http_exchange_failed"),
    }
}

fn effective_advertised_bounds(info: &RecordingInformation) -> (Option<u64>, Option<u64>) {
    let mut earliest = info.range.earliest_ns;
    let mut latest = info.range.latest_ns;
    if let Ok(video) = info.video_track() {
        if let Some(te) = video.range.earliest_ns {
            earliest = Some(earliest.map_or(te, |re| re.max(te)));
        }
        if let Some(tl) = video.range.latest_ns {
            latest = Some(latest.map_or(tl, |rl| rl.min(tl)));
        }
    }
    (
        earliest.and_then(|v| u64::try_from(v).ok()),
        latest.and_then(|v| u64::try_from(v).ok()),
    )
}

struct RtspReplayOutput {
    acceptance: ReplayAcceptance,
    payload: Vec<u8>,
    declared_sha256: Option<ContentDigest>,
    contains_audio: bool,
}

fn execute_bounded_rtsp_replay(
    peer: SocketAddr,
    replay_uri: &str,
    window: ReplayWindow,
    limits: RecorderRetrievalLimits,
    cx: &impl RecorderRetrievalContext,
) -> Result<RtspReplayOutput, RecorderRetrievalError> {
    let now = cx.now_ns()?;
    if cx.is_cancelled() {
        return Err(RecorderRetrievalError::Cancelled);
    }
    if now >= limits.deadline_ns {
        return Err(RecorderRetrievalError::DeadlineExceeded);
    }
    let timeout = Duration::from_nanos(
        limits
            .connect_timeout_ns
            .min(limits.deadline_ns.saturating_sub(now)),
    );
    let mut stream = TcpStream::connect_timeout(&peer, timeout)
        .map_err(|e| RecorderRetrievalError::Io(e.kind()))?;
    if stream
        .peer_addr()
        .map_err(|e| RecorderRetrievalError::Io(e.kind()))?
        != peer
    {
        return Err(RecorderRetrievalError::RouteScopeViolation);
    }
    stream
        .set_read_timeout(Some(timeout))
        .map_err(|e| RecorderRetrievalError::Io(e.kind()))?;
    stream
        .set_write_timeout(Some(timeout))
        .map_err(|e| RecorderRetrievalError::Io(e.kind()))?;

    // Send strictly read-only RTSP/1.0 PLAY with ONVIF Profile G Range: clock=...
    let play_cseq: u32 = 1;
    let mut play_req = format!(
        "PLAY {replay_uri} RTSP/1.0\r\nCSeq: {play_cseq}\r\nRequire: onvif-replay\r\nRange: {window}\r\nRate-Control: no\r\nTransport: RTP/AVP/TCP;unicast;interleaved=0-1\r\n\r\n"
    )
    .into_bytes();
    write_all_bounded(&mut stream, &play_req, limits, cx)?;
    play_req.fill(0);

    // Read RTSP/1.0 PLAY response header + any already-buffered interleaved bytes.
    let (head_bytes, leftover) =
        read_header_block(&mut stream, limits.max_header_bytes, limits, cx)?;
    let (status, headers) = parse_status_and_headers(&head_bytes, "RTSP/1.0 ")?;
    if status != 200 {
        return Err(RecorderRetrievalError::HttpStatusRefused(status));
    }
    let resp_cseq = headers
        .get("cseq")
        .filter(|v| !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|v| v.parse::<u32>().ok())
        .ok_or(RecorderRetrievalError::MalformedResponse("rtsp_cseq"))?;
    if resp_cseq != play_cseq {
        return Err(RecorderRetrievalError::MalformedResponse(
            "rtsp_cseq_mismatch",
        ));
    }
    let range_hdr = headers
        .get("range")
        .ok_or(RecorderRetrievalError::MalformedResponse("rtsp_range"))?;
    let ack_window = ReplayWindow::parse(range_hdr)
        .map_err(|_| RecorderRetrievalError::MalformedResponse("rtsp_range_parse"))?;
    let acceptance = ReplayAcceptance::new(resp_cseq, window, ack_window)
        .map_err(|_| RecorderRetrievalError::MalformedResponse("rtsp_range_widened"))?;

    let declared_sha256 = parse_optional_sha256_header(headers.get("x-fss-payload-sha256"))?;
    let contains_audio = match headers.get("x-fss-contains-audio") {
        None => false,
        Some(v) if v.eq_ignore_ascii_case("true") => true,
        Some(v) if v.eq_ignore_ascii_case("false") => false,
        Some(_) => {
            return Err(RecorderRetrievalError::MalformedResponse(
                "x_fss_contains_audio",
            ));
        }
    };
    let expected_total_len = match headers.get("x-fss-replay-bytes") {
        Some(raw) => {
            if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
                return Err(RecorderRetrievalError::MalformedResponse(
                    "x_fss_replay_bytes",
                ));
            }
            let parsed = raw
                .parse::<usize>()
                .map_err(|_| RecorderRetrievalError::MalformedResponse("x_fss_replay_bytes"))?;
            if parsed > limits.max_media_bytes {
                return Err(RecorderRetrievalError::BudgetExceeded);
            }
            Some(parsed)
        }
        None => None,
    };

    // Read bounded interleaved TCP frames (`$` <channel:u8> <len:u16_be> <payload>) until EOF
    // or expected length reached. We negotiated `interleaved=0-1` (video RTP/RTCP only):
    // unexpected channels (> 1) fail closed, and total wire bytes across all channels are bounded.
    let mut buf = leftover;
    let mut payload = Vec::new();
    let mut frames_seen: u32 = 0;
    let mut total_wire_bytes: usize = 0;
    let max_wire_bytes = limits.max_media_bytes.saturating_add(1_048_576);
    let mut steps: u32 = 0;
    let mut chunk = vec![0u8; limits.io_chunk_bytes];
    loop {
        if cx.is_cancelled() {
            return Err(RecorderRetrievalError::Cancelled);
        }
        if cx.now_ns()? >= limits.deadline_ns {
            return Err(RecorderRetrievalError::DeadlineExceeded);
        }
        while buf.len() >= 4 {
            if buf[0] != b'$' {
                return Err(RecorderRetrievalError::MalformedResponse(
                    "rtsp_interleaved_magic",
                ));
            }
            let channel = buf[1];
            if channel > 1 {
                return Err(RecorderRetrievalError::MalformedResponse(
                    "rtsp_unexpected_channel",
                ));
            }
            let frame_len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
            if frames_seen.saturating_add(1) > MAX_RTSP_INTERLEAVED_FRAMES
                || total_wire_bytes.saturating_add(4 + frame_len) > max_wire_bytes
                || (channel == 0
                    && payload.len().saturating_add(frame_len) > limits.max_media_bytes)
            {
                return Err(RecorderRetrievalError::BudgetExceeded);
            }
            if buf.len() < 4 + frame_len {
                break;
            }
            frames_seen = frames_seen.saturating_add(1);
            total_wire_bytes = total_wire_bytes.saturating_add(4 + frame_len);
            if channel == 0 {
                payload.extend_from_slice(&buf[4..4 + frame_len]);
            }
            buf.drain(..4 + frame_len);
        }
        if let Some(expected) = expected_total_len
            && payload.len() >= expected
            && buf.is_empty()
        {
            break;
        }
        steps = steps.saturating_add(1);
        if steps > limits.max_steps {
            return Err(RecorderRetrievalError::BudgetExceeded);
        }
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) && cx.now_ns()? >= limits.deadline_ns =>
            {
                return Err(RecorderRetrievalError::DeadlineExceeded);
            }
            Err(e) => return Err(RecorderRetrievalError::Io(e.kind())),
        }
    }
    if !buf.is_empty() {
        return Err(RecorderRetrievalError::TruncatedTransfer);
    }
    if let Some(expected) = expected_total_len
        && payload.len() != expected
    {
        return Err(RecorderRetrievalError::TruncatedTransfer);
    }

    // Best-effort read-only TEARDOWN to close session cleanly.
    let teardown = format!("TEARDOWN {replay_uri} RTSP/1.0\r\nCSeq: 2\r\n\r\n");
    let _ = stream.write_all(teardown.as_bytes());

    Ok(RtspReplayOutput {
        acceptance,
        payload,
        declared_sha256,
        contains_audio,
    })
}

fn execute_vendor_playback_export(
    request: &RecorderWindowRequest,
    request_digest: ContentDigest,
    source: &SiteSource,
    catalog_path: &str,
    export_path_prefix: &str,
    cx: &impl RecorderRetrievalContext,
) -> Result<LaneFetchResult, RecorderRetrievalError> {
    // Step 1: Bounded read-only HTTP GET to pinned vendor catalog path.
    let catalog_resp = http_get_bounded(
        source.peer,
        &source.authority,
        catalog_path,
        MAX_VENDOR_CATALOG_BYTES,
        request.limits,
        cx,
    )?;
    if catalog_resp.status != 200 {
        return Err(RecorderRetrievalError::HttpStatusRefused(
            catalog_resp.status,
        ));
    }
    let catalog_digest = ContentDigest::sha256(&catalog_resp.body);
    let catalog = parse_vendor_catalog(&catalog_resp.body)?;

    let req_start_ns = u64::try_from(request.window.start().unix_nanoseconds())
        .map_err(|_| RecorderRetrievalError::InvalidRequest("window_start"))?;
    let req_end_ns = u64::try_from(request.window.end().unix_nanoseconds())
        .map_err(|_| RecorderRetrievalError::InvalidRequest("window_end"))?;

    if matches!(
        catalog.status,
        RecordingStatus::Removed | RecordingStatus::Removing
    ) {
        return Ok(LaneFetchResult::NotRetained(build_not_retained_report(
            request,
            request_digest,
            catalog.earliest_utc_ns,
            catalog.latest_utc_ns,
            "recording_removed_upstream",
            catalog_digest,
        )?));
    }
    if let (Some(e), Some(l)) = (catalog.earliest_utc_ns, catalog.latest_utc_ns)
        && e > l
    {
        return Err(RecorderRetrievalError::RecordingMetadataInvalid(
            RecordingCheckError::ContradictoryAdvertisedBounds,
        ));
    }
    if catalog.earliest_utc_ns.is_some_and(|e| req_start_ns < e)
        || catalog.latest_utc_ns.is_some_and(|l| req_end_ns > l)
    {
        return Ok(LaneFetchResult::NotRetained(build_not_retained_report(
            request,
            request_digest,
            catalog.earliest_utc_ns,
            catalog.latest_utc_ns,
            "outside_stated_retention",
            catalog_digest,
        )?));
    }

    if catalog.contains_audio && !request.allow_audio {
        return Err(RecorderRetrievalError::AudioTrackRefused);
    }

    // Step 2: Validate returned export path stays strictly inside read-only export_path_prefix!
    if contains_pan_or_secret(&catalog.export_path) {
        return Err(RecorderRetrievalError::SensitiveDataRejected);
    }
    let export_path_only = catalog.export_path.split('?').next().unwrap_or("");
    ensure_read_only_http_path(export_path_only)?;
    if !path_within_prefix(export_path_only, export_path_prefix) {
        return Err(RecorderRetrievalError::RouteScopeViolation);
    }
    validate_optional_query(&catalog.export_path)?;

    // Step 3: Bounded read-only HTTP GET of the exported media window.
    let media_resp = http_get_bounded(
        source.peer,
        &source.authority,
        &catalog.export_path,
        request.limits.max_media_bytes,
        request.limits,
        cx,
    )?;
    if media_resp.status != 200 {
        return Err(RecorderRetrievalError::HttpStatusRefused(media_resp.status));
    }

    let coverage_ks = if catalog.earliest_utc_ns.is_some() && catalog.latest_utc_ns.is_some() {
        KnowledgeState::Estimated
    } else {
        KnowledgeState::Unknown
    };

    Ok(LaneFetchResult::Payload(FetchedPayload {
        bytes: media_resp.body,
        expected_sha256: catalog.expected_sha256,
        media_format: catalog.media_format,
        contains_audio: catalog.contains_audio,
        advertised_earliest_utc_ns: catalog.earliest_utc_ns,
        advertised_latest_utc_ns: catalog.latest_utc_ns,
        coverage_knowledge_state: coverage_ks,
        onvif_provenance: None,
        vendor_catalog_digest: Some(catalog_digest),
    }))
}

struct VendorPlaybackCatalog {
    earliest_utc_ns: Option<u64>,
    latest_utc_ns: Option<u64>,
    status: RecordingStatus,
    export_path: String,
    expected_sha256: Option<ContentDigest>,
    media_format: RetrievedMediaFormat,
    contains_audio: bool,
}

fn parse_vendor_catalog(bytes: &[u8]) -> Result<VendorPlaybackCatalog, RecorderRetrievalError> {
    if bytes.is_empty() || bytes.len() > MAX_VENDOR_CATALOG_BYTES {
        return Err(RecorderRetrievalError::MalformedResponse("catalog_size"));
    }
    let raw = std::str::from_utf8(bytes)
        .map_err(|_| RecorderRetrievalError::MalformedResponse("catalog_utf8"))?;
    let val = json_input::parse(raw)
        .map_err(|_| RecorderRetrievalError::MalformedResponse("catalog_json"))?;
    let obj = val
        .object()
        .ok_or(RecorderRetrievalError::MalformedResponse("catalog_object"))?;
    const ALLOWED: &[&str] = &[
        "earliest_utc_ns",
        "latest_utc_ns",
        "recording_status",
        "export_path",
        "expected_sha256",
        "media_format",
        "contains_audio",
    ];
    if obj.keys().any(|k| !ALLOWED.contains(&k.as_str())) {
        return Err(RecorderRetrievalError::MalformedResponse(
            "catalog_unknown_field",
        ));
    }
    let earliest_utc_ns = parse_opt_json_u64(obj.get("earliest_utc_ns"))?;
    let latest_utc_ns = parse_opt_json_u64(obj.get("latest_utc_ns"))?;
    let status_raw = obj.get("recording_status").and_then(Value::text).ok_or(
        RecorderRetrievalError::MalformedResponse("recording_status"),
    )?;
    if contains_pan_or_secret(status_raw) {
        return Err(RecorderRetrievalError::SensitiveDataRejected);
    }
    let status = match status_raw {
        "Initiated" => RecordingStatus::Initiated,
        "Recording" => RecordingStatus::Recording,
        "Stopped" => RecordingStatus::Stopped,
        "Removing" => RecordingStatus::Removing,
        "Removed" => RecordingStatus::Removed,
        "Unknown" => RecordingStatus::Unknown,
        _ => {
            return Err(RecorderRetrievalError::MalformedResponse(
                "recording_status_value",
            ));
        }
    };
    let export_path = obj
        .get("export_path")
        .and_then(Value::text)
        .ok_or(RecorderRetrievalError::MalformedResponse("export_path"))?
        .to_owned();
    let expected_sha256 = match obj.get("expected_sha256") {
        None | Some(Value::Null) => None,
        Some(Value::Text(raw_d)) => {
            if contains_pan_or_secret(raw_d) {
                return Err(RecorderRetrievalError::SensitiveDataRejected);
            }
            let d = ContentDigest::parse(raw_d)
                .map_err(|_| RecorderRetrievalError::MalformedResponse("expected_sha256_parse"))?;
            if d.to_text() != *raw_d {
                return Err(RecorderRetrievalError::MalformedResponse(
                    "expected_sha256_canonical",
                ));
            }
            digest(d)
                .map_err(|_| RecorderRetrievalError::MalformedResponse("expected_sha256_zero"))?;
            Some(d)
        }
        _ => {
            return Err(RecorderRetrievalError::MalformedResponse(
                "expected_sha256_type",
            ));
        }
    };
    let format_raw = obj
        .get("media_format")
        .and_then(Value::text)
        .ok_or(RecorderRetrievalError::MalformedResponse("media_format"))?;
    if contains_pan_or_secret(format_raw) {
        return Err(RecorderRetrievalError::SensitiveDataRejected);
    }
    let media_format = RetrievedMediaFormat::parse(format_raw).ok_or(
        RecorderRetrievalError::MalformedResponse("media_format_value"),
    )?;
    let contains_audio = obj
        .get("contains_audio")
        .and_then(Value::boolean)
        .ok_or(RecorderRetrievalError::MalformedResponse("contains_audio"))?;
    Ok(VendorPlaybackCatalog {
        earliest_utc_ns,
        latest_utc_ns,
        status,
        export_path,
        expected_sha256,
        media_format,
        contains_audio,
    })
}

fn parse_opt_json_u64(val: Option<&Value>) -> Result<Option<u64>, RecorderRetrievalError> {
    match val {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(raw)) => {
            if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
                return Err(RecorderRetrievalError::MalformedResponse("catalog_u64"));
            }
            let n = raw
                .parse::<u64>()
                .map_err(|_| RecorderRetrievalError::MalformedResponse("catalog_u64"))?;
            if n.to_string() != *raw {
                return Err(RecorderRetrievalError::MalformedResponse("catalog_u64"));
            }
            Ok(Some(n))
        }
        _ => Err(RecorderRetrievalError::MalformedResponse("catalog_u64")),
    }
}

struct SimpleHttpResponse {
    status: u16,
    body: Vec<u8>,
}

fn http_get_bounded(
    peer: SocketAddr,
    authority: &str,
    target: &str,
    max_body_bytes: usize,
    limits: RecorderRetrievalLimits,
    cx: &impl RecorderRetrievalContext,
) -> Result<SimpleHttpResponse, RecorderRetrievalError> {
    let now = cx.now_ns()?;
    if cx.is_cancelled() {
        return Err(RecorderRetrievalError::Cancelled);
    }
    if now >= limits.deadline_ns {
        return Err(RecorderRetrievalError::DeadlineExceeded);
    }
    if peer.port() == 0
        || peer.ip().is_unspecified()
        || peer.ip().is_multicast()
        || matches!(peer.ip(), IpAddr::V4(ip) if ip.is_broadcast())
    {
        return Err(RecorderRetrievalError::RouteScopeViolation);
    }
    let timeout = Duration::from_nanos(
        limits
            .connect_timeout_ns
            .min(limits.deadline_ns.saturating_sub(now)),
    );
    let mut stream = TcpStream::connect_timeout(&peer, timeout)
        .map_err(|e| RecorderRetrievalError::Io(e.kind()))?;
    if stream
        .peer_addr()
        .map_err(|e| RecorderRetrievalError::Io(e.kind()))?
        != peer
    {
        return Err(RecorderRetrievalError::RouteScopeViolation);
    }
    stream
        .set_read_timeout(Some(timeout))
        .map_err(|e| RecorderRetrievalError::Io(e.kind()))?;
    stream
        .set_write_timeout(Some(timeout))
        .map_err(|e| RecorderRetrievalError::Io(e.kind()))?;

    let mut req = format!(
        "GET {target} HTTP/1.1\r\nHost: {authority}\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n"
    )
    .into_bytes();
    write_all_bounded(&mut stream, &req, limits, cx)?;
    req.fill(0);

    let (head_bytes, mut body) =
        read_header_block(&mut stream, limits.max_header_bytes, limits, cx)?;
    let (status, headers) = parse_status_and_headers(&head_bytes, "HTTP/1.1 ")?;
    // Strictly refuse 3xx redirects and any non-200 HTTP status BEFORE checking Content-Length
    // so 4xx/5xx responses without Content-Length surface accurately as HttpStatusRefused.
    if status != 200 {
        return Err(RecorderRetrievalError::HttpStatusRefused(status));
    }
    if headers.contains_key("transfer-encoding") {
        return Err(RecorderRetrievalError::MalformedResponse(
            "transfer_encoding_unsupported",
        ));
    }
    let content_len_raw =
        headers
            .get("content-length")
            .ok_or(RecorderRetrievalError::MalformedResponse(
                "missing_content_length",
            ))?;
    if content_len_raw.is_empty() || !content_len_raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(RecorderRetrievalError::MalformedResponse(
            "invalid_content_length",
        ));
    }
    let content_len = content_len_raw
        .parse::<usize>()
        .map_err(|_| RecorderRetrievalError::MalformedResponse("invalid_content_length"))?;
    if content_len > max_body_bytes {
        return Err(RecorderRetrievalError::BudgetExceeded);
    }
    if body.len() > content_len {
        return Err(RecorderRetrievalError::MalformedResponse("trailing_bytes"));
    }

    let mut steps = 0u32;
    let mut chunk = vec![0u8; limits.io_chunk_bytes];
    while body.len() < content_len {
        if cx.is_cancelled() {
            return Err(RecorderRetrievalError::Cancelled);
        }
        if cx.now_ns()? >= limits.deadline_ns {
            return Err(RecorderRetrievalError::DeadlineExceeded);
        }
        steps = steps.saturating_add(1);
        if steps > limits.max_steps {
            return Err(RecorderRetrievalError::BudgetExceeded);
        }
        let want = (content_len - body.len()).min(limits.io_chunk_bytes);
        match stream.read(&mut chunk[..want]) {
            Ok(0) => return Err(RecorderRetrievalError::TruncatedTransfer),
            Ok(n) => body.extend_from_slice(&chunk[..n]),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) && cx.now_ns()? >= limits.deadline_ns =>
            {
                return Err(RecorderRetrievalError::DeadlineExceeded);
            }
            Err(e) => return Err(RecorderRetrievalError::Io(e.kind())),
        }
    }
    Ok(SimpleHttpResponse { status, body })
}

fn write_all_bounded(
    stream: &mut TcpStream,
    data: &[u8],
    limits: RecorderRetrievalLimits,
    cx: &impl RecorderRetrievalContext,
) -> Result<(), RecorderRetrievalError> {
    let mut written = 0usize;
    let mut steps = 0u32;
    while written < data.len() {
        if cx.is_cancelled() {
            return Err(RecorderRetrievalError::Cancelled);
        }
        if cx.now_ns()? >= limits.deadline_ns {
            return Err(RecorderRetrievalError::DeadlineExceeded);
        }
        steps = steps.saturating_add(1);
        if steps > limits.max_steps {
            return Err(RecorderRetrievalError::BudgetExceeded);
        }
        let end = data.len().min(written + limits.io_chunk_bytes);
        match stream.write(&data[written..end]) {
            Ok(0) => return Err(RecorderRetrievalError::Io(io::ErrorKind::WriteZero)),
            Ok(n) => written += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) && cx.now_ns()? >= limits.deadline_ns =>
            {
                return Err(RecorderRetrievalError::DeadlineExceeded);
            }
            Err(e) => return Err(RecorderRetrievalError::Io(e.kind())),
        }
    }
    Ok(())
}

fn read_header_block(
    stream: &mut TcpStream,
    max_header_bytes: usize,
    limits: RecorderRetrievalLimits,
    cx: &impl RecorderRetrievalContext,
) -> Result<(Vec<u8>, Vec<u8>), RecorderRetrievalError> {
    let mut buf = Vec::new();
    let mut steps = 0u32;
    let mut chunk = vec![0u8; limits.io_chunk_bytes];
    loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = buf[..pos].to_vec();
            let leftover = buf[pos + 4..].to_vec();
            return Ok((head, leftover));
        }
        if buf.len() >= max_header_bytes {
            return Err(RecorderRetrievalError::BudgetExceeded);
        }
        if cx.is_cancelled() {
            return Err(RecorderRetrievalError::Cancelled);
        }
        if cx.now_ns()? >= limits.deadline_ns {
            return Err(RecorderRetrievalError::DeadlineExceeded);
        }
        steps = steps.saturating_add(1);
        if steps > limits.max_steps {
            return Err(RecorderRetrievalError::BudgetExceeded);
        }
        let want = (max_header_bytes - buf.len()).min(limits.io_chunk_bytes);
        match stream.read(&mut chunk[..want]) {
            Ok(0) => return Err(RecorderRetrievalError::TruncatedTransfer),
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) && cx.now_ns()? >= limits.deadline_ns =>
            {
                return Err(RecorderRetrievalError::DeadlineExceeded);
            }
            Err(e) => return Err(RecorderRetrievalError::Io(e.kind())),
        }
    }
}

fn parse_status_and_headers(
    head: &[u8],
    expected_prefix: &str,
) -> Result<(u16, BTreeMap<String, String>), RecorderRetrievalError> {
    let text = std::str::from_utf8(head)
        .map_err(|_| RecorderRetrievalError::MalformedResponse("header_utf8"))?;
    let mut lines = text.split("\r\n");
    let status_line = lines
        .next()
        .ok_or(RecorderRetrievalError::MalformedResponse("status_line"))?;
    let after_proto = status_line.strip_prefix(expected_prefix).ok_or(
        RecorderRetrievalError::MalformedResponse("protocol_version"),
    )?;
    let code_str = after_proto
        .get(..3)
        .ok_or(RecorderRetrievalError::MalformedResponse("status_code"))?;
    if !code_str.bytes().all(|b| b.is_ascii_digit())
        || !after_proto.as_bytes().get(3).is_none_or(|&b| b == b' ')
    {
        return Err(RecorderRetrievalError::MalformedResponse("status_code"));
    }
    let status = code_str
        .parse::<u16>()
        .map_err(|_| RecorderRetrievalError::MalformedResponse("status_code"))?;
    let mut headers = BTreeMap::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let (k, v) = line
            .split_once(':')
            .ok_or(RecorderRetrievalError::MalformedResponse("header_colon"))?;
        let key = k.trim().to_ascii_lowercase();
        let val = v.trim().to_owned();
        if matches!(
            key.as_str(),
            "content-length"
                | "cseq"
                | "range"
                | "transfer-encoding"
                | "x-fss-payload-sha256"
                | "x-fss-contains-audio"
                | "x-fss-replay-bytes"
        ) && headers.contains_key(&key)
        {
            return Err(RecorderRetrievalError::MalformedResponse(
                "duplicate_header",
            ));
        }
        headers.insert(key, val);
    }
    Ok((status, headers))
}

fn parse_optional_sha256_header(
    raw: Option<&String>,
) -> Result<Option<ContentDigest>, RecorderRetrievalError> {
    let Some(text) = raw else {
        return Ok(None);
    };
    let d = ContentDigest::parse(text)
        .map_err(|_| RecorderRetrievalError::MalformedResponse("sha256_header"))?;
    if d.to_text() != *text {
        return Err(RecorderRetrievalError::MalformedResponse(
            "sha256_header_canonical",
        ));
    }
    Ok(Some(d))
}

fn build_not_retained_report(
    request: &RecorderWindowRequest,
    request_digest: ContentDigest,
    advertised_earliest_utc_ns: Option<u64>,
    advertised_latest_utc_ns: Option<u64>,
    reason: &str,
    upstream_response_digest: ContentDigest,
) -> Result<NotRetainedUpstreamReport, RecorderRetrievalError> {
    let req_start = u64::try_from(request.window.start().unix_nanoseconds())
        .map_err(|_| RecorderRetrievalError::InvalidRequest("window_start"))?;
    let req_end = u64::try_from(request.window.end().unix_nanoseconds())
        .map_err(|_| RecorderRetrievalError::InvalidRequest("window_end"))?;

    let mut uncovered = Vec::new();
    if reason == "recording_removed_upstream" {
        uncovered.push(UncoveredUtcInterval {
            start_utc_ns: req_start,
            end_utc_ns: req_end,
        });
    } else {
        if let Some(earliest) = advertised_earliest_utc_ns
            && req_start < earliest
        {
            uncovered.push(UncoveredUtcInterval {
                start_utc_ns: req_start,
                end_utc_ns: req_end.min(earliest),
            });
        }
        if let Some(latest) = advertised_latest_utc_ns
            && req_end > latest
        {
            uncovered.push(UncoveredUtcInterval {
                start_utc_ns: req_start.max(latest),
                end_utc_ns: req_end,
            });
        }
        if uncovered.is_empty() {
            uncovered.push(UncoveredUtcInterval {
                start_utc_ns: req_start,
                end_utc_ns: req_end,
            });
        }
    }

    let mut enc = CanonicalEncoder::new();
    enc.text(RECORDER_RETRIEVAL_AUDIT_DOMAIN);
    enc.digest(request_digest);
    enc.text(&request.site_id);
    enc.text(&request.source_id);
    enc.u64(request.expected_source_generation);
    enc.u8(request.protocol.kind().tag());
    enc.u64(req_start);
    enc.u64(req_end);
    encode_opt_u64(&mut enc, advertised_earliest_utc_ns);
    encode_opt_u64(&mut enc, advertised_latest_utc_ns);
    enc.u64(uncovered.len() as u64);
    for iv in &uncovered {
        enc.u64(iv.start_utc_ns);
        enc.u64(iv.end_utc_ns);
    }
    enc.text(reason);
    enc.text(KnowledgeState::NotObservable.as_str());
    enc.text(ProvenanceClass::VendorClaimed.as_str());
    enc.digest(upstream_response_digest);
    let audit_digest = ContentDigest::sha256(&enc.finish());

    Ok(NotRetainedUpstreamReport {
        request_digest,
        site_id: request.site_id.clone(),
        source_id: request.source_id.clone(),
        source_generation: request.expected_source_generation,
        protocol: request.protocol.kind(),
        requested_start_utc_ns: req_start,
        requested_end_utc_ns: req_end,
        advertised_earliest_utc_ns,
        advertised_latest_utc_ns,
        uncovered_intervals: uncovered,
        reason: reason.to_owned(),
        knowledge_state: KnowledgeState::NotObservable,
        provenance_class: ProvenanceClass::VendorClaimed,
        upstream_response_digest,
        audit_digest,
    })
}

/// Strictly validates a read-only HTTP/RTSP path, refusing traversal, userinfo, and any
/// PTZ/preset/relay/alarm/trigger/reboot/config/delete/PullPoint control paths BEFORE I/O!
pub fn ensure_read_only_http_path(path: &str) -> Result<(), RecorderRetrievalError> {
    if path.is_empty()
        || path.len() > 2048
        || !path.starts_with('/')
        || path.starts_with("//")
        || path.contains('?')
        || path.contains('#')
        || path.contains('@')
        || !path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/._~-:".contains(&b))
        || path.split('/').any(|seg| matches!(seg, "." | ".."))
    {
        return Err(RecorderRetrievalError::InvalidRequest("path"));
    }
    let lower = path.to_ascii_lowercase();
    const FORBIDDEN_CONTROL_TOKENS: &[&str] = &[
        "/ptz",
        "ptz_",
        "preset",
        "relay",
        "alarm",
        "trigger",
        "reboot",
        "firmware",
        "upgrade",
        "config",
        "set_",
        "delete",
        "remove",
        "modify",
        "create",
        "pullpoint",
        "subscribe",
        "format",
        "factory_reset",
        "system/reset",
        "imaging",
        "output",
    ];
    if FORBIDDEN_CONTROL_TOKENS
        .iter()
        .any(|tok| lower.contains(tok))
    {
        return Err(RecorderRetrievalError::ReadOnlyControlPathRefused);
    }
    Ok(())
}

fn validate_optional_query(target: &str) -> Result<(), RecorderRetrievalError> {
    let Some((_, query)) = target.split_once('?') else {
        return Ok(());
    };
    if query.is_empty()
        || query.len() > 1024
        || query.contains('?')
        || query.contains('#')
        || !query
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"=&._~-:+".contains(&b))
    {
        return Err(RecorderRetrievalError::InvalidRequest("query"));
    }
    let lower = query.to_ascii_lowercase();
    for forbidden in [
        "action=set",
        "action=delete",
        "action=ptz",
        "action=reboot",
        "action=config",
        "action=relay",
        "cmd=ptz",
        "cmd=delete",
        "cmd=reboot",
        "password=",
        "secret=",
        "token=",
    ] {
        if lower.contains(forbidden) {
            return Err(RecorderRetrievalError::ReadOnlyControlPathRefused);
        }
    }
    Ok(())
}

fn path_within_prefix(path: &str, prefix: &str) -> bool {
    let trimmed = prefix.trim_end_matches('/');
    trimmed.is_empty()
        || path == trimmed
        || path
            .strip_prefix(trimmed)
            .is_some_and(|tail| tail.starts_with('/'))
}

fn encode_opt_u64(enc: &mut CanonicalEncoder, val: Option<u64>) {
    match val {
        Some(v) => {
            enc.bool(true);
            enc.u64(v);
        }
        None => enc.bool(false),
    }
}

fn decode_opt_u64(dec: &mut CanonicalDecoder<'_>) -> Result<Option<u64>, RecorderRetrievalError> {
    if dec
        .bool()
        .map_err(|_| RecorderRetrievalError::CorruptCustody)?
    {
        Ok(Some(
            dec.u64()
                .map_err(|_| RecorderRetrievalError::CorruptCustody)?,
        ))
    } else {
        Ok(None)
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

fn decode_opt_digest(
    dec: &mut CanonicalDecoder<'_>,
) -> Result<Option<ContentDigest>, RecorderRetrievalError> {
    if dec
        .bool()
        .map_err(|_| RecorderRetrievalError::CorruptCustody)?
    {
        Ok(Some(
            dec.digest()
                .map_err(|_| RecorderRetrievalError::CorruptCustody)?,
        ))
    } else {
        Ok(None)
    }
}

/// Helper to construct a validated [`ReplayWindow`] directly from two compact UTC timestamps.
pub fn replay_window_from_utc(
    start_compact_utc: &str,
    end_compact_utc: &str,
) -> Result<ReplayWindow, RecorderRetrievalError> {
    let start = ReplayTimestamp::parse(start_compact_utc)
        .map_err(|_| RecorderRetrievalError::InvalidRequest("window_start"))?;
    let end = ReplayTimestamp::parse(end_compact_utc)
        .map_err(|_| RecorderRetrievalError::InvalidRequest("window_end"))?;
    ReplayWindow::new(start, end).map_err(|_| RecorderRetrievalError::InvalidRequest("window"))
}
