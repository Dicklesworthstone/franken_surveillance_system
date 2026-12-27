#![forbid(unsafe_code)]
//! Pure-Rust zero-Serde JSON parser, validator, and canonical commitment for `site.json`
//! (`fss.site_manifest.v1`).
//!
//! Semantic plane: `"authority"`.
//!
//! # Security Invariant
//! Plaintext credentials are strictly prohibited anywhere in a site manifest:
//! - Endpoint URLs containing inline userinfo credentials (`scheme://user:pass@host` or `@` in
//!   the authority) are refused fail-closed with [`crate::ERR_DAEMON_SECRET_IN_MANIFEST_001`].
//! - Query parameters resembling passwords, secrets, API keys, or bearer tokens are refused.
//! - Forbidden JSON field names (`password`, `secret`, `token`, `api_key`, etc.) are refused.
//! - Cameras reference opaque `secret_id` handles stored in `fss-vault` instead.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::{Path, PathBuf};

use fss_core::json_input::{self, Value};
use fss_core::{CanonicalEncoder, ContentDigest, MAX_SENSOR_REGIONS, SensorId, validate_id};
use fss_pack::{
    DEFAULT_TARGET_PACK_BYTES, DEFAULT_WATERMARK_HARD_PCT, DEFAULT_WATERMARK_SOFT_PCT,
    MAX_MEDIA_CHUNK_FRAMES, MIN_CONFIGURABLE_TARGET_PACK_BYTES,
};
use fss_reference::ingest::live_corroborate::{
    CameraHomography, CameraTopologyEntry, DEFAULT_HOMOGRAPHY_TIME_GATE_NS, SharedZoneOverlap,
    SiteTopologyRegistry, TransitCorridor,
};
use fss_reference::ingest::model_pool::CameraPriorityTier;
use fss_reference::ingest::osd_mask::{
    ImageRect, validate_ignore_regions, validate_ignore_regions_in_bounds,
};
use fss_vault::{AdapterFamily, SecretId};

use crate::calibration::DetectorCalibrationProfile;
use crate::error::DaemonError;
use crate::manifest_parse::{
    opt_text, opt_u8, opt_u64, parse_camera_entry, parse_topology, reject_forbidden_secret_keys,
    req_text,
};
use crate::standing_alerts::{MAX_STANDING_ALERT_RULES, StandingAlertRule};

/// Required schema identifier for `site.json` daemon manifests (`v1`).
pub const SITE_MANIFEST_SCHEMA: &str = "fss.site_manifest.v1";
/// Unified site manifest schema accepted by both `fss site validate|probe|plan` and `fss-daemon run`.
pub const SITE_MANIFEST_V2_SCHEMA: &str = "fss.site_manifest.v2";
/// Canonical digest domain for [`SiteManifest::digest`].
pub const DAEMON_SITE_MANIFEST_DOMAIN: &str = "fss.daemon.site_manifest.v1";

/// Default per-camera bounded ring frame capacity (`64` frames).
pub const DEFAULT_RING_MAX_FRAMES: usize = 64;
/// Default per-camera bounded ring byte capacity (`32 MiB`).
pub const DEFAULT_RING_MAX_BYTES: usize = 32 * 1024 * 1024;
/// Default site ring storage capacity (`1 GiB`).
pub const DEFAULT_SITE_RING_CAP_BYTES: u64 = 1_073_741_824;
/// Default incremental scrub budget per maintenance tick (`16 MiB`).
pub const DEFAULT_SCRUB_BUDGET_BYTES_PER_TICK: u64 = 16 * 1024 * 1024;
/// Default hot retention window (`24` hours in nanoseconds).
pub const DEFAULT_RETAIN_HOT_NS: u64 = 86_400_000_000_000;
/// Default minimum reconnect backoff (`250 ms`).
pub const DEFAULT_RECONNECT_MIN_MS: u64 = 250;
/// Default maximum reconnect backoff (`30_000 ms`).
pub const DEFAULT_RECONNECT_MAX_MS: u64 = 30_000;
/// Default packet stall detection timeout (`5_000 ms`).
pub const DEFAULT_STALL_TIMEOUT_MS: u64 = 5_000;
/// Default GOP frame count per `FSMC` media chunk (`8` frames).
pub const DEFAULT_GOP_FRAMES: usize = 8;
/// Default decoded frame dimensions when omitted (`[32, 32]`).
pub const DEFAULT_CAMERA_DIMENSIONS: [u32; 2] = [32, 32];
/// Hard file size bound for `site.json` manifests loaded from disk (`4 MiB`).
pub const MAX_SITE_MANIFEST_BYTES: u64 = 4 * 1024 * 1024;
/// Maximum allowed byte length of a camera Digest authentication realm.
pub const MAX_AUTH_REALM_BYTES: usize = 256;

/// Supported heterogeneous camera adapter families supervised by `fss-daemon`.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum CameraAdapterKind {
    /// Native H.264 RTSP-over-TCP interleaved stream.
    Rtsp,
    /// Native Main-profile 8-bit 4:2:0 HEVC RTSP-over-TCP stream with an exact SDP tuple.
    RtspHevc,
    /// Native TUTK IOTC P2P stream (e.g. Wyze Cam v4).
    Tutk,
    /// Owner-authorized UniFi Protect controller stream.
    UniFiProtect,
    /// Owner-authorized ONVIF / HTTP MJPEG stream.
    OnvifHttp,
    /// Deterministic in-process synthetic replay stream for lab and CI verification.
    Synthetic,
}

impl CameraAdapterKind {
    /// Returns the canonical lowercase schema spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Rtsp => "rtsp",
            Self::RtspHevc => "rtsp_hevc",
            Self::Tutk => "tutk",
            Self::UniFiProtect => "unifi_protect",
            Self::OnvifHttp => "onvif_http",
            Self::Synthetic => "synthetic",
        }
    }

    /// Parses a schema string into a [`CameraAdapterKind`].
    pub fn parse(value: &str) -> Result<Self, DaemonError> {
        match value {
            "rtsp" => Ok(Self::Rtsp),
            "rtsp_hevc" => Ok(Self::RtspHevc),
            "tutk" => Ok(Self::Tutk),
            "unifi_protect" => Ok(Self::UniFiProtect),
            "onvif_http" => Ok(Self::OnvifHttp),
            "synthetic" => Ok(Self::Synthetic),
            other => Err(DaemonError::InvalidManifest {
                detail: format!("unsupported camera adapter `{other}`"),
            }),
        }
    }

    /// Maps this camera adapter kind onto `fss-vault`'s [`AdapterFamily`].
    #[must_use]
    pub const fn vault_adapter_family(self) -> AdapterFamily {
        match self {
            Self::Rtsp | Self::RtspHevc | Self::Synthetic => AdapterFamily::Rtsp,
            Self::Tutk => AdapterFamily::Tutk,
            Self::UniFiProtect => AdapterFamily::UniFiProtect,
            Self::OnvifHttp => AdapterFamily::Onvif,
        }
    }
}

/// Validated per-camera configuration inside a [`SiteManifest`].
#[derive(Clone, Debug, PartialEq)]
pub struct CameraManifestEntry {
    /// Stable unique camera sensor identifier.
    pub sensor_id: SensorId,
    /// Camera ingest adapter kind.
    pub adapter: CameraAdapterKind,
    /// Non-secret endpoint descriptor (never contains inline credentials).
    pub endpoint: String,
    /// Optional opaque `fss-vault` secret identifier (never raw password bytes).
    pub secret_id: Option<SecretId>,
    /// Fair-share ML inference priority tier.
    pub priority_tier: CameraPriorityTier,
    /// Primary logical zone identifier observed by this camera.
    pub primary_zone: String,
    /// All logical zones observed by this camera.
    pub zones: BTreeSet<String>,
    /// Fixed decoded frame dimensions `[width, height]`.
    pub dimensions: [u32; 2],
    /// Strictly caller-supplied OSD ignore rectangles (C3; never auto-activated).
    pub osd_ignore_rects: Vec<ImageRect>,
    /// Declared common-cause failure domains (e.g. `wifi:home`, `poe:switch-1`).
    pub failure_domains: BTreeSet<String>,
    /// Minimum reconnect backoff delay in milliseconds.
    pub reconnect_min_ms: u64,
    /// Maximum reconnect backoff delay in milliseconds.
    pub reconnect_max_ms: u64,
    /// Packet stall timeout in milliseconds before emitting an explicit coverage gap.
    pub stall_timeout_ms: u64,
    /// Bounded per-camera ring capacity in frames (default `64`).
    pub ring_max_frames: usize,
    /// Bounded per-camera ring capacity in bytes (default `32 MiB`).
    pub ring_max_bytes: usize,
    /// Optional on-disk hot retention duration, in nanoseconds. Inherits the site duration.
    pub retain_hot_ns: Option<u64>,
    /// Optional on-disk media quota for this camera. Inherits the deployment ceiling.
    pub max_sensor_bytes: Option<u64>,
    /// Target frames packed into each coarse-grained `FSMC` media chunk.
    pub gop_frames: usize,
    /// Optional explicit RTSP Digest authentication realm pinned for this camera (defaults to `"fss"`).
    pub auth_realm: Option<String>,
    /// Allow acquiring H.264 SPS/PPS in-band from RTP when SDP omits `sprop-parameter-sets`.
    pub allow_inband_sps_pps: bool,
    /// Setup companion `m=audio` RTSP tracks and drain their interleaved packets cleanly.
    pub setup_companion_tracks: bool,
}

/// Optional homography declaration binding one camera to the site ground plane.
#[derive(Clone, Debug, PartialEq)]
pub struct ManifestHomography {
    /// Target camera sensor identifier.
    pub sensor_id: String,
    /// Calibrated 3x3 image-to-ground homography and Euclidean distance gate.
    pub homography: CameraHomography,
}

/// Topology section directly feeding `C8`'s [`SiteTopologyRegistry`].
#[derive(Clone, Debug, PartialEq)]
pub struct SiteTopologyManifest {
    /// Default simultaneous time gate in nanoseconds for homography matches.
    pub default_homography_time_gate_ns: u64,
    /// Coarse shared physical zones observed concurrently by 2+ cameras.
    pub shared_zones: Vec<SharedZoneOverlap>,
    /// Directed or bidirectional transit corridors between camera zones.
    pub transit_corridors: Vec<TransitCorridor>,
    /// Per-camera calibrated ground-plane homographies.
    pub homographies: Vec<ManifestHomography>,
}

impl Default for SiteTopologyManifest {
    fn default() -> Self {
        Self {
            default_homography_time_gate_ns: DEFAULT_HOMOGRAPHY_TIME_GATE_NS,
            shared_zones: Vec::new(),
            transit_corridors: Vec::new(),
            homographies: Vec::new(),
        }
    }
}

/// Validated, secret-free always-on daemon site manifest (`fss.site_manifest.v1`).
#[derive(Clone, Debug, PartialEq)]
pub struct SiteManifest {
    /// Stable site and deployment lineage identifier.
    pub site_id: String,
    /// Deployment root directory backing ledger, pack store, projection, and UDS socket.
    pub deployment_root: PathBuf,
    /// Local storage retention ring capacity ceiling in bytes.
    pub ring_cap_bytes: u64,
    /// Soft capacity watermark percentage (entering `Elevated`, default `75`).
    pub soft_watermark_pct: u8,
    /// Hard capacity watermark percentage (entering `Critical`, default `95`).
    pub hard_watermark_pct: u8,
    /// Target sealed packfile rotation size in bytes.
    pub pack_target_bytes: u64,
    /// Incremental background scrubber byte budget per storage maintenance tick.
    pub scrub_budget_bytes_per_tick: u64,
    /// Default hot retention window in nanoseconds before unheld windows expire.
    pub retain_hot_ns: u64,
    /// Optional explicit IPC socket/runtime directory override.
    pub ipc_socket_override: Option<PathBuf>,
    /// Optional local verified `.fmpk` RGB object-detector package path (e.g. `yolox_nano.fmpk`).
    pub detector_package_path: Option<PathBuf>,
    /// Required pinned SHA-256 digest of `detector_package_path` whenever configured.
    pub detector_package_digest: Option<ContentDigest>,
    /// Optional detection score threshold override in parts per million (`1..=1_000_000`).
    pub detector_min_score_ppm: Option<u32>,
    /// Optional exact deployment/model/privacy-bound measured score calibration.
    pub detector_calibration: Option<DetectorCalibrationProfile>,
    /// Supervised camera entries (`1..=MAX_SENSOR_REGIONS`).
    pub cameras: Vec<CameraManifestEntry>,
    /// Site overlap, homography, and transit-corridor topology feeding `C8`.
    pub topology: SiteTopologyManifest,
    /// Optional operator-approved standing bounded live alert rules (`RC-06`).
    pub alert_rules: Vec<StandingAlertRule>,
    /// Optional streaming semantic observer providers, monetary budget caps, and watch contracts.
    pub semantic_observer: Option<crate::observer_manifest::ObserverSiteConfig>,
}

impl SiteManifest {
    /// Loads and validates a [`SiteManifest`] from a regular non-symlink UTF-8 JSON file on disk
    /// bounded by [`MAX_SITE_MANIFEST_BYTES`].
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self, DaemonError> {
        let path = path.as_ref();
        let file = crate::standing_alerts::open_regular_nofollow(path)
            .map_err(|err| DaemonError::io("open_site_manifest", err))?;
        let opened_meta = file
            .metadata()
            .map_err(|err| DaemonError::io("stat_site_manifest", err))?;
        if opened_meta.file_type().is_symlink() || !opened_meta.is_file() {
            return Err(DaemonError::InvalidManifest {
                detail: "site manifest must be a regular non-symlink file".to_owned(),
            });
        }
        if opened_meta.len() > MAX_SITE_MANIFEST_BYTES {
            return Err(DaemonError::InvalidManifest {
                detail: format!(
                    "site manifest size {} exceeds bound {MAX_SITE_MANIFEST_BYTES}",
                    opened_meta.len()
                ),
            });
        }
        let mut bytes = Vec::new();
        (&file)
            .take(MAX_SITE_MANIFEST_BYTES.saturating_add(1))
            .read_to_end(&mut bytes)
            .map_err(|err| DaemonError::io("read_site_manifest", err))?;
        if (bytes.len() as u64) > MAX_SITE_MANIFEST_BYTES {
            return Err(DaemonError::InvalidManifest {
                detail: format!("site manifest exceeded bound {MAX_SITE_MANIFEST_BYTES}"),
            });
        }
        let text = String::from_utf8(bytes).map_err(|_| DaemonError::InvalidManifest {
            detail: "site manifest must be valid UTF-8".to_owned(),
        })?;
        let manifest = Self::parse_json(&text)?;
        if manifest
            .semantic_observer
            .as_ref()
            .is_some_and(crate::observer_manifest::ObserverSiteConfig::has_any_remote_camera)
        {
            crate::observer_manifest::check_manifest_metadata(&opened_meta)?;
            let post_read_meta = file
                .metadata()
                .map_err(|err| DaemonError::io("stat_site_manifest", err))?;
            crate::observer_manifest::check_manifest_metadata(&post_read_meta)?;
        }
        Ok(manifest)
    }

    /// Parses and validates a [`SiteManifest`] from raw JSON text without Serde.
    pub fn parse_json(text: &str) -> Result<Self, DaemonError> {
        let value = json_input::parse(text).map_err(|err| DaemonError::InvalidManifest {
            detail: format!("JSON syntax error: {err}"),
        })?;
        let root = value.object().ok_or_else(|| DaemonError::InvalidManifest {
            detail: "manifest root must be a JSON object".to_owned(),
        })?;
        reject_forbidden_secret_keys(root, "root")?;

        let schema = req_text(root, "schema")?;
        let is_site_camera_v1 = schema == fss_reference::site::SITE_MANIFEST_SCHEMA;
        let is_unified_v2 = schema == SITE_MANIFEST_V2_SCHEMA;
        if schema != SITE_MANIFEST_SCHEMA && !is_site_camera_v1 && !is_unified_v2 {
            return Err(DaemonError::InvalidManifest {
                detail: format!(
                    "unsupported schema `{schema}` (expected `{SITE_MANIFEST_SCHEMA}`, `{SITE_MANIFEST_V2_SCHEMA}`, or `{}`)",
                    fss_reference::site::SITE_MANIFEST_SCHEMA
                ),
            });
        }
        let site_id = req_text(root, "site_id")?.to_owned();
        validate_id(&site_id).map_err(|_| DaemonError::InvalidManifest {
            detail: "site_id must use canonical portable identifier alphabet".to_owned(),
        })?;

        let deployment_root = opt_text(root, "deployment_root")?
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("."));
        let ring_cap_bytes =
            opt_u64(root, "ring_cap_bytes")?.unwrap_or(DEFAULT_SITE_RING_CAP_BYTES);
        let soft_watermark_pct =
            opt_u8(root, "soft_watermark_pct")?.unwrap_or(DEFAULT_WATERMARK_SOFT_PCT);
        let hard_watermark_pct =
            opt_u8(root, "hard_watermark_pct")?.unwrap_or(DEFAULT_WATERMARK_HARD_PCT);
        let pack_target_bytes =
            opt_u64(root, "pack_target_bytes")?.unwrap_or(DEFAULT_TARGET_PACK_BYTES);
        let scrub_budget_bytes_per_tick = opt_u64(root, "scrub_budget_bytes_per_tick")?
            .unwrap_or(DEFAULT_SCRUB_BUDGET_BYTES_PER_TICK);
        let retain_hot_ns = opt_u64(root, "retain_hot_ns")?.unwrap_or(DEFAULT_RETAIN_HOT_NS);
        let ipc_socket_override = opt_text(root, "ipc_socket_override")?.map(PathBuf::from);
        let detector_package_path = opt_text(root, "detector_package_path")?.map(PathBuf::from);
        let detector_package_digest = match opt_text(root, "detector_package_digest")? {
            Some(raw) => Some(ContentDigest::parse(raw).map_err(|_| {
                DaemonError::InvalidManifest {
                    detail: "detector_package_digest must be a canonical `sha256:<hex>` digest"
                        .to_owned(),
                }
            })?),
            None => None,
        };
        let detector_min_score_ppm = match opt_u64(root, "detector_min_score_ppm")? {
            Some(raw) => Some(
                u32::try_from(raw).map_err(|_| DaemonError::InvalidManifest {
                    detail: "detector_min_score_ppm out of u32 range".to_owned(),
                })?,
            ),
            None => None,
        };

        let detector_calibration = match root.get("detector_calibration") {
            None | Some(Value::Null) => None,
            Some(value) => Some(DetectorCalibrationProfile::from_value(value)?),
        };
        let cameras = if is_site_camera_v1 || (is_unified_v2 && root.contains_key("sources")) {
            if root.contains_key("cameras") {
                return Err(DaemonError::InvalidManifest {
                    detail: "manifest must declare either `sources` or `cameras`, not both"
                        .to_owned(),
                });
            }
            let onboarding =
                fss_reference::site::parse_manifest(text.as_bytes()).map_err(|err| {
                    DaemonError::InvalidManifest {
                        detail: format!("invalid site onboarding manifest: {err}"),
                    }
                })?;
            cameras_from_site_onboarding(&onboarding)?
        } else {
            if is_unified_v2 {
                if let Some(generation) = opt_u64(root, "generation")?
                    && generation == 0
                {
                    return Err(DaemonError::InvalidManifest {
                        detail: "field `generation` must be >= 1".to_owned(),
                    });
                }
                if let Some(route) = opt_text(root, "network_route")?
                    && !matches!(route, "lan" | "vpn")
                {
                    return Err(DaemonError::InvalidManifest {
                        detail: format!(
                            "unsupported network_route `{route}` (expected `lan` or `vpn`)"
                        ),
                    });
                }
            }
            let raw_cameras = root.get("cameras").and_then(Value::array).ok_or_else(|| {
                DaemonError::InvalidManifest {
                    detail: "manifest requires a `cameras` array (or `sources` in `fss.site_manifest.v2`)"
                        .to_owned(),
                }
            })?;
            let mut parsed = Vec::with_capacity(raw_cameras.len());
            for (idx, item) in raw_cameras.iter().enumerate() {
                parsed.push(parse_camera_entry(item, idx)?);
            }
            parsed
        };

        let topology = match root.get("topology") {
            None | Some(Value::Null) => SiteTopologyManifest::default(),
            Some(val) => parse_topology(val)?,
        };
        let alert_rules = match root.get("alert_rules") {
            None | Some(Value::Null) => Vec::new(),
            Some(val) => {
                let raw_rules = val.array().ok_or_else(|| DaemonError::InvalidManifest {
                    detail: "alert_rules must be a JSON array".to_owned(),
                })?;
                if raw_rules.len() > MAX_STANDING_ALERT_RULES {
                    return Err(DaemonError::InvalidManifest {
                        detail: format!(
                            "alert_rules count {} exceeds bound {MAX_STANDING_ALERT_RULES}",
                            raw_rules.len()
                        ),
                    });
                }
                let mut parsed_rules = Vec::with_capacity(raw_rules.len());
                for (idx, item) in raw_rules.iter().enumerate() {
                    parsed_rules.push(StandingAlertRule::from_json_value(item, idx)?);
                }
                parsed_rules
            }
        };

        let semantic_observer =
            crate::observer_manifest::parse_observer_site_config_from_object(root)?;

        let manifest = Self {
            site_id,
            deployment_root,
            ring_cap_bytes,
            soft_watermark_pct,
            hard_watermark_pct,
            pack_target_bytes,
            scrub_budget_bytes_per_tick,
            retain_hot_ns,
            ipc_socket_override,
            detector_package_path,
            detector_package_digest,
            detector_min_score_ppm,
            detector_calibration,
            cameras,
            topology,
            alert_rules,
            semantic_observer,
        };
        manifest.validate()?;
        Ok(manifest)
    }

    /// Validates every structural, capacity, credential-hygiene, and topology invariant.
    pub fn validate(&self) -> Result<(), DaemonError> {
        validate_id(&self.site_id).map_err(|_| DaemonError::InvalidManifest {
            detail: "invalid site_id".to_owned(),
        })?;
        if self.ring_cap_bytes < 4_096 {
            return Err(DaemonError::InvalidManifest {
                detail: "ring_cap_bytes must be >= 4096".to_owned(),
            });
        }
        if self.soft_watermark_pct == 0
            || self.hard_watermark_pct > 100
            || self.soft_watermark_pct >= self.hard_watermark_pct
        {
            return Err(DaemonError::InvalidManifest {
                detail:
                    "watermarks must satisfy 1 <= soft_watermark_pct < hard_watermark_pct <= 100"
                        .to_owned(),
            });
        }
        if self.pack_target_bytes < MIN_CONFIGURABLE_TARGET_PACK_BYTES {
            return Err(DaemonError::InvalidManifest {
                detail: format!(
                    "pack_target_bytes must be >= {MIN_CONFIGURABLE_TARGET_PACK_BYTES}"
                ),
            });
        }
        if self.scrub_budget_bytes_per_tick == 0 {
            return Err(DaemonError::InvalidManifest {
                detail: "scrub_budget_bytes_per_tick must be >= 1".to_owned(),
            });
        }
        if self.detector_package_path.is_some() != self.detector_package_digest.is_some() {
            return Err(DaemonError::InvalidManifest {
                detail: "detector_package_path and detector_package_digest must be configured together so model weights are digest-pinned".to_owned(),
            });
        }
        if let Some(ppm) = self.detector_min_score_ppm
            && (ppm == 0 || ppm > 1_000_000)
        {
            return Err(DaemonError::InvalidManifest {
                detail: "detector_min_score_ppm must be in 1..=1_000_000".to_owned(),
            });
        }
        if self.alert_rules.len() > MAX_STANDING_ALERT_RULES {
            return Err(DaemonError::InvalidManifest {
                detail: format!("alert_rules count exceeds bound {MAX_STANDING_ALERT_RULES}"),
            });
        }
        let mut seen_rules = BTreeSet::new();
        for (idx, rule) in self.alert_rules.iter().enumerate() {
            rule.validate_structure(&format!("alert_rules[{idx}]"))?;
            if !seen_rules.insert(rule.rule_id.as_str()) {
                return Err(DaemonError::InvalidManifest {
                    detail: format!("duplicate standing alert rule_id `{}`", rule.rule_id),
                });
            }
        }
        if self.cameras.is_empty() || self.cameras.len() > MAX_SENSOR_REGIONS {
            return Err(DaemonError::InvalidManifest {
                detail: format!("cameras count must be in 1..={MAX_SENSOR_REGIONS}"),
            });
        }

        let mut seen = BTreeSet::new();
        for (idx, cam) in self.cameras.iter().enumerate() {
            if !seen.insert(cam.sensor_id.as_str()) {
                return Err(DaemonError::InvalidManifest {
                    detail: format!("duplicate camera sensor_id `{}`", cam.sensor_id),
                });
            }
            reject_secret_in_endpoint(&cam.endpoint, &format!("cameras[{idx}].endpoint"))?;
            if cam.reconnect_min_ms == 0 || cam.reconnect_max_ms < cam.reconnect_min_ms {
                return Err(DaemonError::InvalidManifest {
                    detail: format!(
                        "camera `{}` reconnect bounds must satisfy 1 <= min <= max",
                        cam.sensor_id
                    ),
                });
            }
            if cam.stall_timeout_ms == 0 {
                return Err(DaemonError::InvalidManifest {
                    detail: format!("camera `{}` stall_timeout_ms must be >= 1", cam.sensor_id),
                });
            }
            if cam.ring_max_frames == 0 || cam.ring_max_frames > 4_096 {
                return Err(DaemonError::InvalidManifest {
                    detail: format!(
                        "camera `{}` ring_max_frames must be in 1..=4096",
                        cam.sensor_id
                    ),
                });
            }
            if cam.max_sensor_bytes == Some(0) {
                return Err(DaemonError::InvalidManifest {
                    detail: format!("camera `{}` max_sensor_bytes must be >= 1", cam.sensor_id),
                });
            }
            if cam.ring_max_bytes < 1_024 {
                return Err(DaemonError::InvalidManifest {
                    detail: format!("camera `{}` ring_max_bytes must be >= 1024", cam.sensor_id),
                });
            }
            if cam.gop_frames == 0 || cam.gop_frames > MAX_MEDIA_CHUNK_FRAMES {
                return Err(DaemonError::InvalidManifest {
                    detail: format!(
                        "camera `{}` gop_frames must be in 1..={MAX_MEDIA_CHUNK_FRAMES}",
                        cam.sensor_id
                    ),
                });
            }
            if cam.dimensions[0] == 0 || cam.dimensions[1] == 0 {
                return Err(DaemonError::InvalidManifest {
                    detail: format!("camera `{}` dimensions must be positive", cam.sensor_id),
                });
            }
            let canonical_rects = validate_ignore_regions(&cam.osd_ignore_rects)?;
            validate_ignore_regions_in_bounds(&canonical_rects, cam.dimensions)?;
            if let Some(realm) = &cam.auth_realm
                && (realm.is_empty()
                    || realm.len() > MAX_AUTH_REALM_BYTES
                    || !realm.is_ascii()
                    || realm
                        .bytes()
                        .any(|b| b < 0x20 || b == 0x7F || b == b'"' || b == b'\\'))
            {
                return Err(DaemonError::InvalidManifest {
                    detail: format!(
                        "camera `{}` auth_realm must be 1..={MAX_AUTH_REALM_BYTES} printable ASCII bytes without quotes or backslashes",
                        cam.sensor_id
                    ),
                });
            }
        }

        // Validate full C8 site topology compatibility eagerly.
        let _ = self.to_site_topology()?;
        if let Some(calibration) = &self.detector_calibration {
            calibration.validate_manifest(self)?;
        }
        if let Some(observer) = &self.semantic_observer {
            observer.validate()?;
        }
        Ok(())
    }

    /// Builds and validates a `C8` [`SiteTopologyRegistry`] from this manifest.
    pub fn to_site_topology(&self) -> Result<SiteTopologyRegistry, DaemonError> {
        let mut reg = SiteTopologyRegistry::new(&self.site_id);
        reg.default_homography_time_gate_ns = self.topology.default_homography_time_gate_ns;

        let mut homographies_by_sensor: BTreeMap<&str, CameraHomography> = BTreeMap::new();
        for h in &self.topology.homographies {
            if homographies_by_sensor
                .insert(h.sensor_id.as_str(), h.homography)
                .is_some()
            {
                return Err(DaemonError::InvalidManifest {
                    detail: format!("duplicate homography for sensor `{}`", h.sensor_id),
                });
            }
        }

        for cam in &self.cameras {
            let homography = homographies_by_sensor.remove(cam.sensor_id.as_str());
            reg.register_camera(CameraTopologyEntry {
                sensor_id: cam.sensor_id.as_str().to_owned(),
                failure_domains: cam.failure_domains.clone(),
                homography,
                zones: cam.zones.clone(),
            });
        }
        if let Some(unknown) = homographies_by_sensor.keys().next() {
            return Err(DaemonError::InvalidManifest {
                detail: format!("homography references unknown camera `{unknown}`"),
            });
        }
        for sz in &self.topology.shared_zones {
            reg.add_shared_zone(sz.clone());
        }
        for corridor in &self.topology.transit_corridors {
            reg.add_transit_corridor(corridor.clone());
        }
        reg.validate()?;
        Ok(reg)
    }

    /// Resolves the effective IPC deployment root directory, honoring `ipc_socket_override` if set.
    #[must_use]
    pub fn effective_ipc_root(&self) -> PathBuf {
        match &self.ipc_socket_override {
            None => self.deployment_root.clone(),
            Some(override_path) => {
                if override_path.file_name().and_then(|n| n.to_str()) == Some("daemon.sock")
                    && let Some(run_dir) = override_path.parent()
                    && run_dir.file_name().and_then(|n| n.to_str()) == Some("run")
                    && let Some(root) = run_dir.parent()
                {
                    return root.to_path_buf();
                }
                override_path.clone()
            }
        }
    }

    /// Computes the canonical domain-separated SHA-256 commitment under [`DAEMON_SITE_MANIFEST_DOMAIN`].
    #[must_use]
    pub fn digest(&self) -> ContentDigest {
        let mut enc = self.encode_calibration_basis();
        if let Some(calibration) = &self.detector_calibration {
            enc.text("detector_calibration");
            enc.digest(calibration.digest());
        }
        if let Some(observer) = &self.semantic_observer {
            enc.text("semantic_observer");
            observer.encode_canonical(&mut enc);
        }
        ContentDigest::sha256(&enc.finish())
    }

    /// Exact existing manifest commitment excluding only the optional calibration profile.
    /// This avoids a circular profile commitment and preserves legacy manifest identities.
    #[must_use]
    pub fn calibration_basis_digest(&self) -> ContentDigest {
        ContentDigest::sha256(&self.encode_calibration_basis().finish())
    }

    fn encode_calibration_basis(&self) -> CanonicalEncoder {
        let mut enc = CanonicalEncoder::new();
        enc.text("fss.canonical.v1");
        enc.text(DAEMON_SITE_MANIFEST_DOMAIN);
        enc.text(&self.site_id);
        enc.u64(self.ring_cap_bytes);
        enc.u8(self.soft_watermark_pct);
        enc.u8(self.hard_watermark_pct);
        enc.u64(self.pack_target_bytes);
        enc.u64(self.scrub_budget_bytes_per_tick);
        enc.u64(self.retain_hot_ns);
        enc.u64(self.cameras.len() as u64);
        for cam in &self.cameras {
            enc.text(cam.sensor_id.as_str());
            enc.text(cam.adapter.as_str());
            enc.text(&cam.endpoint);
            match &cam.secret_id {
                Some(id) => {
                    enc.bool(true);
                    enc.text(id.as_str());
                }
                None => enc.bool(false),
            }
            enc.text(cam.priority_tier.as_str());
            enc.text(&cam.primary_zone);
            enc.u32(cam.dimensions[0]);
            enc.u32(cam.dimensions[1]);
            enc.u64(cam.osd_ignore_rects.len() as u64);
            for rect in &cam.osd_ignore_rects {
                enc.u32(rect.x);
                enc.u32(rect.y);
                enc.u32(rect.width);
                enc.u32(rect.height);
            }
            enc.u64(cam.failure_domains.len() as u64);
            for d in &cam.failure_domains {
                enc.text(d);
            }
            enc.u64(cam.reconnect_min_ms);
            enc.u64(cam.reconnect_max_ms);
            enc.u64(cam.stall_timeout_ms);
            enc.u64(cam.ring_max_frames as u64);
            enc.u64(cam.ring_max_bytes as u64);
            enc.u64(cam.gop_frames as u64);
            if let Some(duration) = cam.retain_hot_ns {
                enc.text("retain_hot_ns");
                enc.u64(duration);
            }
            if let Some(bytes) = cam.max_sensor_bytes {
                enc.text("max_sensor_bytes");
                enc.u64(bytes);
            }
            if let Some(realm) = &cam.auth_realm {
                enc.text("auth_realm");
                enc.text(realm);
            }
            if cam.allow_inband_sps_pps {
                enc.text("allow_inband_sps_pps");
                enc.bool(true);
            }
            if cam.setup_companion_tracks {
                enc.text("setup_companion_tracks");
                enc.bool(true);
            }
        }
        if let Ok(topo) = self.to_site_topology() {
            enc.digest(topo.digest());
        }
        if let Some(pkg_digest) = self.detector_package_digest {
            enc.bool(true);
            enc.digest(pkg_digest);
            enc.u32(self.detector_min_score_ppm.unwrap_or(0));
        }
        if !self.alert_rules.is_empty() {
            enc.text("alert_rules");
            enc.u32(self.alert_rules.len() as u32);
            for rule in &self.alert_rules {
                rule.encode_canonical(&mut enc);
            }
        }
        enc
    }
}

/// Checks an endpoint URL/descriptor and rejects any embedded plaintext credential fail-closed.
pub fn reject_secret_in_endpoint(endpoint: &str, location: &str) -> Result<(), DaemonError> {
    fss_core::text_sanitize::reject_secret_in_endpoint(endpoint).map_err(|reason| match reason {
        fss_core::text_sanitize::EndpointSecretReason::InvalidLengthOrControl => {
            DaemonError::InvalidManifest {
                detail: format!(
                    "{location} must be 1..=1024 printable bytes without encoded control chars or excessive percent-encoding"
                ),
            }
        }
        fss_core::text_sanitize::EndpointSecretReason::FragmentForbidden => {
            DaemonError::InvalidManifest {
                detail: format!("{location} must not contain a `#fragment`"),
            }
        }
        fss_core::text_sanitize::EndpointSecretReason::InlineUserinfo => {
            DaemonError::SecretInManifest {
                location: location.to_owned(),
                detail: "inline URL userinfo/password (`user:pass@host`) is forbidden; reference an fss-vault `secret_id` instead".to_owned(),
            }
        }
        fss_core::text_sanitize::EndpointSecretReason::CredentialQueryParam(candidate) => {
            DaemonError::SecretInManifest {
                location: location.to_owned(),
                detail: format!(
                    "credential-bearing query parameter `{candidate}` is forbidden in endpoint URLs; use `secret_id`"
                ),
            }
        }
    })
}

/// Projects validated `fss.site_camera_manifest.v1` / unified `fss.site_manifest.v2` `sources`
/// entries into daemon [`CameraManifestEntry`] records without inventing credentials or silently
/// dropping security/privacy declarations.
fn cameras_from_site_onboarding(
    site: &fss_reference::site::SiteManifest,
) -> Result<Vec<CameraManifestEntry>, DaemonError> {
    use fss_reference::site::SourceKind;

    let route_domain = format!("network:{}", site.network_route.as_str());
    let mut cameras = Vec::with_capacity(site.sources.len());
    for src in &site.sources {
        if !src.owner_authorized {
            return Err(DaemonError::InvalidManifest {
                detail: format!(
                    "source `{}` must declare `owner_authorized: true` before daemon admission",
                    src.source_id
                ),
            });
        }
        // The recorder has no observation-only projection. Inventory can
        // describe a declined source, but starting the site selects them all.
        // An affirmative request still grants no retention authority.
        if !src.retain_originals {
            return Err(DaemonError::InvalidManifest {
                detail: "site recording requires retain_originals: true for every source"
                    .to_owned(),
            });
        }
        if !src.plaintext {
            return Err(DaemonError::InvalidManifest {
                detail: format!(
                    "source `{}` sets `plaintext: false`, which cannot be projected safely without explicit TLS pinning; refuse silent plaintext downgrade",
                    src.source_id
                ),
            });
        }
        if src.authentication.is_some() {
            return Err(DaemonError::InvalidManifest {
                detail: format!(
                    "source `{}` declares onboarding `authentication.credential_file`, which cannot be silently dropped; declare a `cameras` entry with a vault `secret_id`",
                    src.source_id
                ),
            });
        }
        if !src.payment_masks.is_empty()
            || src
                .zones
                .iter()
                .any(|z| matches!(z.kind.as_str(), "lane_pay" | "payment" | "payment_terminal"))
        {
            return Err(DaemonError::InvalidManifest {
                detail: format!(
                    "source `{}` declares payment masks or payment zones requiring explicit payment-zone floor admission (`fss site check-payment`) before daemon capture",
                    src.source_id
                ),
            });
        }
        let sensor_id = match SensorId::parse(&src.source_id) {
            Ok(id) => id,
            Err(_) => {
                let suffix = src
                    .source_id
                    .strip_prefix("source:")
                    .unwrap_or(&src.source_id);
                SensorId::parse(format!("sensor:{suffix}")).map_err(|_| {
                    DaemonError::InvalidManifest {
                        detail: format!(
                            "source_id `{}` cannot be mapped to a canonical SensorId",
                            src.source_id
                        ),
                    }
                })?
            }
        };
        let (adapter, endpoint) = match src.kind {
            SourceKind::Rtsp | SourceKind::NvrChannel => {
                let path = src.presentation.as_deref().unwrap_or("/");
                (
                    CameraAdapterKind::Rtsp,
                    format!("rtsp://{}{path}", src.peer),
                )
            }
            SourceKind::Onvif => {
                let path = src.onvif_service_path.as_deref().unwrap_or("/");
                let scheme = if src.plaintext { "http" } else { "https" };
                (
                    CameraAdapterKind::OnvifHttp,
                    format!("{scheme}://{}{path}", src.peer),
                )
            }
            SourceKind::UnifiProtect => {
                let cam_ref = src.unifi_camera_id.as_deref().unwrap_or("camera");
                (
                    CameraAdapterKind::UniFiProtect,
                    format!("rtsps://{}/{cam_ref}", src.peer),
                )
            }
        };
        let mut zones: BTreeSet<String> = src.zones.iter().map(|z| z.zone_id.clone()).collect();
        let primary_zone = src
            .zones
            .first()
            .map(|z| z.zone_id.clone())
            .unwrap_or_else(|| "default".to_owned());
        zones.insert(primary_zone.clone());
        let failure_domains = BTreeSet::from([route_domain.clone()]);
        cameras.push(CameraManifestEntry {
            sensor_id,
            adapter,
            endpoint,
            secret_id: None,
            priority_tier: CameraPriorityTier::Standard,
            primary_zone,
            zones,
            dimensions: DEFAULT_CAMERA_DIMENSIONS,
            osd_ignore_rects: Vec::new(),
            failure_domains,
            reconnect_min_ms: DEFAULT_RECONNECT_MIN_MS,
            reconnect_max_ms: DEFAULT_RECONNECT_MAX_MS,
            stall_timeout_ms: DEFAULT_STALL_TIMEOUT_MS,
            ring_max_frames: DEFAULT_RING_MAX_FRAMES,
            ring_max_bytes: DEFAULT_RING_MAX_BYTES,
            retain_hot_ns: None,
            max_sensor_bytes: None,
            gop_frames: DEFAULT_GOP_FRAMES,
            auth_realm: None,
            allow_inband_sps_pps: false,
            setup_companion_tracks: false,
        });
    }
    Ok(cameras)
}

#[cfg(test)]
mod unified_manifest_tests {
    use super::*;

    #[test]
    fn unified_v2_manifest_parses_in_both_site_and_daemon_parsers()
    -> Result<(), Box<dyn std::error::Error>> {
        let json = r#"{
            "schema": "fss.site_manifest.v2",
            "site_id": "site:home-main",
            "generation": 1,
            "network_route": "lan",
            "deployment_root": "/var/lib/fss/home",
            "retain_hot_ns": 3600000000000,
            "sources": [{
                "source_id": "source:front-door",
                "generation": 1,
                "kind": "rtsp",
                "peer": "192.168.1.50:554",
                "authority": "192.168.1.50:554",
                "presentation": "/h264Preview_01_main",
                "control_root": "/h264Preview_01_main",
                "stream_role": "main",
                "authentication": null,
                "retention_class": "ordinary",
                "rights_verdict_ref": "fldt:rights:home-owner",
                "zones": [],
                "payment_masks": [],
                "max_connections": 1,
                "owner_authorized": true,
                "plaintext": true,
                "retain_originals": true
            }]
        }"#;
        let onboarding = fss_reference::site::parse_manifest(json.as_bytes())?;
        assert_eq!(onboarding.site_id, "site:home-main");
        assert_eq!(onboarding.sources.len(), 1);

        let daemon = SiteManifest::parse_json(json)?;
        assert_eq!(daemon.site_id, "site:home-main");
        assert_eq!(daemon.deployment_root, PathBuf::from("/var/lib/fss/home"));
        assert_eq!(daemon.retain_hot_ns, 3_600_000_000_000);
        assert_eq!(daemon.cameras.len(), 1);
        assert_eq!(daemon.cameras[0].adapter, CameraAdapterKind::Rtsp);
        assert_eq!(
            daemon.cameras[0].endpoint,
            "rtsp://192.168.1.50:554/h264Preview_01_main"
        );
        Ok(())
    }

    #[test]
    fn daemon_accepts_legacy_site_camera_manifest_v1_and_refuses_secrets_in_v2()
    -> Result<(), Box<dyn std::error::Error>> {
        let legacy_v1 = r#"{
            "schema": "fss.site_camera_manifest.v1",
            "site_id": "site:legacy-cam",
            "generation": 1,
            "network_route": "lan",
            "sources": [{
                "source_id": "source:driveway",
                "generation": 1,
                "kind": "rtsp",
                "peer": "127.0.0.1:8554",
                "authority": "127.0.0.1:8554",
                "presentation": "/live",
                "control_root": "/live",
                "stream_role": "main",
                "authentication": null,
                "retention_class": "ordinary",
                "rights_verdict_ref": "fldt:rights:test",
                "zones": [],
                "payment_masks": [],
                "max_connections": 1,
                "owner_authorized": true,
                "plaintext": true,
                "retain_originals": true
            }]
        }"#;
        let daemon = SiteManifest::parse_json(legacy_v1)?;
        assert_eq!(daemon.cameras.len(), 1);
        assert_eq!(daemon.cameras[0].endpoint, "rtsp://127.0.0.1:8554/live");

        let with_secret = r#"{
            "schema": "fss.site_manifest.v2",
            "site_id": "site:bad",
            "generation": 1,
            "network_route": "lan",
            "password": "leaked",
            "sources": []
        }"#;
        assert!(fss_reference::site::parse_manifest(with_secret.as_bytes()).is_err());
        assert!(matches!(
            SiteManifest::parse_json(with_secret),
            Err(DaemonError::SecretInManifest { .. })
        ));
        Ok(())
    }

    #[test]
    fn semantic_observer_preserves_calibration_basis_and_gates_reload_widening()
    -> Result<(), Box<dyn std::error::Error>> {
        let mask_digest = ContentDigest::sha256(b"observer-extra-mask-1").to_text();
        let observer_fields = format!(
            r#",
            "semantic_observers": [{{
                "provider_id": "obs:primary-cloud",
                "driver_id": "respan.span03.ws.v1",
                "endpoint": "wss://observer.example.internal/v1/stream",
                "model": "gemini-2.5-flash-001",
                "tier": "external_cloud_api",
                "secret_ref": "secret:observer:primary",
                "allow_provider_logging": false
            }}],
            "observer_budget": {{
                "session_cap_micro_usd": 500000,
                "daily_cap_micro_usd": 2000000,
                "monthly_cap_micro_usd": 10000000,
                "max_egress_kbps": 1500
            }},
            "watch_contracts": [{{
                "contract_id": "watch:front-door",
                "sensor_id": "sensor:front-door",
                "mode": "motion_triggered_burst",
                "provider_chain": ["obs:primary-cloud"],
                "extra_mask_digests": ["{mask_digest}"]
            }}]"#
        );
        let null_fields = r#",
            "semantic_observers": null,
            "observer_budget": null,
            "watch_contracts": null"#;

        let make_v1 = |extra: &str| {
            format!(
                r#"{{
                    "schema": "fss.site_manifest.v1",
                    "site_id": "site:home-main",
                    "deployment_root": "/var/lib/fss/home",
                    "cameras": [{{
                        "sensor_id": "sensor:front-door",
                        "adapter": "synthetic",
                        "endpoint": "synthetic://front-door",
                        "zone_id": "entry",
                        "dimensions": [32, 32],
                        "failure_domains": ["power:front-door"]
                    }}]{extra}
                }}"#
            )
        };
        let make_v2 = |extra: &str| {
            format!(
                r#"{{
                    "schema": "fss.site_manifest.v2",
                    "site_id": "site:home-main",
                    "generation": 1,
                    "network_route": "lan",
                    "deployment_root": "/var/lib/fss/home",
                    "sources": [{{
                        "source_id": "source:front-door",
                        "generation": 1,
                        "kind": "rtsp",
                        "peer": "192.168.1.50:554",
                        "authority": "192.168.1.50:554",
                        "presentation": "/h264Preview_01_main",
                        "control_root": "/h264Preview_01_main",
                        "stream_role": "main",
                        "authentication": null,
                        "retention_class": "ordinary",
                        "rights_verdict_ref": "fldt:rights:home-owner",
                        "zones": [],
                        "payment_masks": [],
                        "max_connections": 1,
                        "owner_authorized": true,
                        "plaintext": true,
                        "retain_originals": true
                    }}]{extra}
                }}"#
            )
        };

        let v1_base = SiteManifest::parse_json(&make_v1(""))?;
        let v1_null = SiteManifest::parse_json(&make_v1(null_fields))?;
        let v1_obs = SiteManifest::parse_json(&make_v1(&observer_fields))?;
        assert!(v1_base.semantic_observer.is_none());
        assert!(v1_null.semantic_observer.is_none());
        assert!(v1_obs.semantic_observer.is_some());
        assert_eq!(v1_base.digest(), v1_null.digest());
        assert_eq!(
            v1_base.calibration_basis_digest(),
            v1_null.calibration_basis_digest()
        );
        assert_eq!(
            v1_base.calibration_basis_digest(),
            v1_obs.calibration_basis_digest()
        );
        assert_ne!(v1_base.digest(), v1_obs.digest());

        let v2_base = SiteManifest::parse_json(&make_v2(""))?;
        let v2_null = SiteManifest::parse_json(&make_v2(null_fields))?;
        let v2_obs = SiteManifest::parse_json(&make_v2(&observer_fields))?;
        assert!(v2_base.semantic_observer.is_none());
        assert!(v2_null.semantic_observer.is_none());
        assert!(v2_obs.semantic_observer.is_some());
        assert_eq!(v2_base.digest(), v2_null.digest());
        assert_eq!(
            v2_base.calibration_basis_digest(),
            v2_null.calibration_basis_digest()
        );
        assert_eq!(
            v2_base.calibration_basis_digest(),
            v2_obs.calibration_basis_digest()
        );
        assert_ne!(v2_base.digest(), v2_obs.digest());

        let mut revoked = v1_obs.clone();
        revoked
            .semantic_observer
            .as_mut()
            .ok_or("missing observer config")?
            .watch_contracts[0]
            .revoked = true;
        assert_eq!(
            crate::manifest_reload::restart_required_field(&v1_obs, &revoked),
            None
        );

        let mut lower_cap = v1_obs.clone();
        lower_cap
            .semantic_observer
            .as_mut()
            .ok_or("missing observer config")?
            .budget
            .daily_cap_micro_usd = 1_000_000;
        assert_eq!(
            crate::manifest_reload::restart_required_field(&v1_obs, &lower_cap),
            None
        );

        let mut changed_endpoint = v1_obs.clone();
        changed_endpoint
            .semantic_observer
            .as_mut()
            .ok_or("missing observer config")?
            .providers[0]
            .endpoint = "wss://other.example.internal/v1/stream".to_owned();
        assert!(
            crate::manifest_reload::restart_required_field(&v1_obs, &changed_endpoint).is_some()
        );

        let mut enabled_logging = v1_obs.clone();
        enabled_logging
            .semantic_observer
            .as_mut()
            .ok_or("missing observer config")?
            .providers[0]
            .allow_provider_logging = true;
        assert!(
            crate::manifest_reload::restart_required_field(&v1_obs, &enabled_logging).is_some()
        );

        let mut raised_cap = v1_obs.clone();
        raised_cap
            .semantic_observer
            .as_mut()
            .ok_or("missing observer config")?
            .budget
            .daily_cap_micro_usd = 3_000_000;
        assert!(crate::manifest_reload::restart_required_field(&v1_obs, &raised_cap).is_some());

        let mut removed_mask = v1_obs.clone();
        removed_mask
            .semantic_observer
            .as_mut()
            .ok_or("missing observer config")?
            .watch_contracts[0]
            .extra_mask_digests
            .clear();
        assert!(crate::manifest_reload::restart_required_field(&v1_obs, &removed_mask).is_some());

        let mut high_loss_on = v1_obs.clone();
        high_loss_on
            .semantic_observer
            .as_mut()
            .ok_or("missing observer config")?
            .watch_contracts[0]
            .high_loss = true;
        assert_eq!(
            crate::manifest_reload::restart_required_field(&v1_obs, &high_loss_on),
            Some("watch_contracts.high_loss")
        );
        assert_eq!(
            crate::manifest_reload::restart_required_field(&high_loss_on, &v1_obs),
            Some("watch_contracts.high_loss")
        );

        let respan_valid = observer_fields.replace(
            r#""allow_provider_logging": false"#,
            r#""allow_provider_logging": false, "is_respan_gateway": true"#,
        );
        assert!(SiteManifest::parse_json(&make_v1(&respan_valid)).is_ok());
        let respan_lan = respan_valid.replace(
            r#""tier": "external_cloud_api""#,
            r#""tier": "owner_hosted_lan_sidecar""#,
        );
        assert!(SiteManifest::parse_json(&make_v1(&respan_lan)).is_err());
        let respan_https = respan_valid.replace(
            "wss://observer.example.internal/v1/stream",
            "https://observer.example.internal/v1/systemone",
        );
        assert!(SiteManifest::parse_json(&make_v1(&respan_https)).is_ok());
        let respan_http = respan_valid.replace(
            "wss://observer.example.internal/v1/stream",
            "http://observer.example.internal/v1/systemone",
        );
        assert!(SiteManifest::parse_json(&make_v1(&respan_http)).is_err());
        let respan_ws = respan_valid.replace(
            "wss://observer.example.internal/v1/stream",
            "ws://observer.example.internal/v1/stream",
        );
        assert!(SiteManifest::parse_json(&make_v1(&respan_ws)).is_err());
        let bad_secret_ref =
            observer_fields.replace("secret:observer:primary", "vault:observer:primary");
        assert!(SiteManifest::parse_json(&make_v1(&bad_secret_ref)).is_err());

        let mut local_with_cloud_fallback = v1_obs
            .semantic_observer
            .clone()
            .ok_or("missing observer config")?;
        let mut local_provider = local_with_cloud_fallback.providers[0].clone();
        local_provider.provider_id = "obs:local-fmpk".to_owned();
        local_provider.endpoint = "local://fmpk".to_owned();
        local_provider.tier = fss_core::semantic_observer::ObserverExecutionTier::LocalPureRustFmpk;
        local_provider.secret_ref = None;
        local_provider.is_respan_gateway = false;
        local_with_cloud_fallback
            .providers
            .insert(0, local_provider);
        local_with_cloud_fallback.watch_contracts[0].provider_chain =
            vec!["obs:local-fmpk".to_owned(), "obs:primary-cloud".to_owned()];
        local_with_cloud_fallback.watch_contracts[0].allow_tier_escalation_to_cloud = false;
        assert!(!local_with_cloud_fallback.has_any_remote_camera());
        local_with_cloud_fallback.watch_contracts[0].allow_tier_escalation_to_cloud = true;
        assert!(local_with_cloud_fallback.has_any_remote_camera());
        Ok(())
    }
}
