#![forbid(unsafe_code)]
//! `fss quickstart <rtsp-url> [options]` — 1-command onboarding wizard generating a validated
//! unified `fss.site_manifest.v2` manifest, digest-pinned `.fmpk` detector entry, optional
//! operator-approved standing alert rule (including opt-in single-camera homeowner mode and
//! `ntfy://` shorthand), optional mode-`0600` secret import into `<root>/vault`, optional
//! SSRF-hardened bounded TCP reachability probe, and escaped hardened `systemd` / `launchd` units.
//!
//! Semantic plane: `"authority"`.

use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use fss_core::{ContentDigest, DigestAlgorithm, Sha256Hasher, validate_id};
use fss_daemon::standing_alerts::{
    AlertPolicyBasis, DEFAULT_ALERT_BURST_CAPACITY, DEFAULT_ALERT_COOLDOWN_NS,
    DEFAULT_ALERT_MAX_RETRIES, DEFAULT_ALERT_REFILL_PERIOD_NS, DEFAULT_ALERT_TIMEOUT_MS,
    DEFAULT_CIRCUIT_BREAKER_COOLDOWN_NS, DEFAULT_CIRCUIT_BREAKER_THRESHOLD,
    SINGLE_SENSOR_ALERT_PREFIX, StandingAlertRule,
};
use fss_daemon::{SITE_MANIFEST_V2_SCHEMA, SiteManifest, StorageEngine, escape_json};
use fss_reference::notify::webhook::ValidatedHttpsUrl;
use fss_reference::notify::x509::MAX_PEM_BUNDLE_BYTES;
use fss_vault::{
    AdapterFamily, CAP_SECRET_READ_001, CAP_SECRET_WRITE_001, MAX_SECRET_BYTES, SecretBytes,
    SecretId, SecretScope, SecretStore, VAULT_FILENAME, VaultBackendPolicy,
};

use crate::error::ExitIdentity;
use crate::redact::redact_argument;
use crate::token::ArgToken;
use crate::vault_cmd::build_secret_cx;

/// JSON response schema for `fss quickstart --json`.
pub const QUICKSTART_RESPONSE_SCHEMA: &str = "fss.quickstart.v1";

const DEFAULT_ROOT_DIR: &str = "./fss-home";
const DEFAULT_SITE_ID: &str = "site:home";
const DEFAULT_CAMERA_ID: &str = "source:front-door";
const DEFAULT_ZONE_ID: &str = "zone:entry";
const DEFAULT_TARGET_ID: &str = "hook:home";
const DEFAULT_WEBHOOK_HANDLE: &str = "secret:webhook:home";
const DEFAULT_RULE_ID: &str = "rule:home:primary";
const DEFAULT_MODEL_CANDIDATES: &[&str] = &[
    "models/yolox-nano/yolox_nano.fmpk",
    "models/yolox_nano.fmpk",
];
const PROBE_TIMEOUT_MS: u64 = 1_500;
const MAX_PROBE_ADDRESSES: usize = 4;
const MAX_MODEL_PACKAGE_BYTES: u64 = 512 * 1024 * 1024;
const MIN_OPTICAL_HEALTH_DIM: u32 = 64;
const MAX_CAMERA_DIMENSION: u32 = 4_096;

static TEMP_FILE_SEQ: AtomicU64 = AtomicU64::new(0);

const FORBIDDEN_SECRET_FLAGS: &[&str] = &[
    "--password",
    "--passphrase",
    "--pass",
    "--secret",
    "--token",
    "--api-key",
    "--apikey",
    "--hmac-key",
    "--bearer",
    "--auth",
    "--authorization",
    "--key",
    "-p",
    "-s",
    "-t",
    "-k",
];

const VALUE_TAKING_FLAGS: &[&str] = &[
    "--root",
    "--site",
    "--site-id",
    "--camera-id",
    "--zone",
    "--dimensions",
    "--notify",
    "--webhook",
    "--target-id",
    "--secret-id",
    "--camera-secret-id",
    "--notify-secret-file",
    "--camera-secret-file",
    "--vault-passphrase-file",
    "--pin-spki",
    "--ca-pem",
    "--model",
];

/// Validated arguments for `fss quickstart`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct QuickstartArgs {
    /// Raw non-secret camera stream URL (`rtsp://...` or `http://...` MJPEG/ONVIF).
    pub camera_url: String,
    /// Deployment root directory where `site.json` and optional unit files are written.
    pub root: PathBuf,
    /// Stable site identifier.
    pub site_id: String,
    /// Stable camera/source identifier.
    pub camera_id: String,
    /// Primary logical zone identifier.
    pub zone_id: String,
    /// Optional explicit decoded camera dimensions `[width, height]` (`--dimensions WxH`).
    pub dimensions: Option<[u32; 2]>,
    /// Optional `https://` or `ntfy://` webhook URL for standing live alert rule generation.
    pub notify_url: Option<String>,
    /// Target identifier matching vault scope for `--notify`/`--webhook`.
    pub target_id: String,
    /// Vault secret handle for `--notify`/`--webhook` HMAC signing.
    pub secret_id: String,
    /// Optional camera credential vault secret handle.
    pub camera_secret_id: Option<String>,
    /// Optional mode-`0600` non-symlink file holding the webhook HMAC secret to store in `<root>/vault`.
    pub notify_secret_file: Option<PathBuf>,
    /// Optional mode-`0600` non-symlink file holding the camera credential to store in `<root>/vault`.
    pub camera_secret_file: Option<PathBuf>,
    /// Optional mode-`0600` non-symlink file holding the vault passphrase when importing secrets.
    pub vault_passphrase_file: Option<PathBuf>,
    /// Optional TLS leaf SPKI SHA-256 pin for `--notify`/`--webhook`.
    pub pin_spki: Option<String>,
    /// Optional CA PEM file path for `--notify`/`--webhook`.
    pub ca_pem: Option<PathBuf>,
    /// Explicit opt-in to verify webhook TLS certificates using host OS system root CAs.
    pub system_roots: bool,
    /// Opt-in single-camera standing alert policy (`OperatorStandingSingleSensorRule`).
    pub single_camera_alerts: bool,
    /// Explicit `.fmpk` detector package path (auto-detects `./models/yolox-nano/yolox_nano.fmpk`,
    /// falling back to `./models/yolox_nano.fmpk`, if omitted).
    pub model_path: Option<PathBuf>,
    /// Disable automatic detection of default `./models/yolox-nano/yolox_nano.fmpk` (`./models/yolox_nano.fmpk`).
    pub no_model: bool,
    /// Perform a bounded SSRF-restricted TCP reachability probe (`1.5s` overall deadline).
    pub probe: bool,
    /// Explicitly permit loopback (`127.0.0.0/8`, `::1`) addresses during `--probe`.
    pub allow_loopback: bool,
    /// Render a hardened non-root systemd unit file (`<root>/fss-daemon.service`).
    pub render_systemd: bool,
    /// Render a hardened non-root launchd plist (`<root>/com.fss.daemon.plist`).
    pub render_launchd: bool,
    /// Allow overwriting an existing `<root>/site.json` (never follows symlinks).
    pub force: bool,
    /// Emit machine-readable JSON output.
    pub json: bool,
    /// Show dedicated `fss quickstart` help text.
    pub help: bool,
}

/// Static help text for `fss quickstart`.
#[must_use]
pub const fn quickstart_help_text() -> &'static str {
    "fss quickstart — One-command site onboarding wizard\n\n\
USAGE:\n  \
  fss quickstart <rtsp://host[:port]/path> [OPTIONS]\n\n\
OPTIONS:\n  \
  --root <dir>                    Site directory (default: ./fss-home). Stored as an absolute path.\n  \
  --site <id>                     Site identifier (default: site:home)\n  \
  --camera-id <id>                Camera/source identifier (default: source:front-door)\n  \
  --zone <id>                     Primary zone identifier (default: zone:entry)\n  \
  --dimensions <WxH>              Decoded camera size (e.g. 1280x720). A mismatch causes a coverage gap.\n  \
  --camera-secret-id <id>         Optional fss-vault secret handle for camera RTSP auth\n  \
  --camera-secret-file <0600>     Import camera credential from 0600 file into <root>/vault\n  \
  --notify, --webhook <url>       Signed standing alert webhook (`https://...` or `ntfy://[host/]<topic>`)\n  \
  --notify-secret-file <0600>     Import webhook HMAC secret from 0600 file into <root>/vault\n  \
  --vault-passphrase-file <0600>  Owner-only 0600 passphrase file for <root>/vault secret import\n  \
  --target-id <id>                Webhook target identifier (default: hook:home)\n  \
  --secret-id <id>                Vault secret handle for webhook HMAC (default: secret:webhook:home)\n  \
  --pin-spki <sha256:...>         Optional TLS leaf SPKI pin for the webhook\n  \
  --ca-pem <file>                 Optional explicit PEM CA bundle for the webhook\n  \
  --system-roots                  Verify webhook TLS using host OS root CAs (mutually exclusive with --ca-pem)\n  \
  --single-camera-alerts          Opt into OperatorStandingSingleSensorRule for 1-camera homes\n                                  \
                                  (EventState::Corroborated stays >=2 sensors; alerts carry\n                                  \
                                  '[UNCORROBORATED · 1 camera]' and corroboration=none_single_sensor)\n  \
  --model <file.fmpk>             Digest-pin a local .fmpk detector (auto-detects models/yolox-nano/yolox_nano.fmpk, fallback models/yolox_nano.fmpk)\n  \
  --no-model                      Skip auto-detecting models/yolox-nano/yolox_nano.fmpk (and fallback models/yolox_nano.fmpk)\n  \
  --probe                         Run a bounded 1.5s RFC1918/RFC4193/CGNAT TCP probe against the camera\n  \
  --allow-loopback                Permit loopback addresses (127.0.0.0/8, ::1) during --probe\n  \
  --systemd                       Write hardened non-root <root>/fss-daemon.service\n  \
  --launchd                       Write hardened non-root <root>/com.fss.daemon.plist\n  \
  --force                         Resume matching setup or replace a verified site's manifest.\n  \
                                  Never rotates vault credentials or rebuilds missing custody.\n  \
  --json                          Emit structured JSON summary\n  \
  -h, --help                      Show this help text\n\n\
SECURITY:\n  \
  Never pass plaintext passwords in the camera URL or CLI flags; quickstart refuses inline\n  \
  credentials fail-closed. Import secrets via mode-0600 files or `fss vault set`."
}

fn is_attached_short_secret_flag(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    bytes.len() > 2
        && bytes[0] == b'-'
        && matches!(bytes[1].to_ascii_lowercase(), b'p' | b'k' | b's' | b't')
}

fn is_forbidden_secret_flag(raw: &str) -> bool {
    if is_attached_short_secret_flag(raw) {
        return true;
    }
    let flag = raw.split_once('=').map_or(raw, |(k, _)| k);
    FORBIDDEN_SECRET_FLAGS
        .iter()
        .any(|&forbidden| forbidden.eq_ignore_ascii_case(flag))
}

fn has_standalone_help(rest: &[ArgToken]) -> bool {
    if rest.is_empty() {
        return true;
    }
    let mut i = 0_usize;
    while i < rest.len() {
        let s = rest[i].as_str();
        if VALUE_TAKING_FLAGS.contains(&s) {
            i = i.saturating_add(2);
            continue;
        }
        if matches!(s, "--help" | "-h") || (i == 0 && s == "help") {
            return true;
        }
        i += 1;
    }
    false
}

/// Expands `ntfy://<topic>` -> `https://ntfy.sh/<topic>` and
/// `ntfy://<host>[:port]/<topic>` -> `https://<host>[:port]/<topic>` under strict validation.
/// Returns non-`ntfy://` inputs unchanged for downstream `https://` validation.
pub fn expand_webhook_shorthand(raw: &str) -> Result<String, &'static str> {
    let Some(rest) = raw
        .get(..7)
        .filter(|prefix| prefix.eq_ignore_ascii_case("ntfy://"))
        .and_then(|_| raw.get(7..))
    else {
        return Ok(raw.to_owned());
    };
    if rest.is_empty()
        || rest.len() > 2048
        || rest.bytes().any(|b| b <= 0x20 || b >= 0x7f)
        || rest.contains('@')
        || rest.contains('?')
        || rest.contains('#')
    {
        return Err(
            "invalid ntfy:// URL: must be printable ASCII without userinfo, query parameters, or fragments",
        );
    }
    let (host_port, topic) = match rest.split_once('/') {
        Some((hp, t)) => {
            if hp.is_empty() || t.contains('/') {
                return Err(
                    "ntfy:// URL must be `ntfy://<topic>` or `ntfy://<host>[:port]/<topic>`",
                );
            }
            (hp, t)
        }
        None => ("ntfy.sh", rest),
    };
    if topic.is_empty()
        || topic.len() > 64
        || !topic
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err("ntfy:// topic must be 1..=64 ASCII [A-Za-z0-9_-]");
    }
    let expanded = format!("https://{host_port}/{topic}");
    ValidatedHttpsUrl::parse_production(&expanded)
        .map_err(|_| "expanded ntfy:// URL is not a valid HTTPS target")?;
    Ok(expanded)
}

fn parse_dimensions_arg(raw: &str) -> Result<[u32; 2], &'static str> {
    let Some((ws, hs)) = raw.split_once(['x', 'X']) else {
        return Err("--dimensions must be `<width>x<height>` (e.g. 1280x720)");
    };
    let w = ws
        .parse::<u32>()
        .ok()
        .filter(|&v| (1..=MAX_CAMERA_DIMENSION).contains(&v) && v.to_string() == ws)
        .ok_or("--dimensions width must be a canonical integer in 1..=4096")?;
    let h = hs
        .parse::<u32>()
        .ok()
        .filter(|&v| (1..=MAX_CAMERA_DIMENSION).contains(&v) && v.to_string() == hs)
        .ok_or("--dimensions height must be a canonical integer in 1..=4096")?;
    Ok([w, h])
}

fn has_standalone_json(rest: &[ArgToken]) -> bool {
    let mut i = 0_usize;
    while i < rest.len() {
        let s = rest[i].as_str();
        if VALUE_TAKING_FLAGS.contains(&s) {
            i = i.saturating_add(2);
            continue;
        }
        if s == "--json" {
            return true;
        }
        i += 1;
    }
    false
}

/// Unformatted structured parse error returned to `fss_cmd` so diagnostics avoid double-wrapped
/// JSON and 64-char truncation while preserving exact quickstart error codes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct QuickstartParseError {
    pub(crate) code: &'static str,
    pub(crate) message: String,
    pub(crate) option: Option<String>,
    pub(crate) index: usize,
    pub(crate) exit: ExitIdentity,
}

impl QuickstartParseError {
    fn new(
        code: &'static str,
        message: impl Into<String>,
        option: Option<String>,
        index: usize,
        exit: ExitIdentity,
    ) -> Self {
        Self {
            code,
            message: message.into(),
            option,
            index,
            exit,
        }
    }
}

/// Parses `fss quickstart ...` tokens (`tokens[0]` is `"quickstart"`).
pub fn parse_quickstart_args(
    tokens: &[ArgToken],
) -> Result<QuickstartArgs, (String, ExitIdentity)> {
    let rest = tokens.get(1..).unwrap_or(&[]);
    let json = has_standalone_json(rest);
    parse_quickstart_args_structured(tokens)
        .map_err(|err| err_out(json, err.code, &err.message, err.exit))
}

/// Parses `fss quickstart ...` tokens into [`QuickstartArgs`] or an unformatted [`QuickstartParseError`].
pub(crate) fn parse_quickstart_args_structured(
    tokens: &[ArgToken],
) -> Result<QuickstartArgs, QuickstartParseError> {
    let rest = tokens.get(1..).unwrap_or(&[]);
    let json = has_standalone_json(rest);
    for tok in rest {
        let raw = tok.as_str();
        if is_forbidden_secret_flag(raw) {
            let flag = if is_attached_short_secret_flag(raw) {
                raw.get(..2).unwrap_or("-?")
            } else {
                raw.split_once('=').map_or(raw, |(k, _)| k)
            };
            return Err(QuickstartParseError::new(
                "ERR-QUICKSTART-SECRET-001",
                "plaintext secrets are forbidden on CLI argv; use mode-0600 `--*-secret-file` or `fss vault set`",
                Some(flag.to_owned()),
                tok.index,
                ExitIdentity::MALFORMED_VALUE,
            ));
        }
    }
    if has_standalone_help(rest) {
        return Ok(QuickstartArgs {
            camera_url: String::new(),
            root: PathBuf::from(DEFAULT_ROOT_DIR),
            site_id: DEFAULT_SITE_ID.to_owned(),
            camera_id: DEFAULT_CAMERA_ID.to_owned(),
            zone_id: DEFAULT_ZONE_ID.to_owned(),
            dimensions: None,
            notify_url: None,
            target_id: DEFAULT_TARGET_ID.to_owned(),
            secret_id: DEFAULT_WEBHOOK_HANDLE.to_owned(),
            camera_secret_id: None,
            notify_secret_file: None,
            camera_secret_file: None,
            vault_passphrase_file: None,
            pin_spki: None,
            ca_pem: None,
            system_roots: false,
            single_camera_alerts: false,
            model_path: None,
            no_model: false,
            probe: false,
            allow_loopback: false,
            render_systemd: false,
            render_launchd: false,
            force: false,
            json: false,
            help: true,
        });
    }

    let mut camera_url: Option<String> = None;
    let mut root = PathBuf::from(DEFAULT_ROOT_DIR);
    let mut site_id = DEFAULT_SITE_ID.to_owned();
    let mut camera_id = DEFAULT_CAMERA_ID.to_owned();
    let mut zone_id = DEFAULT_ZONE_ID.to_owned();
    let mut dimensions: Option<[u32; 2]> = None;
    let mut notify_url: Option<String> = None;
    let mut target_id = DEFAULT_TARGET_ID.to_owned();
    let mut secret_id = DEFAULT_WEBHOOK_HANDLE.to_owned();
    let mut camera_secret_id: Option<String> = None;
    let mut notify_secret_file: Option<PathBuf> = None;
    let mut camera_secret_file: Option<PathBuf> = None;
    let mut vault_passphrase_file: Option<PathBuf> = None;
    let mut pin_spki: Option<String> = None;
    let mut ca_pem: Option<PathBuf> = None;
    let mut system_roots = false;
    let mut single_camera_alerts = false;
    let mut model_path: Option<PathBuf> = None;
    let mut no_model = false;
    let mut probe = false;
    let mut allow_loopback = false;
    let mut render_systemd = false;
    let mut render_launchd = false;
    let mut force = false;

    let mut i = 0_usize;
    while i < rest.len() {
        let tok_index = rest[i].index;
        let raw = rest[i].as_str();
        let (flag, inline) = match raw.split_once('=') {
            Some((k, v)) if k.starts_with('-') => (k, Some(v)),
            _ => (raw, None),
        };
        let next_val = |idx: &mut usize, name: &str| -> Result<String, QuickstartParseError> {
            if let Some(v) = inline {
                return Ok(v.to_owned());
            }
            *idx += 1;
            let Some(tok) = rest.get(*idx) else {
                return Err(QuickstartParseError::new(
                    "ERR-CLI-MISSING-VALUE-001",
                    format!("missing value for `{name}`"),
                    Some(name.to_owned()),
                    tok_index,
                    ExitIdentity::MISSING_VALUE,
                ));
            };
            Ok(tok.as_str().to_owned())
        };
        let require_no_inline = |name: &str| -> Result<(), QuickstartParseError> {
            if inline.is_some() {
                return Err(QuickstartParseError::new(
                    "ERR-CLI-MALFORMED-VALUE-001",
                    format!("boolean flag `{name}` does not accept an inline value"),
                    Some(name.to_owned()),
                    tok_index,
                    ExitIdentity::MALFORMED_VALUE,
                ));
            }
            Ok(())
        };
        match flag {
            "--root" => root = PathBuf::from(next_val(&mut i, "--root")?),
            "--site" | "--site-id" => site_id = next_val(&mut i, "--site")?,
            "--camera-id" => camera_id = next_val(&mut i, "--camera-id")?,
            "--zone" => zone_id = next_val(&mut i, "--zone")?,
            "--dimensions" => {
                let raw_dim = next_val(&mut i, "--dimensions")?;
                dimensions = Some(parse_dimensions_arg(&raw_dim).map_err(|msg| {
                    QuickstartParseError::new(
                        "ERR-CLI-MALFORMED-VALUE-001",
                        msg,
                        Some("--dimensions".to_owned()),
                        tok_index,
                        ExitIdentity::MALFORMED_VALUE,
                    )
                })?);
            }
            "--notify" | "--webhook" => notify_url = Some(next_val(&mut i, flag)?),
            "--target-id" => target_id = next_val(&mut i, "--target-id")?,
            "--secret-id" => secret_id = next_val(&mut i, "--secret-id")?,
            "--camera-secret-id" => {
                camera_secret_id = Some(next_val(&mut i, "--camera-secret-id")?);
            }
            "--notify-secret-file" => {
                notify_secret_file = Some(PathBuf::from(next_val(&mut i, "--notify-secret-file")?));
            }
            "--camera-secret-file" => {
                camera_secret_file = Some(PathBuf::from(next_val(&mut i, "--camera-secret-file")?));
            }
            "--vault-passphrase-file" => {
                vault_passphrase_file =
                    Some(PathBuf::from(next_val(&mut i, "--vault-passphrase-file")?));
            }
            "--pin-spki" => pin_spki = Some(next_val(&mut i, "--pin-spki")?),
            "--ca-pem" => ca_pem = Some(PathBuf::from(next_val(&mut i, "--ca-pem")?)),
            "--system-roots" => {
                require_no_inline("--system-roots")?;
                system_roots = true;
            }
            "--single-camera-alerts" => {
                require_no_inline("--single-camera-alerts")?;
                single_camera_alerts = true;
            }
            "--model" => model_path = Some(PathBuf::from(next_val(&mut i, "--model")?)),
            "--no-model" => {
                require_no_inline("--no-model")?;
                no_model = true;
            }
            "--probe" => {
                require_no_inline("--probe")?;
                probe = true;
            }
            "--allow-loopback" => {
                require_no_inline("--allow-loopback")?;
                allow_loopback = true;
            }
            "--systemd" => {
                require_no_inline("--systemd")?;
                render_systemd = true;
            }
            "--launchd" => {
                require_no_inline("--launchd")?;
                render_launchd = true;
            }
            "--force" => {
                require_no_inline("--force")?;
                force = true;
            }
            "--json" => {
                require_no_inline("--json")?;
            }
            other if other.starts_with('-') => {
                let safe = redact_argument(raw);
                return Err(QuickstartParseError::new(
                    "ERR-CLI-UNKNOWN-OPTION-001",
                    format!("unknown option `{safe}` for `fss quickstart`"),
                    Some(safe),
                    tok_index,
                    ExitIdentity::UNKNOWN_OPTION,
                ));
            }
            positional => {
                if camera_url.is_some() {
                    return Err(QuickstartParseError::new(
                        "ERR-CLI-TRAILING-ARGUMENT-001",
                        "expected exactly one camera stream URL",
                        None,
                        tok_index,
                        ExitIdentity::TRAILING_ARGUMENT,
                    ));
                }
                camera_url = Some(positional.to_owned());
            }
        }
        i += 1;
    }

    if ca_pem.is_some() && system_roots {
        return Err(QuickstartParseError::new(
            "ERR-CLI-MALFORMED-VALUE-001",
            "`--ca-pem` and `--system-roots` are mutually exclusive",
            Some("--ca-pem".to_owned()),
            0,
            ExitIdentity::MALFORMED_VALUE,
        ));
    }
    if notify_secret_file.is_some() && notify_url.is_none() {
        return Err(QuickstartParseError::new(
            "ERR-CLI-MALFORMED-VALUE-001",
            "`--notify-secret-file` requires `--notify` or `--webhook`",
            Some("--notify-secret-file".to_owned()),
            0,
            ExitIdentity::MALFORMED_VALUE,
        ));
    }
    if (notify_secret_file.is_some() || camera_secret_file.is_some())
        && vault_passphrase_file.is_none()
    {
        return Err(QuickstartParseError::new(
            "ERR-CLI-MISSING-VALUE-001",
            "`--vault-passphrase-file <0600-file>` is required when importing secrets into `<root>/vault`",
            Some("--vault-passphrase-file".to_owned()),
            0,
            ExitIdentity::MISSING_VALUE,
        ));
    }

    let Some(camera_url) = camera_url else {
        return Err(QuickstartParseError::new(
            "ERR-CLI-MISSING-VALUE-001",
            "camera URL is required (e.g. `fss quickstart rtsp://192.168.1.50:554/stream1`)",
            Some("<camera-url>".to_owned()),
            0,
            ExitIdentity::MISSING_VALUE,
        ));
    };
    Ok(QuickstartArgs {
        camera_url,
        root,
        site_id,
        camera_id,
        zone_id,
        dimensions,
        notify_url,
        target_id,
        secret_id,
        camera_secret_id,
        notify_secret_file,
        camera_secret_file,
        vault_passphrase_file,
        pin_spki,
        ca_pem,
        system_roots,
        single_camera_alerts,
        model_path,
        no_model,
        probe,
        allow_loopback,
        render_systemd,
        render_launchd,
        force,
        json,
        help: false,
    })
}

/// Executes `fss quickstart`, returning `(stdout, exit_identity)`.
#[must_use]
pub fn execute_quickstart(args: &QuickstartArgs) -> (String, ExitIdentity) {
    if args.help {
        return (quickstart_help_text().to_owned(), ExitIdentity::SUCCESS);
    }
    match execute_quickstart_inner(args) {
        Ok(out) => (out, ExitIdentity::SUCCESS),
        Err(pair) => pair,
    }
}

struct ParsedCameraUrl {
    scheme: String,
    authority: String,
    host: String,
    port: u16,
    path_and_query: String,
    literal_peer: Option<SocketAddr>,
}

fn parse_camera_url(url: &str, json: bool) -> Result<ParsedCameraUrl, (String, ExitIdentity)> {
    fss_daemon::reject_secret_in_endpoint(url, "camera_url").map_err(|err| {
        err_out(
            json,
            "ERR-QUICKSTART-SECRET-001",
            &err.to_string(),
            ExitIdentity::MALFORMED_VALUE,
        )
    })?;
    let Some((scheme_raw, rest)) = url.split_once("://") else {
        return Err(err_out(
            json,
            "ERR-CLI-MALFORMED-VALUE-001",
            "camera URL must include a scheme (`rtsp://` or `http://`)",
            ExitIdentity::MALFORMED_VALUE,
        ));
    };
    let scheme = scheme_raw.to_ascii_lowercase();
    let default_port = match scheme.as_str() {
        "rtsp" => 554_u16,
        "http" => 80_u16,
        _ => {
            return Err(err_out(
                json,
                "ERR-CLI-MALFORMED-VALUE-001",
                "unsupported camera URL scheme (expected `rtsp://` or `http://`)",
                ExitIdentity::MALFORMED_VALUE,
            ));
        }
    };
    // Split on `/` OR `?` so `rtsp://192.168.1.50:554?ch=1` does not treat `554?ch=1` as a port.
    let (authority, path_and_query) = match rest.find(['/', '?']) {
        Some(pos) if rest.as_bytes()[pos] == b'/' => (&rest[..pos], rest[pos..].to_owned()),
        Some(pos) => (&rest[..pos], format!("/{}", &rest[pos..])),
        None => (rest, "/".to_owned()),
    };
    if authority.is_empty()
        || authority
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(err_out(
            json,
            "ERR-CLI-MALFORMED-VALUE-001",
            "camera URL authority must be a non-empty host[:port]",
            ExitIdentity::MALFORMED_VALUE,
        ));
    }
    let (host, port, literal_peer) = if let Some(after) = authority.strip_prefix('[') {
        let Some(close) = after.find(']') else {
            return Err(err_out(
                json,
                "ERR-CLI-MALFORMED-VALUE-001",
                "unterminated bracketed IPv6 literal in camera URL",
                ExitIdentity::MALFORMED_VALUE,
            ));
        };
        let ip_str = &after[..close];
        let ip: Ipv6Addr = ip_str.parse().map_err(|_| {
            err_out(
                json,
                "ERR-CLI-MALFORMED-VALUE-001",
                "invalid IPv6 literal in camera URL",
                ExitIdentity::MALFORMED_VALUE,
            )
        })?;
        let rem = &after[close + 1..];
        let port = if rem.is_empty() {
            default_port
        } else if let Some(p) = rem.strip_prefix(':') {
            p.parse::<u16>().ok().filter(|n| *n > 0).ok_or_else(|| {
                err_out(
                    json,
                    "ERR-CLI-MALFORMED-VALUE-001",
                    "invalid numeric port in camera URL",
                    ExitIdentity::MALFORMED_VALUE,
                )
            })?
        } else {
            return Err(err_out(
                json,
                "ERR-CLI-MALFORMED-VALUE-001",
                "malformed bracketed IPv6 authority in camera URL",
                ExitIdentity::MALFORMED_VALUE,
            ));
        };
        let sock = SocketAddr::new(IpAddr::V6(ip), port);
        (ip.to_string(), port, Some(sock))
    } else {
        // Reject unbracketed IPv6 literals (two or more colons in authority).
        let colon_count = authority.bytes().filter(|&b| b == b':').count();
        if colon_count > 1 {
            return Err(err_out(
                json,
                "ERR-CLI-MALFORMED-VALUE-001",
                "unbracketed IPv6 address in camera URL; wrap literal IPv6 hosts in `[...]`",
                ExitIdentity::MALFORMED_VALUE,
            ));
        }
        let (h, port) = if let Some((h, p)) = authority.rsplit_once(':') {
            let port = p.parse::<u16>().ok().filter(|n| *n > 0).ok_or_else(|| {
                err_out(
                    json,
                    "ERR-CLI-MALFORMED-VALUE-001",
                    "invalid numeric port in camera URL",
                    ExitIdentity::MALFORMED_VALUE,
                )
            })?;
            (h, port)
        } else {
            (authority, default_port)
        };
        if let Ok(v4) = h.parse::<Ipv4Addr>() {
            let sock = SocketAddr::new(IpAddr::V4(v4), port);
            (v4.to_string(), port, Some(sock))
        } else {
            (h.to_owned(), port, None)
        }
    };
    if host.is_empty()
        || host.len() > 253
        || (literal_peer.is_none()
            && !host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-'))
    {
        return Err(err_out(
            json,
            "ERR-CLI-MALFORMED-VALUE-001",
            "invalid camera URL hostname",
            ExitIdentity::MALFORMED_VALUE,
        ));
    }
    let norm_authority = if let Some(addr) = literal_peer {
        addr.to_string()
    } else {
        format!("{host}:{port}")
    };
    Ok(ParsedCameraUrl {
        scheme,
        authority: norm_authority,
        host,
        port,
        path_and_query,
        literal_peer,
    })
}

/// Validates a stable identifier, rejecting `.` / `..`, control bytes, and invalid characters.
fn validate_quickstart_id(value: &str) -> bool {
    !value.is_empty()
        && value != "."
        && value != ".."
        && !value.chars().any(char::is_control)
        && value.as_bytes()[0].is_ascii_alphanumeric()
        && validate_id(value).is_ok()
}

fn contains_control_char(s: &str) -> bool {
    s.chars().any(char::is_control)
}

fn has_unsafe_systemd_path_tail(s: &str) -> bool {
    s.ends_with('\\') || s.as_bytes().last().is_some_and(u8::is_ascii_whitespace)
}

fn is_probe_ip_allowed(ip: IpAddr, allow_loopback: bool) -> bool {
    let canonical = match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        v4 => v4,
    };
    match canonical {
        IpAddr::V4(v4) => {
            if v4.is_unspecified() || v4.is_multicast() || v4.is_broadcast() || v4.is_link_local() {
                return false;
            }
            if v4.is_loopback() {
                return allow_loopback;
            }
            let [a, b, _, _] = v4.octets();
            let is_rfc1918 =
                a == 10 || (a == 172 && (16..=31).contains(&b)) || (a == 192 && b == 168);
            let is_cgnat = a == 100 && (64..=127).contains(&b);
            is_rfc1918 || is_cgnat
        }
        IpAddr::V6(v6) => {
            if v6.is_unspecified() || v6.is_multicast() {
                return false;
            }
            if v6.is_loopback() {
                return allow_loopback;
            }
            let seg0 = v6.segments()[0];
            // Refuse IPv6 link-local (fe80::/10); permit RFC 4193 unique-local (fc00::/7) only.
            let is_link_local = (seg0 & 0xffc0) == 0xfe80;
            let is_rfc4193_ula = (seg0 & 0xfe00) == 0xfc00;
            !is_link_local && is_rfc4193_ula
        }
    }
}

fn run_ssrf_safe_probe(
    parsed: &ParsedCameraUrl,
    allow_loopback: bool,
) -> (bool, Option<u64>, String) {
    if parsed.port == 0 {
        return (false, None, "probe_refused_port_zero".to_owned());
    }
    let addrs: Vec<SocketAddr> = if let Some(peer) = parsed.literal_peer {
        vec![peer]
    } else {
        match (parsed.host.as_str(), parsed.port).to_socket_addrs() {
            Ok(iter) => iter.take(MAX_PROBE_ADDRESSES).collect(),
            Err(_) => return (false, None, "dns_resolution_failed".to_owned()),
        }
    };
    if addrs.is_empty() {
        return (false, None, "dns_resolution_failed".to_owned());
    }
    for addr in &addrs {
        if addr.port() == 0 || !is_probe_ip_allowed(addr.ip(), allow_loopback) {
            return (
                false,
                None,
                format!(
                    "probe_refused_ssrf:{addr} (only RFC1918/RFC4193/CGNAT permitted; pass --allow-loopback for localhost)"
                ),
            );
        }
    }
    let overall_budget = Duration::from_millis(PROBE_TIMEOUT_MS);
    let started = Instant::now();
    let mut last_err = String::from("probe_timeout");
    for addr in addrs.into_iter().take(MAX_PROBE_ADDRESSES) {
        let Some(remaining) = overall_budget.checked_sub(started.elapsed()) else {
            break;
        };
        if remaining.is_zero() {
            break;
        }
        match TcpStream::connect_timeout(&addr, remaining) {
            Ok(stream) => {
                let rtt_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(0);
                drop(stream);
                return (true, Some(rtt_ms), format!("tcp_connected:{addr}"));
            }
            Err(err) => {
                last_err = format!("tcp_failed:{addr}:{}", err.kind());
            }
        }
    }
    (false, None, last_err)
}

pub(crate) fn open_regular_nofollow(path: &Path) -> Result<fs::File, std::io::Error> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(std::io::Error::new(
            ErrorKind::InvalidInput,
            "path must be a regular non-symlink file",
        ));
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK);
    }
    let file = opts.open(path)?;
    let opened = file.metadata()?;
    if !opened.file_type().is_file() {
        return Err(std::io::Error::new(
            ErrorKind::InvalidInput,
            "opened path is not a regular file",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (opened.dev(), opened.ino()) != (meta.dev(), meta.ino()) {
            return Err(std::io::Error::new(
                ErrorKind::InvalidInput,
                "file identity changed during open (TOCTOU)",
            ));
        }
    }
    Ok(file)
}

fn sha256_file_streaming(
    path: &Path,
    max_bytes: u64,
) -> Result<(ContentDigest, u64), std::io::Error> {
    let file = open_regular_nofollow(path)?;
    let meta = file.metadata()?;
    if meta.len() > max_bytes {
        return Err(std::io::Error::new(
            ErrorKind::InvalidData,
            format!("file exceeds maximum allowed size ({max_bytes} bytes)"),
        ));
    }
    let mut reader = file.take(max_bytes.saturating_add(1));
    let mut hasher = Sha256Hasher::new();
    let mut buf = [0_u8; 64 * 1024];
    let mut total = 0_u64;
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > max_bytes {
            return Err(std::io::Error::new(
                ErrorKind::InvalidData,
                format!("file exceeded maximum allowed size ({max_bytes} bytes)"),
            ));
        }
        hasher.update(&buf[..n]);
    }
    let raw = hasher
        .finalize()
        .map_err(|_| std::io::Error::other("SHA-256 finalize overflow"))?;
    Ok((ContentDigest::new(DigestAlgorithm::Sha256, raw), total))
}

#[cfg(unix)]
fn read_mode_0600_secret_file(
    path: &Path,
    label: &str,
    json: bool,
) -> Result<SecretBytes, (String, ExitIdentity)> {
    use std::os::unix::fs::MetadataExt;

    let mut file = open_regular_nofollow(path).map_err(|err| {
        err_out(
            json,
            "ERR-SECRET-PERMISSION-DENIED-001",
            &format!("{label} must be a regular non-symlink file: {err}"),
            ExitIdentity::RUNTIME_FAILURE,
        )
    })?;
    let meta = file.metadata().map_err(|err| {
        err_out(
            json,
            "ERR-SECRET-INVALID-INPUT-001",
            &format!("cannot stat {label}: {err}"),
            ExitIdentity::RUNTIME_FAILURE,
        )
    })?;
    if (meta.mode() & 0o7177) != 0 {
        return Err(err_out(
            json,
            "ERR-SECRET-PERMISSION-DENIED-001",
            &format!(
                "{label} must have owner-only 0600 permissions without execute or special bits (chmod 0600)"
            ),
            ExitIdentity::RUNTIME_FAILURE,
        ));
    }
    let max_read = MAX_SECRET_BYTES.saturating_add(2);
    if meta.len() > max_read as u64 {
        return Err(err_out(
            json,
            "ERR-SECRET-INVALID-INPUT-001",
            &format!("{label} exceeds maximum secret size"),
            ExitIdentity::MALFORMED_VALUE,
        ));
    }
    let (mut buf, total) = crate::vault_cmd::read_bounded_into_zeroizing(&mut file, max_read)
        .map_err(|err| {
            err_out(
                json,
                "ERR-SECRET-INVALID-INPUT-001",
                &format!("cannot read {label}: {err}"),
                ExitIdentity::RUNTIME_FAILURE,
            )
        })?;
    let len = crate::vault_cmd::trim_single_trailing_newline(&mut buf, total);
    if len == 0 || len > MAX_SECRET_BYTES {
        return Err(err_out(
            json,
            "ERR-SECRET-INVALID-INPUT-001",
            &format!("{label} secret payload must be 1..={MAX_SECRET_BYTES} bytes"),
            ExitIdentity::MALFORMED_VALUE,
        ));
    }
    SecretBytes::new(buf.into_vec_truncated(len)).map_err(|err| {
        err_out(
            json,
            err.error_id(),
            &err.to_string(),
            ExitIdentity::MALFORMED_VALUE,
        )
    })
}

#[cfg(not(unix))]
fn read_mode_0600_secret_file(
    _path: &Path,
    label: &str,
    json: bool,
) -> Result<SecretBytes, (String, ExitIdentity)> {
    Err(err_out(
        json,
        "ERR-SECRET-PERMISSION-DENIED-001",
        &format!("{label} permission enforcement requires a Unix target (fail-closed)"),
        ExitIdentity::RUNTIME_FAILURE,
    ))
}

type DetectedModelArtifact = (PathBuf, ContentDigest, u64);

fn detect_default_model_in(
    base_dir: &Path,
    json: bool,
) -> Result<Option<DetectedModelArtifact>, (String, ExitIdentity)> {
    for rel in DEFAULT_MODEL_CANDIDATES {
        let candidate = if base_dir.as_os_str().is_empty() {
            PathBuf::from(rel)
        } else {
            base_dir.join(rel)
        };
        if let Some(rel_parent) = Path::new(rel)
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
        {
            let mut acc = if base_dir.as_os_str().is_empty() {
                PathBuf::new()
            } else {
                base_dir.to_path_buf()
            };
            let mut ancestor_missing = false;
            for comp in rel_parent.components() {
                acc.push(comp);
                match fs::symlink_metadata(&acc) {
                    Ok(pmeta) if pmeta.file_type().is_symlink() => {
                        return Err(err_out(
                            json,
                            "ERR-QUICKSTART-MODEL-001",
                            &format!(
                                "auto-detected {rel} parent directory is a symlink; refusing fail-closed (pass --model <regular-file> or --no-model)"
                            ),
                            ExitIdentity::RUNTIME_FAILURE,
                        ));
                    }
                    Ok(pmeta) if !pmeta.file_type().is_dir() => {
                        ancestor_missing = true;
                        break;
                    }
                    Ok(_) => {}
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                        ancestor_missing = true;
                        break;
                    }
                    Err(_) => {
                        return Err(err_out(
                            json,
                            "ERR-QUICKSTART-MODEL-001",
                            &format!(
                                "cannot inspect auto-detected {rel} parent directory; refusing fail-closed (pass --model <regular-file> or --no-model)"
                            ),
                            ExitIdentity::RUNTIME_FAILURE,
                        ));
                    }
                }
            }
            if ancestor_missing {
                continue;
            }
        }
        match fs::symlink_metadata(&candidate) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(err_out(
                    json,
                    "ERR-QUICKSTART-MODEL-001",
                    &format!(
                        "auto-detected {rel} is a symlink; refusing fail-closed (pass --model <regular-file> or --no-model)"
                    ),
                    ExitIdentity::RUNTIME_FAILURE,
                ));
            }
            Ok(meta) if meta.file_type().is_file() => {
                let (digest, bytes) = sha256_file_streaming(&candidate, MAX_MODEL_PACKAGE_BYTES)
                    .map_err(|err| {
                        err_out(
                            json,
                            "ERR-QUICKSTART-MODEL-001",
                            &format!("failed reading {}: {err}", candidate.display()),
                            ExitIdentity::RUNTIME_FAILURE,
                        )
                    })?;
                let canonical = fs::canonicalize(&candidate).unwrap_or(candidate);
                return Ok(Some((canonical, digest, bytes)));
            }
            Ok(_) | Err(_) => {}
        }
    }
    Ok(None)
}

fn check_output_path_writable(
    path: &Path,
    force: bool,
    json: bool,
) -> Result<(), (String, ExitIdentity)> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(err_out(
                    json,
                    "ERR-QUICKSTART-IO-001",
                    &format!(
                        "refusing to write to symlink or non-regular file {}",
                        path.display()
                    ),
                    ExitIdentity::RUNTIME_FAILURE,
                ));
            }
            if !force {
                return Err(err_out(
                    json,
                    "ERR-QUICKSTART-EXISTS-001",
                    &format!(
                        "{} already exists (pass --force to overwrite)",
                        path.display()
                    ),
                    ExitIdentity::RUNTIME_FAILURE,
                ));
            }
            Ok(())
        }
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err_out(
            json,
            "ERR-QUICKSTART-IO-001",
            &format!("failed inspecting {}: {err}", path.display()),
            ExitIdentity::RUNTIME_FAILURE,
        )),
    }
}

fn write_file_atomic_nofollow(
    path: &Path,
    bytes: &[u8],
    force: bool,
) -> Result<(), std::io::Error> {
    write_guarded(path, bytes, force, |_| Ok(()))
}

/// Share create-only publication with offline authoring. Revalidate the
/// source, staged bytes and request while the final name is still absent.
pub(crate) fn publish_new_artifact(
    path: &Path,
    bytes: &[u8],
    before_link: impl FnOnce(&Path) -> std::io::Result<()>,
) -> std::io::Result<()> {
    write_guarded(path, bytes, false, before_link)
}

fn write_guarded(
    path: &Path,
    bytes: &[u8],
    force: bool,
    before_link: impl FnOnce(&Path) -> std::io::Result<()>,
) -> std::io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(std::io::Error::new(
                    ErrorKind::InvalidInput,
                    "refusing to overwrite symlink or non-regular file",
                ));
            }
            if !force {
                return Err(std::io::Error::new(
                    ErrorKind::AlreadyExists,
                    "output file already exists",
                ));
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => return Err(err),
    }

    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("quickstart.out");
    let seq = TEMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = path.with_file_name(format!(".{file_name}.tmp.{}.{seq}", std::process::id()));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(nix::libc::O_NOFOLLOW);
    }
    // A failed create_new never transfers ownership of an existing temporary name.
    let mut file = opts.open(&tmp_path)?;
    #[cfg(unix)]
    let owner = file.metadata()?;
    let owns_file = |candidate: &Path| {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            fs::symlink_metadata(candidate)
                .is_ok_and(|m| m.is_file() && m.dev() == owner.dev() && m.ino() == owner.ino())
        }
        #[cfg(not(unix))]
        {
            fs::symlink_metadata(candidate).is_ok_and(|m| m.is_file())
        }
    };
    let write_res = (|| -> Result<(), std::io::Error> {
        file.write_all(bytes)?;
        file.sync_all()?;
        before_link(&tmp_path)?;
        if !owns_file(&tmp_path) {
            return Err(std::io::Error::other(
                "staged file changed before publication",
            ));
        }
        if force {
            match fs::symlink_metadata(path) {
                Ok(meta) if meta.is_file() => {}
                Err(err) if err.kind() == ErrorKind::NotFound => {}
                _ => {
                    return Err(std::io::Error::other(
                        "destination changed before publication",
                    ));
                }
            }
            fs::rename(&tmp_path, path)?;
        } else {
            fs::hard_link(&tmp_path, path)?;
            if !owns_file(&tmp_path) || !owns_file(path) {
                return Err(std::io::Error::other(
                    "staged file changed after publication",
                ));
            }
            fs::remove_file(&tmp_path)?;
        }
        sync_root(
            path.parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(Path::new(".")),
        )
    })();
    if write_res.is_err() && owns_file(&tmp_path) {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res
}
/// Pending first-run intent. No secret material, secret hash or probe result
/// enters this marker. Its absence is normal for every published deployment.
const PENDING: &str = fss_reference::doctor::QUICKSTART_PENDING_FILENAME;

type SetupResult<T> = Result<T, (String, ExitIdentity)>;

fn setup_error(json: bool, message: &str) -> (String, ExitIdentity) {
    err_out(
        json,
        "ERR-QUICKSTART-IO-001",
        message,
        ExitIdentity::RUNTIME_FAILURE,
    )
}

// A later daemon may be launched from a different working directory. Resolve
// the existing prefix now, before a fresh root or its missing parents exist.
// Check the result again after creation and before the first setup artifact.
fn planned_root(request: &Path, json: bool) -> SetupResult<PathBuf> {
    let unresolved = || setup_error(json, "cannot resolve the commissioning directory");
    let absolute = std::path::absolute(request).map_err(|_| unresolved())?;
    for ancestor in absolute.ancestors() {
        let mut root = match fs::canonicalize(ancestor) {
            Ok(path) => path,
            Err(error) if error.kind() == ErrorKind::NotFound => continue,
            Err(_) => return Err(unresolved()),
        };
        let rest = absolute.strip_prefix(ancestor).map_err(|_| unresolved())?;
        for part in rest.components() {
            match part {
                std::path::Component::Normal(name) => root.push(name),
                std::path::Component::ParentDir => {
                    root.pop();
                }
                std::path::Component::CurDir => {}
                _ => return Err(unresolved()),
            }
        }
        #[cfg(unix)]
        if std::os::unix::net::SocketAddr::from_pathname(fss_ipc::default_socket_path(&root))
            .is_err()
        {
            return Err(err_out(
                json,
                "ERR-CLI-MALFORMED-VALUE-001",
                "choose a shorter --root so the full run/daemon.sock path fits a local socket",
                ExitIdentity::MALFORMED_VALUE,
            ));
        }
        return Ok(root);
    }
    Err(unresolved())
}

fn artifact_exists(path: &Path, json: bool) -> SetupResult<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(false),
        Err(_) => Err(setup_error(
            json,
            "cannot inspect commissioning artifacts; verify root permissions",
        )),
    }
}

fn same_file(path: &Path, expected: &[u8]) -> bool {
    let Ok(file) = open_regular_nofollow(path) else {
        return false;
    };
    let mut bytes = Vec::new();
    file.take(expected.len() as u64 + 1)
        .read_to_end(&mut bytes)
        .is_ok()
        && bytes == expected
}

fn sync_root(root: &Path) -> std::io::Result<()> {
    fss_pack::format::sync_dir(root, fss_pack::DurabilityMode::FullSync)
        .map_err(std::io::Error::other)
}

// The guard lives through publication. It never shares the daemon's LOCK,
// which is itself owned by the storage engine.
fn lock_setup(root: &Path, json: bool) -> SetupResult<fs::File> {
    #[cfg(unix)]
    let file = {
        use std::os::unix::fs::OpenOptionsExt;
        OpenOptions::new()
            .read(true)
            .custom_flags(nix::libc::O_DIRECTORY | nix::libc::O_NOFOLLOW)
            .open(root)
    };
    #[cfg(not(unix))]
    let file = {
        let lock = root.join(".quickstart.lock");
        check_output_path_writable(&lock, true, json)?;
        OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(lock)
    };
    let file = file.map_err(|_| setup_error(json, "cannot open the commissioning lock"))?;
    file.try_lock().map_err(|_| {
        setup_error(
            json,
            "cannot acquire commissioning ownership; retry after the owner finishes",
        )
    })?;
    Ok(file)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Publication {
    Fresh,
    Resume,
    Existing,
    Replace,
}

impl Publication {
    fn initializing(self) -> bool {
        matches!(self, Self::Fresh | Self::Resume)
    }
}

fn preflight(
    args: &QuickstartArgs,
    root: &Path,
    manifest: &[u8],
    intent: &[u8],
) -> SetupResult<Publication> {
    let json = args.json;
    let fail = |msg| setup_error(json, msg);
    let path = root.join("site.json");
    let layout = root.join("LAYOUT");
    let pending = root.join(PENDING);
    let exists = |name: &str| artifact_exists(&root.join(name), json);
    if exists(fss_reference::deployment_backup::RESTORE_INCOMPLETE_FILENAME)? {
        return Err(fail(
            "incomplete restore; complete or quarantine the restore before commissioning",
        ));
    }
    if exists(fss_reference::migration::MIGRATE_INCOMPLETE_FILENAME)? {
        return Err(fail(
            "incomplete migration; finish or quarantine the migration before commissioning",
        ));
    }
    let staged = exists(PENDING)?;
    let published = exists("site.json")?;
    if exists("LAYOUT")? {
        if !published || staged {
            return Err(fail(
                "LAYOUT without a confirmed manifest; preserve the root and restore the original site.json and custody from the same backup",
            ));
        }
        if !args.force {
            return Err(err_out(
                json,
                "ERR-QUICKSTART-EXISTS-001",
                "deployment already exists",
                ExitIdentity::RUNTIME_FAILURE,
            ));
        }
        let mut text = String::new();
        open_regular_nofollow(&layout)
            .and_then(|file| {
                file.take(fss_reference::doctor::MAX_LAYOUT_BYTES as u64 + 1)
                    .read_to_string(&mut text)
            })
            .map_err(|_| fail("cannot read existing regular LAYOUT"))?;
        let existing = fss_reference::migration::DeploymentLayoutV2::parse_canonical_text(&text)
            .map_err(|_| fail("expected a canonical v2 LAYOUT; inspect with fss doctor"))?;
        if existing.site_lineage != args.site_id {
            return Err(err_out(
                json,
                "ERR-CLI-MALFORMED-VALUE-001",
                "existing LAYOUT site_lineage does not match --site",
                ExitIdentity::MALFORMED_VALUE,
            ));
        }
        let prior = SiteManifest::from_file(&path).map_err(|_| {
            fail("invalid site.json; restore the saved manifest before commissioning")
        })?;
        if prior.site_id != args.site_id
            || !fss_reference::doctor::inspect_deployment(root).is_healthy()
        {
            return Err(fail(
                "existing custody or lineage is unverified; stop the daemon and inspect fss doctor before retrying",
            ));
        }
        return Ok(if same_file(&path, manifest) {
            Publication::Existing
        } else {
            Publication::Replace
        });
    }
    for name in [
        "LOCK",
        "objects",
        "ledger",
        "effects",
        "projections",
        "forwarded-requests",
    ] {
        if exists(name)? {
            return Err(fail(
                "storage exists without LAYOUT; preserve all journals and restore the complete deployment or commission a separate empty root",
            ));
        }
    }
    if published && !staged {
        return Err(fail(
            "site.json without LAYOUT; restore the complete deployment or preserve this root and commission a separate empty root",
        ));
    }
    if staged {
        if !args.force || !same_file(&pending, intent) || (published && !same_file(&path, manifest))
        {
            return Err(fail(
                "incomplete commissioning; retry the original inputs with --force or preserve this root and commission a separate empty root",
            ));
        }
        return Ok(Publication::Resume);
    }
    if (args.camera_secret_file.is_some() || args.notify_secret_file.is_some()) && exists("vault")?
    {
        return Err(fail(
            "an existing vault has no commissioning intent; preserve it and use existing handles or a separate empty root",
        ));
    }
    Ok(Publication::Fresh)
}

fn store_or_verify_secret(
    vault: &mut dyn SecretStore,
    secret_id: &SecretId,
    scope: SecretScope,
    secret_bytes: SecretBytes,
    op_id: &str,
    publication: Publication,
    json: bool,
) -> SetupResult<bool> {
    let caps: &[&str] = match publication {
        Publication::Fresh => &[CAP_SECRET_WRITE_001],
        Publication::Resume => &[CAP_SECRET_READ_001, CAP_SECRET_WRITE_001],
        Publication::Existing | Publication::Replace => &[CAP_SECRET_READ_001],
    };
    let cx = build_secret_cx("principal:local-operator", op_id, caps, scope)?;
    if publication != Publication::Fresh {
        match vault.fetch(&cx, secret_id) {
            Ok(found) if found.secret().ct_eq(&secret_bytes) => return Ok(false),
            Err(fss_vault::SecretError::NotFound { .. })
                if matches!(publication, Publication::Resume) => {}
            _ => {
                return Err(setup_error(
                    json,
                    "vault input differs, is absent or out of scope; verify the original files and use the explicit vault operation for a rotation",
                ));
            }
        }
    }
    vault
        .store(&cx, secret_id, secret_bytes)
        .map(|_| true)
        .map_err(|err| {
            err_out(
                json,
                err.error_id(),
                &err.to_string(),
                ExitIdentity::RUNTIME_FAILURE,
            )
        })
}
#[cfg(test)]
fn commissioning_cut(stage: &str) {
    if std::env::var("FSS_TEST_QUICKSTART_STOP").as_deref() == Ok(stage) {
        std::process::exit(86);
    }
}

fn execute_quickstart_inner(args: &QuickstartArgs) -> Result<String, (String, ExitIdentity)> {
    if !validate_quickstart_id(&args.site_id) {
        return Err(err_out(
            args.json,
            "ERR-CLI-MALFORMED-VALUE-001",
            "invalid --site identifier",
            ExitIdentity::MALFORMED_VALUE,
        ));
    }
    if !validate_quickstart_id(&args.camera_id) {
        return Err(err_out(
            args.json,
            "ERR-CLI-MALFORMED-VALUE-001",
            "invalid --camera-id identifier",
            ExitIdentity::MALFORMED_VALUE,
        ));
    }
    if !validate_quickstart_id(&args.zone_id) {
        return Err(err_out(
            args.json,
            "ERR-CLI-MALFORMED-VALUE-001",
            "invalid --zone identifier",
            ExitIdentity::MALFORMED_VALUE,
        ));
    }
    if !validate_quickstart_id(&args.target_id) {
        return Err(err_out(
            args.json,
            "ERR-CLI-MALFORMED-VALUE-001",
            "invalid --target-id identifier",
            ExitIdentity::MALFORMED_VALUE,
        ));
    }
    let root_raw_str = args.root.to_str().ok_or_else(|| {
        err_out(
            args.json,
            "ERR-CLI-MALFORMED-VALUE-001",
            "--root must be valid UTF-8",
            ExitIdentity::MALFORMED_VALUE,
        )
    })?;
    if root_raw_str.is_empty() || contains_control_char(root_raw_str) {
        return Err(err_out(
            args.json,
            "ERR-CLI-MALFORMED-VALUE-001",
            "--root must be non-empty and free of control characters",
            ExitIdentity::MALFORMED_VALUE,
        ));
    }
    if args.render_systemd && has_unsafe_systemd_path_tail(root_raw_str.trim_end_matches('/')) {
        return Err(err_out(
            args.json,
            "ERR-CLI-MALFORMED-VALUE-001",
            "--root path must not end with `\\` or ASCII whitespace when rendering a systemd unit",
            ExitIdentity::MALFORMED_VALUE,
        ));
    }

    // Refuse symlinked or non-directory --root before touching disk.
    match fs::symlink_metadata(&args.root) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_dir() => {
            return Err(err_out(
                args.json,
                "ERR-QUICKSTART-IO-001",
                &format!(
                    "--root {} must be a real non-symlink directory",
                    args.root.display()
                ),
                ExitIdentity::RUNTIME_FAILURE,
            ));
        }
        Ok(_) => {}
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => {
            return Err(err_out(
                args.json,
                "ERR-QUICKSTART-IO-001",
                &format!("failed inspecting --root {}: {err}", args.root.display()),
                ExitIdentity::RUNTIME_FAILURE,
            ));
        }
    }

    let manifest_root = planned_root(&args.root, args.json)?;
    let root_display = manifest_root.to_str().ok_or_else(|| {
        err_out(
            args.json,
            "ERR-CLI-MALFORMED-VALUE-001",
            "canonical --root path must be valid UTF-8",
            ExitIdentity::MALFORMED_VALUE,
        )
    })?;
    if contains_control_char(root_display) {
        return Err(err_out(
            args.json,
            "ERR-CLI-MALFORMED-VALUE-001",
            "canonical --root path contains forbidden control characters",
            ExitIdentity::MALFORMED_VALUE,
        ));
    }
    if args.render_systemd && has_unsafe_systemd_path_tail(root_display) {
        return Err(err_out(
            args.json,
            "ERR-CLI-MALFORMED-VALUE-001",
            "canonical --root path must not end with `\\` or ASCII whitespace when rendering a systemd unit",
            ExitIdentity::MALFORMED_VALUE,
        ));
    }

    let sensor_id = if args.camera_id.starts_with("sensor:") {
        args.camera_id.clone()
    } else {
        let suffix = args
            .camera_id
            .strip_prefix("source:")
            .unwrap_or(&args.camera_id);
        format!("sensor:{suffix}")
    };

    let cam_secret: Option<SecretId> = match (&args.camera_secret_id, &args.camera_secret_file) {
        (Some(raw), _) => Some(SecretId::parse(raw).map_err(|err| {
            err_out(
                args.json,
                "ERR-CLI-MALFORMED-VALUE-001",
                &format!("invalid --camera-secret-id: {err}"),
                ExitIdentity::MALFORMED_VALUE,
            )
        })?),
        (None, Some(_)) => {
            let suffix = args
                .camera_id
                .strip_prefix("source:")
                .or_else(|| args.camera_id.strip_prefix("sensor:"))
                .unwrap_or(&args.camera_id);
            Some(
                SecretId::parse(format!("secret:camera:{suffix}")).map_err(|err| {
                    err_out(
                        args.json,
                        "ERR-CLI-MALFORMED-VALUE-001",
                        &format!("failed deriving camera secret_id: {err}"),
                        ExitIdentity::MALFORMED_VALUE,
                    )
                })?,
            )
        }
        (None, None) => None,
    };

    let parsed = parse_camera_url(&args.camera_url, args.json)?;

    // Expand optional `ntfy://` shorthand and validate webhook standing alert rule.
    let expanded_notify_url = match &args.notify_url {
        Some(raw) => Some(expand_webhook_shorthand(raw).map_err(|msg| {
            err_out(
                args.json,
                "ERR-CLI-MALFORMED-VALUE-001",
                msg,
                ExitIdentity::MALFORMED_VALUE,
            )
        })?),
        None => None,
    };

    let mut canonical_webhook_scope: Option<String> = None;
    let alert_rule = if let Some(ref webhook_url) = expanded_notify_url {
        let secret_id = SecretId::parse(&args.secret_id).map_err(|err| {
            err_out(
                args.json,
                "ERR-CLI-MALFORMED-VALUE-001",
                &format!("invalid --secret-id: {err}"),
                ExitIdentity::MALFORMED_VALUE,
            )
        })?;
        let pin_spki = match &args.pin_spki {
            Some(raw) => Some(ContentDigest::parse(raw).map_err(|_| {
                err_out(
                    args.json,
                    "ERR-CLI-MALFORMED-VALUE-001",
                    "--pin-spki must be canonical `sha256:<hex>`",
                    ExitIdentity::MALFORMED_VALUE,
                )
            })?),
            None => None,
        };
        let (ca_pem_path, ca_pem_digest) = match &args.ca_pem {
            Some(p) => {
                let meta = fs::symlink_metadata(p);
                match meta {
                    Ok(m) => {
                        if m.file_type().is_symlink() || !m.file_type().is_file() {
                            return Err(err_out(
                                args.json,
                                "ERR-CLI-MALFORMED-VALUE-001",
                                "--ca-pem must be a regular non-symlink file",
                                ExitIdentity::MALFORMED_VALUE,
                            ));
                        }
                        let (digest, _) = sha256_file_streaming(p, MAX_PEM_BUNDLE_BYTES as u64)
                            .map_err(|err| {
                                err_out(
                                    args.json,
                                    "ERR-CLI-MALFORMED-VALUE-001",
                                    &format!("failed reading --ca-pem: {err}"),
                                    ExitIdentity::MALFORMED_VALUE,
                                )
                            })?;
                        let canonical = fs::canonicalize(p).unwrap_or_else(|_| p.clone());
                        (Some(canonical), Some(digest))
                    }
                    Err(err) if err.kind() == ErrorKind::NotFound => (Some(p.clone()), None),
                    Err(err) => {
                        return Err(err_out(
                            args.json,
                            "ERR-CLI-MALFORMED-VALUE-001",
                            &format!("cannot inspect --ca-pem: {err}"),
                            ExitIdentity::MALFORMED_VALUE,
                        ));
                    }
                }
            }
            None => (None, None),
        };
        let policy_basis = if args.single_camera_alerts {
            AlertPolicyBasis::OperatorStandingSingleSensorRule
        } else {
            AlertPolicyBasis::CorroboratedTwoSensor
        };
        let mut rule = StandingAlertRule {
            rule_id: DEFAULT_RULE_ID.to_owned(),
            policy_basis,
            enabled: true,
            revoked: false,
            zones: BTreeSet::new(),
            kinds: BTreeSet::new(),
            target_id: args.target_id.clone(),
            webhook_url: webhook_url.clone(),
            secret_id,
            pin_spki,
            ca_pem_path,
            ca_pem_digest,
            use_system_roots: args.system_roots,
            visual_approval: None,
            cooldown_ns: DEFAULT_ALERT_COOLDOWN_NS,
            burst_capacity: DEFAULT_ALERT_BURST_CAPACITY,
            refill_period_ns: DEFAULT_ALERT_REFILL_PERIOD_NS,
            max_retries: DEFAULT_ALERT_MAX_RETRIES,
            circuit_breaker_threshold: DEFAULT_CIRCUIT_BREAKER_THRESHOLD,
            circuit_breaker_cooldown_ns: DEFAULT_CIRCUIT_BREAKER_COOLDOWN_NS,
            timeout_ms: DEFAULT_ALERT_TIMEOUT_MS,
            include_feedback_link: true,
            approval_digest: ContentDigest::sha256(b"pending"),
        };
        rule.validate_structure("notify").map_err(|err| {
            err_out(
                args.json,
                err.error_id(),
                &err.to_string(),
                ExitIdentity::MALFORMED_VALUE,
            )
        })?;
        let parsed_hook = ValidatedHttpsUrl::parse_production(webhook_url).map_err(|err| {
            err_out(
                args.json,
                err.code,
                &err.to_string(),
                ExitIdentity::MALFORMED_VALUE,
            )
        })?;
        canonical_webhook_scope = Some(parsed_hook.canonical_endpoint_scope());
        rule.approval_digest = rule.commitment_digest();
        Some(rule)
    } else {
        None
    };

    // Read and verify any mode-0600 secret files strictly BEFORE touching `<root>` on disk.
    let vault_passphrase = match &args.vault_passphrase_file {
        Some(p) if args.notify_secret_file.is_some() || args.camera_secret_file.is_some() => Some(
            read_mode_0600_secret_file(p, "--vault-passphrase-file", args.json)?,
        ),
        _ => None,
    };
    let notify_secret_bytes = match &args.notify_secret_file {
        Some(p) => Some(read_mode_0600_secret_file(
            p,
            "--notify-secret-file",
            args.json,
        )?),
        None => None,
    };
    let camera_secret_bytes = match &args.camera_secret_file {
        Some(p) => Some(read_mode_0600_secret_file(
            p,
            "--camera-secret-file",
            args.json,
        )?),
        None => None,
    };

    // Optional `.fmpk` detector digest pin (explicit `--model` or auto-detected shipped model path).
    let pinned_model: Option<(PathBuf, ContentDigest, u64)> =
        if let Some(ref explicit) = args.model_path {
            let (digest, bytes) = sha256_file_streaming(explicit, MAX_MODEL_PACKAGE_BYTES)
                .map_err(|err| {
                    err_out(
                        args.json,
                        "ERR-QUICKSTART-MODEL-001",
                        &format!("failed reading --model {}: {err}", explicit.display()),
                        ExitIdentity::RUNTIME_FAILURE,
                    )
                })?;
            let canonical = fs::canonicalize(explicit).unwrap_or_else(|_| explicit.clone());
            Some((canonical, digest, bytes))
        } else if !args.no_model {
            detect_default_model_in(Path::new(""), args.json)?
        } else {
            None
        };

    // Build unified `fss.site_manifest.v2` JSON:
    // - Always emits `generation: 1` and `network_route: "lan"` so `fss site validate` accepts
    //   EVERY manifest quickstart produces.
    // - Uses `sources` when we have a literal IP RTSP peer, no camera vault `secret_id`, and no
    //   explicit `--dimensions` override (so `fss site probe|plan` also accepts it directly!).
    // - Uses `cameras` for DNS hostnames, `http://`, `--camera-secret-id`/`--camera-secret-file`,
    //   or explicit `--dimensions WxH`.
    let uses_onboarding_sources = parsed.literal_peer.is_some()
        && parsed.scheme == "rtsp"
        && cam_secret.is_none()
        && args.dimensions.is_none();
    let mut fields: Vec<String> = vec![
        format!("  \"schema\": \"{}\"", SITE_MANIFEST_V2_SCHEMA),
        format!("  \"site_id\": \"{}\"", escape_json(&args.site_id)),
        "  \"generation\": 1".to_owned(),
        "  \"network_route\": \"lan\"".to_owned(),
        format!("  \"deployment_root\": \"{}\"", escape_json(root_display)),
    ];
    if let Some((ref mpath, mdigest, _)) = pinned_model {
        fields.push(format!(
            "  \"detector_package_path\": \"{}\"",
            escape_json(&mpath.to_string_lossy())
        ));
        fields.push(format!(
            "  \"detector_package_digest\": \"{}\"",
            mdigest.to_text()
        ));
    }
    if let Some(peer) = parsed.literal_peer
        && uses_onboarding_sources
    {
        let control_root = parsed
            .path_and_query
            .split('?')
            .next()
            .unwrap_or("/")
            .to_owned();
        fields.push(format!(
            "  \"sources\": [\n    {{\n      \
             \"source_id\": \"{}\",\n      \
             \"generation\": 1,\n      \
             \"kind\": \"rtsp\",\n      \
             \"peer\": \"{}\",\n      \
             \"authority\": \"{}\",\n      \
             \"presentation\": \"{}\",\n      \
             \"control_root\": \"{}\",\n      \
             \"stream_role\": \"main\",\n      \
             \"authentication\": null,\n      \
             \"retention_class\": \"ordinary\",\n      \
             \"rights_verdict_ref\": \"fldt:rights:owner-quickstart\",\n      \
             \"zones\": [\n        {{\n          \
             \"zone_id\": \"{}\",\n          \
             \"kind\": \"other\",\n          \
             \"vertices\": [[0, 0], [1000000, 0], [1000000, 1000000], [0, 1000000]]\n        \
             }}\n      ],\n      \
             \"payment_masks\": [],\n      \
             \"max_connections\": 1,\n      \
             \"owner_authorized\": true,\n      \
             \"plaintext\": true,\n      \
             \"retain_originals\": true\n    \
             }}\n  ]",
            escape_json(&args.camera_id),
            peer,
            escape_json(&parsed.authority),
            escape_json(&parsed.path_and_query),
            escape_json(&control_root),
            escape_json(&args.zone_id),
        ));
    } else {
        let adapter = if parsed.scheme == "http" {
            "onvif_http"
        } else {
            "rtsp"
        };
        let secret_line = cam_secret.as_ref().map_or_else(String::new, |sid| {
            format!(",\n      \"secret_id\": \"{}\"", escape_json(sid.as_str()))
        });
        let dim_line = args.dimensions.map_or_else(String::new, |[w, h]| {
            format!(",\n      \"dimensions\": [{w}, {h}]")
        });
        fields.push(format!(
            "  \"cameras\": [\n    {{\n      \
             \"sensor_id\": \"{}\",\n      \
             \"adapter\": \"{}\",\n      \
             \"endpoint\": \"{}\",\n      \
             \"zone_id\": \"{}\",\n      \
             \"failure_domains\": [\"network:lan\"]{}{}\n    \
             }}\n  ]",
            escape_json(&sensor_id),
            adapter,
            escape_json(&args.camera_url),
            escape_json(&args.zone_id),
            dim_line,
            secret_line,
        ));
    }

    if let Some(ref rule) = alert_rule {
        let pin_line = rule.pin_spki.map_or_else(String::new, |pin| {
            format!(",\n      \"pin_spki\": \"{}\"", pin.to_text())
        });
        let ca_line = rule.ca_pem_path.as_ref().map_or_else(String::new, |p| {
            format!(
                ",\n      \"ca_pem_path\": \"{}\"",
                escape_json(&p.to_string_lossy())
            )
        });
        let ca_digest_line = rule.ca_pem_digest.map_or_else(String::new, |d| {
            format!(",\n      \"ca_pem_digest\": \"{}\"", d.to_text())
        });
        let sys_roots_line = if rule.use_system_roots {
            ",\n      \"use_system_roots\": true"
        } else {
            ""
        };
        fields.push(format!(
            "  \"alert_rules\": [\n    {{\n      \
             \"rule_id\": \"{}\",\n      \
             \"policy_basis\": \"{}\",\n      \
             \"enabled\": true,\n      \
             \"revoked\": false,\n      \
             \"target_id\": \"{}\",\n      \
             \"webhook_url\": \"{}\",\n      \
             \"secret_id\": \"{}\",\n      \
             \"cooldown_ns\": {},\n      \
             \"burst_capacity\": {},\n      \
             \"refill_period_ns\": {},\n      \
             \"max_retries\": {},\n      \
             \"circuit_breaker_threshold\": {},\n      \
             \"circuit_breaker_cooldown_ns\": {},\n      \
             \"timeout_ms\": {},\n      \
             \"include_feedback_link\": true,\n      \
             \"approval_digest\": \"{}\"{}{}{}{}\n    \
             }}\n  ]",
            escape_json(&rule.rule_id),
            rule.policy_basis.as_str(),
            escape_json(&rule.target_id),
            escape_json(&rule.webhook_url),
            escape_json(rule.secret_id.as_str()),
            rule.cooldown_ns,
            rule.burst_capacity,
            rule.refill_period_ns,
            rule.max_retries,
            rule.circuit_breaker_threshold,
            rule.circuit_breaker_cooldown_ns,
            rule.timeout_ms,
            rule.approval_digest.to_text(),
            pin_line,
            ca_line,
            ca_digest_line,
            sys_roots_line,
        ));
    }

    let manifest_json = format!("{{\n{}\n}}\n", fields.join(",\n"));

    // Self-verify round-trip before persisting a single byte; keep both digest domains distinct!
    let onboarding_manifest_digest: Option<ContentDigest> = if uses_onboarding_sources {
        let onboarding =
            fss_reference::site::parse_manifest(manifest_json.as_bytes()).map_err(|err| {
                err_out(
                    args.json,
                    "ERR-QUICKSTART-INTERNAL-001",
                    &format!("generated manifest failed site onboarding validation: {err}"),
                    ExitIdentity::RUNTIME_FAILURE,
                )
            })?;
        Some(onboarding.digest().map_err(|err| {
            err_out(
                args.json,
                "ERR-QUICKSTART-INTERNAL-001",
                &format!("generated manifest digest calculation failed: {err}"),
                ExitIdentity::RUNTIME_FAILURE,
            )
        })?)
    } else {
        None
    };
    let validated_daemon = SiteManifest::parse_json(&manifest_json).map_err(|err| {
        err_out(
            args.json,
            err.error_id(),
            &format!("generated manifest failed daemon validation: {err}"),
            ExitIdentity::RUNTIME_FAILURE,
        )
    })?;
    let daemon_manifest_digest = validated_daemon.digest();
    let [camera] = validated_daemon.cameras.as_slice() else {
        return Err(err_out(
            args.json,
            "ERR-DAEMON-MANIFEST-INVALID-001",
            "quickstart requires exactly one validated camera",
            ExitIdentity::RUNTIME_FAILURE,
        ));
    };
    let [width, height] = camera.dimensions;
    let dimension_basis = if args.dimensions.is_some() {
        "declared"
    } else {
        "unresolved"
    };
    let dimension_guidance = if args.dimensions.is_some() {
        "Confirm the decoded size before relying on coverage. A mismatch causes a coverage gap."
    } else {
        "The manifest default is unverified. Supply --dimensions WxH for the decoded stream. A mismatch causes a coverage gap."
    };

    fs::create_dir_all(&args.root).map_err(|err| {
        err_out(
            args.json,
            "ERR-QUICKSTART-IO-001",
            &format!("failed creating {}: {err}", args.root.display()),
            ExitIdentity::RUNTIME_FAILURE,
        )
    })?;
    let root_meta = fs::symlink_metadata(&args.root).map_err(|err| {
        err_out(
            args.json,
            "ERR-QUICKSTART-IO-001",
            &format!("failed inspecting {}: {err}", args.root.display()),
            ExitIdentity::RUNTIME_FAILURE,
        )
    })?;
    if root_meta.file_type().is_symlink() || !root_meta.file_type().is_dir() {
        return Err(err_out(
            args.json,
            "ERR-QUICKSTART-IO-001",
            "refusing to write into symlinked --root directory",
            ExitIdentity::RUNTIME_FAILURE,
        ));
    }
    let abs_root = fs::canonicalize(&args.root).map_err(|err| {
        err_out(
            args.json,
            "ERR-QUICKSTART-IO-001",
            &format!("failed canonicalizing {}: {err}", args.root.display()),
            ExitIdentity::RUNTIME_FAILURE,
        )
    })?;
    if abs_root != manifest_root {
        return Err(setup_error(
            args.json,
            "the commissioning directory changed before publication",
        ));
    }

    let _setup_lock = lock_setup(&abs_root, args.json)?;
    let manifest_path = abs_root.join("site.json");
    let layout_path = abs_root.join("LAYOUT");
    let pending_path = abs_root.join(PENDING);
    let roles = [
        args.render_systemd,
        args.render_launchd,
        args.notify_secret_file.is_some(),
        args.camera_secret_file.is_some(),
    ]
    .map(u8::from);
    let intent =
        ContentDigest::sha256(&[roles.as_slice(), manifest_json.as_bytes()].concat()).to_text();
    let publication = preflight(args, &abs_root, manifest_json.as_bytes(), intent.as_bytes())?;
    // Doctor is a read, not a lease. Hold the same exclusive writer lock
    // used by PackStore through a change to an existing site's manifest.
    let _writer_lock = if publication == Publication::Replace {
        let lock = open_regular_nofollow(&abs_root.join("LOCK")).map_err(|_| {
            setup_error(
                args.json,
                "cannot verify the storage lock. Inspect fss doctor",
            )
        })?;
        lock.try_lock().map_err(|_| {
            setup_error(
                args.json,
                "storage is in use. Stop the daemon before changing the manifest",
            )
        })?;
        Some(lock)
    } else {
        None
    };
    let use_optical_health = args
        .dimensions
        .is_some_and(|[w, h]| w >= MIN_OPTICAL_HEALTH_DIM && h >= MIN_OPTICAL_HEALTH_DIM);
    let systemd_path = args
        .render_systemd
        .then(|| abs_root.join("fss-daemon.service"));
    let launchd_path = args
        .render_launchd
        .then(|| abs_root.join("com.fss.daemon.plist"));
    let outputs = [
        systemd_path.as_ref().map(|p| {
            (
                p,
                render_systemd_unit(&abs_root, &manifest_path, use_optical_health),
            )
        }),
        launchd_path.as_ref().map(|p| {
            (
                p,
                render_launchd_plist(&abs_root, &manifest_path, use_optical_health),
            )
        }),
    ];
    check_output_path_writable(&manifest_path, args.force, args.json)?;
    for (path, text) in outputs.iter().flatten() {
        check_output_path_writable(path, args.force, args.json)?;
        if publication.initializing()
            && artifact_exists(path, args.json)?
            && (publication == Publication::Fresh || !same_file(path, text.as_bytes()))
        {
            return Err(setup_error(
                args.json,
                "service file cannot be attributed to this attempt; preserve it and use a different root",
            ));
        }
    }
    // Both public handles must exist before they can alias a single vault entry.
    let webhook_handle = alert_rule.as_ref().map(|rule| &rule.secret_id);
    if let (Some(webhook), Some(camera)) = (webhook_handle, cam_secret.as_ref())
        && webhook == camera
    {
        return Err(setup_error(
            args.json,
            "camera and webhook require separate vault handles",
        ));
    }
    if publication == Publication::Fresh {
        write_file_atomic_nofollow(&pending_path, intent.as_bytes(), false).map_err(|_| {
            setup_error(
                args.json,
                "cannot stage commissioning intent; check permissions and available space",
            )
        })?;
    }
    #[cfg(test)]
    commissioning_cut("intent");
    // Store optional mode-0600 secrets into `<root>/vault` (zeroized automatically on drop).
    let mut stored_secret_ids: Vec<String> = Vec::new();
    let mut verified_secret_ids: Vec<String> = Vec::new();
    let _vault_lock;
    if let Some(passphrase) = vault_passphrase {
        let vault_dir = abs_root.join("vault");
        if let Ok(vmeta) = fs::symlink_metadata(&vault_dir)
            && (vmeta.file_type().is_symlink() || !vmeta.file_type().is_dir())
        {
            return Err(err_out(
                args.json,
                "ERR-QUICKSTART-IO-001",
                "refusing to open symlinked or non-directory <root>/vault",
                ExitIdentity::RUNTIME_FAILURE,
            ));
        }
        _vault_lock =
            crate::vault_cmd::acquire_vault_write_lock(&vault_dir, publication.initializing())
                .map_err(|err| err_out(args.json, err.code, &err.message, err.exit))?;
        let vault_path = vault_dir.join(VAULT_FILENAME);
        match fs::symlink_metadata(&vault_path) {
            Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_file() => {
                return Err(err_out(
                    args.json,
                    "ERR-QUICKSTART-IO-001",
                    "refusing to open symlinked or non-regular vault file",
                    ExitIdentity::RUNTIME_FAILURE,
                ));
            }
            Ok(_) => {}
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(err) => {
                return Err(err_out(
                    args.json,
                    "ERR-QUICKSTART-IO-001",
                    &format!("failed inspecting <root>/vault file metadata: {err}"),
                    ExitIdentity::RUNTIME_FAILURE,
                ));
            }
        }
        let mut vault = crate::vault_cmd::open_managed_vault(
            &vault_dir,
            VaultBackendPolicy::LocalEncrypted,
            Some(&passphrase),
            publication.initializing(),
        )
        .map_err(|err| {
            err_out(
                args.json,
                err.code,
                &format!("failed opening <root>/vault: {}", err.message),
                err.exit,
            )
        })?;
        if let (Some(bytes), Some(rule), Some(endpoint_scope)) = (
            notify_secret_bytes,
            alert_rule.as_ref(),
            canonical_webhook_scope.as_deref(),
        ) {
            let scope =
                SecretScope::new(AdapterFamily::AlertWebhook, &rule.target_id, endpoint_scope)
                    .map_err(|err| {
                        vault.lock();
                        err_out(
                            args.json,
                            err.error_id(),
                            &err.to_string(),
                            ExitIdentity::MALFORMED_VALUE,
                        )
                    })?;
            let wrote = store_or_verify_secret(
                &mut vault,
                &rule.secret_id,
                scope,
                bytes,
                "op:quickstart:vault:notify",
                publication,
                args.json,
            )
            .inspect_err(|_| vault.lock())?;
            let ids = if wrote {
                &mut stored_secret_ids
            } else {
                &mut verified_secret_ids
            };
            ids.push(rule.secret_id.as_str().to_owned());
            #[cfg(test)]
            commissioning_cut("notify");
        }
        if let (Some(bytes), Some(sid)) = (camera_secret_bytes, cam_secret.as_ref()) {
            let family = if parsed.scheme == "http" {
                AdapterFamily::Onvif
            } else {
                AdapterFamily::Rtsp
            };
            let scope = SecretScope::new(family, &sensor_id, &args.camera_url).map_err(|err| {
                vault.lock();
                err_out(
                    args.json,
                    err.error_id(),
                    &err.to_string(),
                    ExitIdentity::MALFORMED_VALUE,
                )
            })?;
            let wrote = store_or_verify_secret(
                &mut vault,
                sid,
                scope,
                bytes,
                "op:quickstart:vault:camera",
                publication,
                args.json,
            )
            .inspect_err(|_| vault.lock())?;
            let ids = if wrote {
                &mut stored_secret_ids
            } else {
                &mut verified_secret_ids
            };
            ids.push(sid.as_str().to_owned());
            #[cfg(test)]
            commissioning_cut("camera");
        }
        vault.lock();
    }

    for (path, text) in outputs.iter().flatten() {
        if !same_file(path, text.as_bytes()) {
            write_file_atomic_nofollow(path, text.as_bytes(), !publication.initializing())
                .map_err(|_| {
                    setup_error(
                        args.json,
                        "service publication failed. Preserve the root and check the service inputs",
                    )
                })?;
        }
        #[cfg(test)]
        commissioning_cut(if Some(*path) == systemd_path.as_ref() {
            "systemd"
        } else {
            "launchd"
        });
    }
    if publication != Publication::Existing && !same_file(&manifest_path, manifest_json.as_bytes())
    {
        write_file_atomic_nofollow(
            &manifest_path,
            manifest_json.as_bytes(),
            publication == Publication::Replace,
        )
        .map_err(|_| {
            setup_error(
                args.json,
                "site.json publication failed. Preserve the root and inspect the manifest",
            )
        })?;
    }
    #[cfg(test)]
    commissioning_cut("manifest");
    if publication.initializing() {
        // A pending intent can only resume before storage is touched. A partial
        // journal or lost descriptor always requires explicit owner recovery.
        fs::remove_file(&pending_path)
            .and_then(|()| sync_root(&abs_root))
            .map_err(|_| {
                setup_error(
                    args.json,
                    "cannot confirm commissioning completion. Preserve the root and inspect site.json",
                )
            })?;
        #[cfg(test)]
        commissioning_cut("before_storage");
        let initialized = StorageEngine::open(&validated_daemon, Some(&abs_root)).map_err(|err| {
            err_out(
                args.json,
                err.error_id(),
                "storage initialization interrupted. Preserve this root and restore a complete backup or commission a separate empty root",
                ExitIdentity::RUNTIME_FAILURE,
            )
        })?;
        drop(initialized);
        #[cfg(test)]
        commissioning_cut("layout");
    }
    // Only an explicitly requested TCP probe may contact the configured peer.
    let probe_result = args
        .probe
        .then(|| run_ssrf_safe_probe(&parsed, args.allow_loopback));
    let publication_label = match publication {
        Publication::Fresh => "initialized",
        Publication::Resume => "resumed",
        Publication::Existing => "verified_existing",
        Publication::Replace => "replaced_manifest",
    };
    let model_stage = if pinned_model.is_some() {
        "pinned"
    } else {
        "disabled"
    };
    let alert_stage = if alert_rule.is_some() {
        "configured"
    } else {
        "disabled"
    };
    if args.json {
        let model_json = pinned_model.as_ref().map_or_else(
            || "null".to_owned(),
            |(path, digest, bytes)| {
                format!(
                    "{{\"path\":\"{}\",\"sha256\":\"{}\",\"bytes\":{bytes}}}",
                    escape_json(&path.to_string_lossy()),
                    digest.to_text()
                )
            },
        );
        let rule_json = alert_rule.as_ref().map_or_else(
            || "null".to_owned(),
            |rule| {
                format!(
                    "{{\"rule_id\":\"{}\",\"policy_basis\":\"{}\",\"webhook_url\":\"{}\",\"approval_digest\":\"{}\",\"single_sensor_prefix\":\"{}\"}}",
                    escape_json(&rule.rule_id),
                    rule.policy_basis.as_str(),
                    escape_json(&rule.webhook_url),
                    rule.approval_digest.to_text(),
                    if rule.policy_basis == AlertPolicyBasis::OperatorStandingSingleSensorRule {
                        SINGLE_SENSOR_ALERT_PREFIX
                    } else {
                        ""
                    }
                )
            },
        );
        let probe_json = probe_result.as_ref().map_or_else(
            || "null".to_owned(),
            |(ok, rtt, detail)| {
                let rtt_str = rtt.map_or_else(|| "null".to_owned(), |ms| ms.to_string());
                format!(
                    "{{\"reachable\":{ok},\"rtt_ms\":{rtt_str},\"detail\":\"{}\"}}",
                    escape_json(detail)
                )
            },
        );
        let sd_json = systemd_path.as_ref().map_or_else(
            || "null".to_owned(),
            |p| format!("\"{}\"", escape_json(&p.to_string_lossy())),
        );
        let ld_json = launchd_path.as_ref().map_or_else(
            || "null".to_owned(),
            |p| format!("\"{}\"", escape_json(&p.to_string_lossy())),
        );
        let onboarding_digest_json = onboarding_manifest_digest
            .map_or_else(|| "null".to_owned(), |d| format!("\"{}\"", d.to_text()));
        let ids_json = |ids: &[String]| {
            format!(
                "[{}]",
                ids.iter()
                    .map(|id| format!("\"{}\"", escape_json(id)))
                    .collect::<Vec<_>>()
                    .join(",")
            )
        };
        let stored_json = ids_json(&stored_secret_ids);
        let verified_json = ids_json(&verified_secret_ids);
        let primary_manifest_digest = onboarding_manifest_digest.unwrap_or(daemon_manifest_digest);
        return Ok(format!(
            "{{\"schema\":\"{QUICKSTART_RESPONSE_SCHEMA}\",\"manifest_schema\":\"{SITE_MANIFEST_V2_SCHEMA}\",\
             \"manifest_path\":\"{}\",\"manifest_digest\":\"{}\",\
             \"onboarding_manifest_digest\":{onboarding_digest_json},\
             \"daemon_manifest_digest\":\"{}\",\"site_id\":\"{}\",\
             \"sensor_id\":\"{}\",\"registered_dimensions\":[{width},{height}],\
             \"dimension_basis\":\"{dimension_basis}\",\"dimension_guidance\":\"{dimension_guidance}\",\
             \"deployment_layout_initialized\":true,\"layout_path\":\"{}\",\
             \"commissioning\":{{\"publication\":\"{publication_label}\",\"generation\":1,\
             \"configuration\":\"configured\",\"streaming\":\"unknown\",\"decoded\":\"unknown\",\
             \"retained\":\"unknown\",\"observed\":\"unknown\",\"verified\":\"unknown\",\
             \"model\":\"{model_stage}\",\"alert\":\"{alert_stage}\",\"dispatch_attempted\":false}},\
             \"unified_site_and_daemon_valid\":{uses_onboarding_sources},\
             \"detector_model\":{model_json},\"standing_alert_rule\":{rule_json},\
             \"vault_secrets_stored\":{stored_json},\
             \"vault_secrets_verified\":{verified_json},\
             \"probe\":{probe_json},\"systemd_unit\":{sd_json},\"launchd_plist\":{ld_json}}}",
            escape_json(&manifest_path.to_string_lossy()),
            primary_manifest_digest.to_text(),
            daemon_manifest_digest.to_text(),
            escape_json(&args.site_id),
            escape_json(camera.sensor_id.as_str()),
            escape_json(&layout_path.to_string_lossy()),
        ));
    }

    let mut lines = vec![
        format!(
            "Site manifest ({publication_label}): {}",
            manifest_path.display()
        ),
        format!(
            "  configured only. Model {model_stage}, alert {alert_stage}. No delivery attempted."
        ),
        "  Streaming, decoding, retention, observation and verification remain unknown.".to_owned(),
        format!("  schema:             {SITE_MANIFEST_V2_SCHEMA}"),
        format!("  daemon_digest:      {}", daemon_manifest_digest.to_text()),
        format!(
            "  onboarding_digest:  {}",
            onboarding_manifest_digest
                .map_or_else(|| "none (cameras mode)".to_owned(), |d| d.to_text())
        ),
        format!("  site_id:            {}", args.site_id),
        format!("  sensor_id:          {}", camera.sensor_id.as_str()),
        format!("  registered size:    {width}x{height} ({dimension_basis})"),
        format!("  {dimension_guidance}"),
        format!(
            "  layout:             {} (canonical v2)",
            layout_path.display()
        ),
    ];
    if let Some((ref p, digest, bytes)) = pinned_model {
        lines.push(format!(
            "  model:              {} ({bytes} bytes, {})",
            p.display(),
            digest.to_text()
        ));
    } else {
        lines.push(
            "  model:              none (add --model models/yolox-nano/yolox_nano.fmpk to pin RGB detection)"
                .to_owned(),
        );
    }
    if let Some(ref rule) = alert_rule {
        lines.push(format!(
            "  alert:              {} -> {} ({}, approval={})",
            rule.rule_id,
            rule.webhook_url,
            rule.policy_basis.as_str(),
            rule.approval_digest.to_text()
        ));
        if rule.policy_basis == AlertPolicyBasis::OperatorStandingSingleSensorRule {
            lines.push(
                "  notice:             Single-camera alerts are labeled `[UNCORROBORATED · 1 camera]`; EventState::Corroborated stays >=2 sensors.".to_owned(),
            );
        }
    }
    if !stored_secret_ids.is_empty() {
        lines.push(format!(
            "  vault_secrets:      stored [{}] in {}/vault",
            stored_secret_ids.join(", "),
            abs_root.display()
        ));
    }
    if let Some((ok, rtt, ref detail)) = probe_result {
        lines.push(format!(
            "  probe:              reachable={ok} rtt_ms={rtt:?} ({detail})"
        ));
    }
    if let Some(ref p) = systemd_path {
        lines.push(format!("  systemd:            {}", p.display()));
    }
    if let Some(ref p) = launchd_path {
        lines.push(format!("  launchd:            {}", p.display()));
    }
    lines.push(String::new());
    lines.push("Next steps:".to_owned());
    let root_arg = crate::unified::normalize::quote_cli_arg(root_display);
    let manifest_arg = crate::unified::normalize::quote_cli_arg(&manifest_path.to_string_lossy());
    lines.push(format!(
        "  1. Doctor:   fss doctor --root {root_arg} --json"
    ));
    lines.push(format!(
        "  2. Validate: fss site validate --manifest {manifest_arg} --json"
    ));
    lines.push(format!(
        "  3. Run:      fss site run --manifest {manifest_arg} --root {root_arg}"
    ));
    lines.push(format!(
        "  4. Session:  fss session open --root {root_arg} --mission \"Monitor site\" --objective \"Inspect status\" --json"
    ));
    if let Some(ref scope_endpoint) = canonical_webhook_scope
        && args.notify_secret_file.is_none()
    {
        lines.push(format!(
            "  5. Vault:    fss vault init --vault-dir {root_arg}/vault --passphrase-file <0600-file> --json"
        ));
        lines.push(format!(
            "               fss vault set --vault-dir {root_arg}/vault --passphrase-file <0600-file> --secret-file <0600-hmac> --secret-id {} --family alert_webhook --target {} --endpoint {} --json",
            crate::unified::normalize::quote_cli_arg(&args.secret_id),
            crate::unified::normalize::quote_cli_arg(&args.target_id),
            crate::unified::normalize::quote_cli_arg(scope_endpoint)
        ));
    }
    Ok(lines.join("\n"))
}

fn escape_systemd_value(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '%' => out.push_str("%%"),
            '$' => out.push_str("$$"),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

/// Escapes a double-quoted systemd path directive such as `ReadWritePaths=`
/// (`systemd.exec(5)` supports backslash/quote and `%` specifier escaping, but does NOT
/// expand `$VAR` or unescape `$$` in `ReadWritePaths=`).
fn escape_systemd_quoted_path(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '%' => out.push_str("%%"),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

/// Escapes an unquoted single-path systemd directive such as `WorkingDirectory=`
/// (`systemd.exec(5)` forbids wrapping `WorkingDirectory=` in double quotes).
fn escape_systemd_unquoted_path(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '%' => out.push_str("%%"),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

fn escape_xml(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

fn render_systemd_unit(abs_root: &Path, abs_manifest: &Path, use_optical_health: bool) -> String {
    let root_raw = abs_root.to_string_lossy();
    let root_workdir = escape_systemd_unquoted_path(&root_raw);
    let root_rw_path = escape_systemd_quoted_path(&root_raw);
    let root_esc = escape_systemd_value(&root_raw);
    let manifest_esc = escape_systemd_value(&abs_manifest.to_string_lossy());
    let (health_comment, health_policy) = if use_optical_health {
        ("", "conservative-optical-v1")
    } else {
        (
            "# Optical health requires declared dimensions of at least 64x64 pixels.\n",
            "conservative-v1",
        )
    };
    format!(
        "[Unit]\n\
         Description=Franken Surveillance System Local Supervisor Daemon\n\
         After=network-online.target\n\
         Wants=network-online.target\n\n\
         [Service]\n\
         Type=simple\n\
         WorkingDirectory={root_workdir}\n\
         {health_comment}\
         ExecStart=/usr/local/bin/fss-daemon run --manifest \"{manifest_esc}\" --root \"{root_esc}\" --sensor-health {health_policy}\n\
         Restart=on-failure\n\
         RestartSec=5\n\
         NoNewPrivileges=yes\n\
         PrivateTmp=yes\n\
         ProtectSystem=strict\n\
         ProtectHome=read-only\n\
         ReadWritePaths=\"{root_rw_path}\"\n\
         UMask=0077\n\
         MemoryMax=1G\n\n\
         [Install]\n\
         WantedBy=default.target\n"
    )
}

fn render_launchd_plist(abs_root: &Path, abs_manifest: &Path, use_optical_health: bool) -> String {
    let label_esc = escape_xml("com.fss.daemon");
    let root_esc = escape_xml(&abs_root.to_string_lossy());
    let manifest_esc = escape_xml(&abs_manifest.to_string_lossy());
    let (health_comment, health_policy) = if use_optical_health {
        ("", "conservative-optical-v1")
    } else {
        (
            "  <!-- Optical health requires declared dimensions of at least 64x64 pixels. -->\n",
            "conservative-v1",
        )
    };
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
         <plist version=\"1.0\">\n\
         <dict>\n\
           <key>Label</key><string>{label_esc}</string>\n\
           <key>WorkingDirectory</key><string>{root_esc}</string>\n\
         {health_comment}\
           <key>ProgramArguments</key>\n\
           <array>\n\
             <string>/usr/local/bin/fss-daemon</string>\n\
             <string>run</string>\n\
             <string>--manifest</string><string>{manifest_esc}</string>\n\
             <string>--root</string><string>{root_esc}</string>\n\
             <string>--sensor-health</string><string>{health_policy}</string>\n\
           </array>\n\
           <key>KeepAlive</key><true/>\n\
           <key>RunAtLoad</key><true/>\n\
           <key>Umask</key><integer>63</integer>\n\
         </dict>\n\
         </plist>\n"
    )
}

fn err_out(json: bool, code: &str, msg: &str, exit: ExitIdentity) -> (String, ExitIdentity) {
    if json {
        (
            format!(
                "{{\"schema\":\"fss.quickstart_error.v1\",\"error_id\":\"{}\",\"message\":\"{}\"}}",
                escape_json(code),
                escape_json(msg)
            ),
            exit,
        )
    } else {
        (format!("{code}: {msg}"), exit)
    }
}

#[cfg(test)]
mod tests {
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::*;

    fn toks(items: &[&str]) -> Vec<ArgToken> {
        items
            .iter()
            .enumerate()
            .map(|(i, s)| ArgToken::new(i, (*s).to_owned()))
            .collect()
    }

    fn fresh_dir(_tag: &str) -> Result<PathBuf, Box<dyn std::error::Error>> {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let seq = TEMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
        // Reserve space for /site/run/daemon.sock even when TMPDIR is
        // an absolute staging directory. A collision must fail closed.
        let dir =
            std::env::temp_dir().join(format!("qs-{:x}-{nanos:x}-{seq:x}", std::process::id()));
        fs::create_dir(&dir)?;
        Ok(dir)
    }

    #[test]
    fn commissioning_does_not_adopt_a_stranded_layout() -> Result<(), Box<dyn std::error::Error>> {
        let root = fresh_dir("stranded")?;
        let mut args = parse_quickstart_args(&toks(&[
            "quickstart",
            "rtsp://127.0.0.1:1/idle",
            "--root",
            &root.to_string_lossy(),
            "--no-model",
            "--json",
        ]))
        .map_err(|(msg, _)| msg)?;
        let (created, code) = execute_quickstart(&args);
        assert_eq!(code, ExitIdentity::SUCCESS);
        let manifest = root.join("site.json");
        let withheld = root.join("withheld");
        let layout = fs::read(root.join("LAYOUT"))?;
        fs::rename(&manifest, &withheld)?;
        args.force = true;
        args.camera_url = "rtsp://127.0.0.1:2/other".to_owned();
        let (err, code) = execute_quickstart(&args);
        assert_ne!(
            code,
            ExitIdentity::SUCCESS,
            "forced retry adopted an unrelated camera"
        );
        assert!(err.contains("restore") && err.contains("site.json"));
        assert_eq!(fs::read(root.join("LAYOUT"))?, layout);
        assert!(!manifest.exists());
        fs::rename(&withheld, &manifest)?;
        args.camera_url = "rtsp://127.0.0.1:1/idle".to_owned();
        let (retry, code) = execute_quickstart(&args);
        assert_eq!(code, ExitIdentity::SUCCESS);
        assert!(created.contains("\"streaming\":\"unknown\""));
        assert!(retry.contains("\"publication\":\"verified_existing\""));
        assert!(retry.contains("\"model\":\"disabled\""));
        assert!(retry.contains("\"alert\":\"disabled\""));
        let lock = open_regular_nofollow(&root.join("LOCK"))?;
        lock.try_lock()?;
        args.camera_url = "rtsp://127.0.0.1:2/replacement".to_owned();
        let previous = fs::read(&manifest)?;
        assert_ne!(execute_quickstart(&args).1, ExitIdentity::SUCCESS);
        assert_eq!(fs::read(&manifest)?, previous);
        drop(lock);
        assert_eq!(execute_quickstart(&args).1, ExitIdentity::SUCCESS);
        assert_ne!(fs::read(&manifest)?, previous);
        fs::remove_dir_all(&root)?;
        Ok(())
    }

    #[test]
    fn commissioning_refuses_concurrent_setup_and_staged_storage()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = fresh_dir("contended")?;
        let args = parse_quickstart_args(&toks(&[
            "quickstart",
            "rtsp://127.0.0.1:1/idle",
            "--root",
            &dir.to_string_lossy(),
            "--no-model",
            "--json",
            "--force",
        ]))
        .map_err(|(msg, _)| msg)?;
        let lock = lock_setup(&dir, true).map_err(|(msg, _)| msg)?;
        assert_ne!(execute_quickstart(&args).1, ExitIdentity::SUCCESS);
        drop(lock);
        for name in [
            fss_reference::deployment_backup::RESTORE_INCOMPLETE_FILENAME,
            fss_reference::migration::MIGRATE_INCOMPLETE_FILENAME,
            "ledger",
        ] {
            let held = dir.join(name);
            fs::write(&held, b"protected")?;
            assert_ne!(execute_quickstart(&args).1, ExitIdentity::SUCCESS);
            assert_eq!(fs::read(&held)?, b"protected");
            for filename in ["LAYOUT", "site.json", PENDING] {
                assert!(!dir.join(filename).exists());
            }
            fs::remove_file(held)?;
        }
        fs::remove_dir_all(dir)?;
        Ok(())
    }

    #[test]
    #[cfg(unix)]
    fn commissioning_restart_after_each_published_step() -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::PermissionsExt;
        let inputs = |dir: &Path| {
            parse_quickstart_args(&toks(&[
                "quickstart",
                "rtsp://127.0.0.1:1/idle",
                "--root",
                &dir.join("root").to_string_lossy(),
                "--site",
                "site:cuts",
                "--camera-id",
                "sensor:fixed",
                "--dimensions",
                "160x128",
                "--model",
                &dir.join("pin.fmpk").to_string_lossy(),
                "--notify",
                "https://example.invalid/lab",
                "--single-camera-alerts",
                "--notify-secret-file",
                &dir.join("notify").to_string_lossy(),
                "--camera-secret-file",
                &dir.join("camera").to_string_lossy(),
                "--vault-passphrase-file",
                &dir.join("pass").to_string_lossy(),
                "--systemd",
                "--launchd",
                "--json",
            ]))
            .map_err(|(m, _)| m)
        };
        if let Some(dir) = std::env::var_os("FSS_TEST_QUICKSTART_CHILD") {
            let args = inputs(Path::new(&dir))?;
            let (_, code) = execute_quickstart(&args);
            return Err(format!("cut was not reached ({code:?})").into());
        }
        for stage in [
            "intent",
            "notify",
            "camera",
            "systemd",
            "launchd",
            "manifest",
            "before_storage",
            "layout",
        ] {
            let dir = fresh_dir(stage)?;
            for name in ["notify", "camera", "pass"] {
                let mut f = {
                    use std::os::unix::fs::OpenOptionsExt;
                    OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .mode(0o600)
                        .open(dir.join(name))?
                };
                writeln!(f, "FSS_SECRET_CANARY_{name}_only_for_local_test")?;
            }
            // A warm T22 run can use a binary built in an earlier, expired
            // export. Cargo supplies the currently selected crate at runtime.
            let package = std::env::var_os("CARGO_MANIFEST_DIR")
                .map_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")), PathBuf::from);
            fs::copy(
                package.join("../../models/yolox-nano/yolox_nano.fmpk"),
                dir.join("pin.fmpk"),
            )?;
            let mut args = inputs(&dir)?;
            let root = &args.root;
            let child = std::process::Command::new(std::env::current_exe()?)
                .args([
                    "--exact",
                    "quickstart_cmd::tests::commissioning_restart_after_each_published_step",
                    "--test-threads=1",
                ])
                .env("FSS_TEST_QUICKSTART_CHILD", &dir)
                .env("FSS_TEST_QUICKSTART_STOP", stage)
                .output()?;
            for stream in [&child.stdout, &child.stderr] {
                assert!(!String::from_utf8_lossy(stream).contains("FSS_SECRET_CANARY"));
            }
            assert_eq!(child.status.code(), Some(86), "cut {stage}");
            assert_eq!(root.join("LAYOUT").exists(), stage == "layout");
            let doctor = fss_reference::doctor::inspect_deployment(root);
            if stage == "manifest" {
                let staged = SiteManifest::from_file(root.join("site.json"))?;
                assert!(StorageEngine::open(&staged, Some(root)).is_err());
                assert!(!root.join("LOCK").exists());
            }
            assert_eq!(doctor.is_healthy(), stage == "layout");
            if stage != "layout" {
                assert!(
                    doctor.to_json().contains("commissioning")
                        || doctor.to_json().contains("site.json without LAYOUT")
                );
            }
            args.force = true;
            let vault = root.join("vault").join(VAULT_FILENAME);
            let original = fs::read(&vault).ok();
            if stage != "layout" {
                let mut wrong = args.clone();
                wrong.camera_url = "rtsp://127.0.0.1:2/other".to_owned();
                assert_ne!(execute_quickstart(&wrong).1, ExitIdentity::SUCCESS);
                assert!(fs::read(&vault).ok() == original);
                assert!(!root.join("LAYOUT").exists());
            }
            let (out, code) = execute_quickstart(&args);
            assert!(!out.contains("FSS_SECRET_CANARY"));
            if stage == "before_storage" {
                assert_ne!(code, ExitIdentity::SUCCESS);
                assert!(out.contains("restore") && !root.join("ledger").exists());
                assert!(fs::read(&vault).ok() == original);
                fs::remove_dir_all(&dir)?;
                continue;
            }
            assert_eq!(code, ExitIdentity::SUCCESS, "cut {stage}");
            assert!(!root.join(PENDING).exists());
            assert!(fss_reference::doctor::inspect_deployment(root).is_healthy());
            for command in [
                vec!["doctor"],
                vec!["status"],
                vec!["query", "--target", "events"],
            ] {
                let root_arg = root.to_string_lossy();
                let request = crate::fss_cmd::parse_fss_args(
                    command
                        .into_iter()
                        .chain(["--root", root_arg.as_ref(), "--json"])
                        .map(std::ffi::OsString::from),
                )
                .map_err(|err| format!("offline inventory parse: {err:?}"))?;
                let (response, exit) = crate::fss_cmd::execute_fss_with_exit(request);
                assert_eq!(
                    exit,
                    ExitIdentity::SUCCESS,
                    "offline inventory after {stage}"
                );
                assert!(response.contains("site:cuts"));
                assert!(!response.contains("FSS_SECRET_CANARY"));
            }
            let saved = fs::read_to_string(root.join("site.json"))?;
            assert!(!saved.contains("FSS_SECRET_CANARY"));
            let manifest = SiteManifest::parse_json(&saved)?;
            assert_eq!(manifest.site_id, "site:cuts");
            assert_eq!(manifest.cameras[0].sensor_id.as_str(), "sensor:fixed");
            assert!(manifest.alert_rules[0].has_valid_approval());
            assert!(manifest.detector_package_digest.is_some());
            let sealed = fs::read(&vault)?;
            if stage != "notify"
                && let Some(old) = original
            {
                assert!(sealed == old);
            }
            let (duplicate, exit) = execute_quickstart(&args);
            assert_eq!(exit, ExitIdentity::SUCCESS);
            assert!(duplicate.contains("\"vault_secrets_stored\":[]"));
            assert!(duplicate.contains("\"vault_secrets_verified\":[\""));
            assert!(fs::read(&vault)? == sealed);
            assert_eq!(fs::read(root.join("site.json"))?, saved.as_bytes());
            assert_eq!(fs::metadata(&vault)?.permissions().mode() & 0o777, 0o600);
            fs::remove_dir_all(&dir)?;
        }
        Ok(())
    }

    #[test]
    fn quickstart_writes_unified_v2_manifest_valid_in_both_parsers_with_signed_single_cam_rule()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = fresh_dir("ok")?;
        let model = dir.join("fake.fmpk");
        fs::write(&model, b"deterministic-model-bytes")?;
        let root = dir.join("deploy");
        let root_s = root.to_string_lossy().into_owned();
        let model_s = model.to_string_lossy().into_owned();

        let args = parse_quickstart_args(&toks(&[
            "quickstart",
            "rtsp://192.168.1.50:554/h264Preview_01_main",
            "--root",
            &root_s,
            "--model",
            &model_s,
            "--notify",
            "https://ntfy.sh/my-home-cam",
            "--single-camera-alerts",
            "--systemd",
            "--launchd",
            "--json",
        ]))
        .map_err(|(m, _)| m)?;
        let (out, exit) = execute_quickstart(&args);
        assert_eq!(exit, ExitIdentity::SUCCESS, "{out}");
        assert!(
            out.contains("\"unified_site_and_daemon_valid\":true"),
            "{out}"
        );
        assert!(
            out.contains("\"onboarding_manifest_digest\":\"sha256:"),
            "{out}"
        );
        assert!(
            out.contains("\"daemon_manifest_digest\":\"sha256:"),
            "{out}"
        );
        assert!(
            out.contains("operator_standing_single_sensor_rule"),
            "{out}"
        );

        let raw = fs::read_to_string(root.join("site.json"))?;
        let site_parsed = fss_reference::site::parse_manifest(raw.as_bytes())?;
        assert_eq!(site_parsed.sources.len(), 1);
        assert_eq!(site_parsed.sources[0].zones.len(), 1);
        assert_eq!(site_parsed.sources[0].zones[0].zone_id, "zone:entry");
        let daemon_parsed = SiteManifest::parse_json(&raw)?;
        assert_eq!(daemon_parsed.cameras.len(), 1);
        assert_eq!(daemon_parsed.cameras[0].primary_zone, "zone:entry");
        assert_eq!(daemon_parsed.alert_rules.len(), 1);
        assert!(daemon_parsed.alert_rules[0].has_valid_approval());
        assert_eq!(
            daemon_parsed.alert_rules[0].policy_basis,
            AlertPolicyBasis::OperatorStandingSingleSensorRule
        );
        assert_eq!(
            daemon_parsed.detector_package_digest,
            Some(ContentDigest::sha256(b"deterministic-model-bytes"))
        );
        let unit = fs::read_to_string(root.join("fss-daemon.service"))?;
        assert!(unit.contains("WorkingDirectory="));
        assert!(unit.contains("--sensor-health conservative-v1"));
        let plist = fs::read_to_string(root.join("com.fss.daemon.plist"))?;
        assert!(plist.contains("<key>WorkingDirectory</key>"));
        assert!(plist.contains("conservative-v1"));

        // Second run without --force refuses overwrite fail-closed.
        let (refused, code) = execute_quickstart(&args);
        assert_ne!(code, ExitIdentity::SUCCESS);
        assert!(refused.contains("ERR-QUICKSTART-EXISTS-001"));

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn quickstart_refuses_inline_credentials_and_plaintext_webhook()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = fresh_dir("refuse")?;
        let root_s = dir.join("deploy").to_string_lossy().into_owned();

        let bad_cam = parse_quickstart_args(&toks(&[
            "quickstart",
            "rtsp://admin:hunter2@192.168.1.50:554/stream1",
            "--root",
            &root_s,
            "--no-model",
            "--json",
        ]))
        .map_err(|(m, _)| m)?;
        let (out, code) = execute_quickstart(&bad_cam);
        assert_ne!(code, ExitIdentity::SUCCESS);
        assert!(out.contains("ERR-QUICKSTART-SECRET-001"), "{out}");
        assert!(!dir.join("deploy/site.json").exists());

        let bad_hook = parse_quickstart_args(&toks(&[
            "quickstart",
            "rtsp://192.168.1.50:554/stream1",
            "--root",
            &root_s,
            "--no-model",
            "--notify",
            "http://192.168.1.10/insecure",
            "--json",
        ]))
        .map_err(|(m, _)| m)?;
        let (out2, code2) = execute_quickstart(&bad_hook);
        assert_ne!(code2, ExitIdentity::SUCCESS);
        assert!(!out2.contains("hunter2"));
        assert!(!dir.join("deploy/site.json").exists());

        let bad_flag = parse_quickstart_args(&toks(&[
            "quickstart",
            "rtsp://192.168.1.50:554/stream1",
            "-p=hunter2",
        ]));
        assert!(bad_flag.is_err());
        if let Err((msg, _)) = bad_flag {
            assert!(!msg.contains("hunter2"), "secret must never echo: {msg}");
        }

        let bad_unknown = parse_quickstart_args(&toks(&[
            "quickstart",
            "rtsp://192.168.1.50:554/stream1",
            "--bogus=supersecretvalue",
        ]));
        assert!(bad_unknown.is_err());
        if let Err((msg, _)) = bad_unknown {
            assert!(!msg.contains("supersecretvalue"), "{msg}");
        }

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn quickstart_ntfy_shorthand_escaping_ssrf_and_bool_flag_hardening()
    -> Result<(), Box<dyn std::error::Error>> {
        assert_eq!(
            expand_webhook_shorthand("ntfy://my-home_cam1").map_err(|e| e.to_owned())?,
            "https://ntfy.sh/my-home_cam1"
        );
        assert_eq!(
            expand_webhook_shorthand("ntfy://alerts.example.test:8443/door-cam")
                .map_err(|e| e.to_owned())?,
            "https://alerts.example.test:8443/door-cam"
        );
        assert!(expand_webhook_shorthand("ntfy://").is_err());
        assert!(expand_webhook_shorthand("ntfy://user:pass@ntfy.sh/topic").is_err());
        assert!(expand_webhook_shorthand("ntfy://ntfy.sh/topic?token=leak").is_err());
        assert!(expand_webhook_shorthand("ntfy://ntfy.sh/a/b").is_err());
        assert!(expand_webhook_shorthand("ntfy://bad topic").is_err());

        // Systemd & launchd escaping.
        let weird_root = Path::new("/tmp/fss%s\"a\\b&<c>'d");
        let weird_manifest = weird_root.join("site.json");
        let sd = render_systemd_unit(weird_root, &weird_manifest, true);
        assert!(sd.contains("%%s"));
        assert!(sd.contains("\\\""));
        assert!(sd.contains("\\\\"));
        assert!(sd.contains("--sensor-health conservative-optical-v1"));
        let ld = render_launchd_plist(weird_root, &weird_manifest, false);
        assert!(ld.contains("&amp;"));
        assert!(ld.contains("&lt;c&gt;"));
        assert!(ld.contains("&quot;"));
        assert!(ld.contains("&apos;"));

        // Control chars in --root rejected fail-closed.
        let nl_args = parse_quickstart_args(&toks(&[
            "quickstart",
            "rtsp://192.168.1.50:554/stream1",
            "--root",
            "/tmp/bad\nExecStart=/bin/sh",
            "--no-model",
            "--json",
        ]))
        .map_err(|(m, _)| m)?;
        let (_, code) = execute_quickstart(&nl_args);
        assert_ne!(code, ExitIdentity::SUCCESS);

        // SSRF check refuses cloud metadata 169.254.169.254, public IPs, and loopback by default.
        assert!(!is_probe_ip_allowed("169.254.169.254".parse()?, false));
        assert!(!is_probe_ip_allowed("8.8.8.8".parse()?, false));
        assert!(!is_probe_ip_allowed("0.0.0.0".parse()?, true));
        assert!(!is_probe_ip_allowed("127.0.0.1".parse()?, false));
        assert!(is_probe_ip_allowed("127.0.0.1".parse()?, true));
        assert!(is_probe_ip_allowed("192.168.1.50".parse()?, false));
        assert!(is_probe_ip_allowed("100.64.1.2".parse()?, false));
        assert!(is_probe_ip_allowed("fd00::1".parse()?, false));
        assert!(!is_probe_ip_allowed(
            "::ffff:169.254.169.254".parse()?,
            true
        ));

        // Reject `=val` on bool flags, unbracketed IPv6, and parse `?` without `/`.
        assert!(
            parse_quickstart_args(&toks(&[
                "quickstart",
                "rtsp://192.168.1.50:554/s",
                "--probe=false",
            ]))
            .is_err()
        );
        assert!(parse_camera_url("rtsp://fd00::1/live", true).is_err());
        let with_q = parse_camera_url("rtsp://192.168.1.50:554?ch=1", true).map_err(|(m, _)| m)?;
        assert_eq!(with_q.port, 554);
        assert_eq!(with_q.path_and_query, "/?ch=1");

        // Option value named `-h` is NOT treated as standalone `--help`.
        let val_help = parse_quickstart_args(&toks(&[
            "quickstart",
            "rtsp://192.168.1.50:554/s",
            "--root",
            "-h",
        ]))
        .map_err(|(m, _)| m)?;
        assert!(!val_help.help);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn quickstart_imports_0600_secret_files_into_vault_and_rejects_loose_perms()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::PermissionsExt;

        let dir = fresh_dir("vault-import")?;
        let root = dir.join("deploy");
        let pass_file = dir.join("pass.key");
        let hook_secret = dir.join("hmac.key");
        let canary = "canary-hmac-secret-never-echo-9981";
        fs::write(&pass_file, b"vault-passphrase-for-quickstart-test\n")?;
        fs::write(&hook_secret, format!("{canary}\n").as_bytes())?;
        fs::set_permissions(&pass_file, fs::Permissions::from_mode(0o600))?;
        fs::set_permissions(&hook_secret, fs::Permissions::from_mode(0o644))?;

        let root_s = root.to_string_lossy().into_owned();
        let pass_s = pass_file.to_string_lossy().into_owned();
        let hook_s = hook_secret.to_string_lossy().into_owned();

        // Loose 0644 secret file MUST fail closed before creating site.json.
        let args = parse_quickstart_args(&toks(&[
            "quickstart",
            "rtsp://192.168.1.50:554/stream1",
            "--root",
            &root_s,
            "--no-model",
            "--webhook",
            "ntfy://home-alert-topic",
            "--notify-secret-file",
            &hook_s,
            "--vault-passphrase-file",
            &pass_s,
            "--system-roots",
            "--single-camera-alerts",
            "--json",
        ]))
        .map_err(|(m, _)| m)?;
        let (bad_out, bad_code) = execute_quickstart(&args);
        assert_ne!(bad_code, ExitIdentity::SUCCESS);
        assert!(
            bad_out.contains("ERR-SECRET-PERMISSION-DENIED-001"),
            "{bad_out}"
        );
        assert!(!root.join("site.json").exists());

        // Fix mode to 0600 -> succeeds, stores secret in <root>/vault under :443 scope, never leaks.
        fs::set_permissions(&hook_secret, fs::Permissions::from_mode(0o600))?;
        let (ok_out, ok_code) = execute_quickstart(&args);
        assert_eq!(ok_code, ExitIdentity::SUCCESS, "{ok_out}");
        assert!(!ok_out.contains(canary));
        assert!(
            ok_out.contains("https://ntfy.sh/home-alert-topic"),
            "{ok_out}"
        );
        assert!(ok_out.contains("secret:webhook:home"), "{ok_out}");

        let manifest_raw = fs::read_to_string(root.join("site.json"))?;
        assert!(!manifest_raw.contains(canary));
        assert!(manifest_raw.contains("https://ntfy.sh/home-alert-topic"));
        assert!(manifest_raw.contains("\"use_system_roots\": true"));

        let mut vault = fss_vault::LocalEncryptedVault::open(root.join("vault"));
        vault.unlock(&SecretBytes::from_slice(
            b"vault-passphrase-for-quickstart-test",
        )?)?;
        let scope = SecretScope::new(
            AdapterFamily::AlertWebhook,
            "hook:home",
            "https://ntfy.sh:443/home-alert-topic",
        )?;
        let read_cx = build_secret_cx(
            "principal:local-operator",
            "op:verify:qs",
            &[fss_vault::CAP_SECRET_READ_001],
            scope,
        )
        .map_err(|(m, _)| m)?;
        let fetched = vault.fetch(&read_cx, &SecretId::parse("secret:webhook:home")?)?;
        assert_eq!(fetched.secret().as_slice(), canary.as_bytes());
        vault.lock();
        let original = fs::read(root.join("vault").join(VAULT_FILENAME))?;
        let mut retry = args.clone();
        retry.force = true;
        assert_eq!(execute_quickstart(&retry).1, ExitIdentity::SUCCESS);
        assert!(fs::read(root.join("vault").join(VAULT_FILENAME))? == original);
        fs::write(&hook_secret, b"changed-local-input")?;
        assert_ne!(execute_quickstart(&retry).1, ExitIdentity::SUCCESS);
        assert!(fs::read(root.join("vault").join(VAULT_FILENAME))? == original);

        // Human output prints explicit :443 endpoint hint when secret file is not provided.
        let root2 = dir.join("deploy2");
        let root2_s = root2.to_string_lossy().into_owned();
        let hint_args = parse_quickstart_args(&toks(&[
            "quickstart",
            "rtsp://cam.local/live",
            "--root",
            &root2_s,
            "--no-model",
            "--webhook",
            "ntfy://doorbell",
        ]))
        .map_err(|(m, _)| m)?;
        let (hint_out, hint_code) = execute_quickstart(&hint_args);
        assert_eq!(hint_code, ExitIdentity::SUCCESS, "{hint_out}");
        assert!(
            hint_out.contains("https://ntfy.sh:443/doorbell"),
            "{hint_out}"
        );
        // DNS cameras manifest MUST also pass `fss site validate`!
        let val_cmd = crate::site_cmd::parse_site_args(&toks(&[
            "site",
            "validate",
            "--manifest",
            &root2.join("site.json").to_string_lossy(),
            "--json",
        ]))?;
        let (val_out, val_exit) = crate::site_cmd::execute_site(&val_cmd);
        assert_eq!(val_exit, ExitIdentity::SUCCESS, "{val_out}");
        assert!(val_out.contains("\"status\":\"validated\""), "{val_out}");

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn quickstart_pass3_model_autodetect_systemd_escaping_json_flag_and_manifest_digest()
    -> Result<(), Box<dyn std::error::Error>> {
        // `--root --json` must treat `--json` as the value of `--root`, NOT toggle JSON mode.
        let root_named_json = parse_quickstart_args(&toks(&[
            "quickstart",
            "rtsp://192.168.1.50:554/s",
            "--root",
            "--json",
        ]))
        .map_err(|(m, _)| m)?;
        assert!(!root_named_json.json);
        assert_eq!(root_named_json.root, PathBuf::from("--json"));

        let missing_cam = parse_quickstart_args(&toks(&["quickstart", "--root", "--json"]));
        match missing_cam {
            Err((msg, _)) => assert!(!msg.starts_with('{'), "unexpected JSON error: {msg}"),
            Ok(_) => return Err("expected missing camera URL error".into()),
        }

        // `ReadWritePaths=` must NOT turn `$1` into `$$1`, while `ExecStart=` MUST escape `$$1`.
        let dollar_root = Path::new("/tmp/fss$1");
        let dollar_unit = render_systemd_unit(dollar_root, &dollar_root.join("site.json"), true);
        assert!(
            dollar_unit.contains("ReadWritePaths=\"/tmp/fss$1\""),
            "{dollar_unit}"
        );
        assert!(
            dollar_unit.contains("--root \"/tmp/fss$$1\""),
            "{dollar_unit}"
        );
        assert!(
            dollar_unit.contains("--manifest \"/tmp/fss$$1/site.json\""),
            "{dollar_unit}"
        );

        // Trailing `\` and trailing ASCII whitespace rejected when `--systemd`, plus C1 controls.
        for bad_root in ["/tmp/bad\\", "/tmp/bad ", "/tmp/bad\u{0085}c1"] {
            let bad_args = parse_quickstart_args(&toks(&[
                "quickstart",
                "rtsp://192.168.1.50:554/s",
                "--root",
                bad_root,
                "--no-model",
                "--systemd",
                "--json",
            ]))
            .map_err(|(m, _)| m)?;
            let (_, code) = execute_quickstart(&bad_args);
            assert_ne!(
                code,
                ExitIdentity::SUCCESS,
                "expected refusal for {bad_root:?}"
            );
        }

        // Auto-detect prefers `models/yolox-nano/yolox_nano.fmpk` over legacy `models/yolox_nano.fmpk`.
        let dir = fresh_dir("model-detect")?;
        assert!(
            detect_default_model_in(&dir, true)
                .map_err(|(m, _)| m)?
                .is_none()
        );
        let models_dir = dir.join("models");
        fs::create_dir_all(&models_dir)?;
        let legacy = models_dir.join("yolox_nano.fmpk");
        fs::write(&legacy, b"legacy-model")?;
        let (_, legacy_digest, _) = detect_default_model_in(&dir, true)
            .map_err(|(m, _)| m)?
            .ok_or("expected fallback model")?;
        assert_eq!(legacy_digest, ContentDigest::sha256(b"legacy-model"));

        let shipped_dir = models_dir.join("yolox-nano");
        fs::create_dir_all(&shipped_dir)?;
        let shipped = shipped_dir.join("yolox_nano.fmpk");
        fs::write(&shipped, b"shipped-model")?;
        let (_, shipped_digest, _) = detect_default_model_in(&dir, true)
            .map_err(|(m, _)| m)?
            .ok_or("expected shipped model")?;
        assert_eq!(shipped_digest, ContentDigest::sha256(b"shipped-model"));

        #[cfg(unix)]
        {
            fs::remove_file(&shipped)?;
            std::os::unix::fs::symlink(&legacy, &shipped)?;
            match detect_default_model_in(&dir, true) {
                Err((msg, _)) => assert!(msg.contains("ERR-QUICKSTART-MODEL-001"), "{msg}"),
                Ok(_) => return Err("symlinked model must be refused fail-closed".into()),
            }
        }

        // JSON response includes `manifest_digest` matching `site_cmd.rs` parity for both modes.
        let src_root = dir.join("src-mode");
        let src_args = parse_quickstart_args(&toks(&[
            "quickstart",
            "rtsp://192.168.1.50:554/stream1",
            "--root",
            &src_root.to_string_lossy(),
            "--no-model",
            "--json",
        ]))
        .map_err(|(m, _)| m)?;
        let (src_out, src_exit) = execute_quickstart(&src_args);
        assert_eq!(src_exit, ExitIdentity::SUCCESS, "{src_out}");
        let src_val = fss_core::json_input::parse(&src_out)?;
        let src_obj = src_val.object().ok_or("expected JSON object")?;
        assert!(src_out.contains("\"dimension_basis\":\"unresolved\""));
        assert!(src_out.contains("--dimensions WxH"));
        assert!(src_out.contains("\"registered_dimensions\":[32,32]"));
        assert!(
            src_obj
                .get("manifest_digest")
                .and_then(fss_core::json_input::Value::text)
                .is_some_and(|s| s.starts_with("sha256:"))
        );
        assert_eq!(
            src_obj.get("manifest_digest"),
            src_obj.get("onboarding_manifest_digest")
        );

        let cam_root = dir.join("cam-mode");
        let cam_args = parse_quickstart_args(&toks(&[
            "quickstart",
            "rtsp://cam.local/live",
            "--root",
            &cam_root.to_string_lossy(),
            "--dimensions",
            "160x128",
            "--no-model",
            "--json",
        ]))
        .map_err(|(m, _)| m)?;
        let (cam_out, cam_exit) = execute_quickstart(&cam_args);
        assert_eq!(cam_exit, ExitIdentity::SUCCESS, "{cam_out}");
        let cam_val = fss_core::json_input::parse(&cam_out)?;
        let cam_obj = cam_val.object().ok_or("expected JSON object")?;
        assert!(cam_out.contains("\"dimension_basis\":\"declared\""));
        assert!(cam_out.contains("\"registered_dimensions\":[160,128]"));
        assert!(cam_out.contains("\"sensor_id\":\"sensor:front-door\""));
        assert!(
            cam_obj
                .get("manifest_digest")
                .and_then(fss_core::json_input::Value::text)
                .is_some_and(|s| s.starts_with("sha256:"))
        );
        assert_eq!(
            cam_obj.get("manifest_digest"),
            cam_obj.get("daemon_manifest_digest")
        );

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn pass4_detect_default_model_rejects_symlinked_models_grandparent()
    -> Result<(), Box<dyn std::error::Error>> {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("fss-qs-symlink-gp-{}-{nanos}", std::process::id()));
        let real_models = dir.join("real-models");
        let shipped_dir = real_models.join("yolox-nano");
        fs::create_dir_all(&shipped_dir)?;
        fs::write(shipped_dir.join("yolox_nano.fmpk"), b"shipped-model")?;

        let workspace = dir.join("workspace");
        fs::create_dir_all(&workspace)?;
        std::os::unix::fs::symlink(&real_models, workspace.join("models"))?;

        match detect_default_model_in(&workspace, true) {
            Err((msg, exit)) => {
                assert_eq!(exit, ExitIdentity::RUNTIME_FAILURE);
                assert!(msg.contains("ERR-QUICKSTART-MODEL-001"), "{msg}");
            }
            Ok(_) => {
                let _ = fs::remove_dir_all(&dir);
                return Err("symlinked ./models grandparent must be refused fail-closed".into());
            }
        }

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn pass4_attached_short_secret_flags_rejected_without_echo()
    -> Result<(), Box<dyn std::error::Error>> {
        for raw in [
            "-pCANARY_QS_SECRET",
            "-kCANARY_QS_SECRET",
            "-sCANARY_QS_SECRET",
            "-tCANARY_QS_SECRET",
            "-PCANARY_QS_SECRET",
            "-K=CANARY_QS_SECRET",
            "-s=CANARY_QS_SECRET",
            "-t=CANARY_QS_SECRET",
        ] {
            assert!(is_forbidden_secret_flag(raw), "expected forbidden: {raw}");
            let Err(err) = parse_quickstart_args_structured(&toks(&[
                "quickstart",
                "rtsp://cam.local/live",
                raw,
            ])) else {
                return Err(format!("expected parse rejection for {raw}").into());
            };
            assert_eq!(err.code, "ERR-QUICKSTART-SECRET-001");
            assert_eq!(err.exit, ExitIdentity::MALFORMED_VALUE);
            assert!(!err.message.contains("CANARY_QS_SECRET"), "{err:?}");
            if let Some(ref opt) = err.option {
                assert!(!opt.contains("CANARY_QS_SECRET"), "{err:?}");
                assert_eq!(opt.len(), 2, "{err:?}");
            }
        }
        assert!(!is_forbidden_secret_flag("-h"));
        assert!(!is_forbidden_secret_flag("-V"));
        assert!(!is_forbidden_secret_flag("--system-roots"));
        Ok(())
    }

    #[test]
    fn rc16_quickstart_initializes_v2_layout_so_doctor_and_session_open_succeed_immediately()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = fresh_dir("rc16-layout")?;
        let root = dir.join("home-deploy");
        let root_s = root.to_string_lossy().into_owned();

        let args = parse_quickstart_args(&toks(&[
            "quickstart",
            "rtsp://192.168.1.50:554/stream1",
            "--root",
            &root_s,
            "--no-model",
            "--json",
        ]))
        .map_err(|(m, _)| m)?;
        let (out, exit) = execute_quickstart(&args);
        assert_eq!(exit, ExitIdentity::SUCCESS, "{out}");
        assert!(
            out.contains("\"deployment_layout_initialized\":true"),
            "{out}"
        );

        // Canonical v2 LAYOUT and v2 storage directories must exist immediately.
        let layout_path = root.join("LAYOUT");
        assert!(layout_path.is_file(), "canonical v2 LAYOUT missing");
        let layout_text = fs::read_to_string(&layout_path)?;
        let parsed_layout =
            fss_reference::migration::DeploymentLayoutV2::parse_canonical_text(&layout_text)?;
        assert_eq!(parsed_layout.site_lineage, "site:home");

        // `fss doctor --root <dir> --json` must NOT return `not_a_deployment`!
        let doc_cmd = crate::fss_cmd::parse_fss_args(
            ["doctor", "--root", &root_s, "--json"]
                .into_iter()
                .map(std::ffi::OsString::from),
        )
        .map_err(|e| format!("parse doctor args: {e:?}"))?;
        let (doc_out, doc_exit) = crate::fss_cmd::execute_fss_with_exit(doc_cmd);
        assert!(
            !doc_out.contains("not_a_deployment")
                && !doc_out.contains("ERR-DOCTOR-NOT-A-DEPLOYMENT-001"),
            "doctor failed on quickstart root (exit={doc_exit:?}): {doc_out}"
        );
        assert_eq!(doc_exit, ExitIdentity::SUCCESS, "{doc_out}");

        // `fss session open --root <dir> --mission ... --objective ... --json` must succeed immediately!
        let sess_cmd = crate::fss_cmd::parse_fss_args(
            [
                "session",
                "open",
                "--root",
                &root_s,
                "--mission",
                "Monitor front entry",
                "--objective",
                "Inspect initial deployment status",
                "--json",
            ]
            .into_iter()
            .map(std::ffi::OsString::from),
        )
        .map_err(|e| format!("parse session open args: {e:?}"))?;
        let (sess_out, sess_exit) = crate::fss_cmd::execute_fss_with_exit(sess_cmd);
        assert_eq!(sess_exit, ExitIdentity::SUCCESS, "{sess_out}");
        assert!(
            !sess_out.contains("ERR-DOCTOR-NOT-A-DEPLOYMENT-001"),
            "{sess_out}"
        );

        // `fss orient --root <dir> --json` must also succeed immediately on the fresh root!
        let orient_cmd = crate::fss_cmd::parse_fss_args(
            ["orient", "--root", &root_s, "--json"]
                .into_iter()
                .map(std::ffi::OsString::from),
        )
        .map_err(|e| format!("parse orient args: {e:?}"))?;
        let (orient_out, orient_exit) = crate::fss_cmd::execute_fss_with_exit(orient_cmd);
        assert_eq!(orient_exit, ExitIdentity::SUCCESS, "{orient_out}");
        assert!(
            !orient_out.contains("ERR-DOCTOR-NOT-A-DEPLOYMENT-001"),
            "{orient_out}"
        );

        // Re-running WITHOUT `--force` must fail closed with `ERR-QUICKSTART-EXISTS-001`
        // and leave existing `site.json` and `LAYOUT` completely byte-identical.
        let orig_site_bytes = fs::read(root.join("site.json"))?;
        let orig_layout_bytes = fs::read(&layout_path)?;
        let rerun_no_force = parse_quickstart_args(&toks(&[
            "quickstart",
            "rtsp://192.168.1.50:554/stream2",
            "--root",
            &root_s,
            "--site",
            "site:home",
            "--no-model",
            "--json",
        ]))
        .map_err(|(m, _)| m)?;
        let (nf_out, nf_exit) = execute_quickstart(&rerun_no_force);
        assert_ne!(nf_exit, ExitIdentity::SUCCESS, "{nf_out}");
        assert!(
            nf_out.contains("ERR-QUICKSTART-EXISTS-001"),
            "expected ERR-QUICKSTART-EXISTS-001, got: {nf_out}"
        );
        assert_eq!(fs::read(root.join("site.json"))?, orig_site_bytes);
        assert_eq!(fs::read(&layout_path)?, orig_layout_bytes);

        // Re-running with `--force` and a mismatched `--site` lineage must fail closed before
        // corrupting the existing deployment root!
        let bad_lineage = parse_quickstart_args(&toks(&[
            "quickstart",
            "rtsp://192.168.1.50:554/stream1",
            "--root",
            &root_s,
            "--site",
            "site:other-home",
            "--no-model",
            "--force",
            "--json",
        ]))
        .map_err(|(m, _)| m)?;
        let (lin_out, lin_exit) = execute_quickstart(&bad_lineage);
        assert_ne!(lin_exit, ExitIdentity::SUCCESS, "{lin_out}");
        assert!(lin_out.contains("site_lineage"), "{lin_out}");
        assert_eq!(fs::read(root.join("site.json"))?, orig_site_bytes);
        assert_eq!(fs::read(&layout_path)?, orig_layout_bytes);

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }
}
