#![forbid(unsafe_code)]
//! `fss quickstart <rtsp-url> [options]` — 1-command onboarding wizard generating a validated
//! unified `fss.site_manifest.v2` manifest, digest-pinned `.fmpk` detector entry, optional
//! operator-approved standing alert rule (including opt-in single-camera homeowner mode),
//! optional bounded TCP reachability probe, and hardened `systemd` / `launchd` unit files.
//!
//! Semantic plane: `"authority"`.

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::Read;
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use fss_core::{ContentDigest, DigestAlgorithm, Sha256Hasher, validate_id};
use fss_daemon::standing_alerts::{
    AlertPolicyBasis, DEFAULT_ALERT_BURST_CAPACITY, DEFAULT_ALERT_COOLDOWN_NS,
    DEFAULT_ALERT_MAX_RETRIES, DEFAULT_ALERT_REFILL_PERIOD_NS, DEFAULT_ALERT_TIMEOUT_MS,
    DEFAULT_CIRCUIT_BREAKER_COOLDOWN_NS, DEFAULT_CIRCUIT_BREAKER_THRESHOLD,
    SINGLE_SENSOR_ALERT_PREFIX, StandingAlertRule,
};
use fss_daemon::{SITE_MANIFEST_V2_SCHEMA, SiteManifest, escape_json};
use fss_vault::SecretId;

use crate::error::ExitIdentity;
use crate::token::ArgToken;

/// JSON response schema for `fss quickstart --json`.
pub const QUICKSTART_RESPONSE_SCHEMA: &str = "fss.quickstart.v1";

const DEFAULT_ROOT_DIR: &str = "./fss-home";
const DEFAULT_SITE_ID: &str = "site:home";
const DEFAULT_CAMERA_ID: &str = "source:front-door";
const DEFAULT_ZONE_ID: &str = "zone:entry";
const DEFAULT_TARGET_ID: &str = "hook:home";
const DEFAULT_SECRET_ID: &str = "secret:webhook:home";
const DEFAULT_RULE_ID: &str = "rule:home:primary";
const DEFAULT_MODEL_CANDIDATE: &str = "models/yolox_nano.fmpk";
const PROBE_TIMEOUT_MS: u64 = 1_500;

const FORBIDDEN_SECRET_FLAGS: &[&str] = &[
    "--password",
    "--passphrase",
    "--secret",
    "--token",
    "--api-key",
    "--hmac-key",
];

/// Validated arguments for `fss quickstart`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct QuickstartArgs {
    /// Raw non-secret camera stream URL (`rtsp://...`, `rtsps://...`, or `http://...` MJPEG).
    pub camera_url: String,
    /// Deployment root directory where `site.json` and optional unit files are written.
    pub root: PathBuf,
    /// Stable site identifier.
    pub site_id: String,
    /// Stable camera/source identifier.
    pub camera_id: String,
    /// Primary logical zone identifier.
    pub zone_id: String,
    /// Optional `https://` webhook URL for standing live alert rule generation.
    pub notify_url: Option<String>,
    /// Target identifier matching vault scope for `--notify`.
    pub target_id: String,
    /// Vault secret handle for `--notify` webhook HMAC signing.
    pub secret_id: String,
    /// Optional camera credential vault secret handle.
    pub camera_secret_id: Option<String>,
    /// Optional TLS leaf SPKI SHA-256 pin for `--notify`.
    pub pin_spki: Option<String>,
    /// Optional CA PEM file path for `--notify`.
    pub ca_pem: Option<PathBuf>,
    /// Opt-in single-camera standing alert policy (`OperatorStandingSingleSensorRule`).
    pub single_camera_alerts: bool,
    /// Explicit `.fmpk` detector package path (auto-detects `./models/yolox_nano.fmpk` if omitted).
    pub model_path: Option<PathBuf>,
    /// Disable automatic detection of `./models/yolox_nano.fmpk`.
    pub no_model: bool,
    /// Perform a bounded TCP reachability probe (`1.5s` timeout) to the camera host:port.
    pub probe: bool,
    /// Render a hardened non-root systemd unit file (`<root>/fss-daemon.service`).
    pub render_systemd: bool,
    /// Render a hardened non-root launchd plist (`<root>/com.fss.daemon.plist`).
    pub render_launchd: bool,
    /// Allow overwriting an existing `<root>/site.json`.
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
  --root <dir>                Deployment root directory (default: ./fss-home)\n  \
  --site <id>                 Site identifier (default: site:home)\n  \
  --camera-id <id>            Camera/source identifier (default: source:front-door)\n  \
  --zone <id>                 Primary zone identifier (default: zone:entry)\n  \
  --camera-secret-id <id>     Optional fss-vault secret handle for camera RTSP auth\n  \
  --notify <https-url>        Configure a signed HTTPS standing alert webhook rule\n  \
  --target-id <id>            Webhook target identifier (default: hook:home)\n  \
  --secret-id <id>            Vault secret handle for webhook HMAC (default: secret:webhook:home)\n  \
  --pin-spki <sha256:...>     Optional TLS leaf SPKI pin for the webhook\n  \
  --ca-pem <file>             Optional explicit PEM CA bundle for the webhook\n  \
  --single-camera-alerts      Opt into OperatorStandingSingleSensorRule for 1-camera homes\n                              \
                              (EventState::Corroborated stays >=2 sensors; alerts carry\n                              \
                              '[UNCORROBORATED · 1 camera]' and corroboration=none_single_sensor)\n  \
  --model <file.fmpk>         Digest-pin a local .fmpk detector (auto-detects models/yolox_nano.fmpk)\n  \
  --no-model                  Skip auto-detecting models/yolox_nano.fmpk\n  \
  --probe                     Run a bounded 1.5s TCP reachability probe against the camera\n  \
  --systemd                   Write hardened non-root <root>/fss-daemon.service\n  \
  --launchd                   Write hardened non-root <root>/com.fss.daemon.plist\n  \
  --force                     Overwrite existing <root>/site.json\n  \
  --json                      Emit structured JSON summary\n  \
  -h, --help                  Show this help text\n\n\
SECURITY:\n  \
  Never pass plaintext passwords in the camera URL or CLI flags; quickstart refuses inline\n  \
  credentials fail-closed and prints the exact `fss vault set` command instead."
}

/// Parses `fss quickstart ...` tokens (`tokens[0]` is `"quickstart"`).
pub fn parse_quickstart_args(tokens: &[ArgToken]) -> Result<QuickstartArgs, (String, ExitIdentity)> {
    let rest = tokens.get(1..).unwrap_or(&[]);
    for tok in rest {
        let s = tok.as_str();
        let flag = s.split_once('=').map_or(s, |(k, _)| k);
        if FORBIDDEN_SECRET_FLAGS.contains(&flag) {
            return Err(err_out(
                true,
                "ERR-QUICKSTART-SECRET-001",
                "plaintext secrets are forbidden on CLI argv; store credentials via `fss vault set`",
                ExitIdentity::MALFORMED_VALUE,
            ));
        }
    }
    if rest.is_empty()
        || rest
            .iter()
            .any(|tok| matches!(tok.as_str(), "--help" | "-h" | "help"))
    {
        return Ok(QuickstartArgs {
            camera_url: String::new(),
            root: PathBuf::from(DEFAULT_ROOT_DIR),
            site_id: DEFAULT_SITE_ID.to_owned(),
            camera_id: DEFAULT_CAMERA_ID.to_owned(),
            zone_id: DEFAULT_ZONE_ID.to_owned(),
            notify_url: None,
            target_id: DEFAULT_TARGET_ID.to_owned(),
            secret_id: DEFAULT_SECRET_ID.to_owned(),
            camera_secret_id: None,
            pin_spki: None,
            ca_pem: None,
            single_camera_alerts: false,
            model_path: None,
            no_model: false,
            probe: false,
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
    let mut notify_url: Option<String> = None;
    let mut target_id = DEFAULT_TARGET_ID.to_owned();
    let mut secret_id = DEFAULT_SECRET_ID.to_owned();
    let mut camera_secret_id: Option<String> = None;
    let mut pin_spki: Option<String> = None;
    let mut ca_pem: Option<PathBuf> = None;
    let mut single_camera_alerts = false;
    let mut model_path: Option<PathBuf> = None;
    let mut no_model = false;
    let mut probe = false;
    let mut render_systemd = false;
    let mut render_launchd = false;
    let mut force = false;
    let json = rest.iter().any(|t| t.as_str() == "--json");

    let mut i = 0_usize;
    while i < rest.len() {
        let raw = rest[i].as_str();
        let (flag, inline) = match raw.split_once('=') {
            Some((k, v)) if k.starts_with("--") => (k, Some(v)),
            _ => (raw, None),
        };
        let next_val = |idx: &mut usize, name: &str| -> Result<String, (String, ExitIdentity)> {
            if let Some(v) = inline {
                return Ok(v.to_owned());
            }
            *idx += 1;
            let Some(tok) = rest.get(*idx) else {
                return Err(err_out(
                    json,
                    "ERR-CLI-MISSING-VALUE-001",
                    &format!("missing value for `{name}`"),
                    ExitIdentity::MISSING_VALUE,
                ));
            };
            Ok(tok.as_str().to_owned())
        };
        match flag {
            "--root" => root = PathBuf::from(next_val(&mut i, "--root")?),
            "--site" | "--site-id" => site_id = next_val(&mut i, "--site")?,
            "--camera-id" => camera_id = next_val(&mut i, "--camera-id")?,
            "--zone" => zone_id = next_val(&mut i, "--zone")?,
            "--notify" => notify_url = Some(next_val(&mut i, "--notify")?),
            "--target-id" => target_id = next_val(&mut i, "--target-id")?,
            "--secret-id" => secret_id = next_val(&mut i, "--secret-id")?,
            "--camera-secret-id" => {
                camera_secret_id = Some(next_val(&mut i, "--camera-secret-id")?);
            }
            "--pin-spki" => pin_spki = Some(next_val(&mut i, "--pin-spki")?),
            "--ca-pem" => ca_pem = Some(PathBuf::from(next_val(&mut i, "--ca-pem")?)),
            "--single-camera-alerts" => single_camera_alerts = true,
            "--model" => model_path = Some(PathBuf::from(next_val(&mut i, "--model")?)),
            "--no-model" => no_model = true,
            "--probe" => probe = true,
            "--systemd" => render_systemd = true,
            "--launchd" => render_launchd = true,
            "--force" => force = true,
            "--json" => {}
            other if other.starts_with('-') => {
                return Err(err_out(
                    json,
                    "ERR-CLI-UNKNOWN-OPTION-001",
                    &format!("unknown option `{other}` for `fss quickstart`"),
                    ExitIdentity::UNKNOWN_OPTION,
                ));
            }
            positional => {
                if camera_url.is_some() {
                    return Err(err_out(
                        json,
                        "ERR-CLI-TRAILING-ARGUMENT-001",
                        "expected exactly one camera stream URL",
                        ExitIdentity::TRAILING_ARGUMENT,
                    ));
                }
                camera_url = Some(positional.to_owned());
            }
        }
        i += 1;
    }

    let Some(camera_url) = camera_url else {
        return Err(err_out(
            json,
            "ERR-CLI-MISSING-VALUE-001",
            "camera URL is required (e.g. `fss quickstart rtsp://192.168.1.50:554/stream1`)",
            ExitIdentity::MISSING_VALUE,
        ));
    };
    Ok(QuickstartArgs {
        camera_url,
        root,
        site_id,
        camera_id,
        zone_id,
        notify_url,
        target_id,
        secret_id,
        camera_secret_id,
        pin_spki,
        ca_pem,
        single_camera_alerts,
        model_path,
        no_model,
        probe,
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
    let (authority, path_and_query) = match rest.find('/') {
        Some(pos) => (&rest[..pos], &rest[pos..]),
        None => (rest, "/"),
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
    let literal_peer = authority.parse::<SocketAddr>().ok().or_else(|| {
        format!("{authority}:{default_port}")
            .parse::<SocketAddr>()
            .ok()
    });
    let (host, port) = if let Some(addr) = literal_peer {
        (addr.ip().to_string(), addr.port())
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        let port = p.parse::<u16>().ok().filter(|n| *n > 0).ok_or_else(|| {
            err_out(
                json,
                "ERR-CLI-MALFORMED-VALUE-001",
                "invalid numeric port in camera URL",
                ExitIdentity::MALFORMED_VALUE,
            )
        })?;
        (h.to_owned(), port)
    } else {
        (authority.to_owned(), default_port)
    };
    if host.is_empty() || host.len() > 253 {
        return Err(err_out(
            json,
            "ERR-CLI-MALFORMED-VALUE-001",
            "camera URL hostname length must be 1..=253 bytes",
            ExitIdentity::MALFORMED_VALUE,
        ));
    }
    let norm_authority = if let Some(addr) = literal_peer {
        addr.to_string()
    } else if authority.contains(':') {
        authority.to_owned()
    } else {
        format!("{host}:{port}")
    };
    let clean_path = path_and_query.split('#').next().unwrap_or("/").to_owned();
    Ok(ParsedCameraUrl {
        scheme,
        authority: norm_authority,
        host,
        port,
        path_and_query: clean_path,
        literal_peer,
    })
}

fn sha256_file_streaming(path: &Path) -> Result<(ContentDigest, u64), std::io::Error> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "model package must be a regular non-symlink file",
        ));
    }
    let mut file = File::open(path)?;
    let mut hasher = Sha256Hasher::new();
    let mut buf = [0_u8; 64 * 1024];
    let mut total = 0_u64;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total = total.saturating_add(n as u64);
    }
    let raw = hasher
        .finalize()
        .map_err(|_| std::io::Error::other("SHA-256 finalize overflow"))?;
    Ok((ContentDigest::new(DigestAlgorithm::Sha256, raw), total))
}

fn execute_quickstart_inner(args: &QuickstartArgs) -> Result<String, (String, ExitIdentity)> {
    if validate_id(&args.site_id).is_err() {
        return Err(err_out(
            args.json,
            "ERR-CLI-MALFORMED-VALUE-001",
            "invalid --site identifier",
            ExitIdentity::MALFORMED_VALUE,
        ));
    }
    if validate_id(&args.camera_id).is_err() {
        return Err(err_out(
            args.json,
            "ERR-CLI-MALFORMED-VALUE-001",
            "invalid --camera-id identifier",
            ExitIdentity::MALFORMED_VALUE,
        ));
    }
    if validate_id(&args.zone_id).is_err() {
        return Err(err_out(
            args.json,
            "ERR-CLI-MALFORMED-VALUE-001",
            "invalid --zone identifier",
            ExitIdentity::MALFORMED_VALUE,
        ));
    }
    let cam_secret = match &args.camera_secret_id {
        Some(raw) => Some(SecretId::parse(raw).map_err(|err| {
            err_out(
                args.json,
                "ERR-CLI-MALFORMED-VALUE-001",
                &format!("invalid --camera-secret-id: {err}"),
                ExitIdentity::MALFORMED_VALUE,
            )
        })?),
        None => None,
    };

    let parsed = parse_camera_url(&args.camera_url, args.json)?;

    // Optional standing alert rule validation + canonical approval commitment.
    let alert_rule = if let Some(ref webhook_url) = args.notify_url {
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
            ca_pem_path: args.ca_pem.clone(),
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
        rule.approval_digest = rule.commitment_digest();
        Some(rule)
    } else {
        None
    };

    // Optional `.fmpk` detector digest pin (explicit `--model` or auto-detected `models/yolox_nano.fmpk`).
    let pinned_model: Option<(PathBuf, ContentDigest, u64)> = if let Some(ref explicit) =
        args.model_path
    {
        let (digest, bytes) = sha256_file_streaming(explicit).map_err(|err| {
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
        let candidate = Path::new(DEFAULT_MODEL_CANDIDATE);
        if candidate.is_file() {
            sha256_file_streaming(candidate).ok().map(|(digest, bytes)| {
                let canonical = fs::canonicalize(candidate).unwrap_or_else(|_| candidate.to_path_buf());
                (canonical, digest, bytes)
            })
        } else {
            None
        }
    } else {
        None
    };

    // Optional bounded TCP reachability probe.
    let probe_result: Option<(bool, Option<u64>, String)> = if args.probe {
        let target_addr = parsed.literal_peer.or_else(|| {
            (parsed.host.as_str(), parsed.port)
                .to_socket_addrs()
                .ok()
                .and_then(|mut it| it.next())
        });
        match target_addr {
            Some(addr) => {
                let started = Instant::now();
                match TcpStream::connect_timeout(&addr, Duration::from_millis(PROBE_TIMEOUT_MS)) {
                    Ok(stream) => {
                        let rtt_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(0);
                        drop(stream);
                        Some((true, Some(rtt_ms), format!("tcp_connected:{addr}")))
                    }
                    Err(err) => Some((false, None, format!("tcp_failed:{addr}:{}", err.kind()))),
                }
            }
            None => Some((false, None, "dns_resolution_failed".to_owned())),
        }
    } else {
        None
    };

    // Check output path before touching disk.
    let manifest_path = args.root.join("site.json");
    if manifest_path.exists() && !args.force {
        return Err(err_out(
            args.json,
            "ERR-QUICKSTART-EXISTS-001",
            &format!(
                "{} already exists (pass --force to overwrite)",
                manifest_path.display()
            ),
            ExitIdentity::RUNTIME_FAILURE,
        ));
    }

    // Build unified `fss.site_manifest.v2` JSON:
    // - Use `sources` when we have a literal IP RTSP peer and no camera `secret_id` override so the
    //   EXACT same file validates under BOTH `fss site validate|probe|plan` AND `fss-daemon run`!
    // - Use `cameras` when a DNS hostname or camera vault `secret_id` is supplied (still v2!).
    let uses_onboarding_sources = parsed.literal_peer.is_some()
        && parsed.scheme == "rtsp"
        && cam_secret.is_none();
    let root_display = args.root.to_string_lossy();
    let mut fields: Vec<String> = vec![
        format!("  \"schema\": \"{}\"", SITE_MANIFEST_V2_SCHEMA),
        format!("  \"site_id\": \"{}\"", escape_json(&args.site_id)),
        format!("  \"deployment_root\": \"{}\"", escape_json(&root_display)),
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
        fields.push("  \"generation\": 1".to_owned());
        fields.push("  \"network_route\": \"lan\"".to_owned());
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
             \"zones\": [],\n      \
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
        ));
    } else {
        let sensor_id = if args.camera_id.starts_with("sensor:") {
            args.camera_id.clone()
        } else {
            let suffix = args
                .camera_id
                .strip_prefix("source:")
                .unwrap_or(&args.camera_id);
            format!("sensor:{suffix}")
        };
        let adapter = if parsed.scheme == "http" {
            "onvif_http"
        } else {
            "rtsp"
        };
        let secret_line = cam_secret.as_ref().map_or_else(String::new, |sid| {
            format!(",\n      \"secret_id\": \"{}\"", escape_json(sid.as_str()))
        });
        fields.push(format!(
            "  \"cameras\": [\n    {{\n      \
             \"sensor_id\": \"{}\",\n      \
             \"adapter\": \"{}\",\n      \
             \"endpoint\": \"{}\",\n      \
             \"zone_id\": \"{}\",\n      \
             \"failure_domains\": [\"network:lan\"]{}\n    \
             }}\n  ]",
            escape_json(&sensor_id),
            adapter,
            escape_json(&args.camera_url),
            escape_json(&args.zone_id),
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
             \"approval_digest\": \"{}\"{}{}\n    \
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
        ));
    }

    let manifest_json = format!("{{\n{}\n}}\n", fields.join(",\n"));

    // Self-verify round-trip in BOTH parsers before persisting a single byte!
    if uses_onboarding_sources
        && let Err(err) = fss_reference::site::parse_manifest(manifest_json.as_bytes())
    {
        return Err(err_out(
            args.json,
            "ERR-QUICKSTART-INTERNAL-001",
            &format!("generated manifest failed site onboarding validation: {err}"),
            ExitIdentity::RUNTIME_FAILURE,
        ));
    }
    let validated_daemon = SiteManifest::parse_json(&manifest_json).map_err(|err| {
        err_out(
            args.json,
            err.error_id(),
            &format!("generated manifest failed daemon validation: {err}"),
            ExitIdentity::RUNTIME_FAILURE,
        )
    })?;
    let manifest_digest = validated_daemon.digest();

    fs::create_dir_all(&args.root).map_err(|err| {
        err_out(
            args.json,
            "ERR-QUICKSTART-IO-001",
            &format!("failed creating {}: {err}", args.root.display()),
            ExitIdentity::RUNTIME_FAILURE,
        )
    })?;
    fs::write(&manifest_path, manifest_json.as_bytes()).map_err(|err| {
        err_out(
            args.json,
            "ERR-QUICKSTART-IO-001",
            &format!("failed writing {}: {err}", manifest_path.display()),
            ExitIdentity::RUNTIME_FAILURE,
        )
    })?;

    let mut systemd_path: Option<PathBuf> = None;
    if args.render_systemd {
        let p = args.root.join("fss-daemon.service");
        let unit = render_systemd_unit(&args.root, &manifest_path);
        fs::write(&p, unit.as_bytes()).map_err(|err| {
            err_out(
                args.json,
                "ERR-QUICKSTART-IO-001",
                &format!("failed writing {}: {err}", p.display()),
                ExitIdentity::RUNTIME_FAILURE,
            )
        })?;
        systemd_path = Some(p);
    }

    let mut launchd_path: Option<PathBuf> = None;
    if args.render_launchd {
        let p = args.root.join("com.fss.daemon.plist");
        let plist = render_launchd_plist(&args.root, &manifest_path);
        fs::write(&p, plist.as_bytes()).map_err(|err| {
            err_out(
                args.json,
                "ERR-QUICKSTART-IO-001",
                &format!("failed writing {}: {err}", p.display()),
                ExitIdentity::RUNTIME_FAILURE,
            )
        })?;
        launchd_path = Some(p);
    }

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
                    "{{\"rule_id\":\"{}\",\"policy_basis\":\"{}\",\"approval_digest\":\"{}\",\"single_sensor_prefix\":\"{}\"}}",
                    escape_json(&rule.rule_id),
                    rule.policy_basis.as_str(),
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
        return Ok(format!(
            "{{\"schema\":\"{QUICKSTART_RESPONSE_SCHEMA}\",\"manifest_schema\":\"{SITE_MANIFEST_V2_SCHEMA}\",\
             \"manifest_path\":\"{}\",\"manifest_digest\":\"{}\",\"site_id\":\"{}\",\
             \"unified_site_and_daemon_valid\":{uses_onboarding_sources},\
             \"detector_model\":{model_json},\"standing_alert_rule\":{rule_json},\
             \"probe\":{probe_json},\"systemd_unit\":{sd_json},\"launchd_plist\":{ld_json}}}",
            escape_json(&manifest_path.to_string_lossy()),
            manifest_digest.to_text(),
            escape_json(&args.site_id),
        ));
    }

    let mut lines = vec![
        format!("Wrote unified manifest: {}", manifest_path.display()),
        format!("  schema:  {SITE_MANIFEST_V2_SCHEMA}"),
        format!("  digest:  {}", manifest_digest.to_text()),
        format!("  site_id: {}", args.site_id),
    ];
    if let Some((ref p, digest, bytes)) = pinned_model {
        lines.push(format!(
            "  model:   {} ({bytes} bytes, {})",
            p.display(),
            digest.to_text()
        ));
    } else {
        lines.push("  model:   none (add --model models/yolox_nano.fmpk to pin RGB detection)".to_owned());
    }
    if let Some(ref rule) = alert_rule {
        lines.push(format!(
            "  alert:   {} ({}, approval={})",
            rule.rule_id,
            rule.policy_basis.as_str(),
            rule.approval_digest.to_text()
        ));
        if rule.policy_basis == AlertPolicyBasis::OperatorStandingSingleSensorRule {
            lines.push(
                "  notice:  Single-camera alerts are labeled `[UNCORROBORATED · 1 camera]`; EventState::Corroborated stays >=2 sensors.".to_owned(),
            );
        }
    }
    if let Some((ok, rtt, ref detail)) = probe_result {
        lines.push(format!("  probe:   reachable={ok} rtt_ms={rtt:?} ({detail})"));
    }
    if let Some(ref p) = systemd_path {
        lines.push(format!("  systemd: {}", p.display()));
    }
    if let Some(ref p) = launchd_path {
        lines.push(format!("  launchd: {}", p.display()));
    }
    lines.push(String::new());
    lines.push("Next steps:".to_owned());
    if uses_onboarding_sources {
        lines.push(format!(
            "  1. Validate: fss site validate --manifest {} --json",
            manifest_path.display()
        ));
    }
    lines.push(format!(
        "  2. Run:      fss site run --manifest {} --root {}",
        manifest_path.display(),
        args.root.display()
    ));
    if let Some(ref url) = args.notify_url {
        lines.push(format!(
            "  3. Vault:    fss vault init --vault-dir {}/vault --passphrase-file <0600-file> --json",
            args.root.display()
        ));
        lines.push(format!(
            "               fss vault set --vault-dir {}/vault --passphrase-file <0600-file> --secret-file <0600-hmac> --secret-id {} --family alert_webhook --target {} --endpoint {} --json",
            args.root.display(),
            args.secret_id,
            args.target_id,
            url
        ));
    }
    Ok(lines.join("\n"))
}

fn render_systemd_unit(root: &Path, manifest: &Path) -> String {
    format!(
        "[Unit]\n\
         Description=Franken Surveillance System Local Supervisor Daemon\n\
         After=network-online.target\n\
         Wants=network-online.target\n\n\
         [Service]\n\
         Type=simple\n\
         ExecStart=/usr/local/bin/fss-daemon run --manifest {manifest} --root {root} --sensor-health conservative-optical-v1\n\
         Restart=on-failure\n\
         RestartSec=5\n\
         NoNewPrivileges=yes\n\
         PrivateTmp=yes\n\
         ProtectSystem=strict\n\
         ProtectHome=read-only\n\
         ReadWritePaths={root}\n\
         UMask=0077\n\
         MemoryMax=1G\n\n\
         [Install]\n\
         WantedBy=default.target\n",
        manifest = manifest.display(),
        root = root.display(),
    )
}

fn render_launchd_plist(root: &Path, manifest: &Path) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
         <plist version=\"1.0\">\n\
         <dict>\n\
           <key>Label</key><string>com.fss.daemon</string>\n\
           <key>ProgramArguments</key>\n\
           <array>\n\
             <string>/usr/local/bin/fss-daemon</string>\n\
             <string>run</string>\n\
             <string>--manifest</string><string>{manifest}</string>\n\
             <string>--root</string><string>{root}</string>\n\
             <string>--sensor-health</string><string>conservative-optical-v1</string>\n\
           </array>\n\
           <key>KeepAlive</key><true/>\n\
           <key>RunAtLoad</key><true/>\n\
           <key>Umask</key><integer>63</integer>\n\
         </dict>\n\
         </plist>\n",
        manifest = manifest.display(),
        root = root.display(),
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

    fn fresh_dir(tag: &str) -> Result<PathBuf, Box<dyn std::error::Error>> {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "fss-quickstart-{tag}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir)?;
        Ok(dir)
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
        assert!(out.contains("\"unified_site_and_daemon_valid\":true"), "{out}");
        assert!(
            out.contains("operator_standing_single_sensor_rule"),
            "{out}"
        );

        let raw = fs::read_to_string(root.join("site.json"))?;
        let site_parsed = fss_reference::site::parse_manifest(raw.as_bytes())?;
        assert_eq!(site_parsed.sources.len(), 1);
        let daemon_parsed = SiteManifest::parse_json(&raw)?;
        assert_eq!(daemon_parsed.cameras.len(), 1);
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
        assert!(root.join("fss-daemon.service").is_file());
        assert!(root.join("com.fss.daemon.plist").is_file());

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
            "--password",
            "hunter2",
        ]));
        assert!(bad_flag.is_err());

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }
}
