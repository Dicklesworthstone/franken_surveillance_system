#![forbid(unsafe_code)]
//! `fss notify <preview|dispatch>` — production pure-Rust RFC 8446 TLS 1.3 webhook & multi-channel
//! relay (`https-webhook`, `ntfy`, `pushover`, `smtps`, `smtp-starttls`) CLI wired to
//! `fss_reference::notify`, `fss_vault`, and `DurableEffectJournal`.
//!
//! Semantic plane: `"effect"`.
//!
//! # Safety & Security Invariants
//! - Two-step approval required: `fss notify preview` computes exact `route_digest` and
//!   `approval_digest` (`fss.notify.cli_approval.v2`) with ZERO network I/O and ZERO secret reads;
//!   `fss notify dispatch` requires `--approve <sha256>` matching that exact preview digest.
//! - Plaintext `http://` targets fail closed with `ERR-NOTIFY-PLAINTEXT-REFUSED-001`.
//! - Secrets are loaded exclusively from `fss-vault` under exact `SecretAccessCx` scoping.
//! - Dispatch requires `--effects-journal` or `--root` and always uses `DurableEffectJournal`
//!   so `Indeterminate` operations can NEVER be silently resent (`ERR-NOTIFY-INDETERMINATE-001`).

use std::fs::{self, OpenOptions};
use std::io::Read;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use fss_core::{
    CanonicalEncoder, ContentDigest, DigestAlgorithm, EffectState, EventId, IdempotencyKey,
    ObligationId, OperationId,
};
use fss_reference::DurableEffectJournal;
use fss_reference::notify::escalation::{
    NotificationChannelTarget, compute_notification_request_digest, dispatch_prepared_notification,
    prepare_notification_effect,
};
use fss_reference::notify::relays::{NtfyTarget, PushoverTarget};
use fss_reference::notify::smtp::{SmtpSecurityMode, SmtpTlsTarget};
use fss_reference::notify::webhook::HttpsWebhookTarget;
use fss_reference::notify::x509::{MAX_PEM_BUNDLE_BYTES, TlsTrustPolicy};
use fss_reference::notify::{
    DisclosureProfile, DnsResolver, NotifyDeadlineCx, NotifyEventMetadata, NotifyLimits,
    NotifyPayload, PinnedDnsResolver, SystemDnsResolver,
};
use fss_vault::{CAP_SECRET_READ_001, LocalEncryptedVault, OsEntropy, SecretId};

use crate::agent_json::{object, string};
use crate::error::ExitIdentity;
use crate::token::ArgToken;
use crate::vault_cmd::{build_secret_cx, current_timestamp_ns, read_secret_file_0600};

/// Canonical JSON response schema for `fss notify preview|dispatch`.
pub const NOTIFY_CLI_RESPONSE_SCHEMA: &str = "fss.notify_response.v1";
/// Canonical digest domain for `fss notify` two-step CLI preview/dispatch approvals.
pub const NOTIFY_CLI_APPROVAL_DOMAIN: &str = "fss.notify.cli_approval.v2";

const FORBIDDEN_SECRET_FLAGS: &[&str] = &[
    "--secret",
    "--password",
    "--passphrase",
    "--pass",
    "--token",
    "--hmac-key",
    "--bearer",
    "--api-key",
    "--apikey",
    "--auth",
    "--authorization",
    "--key",
    "-p",
    "-s",
    "-t",
    "-k",
];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ChannelKind {
    HttpsWebhook,
    Ntfy,
    Pushover,
    Smtps,
    SmtpStartTls,
}

impl ChannelKind {
    fn parse(s: &str) -> Result<Self, &'static str> {
        match s {
            "https-webhook" => Ok(Self::HttpsWebhook),
            "ntfy" => Ok(Self::Ntfy),
            "pushover" => Ok(Self::Pushover),
            "smtps" => Ok(Self::Smtps),
            "smtp-starttls" => Ok(Self::SmtpStartTls),
            _ => Err(
                "unknown --channel (expected https-webhook, ntfy, pushover, smtps, or smtp-starttls)",
            ),
        }
    }

    const fn as_str(self) -> &'static str {
        match self {
            Self::HttpsWebhook => "https-webhook",
            Self::Ntfy => "ntfy",
            Self::Pushover => "pushover",
            Self::Smtps => "smtps",
            Self::SmtpStartTls => "smtp-starttls",
        }
    }
}

struct NotifyOpts {
    channel: ChannelKind,
    target_id: String,
    url: Option<String>,
    topic: Option<String>,
    smtp_host: Option<String>,
    smtp_port: Option<u16>,
    smtp_from: Option<String>,
    smtp_to: Vec<String>,
    smtp_ehlo: String,
    secret_id: SecretId,
    secondary_secret_id: Option<SecretId>,
    disclosure: DisclosureProfile,
    metadata_approval: Option<ContentDigest>,
    event_id: Option<EventId>,
    event_root: Option<ContentDigest>,
    event_revision_digest: Option<ContentDigest>,
    event_kind: Option<String>,
    event_lifecycle: Option<String>,
    event_revision_num: Option<u64>,
    event_zones: Vec<String>,
    event_summary: Option<String>,
    operation_id: OperationId,
    idempotency_key: IdempotencyKey,
    ca_pem: Option<PathBuf>,
    pin_spki: Option<ContentDigest>,
    system_roots: bool,
    approve: Option<ContentDigest>,
    vault_dir: Option<PathBuf>,
    passphrase_file: Option<PathBuf>,
    effects_journal: Option<PathBuf>,
    root: Option<PathBuf>,
    resolve_entries: Vec<(String, SocketAddr)>,
    timeout_ms: u64,
    principal: String,
    priority: Option<i8>,
}

/// Executes an in-process `fss notify <preview|dispatch>` command.
#[must_use]
pub fn execute_notify_command(
    verb: &str,
    args: &[ArgToken],
    control: &crate::RequestControl<'_>,
) -> (String, ExitIdentity) {
    if control.is_cancelled() {
        return cancelled_notify();
    }
    for tok in args {
        let s = tok.as_str();
        let flag = s.split_once('=').map_or(s, |(k, _)| k);
        if FORBIDDEN_SECRET_FLAGS
            .iter()
            .any(|&forbidden| forbidden.eq_ignore_ascii_case(flag))
        {
            return err_json(
                "ERR-NOTIFY-VAULT-001",
                "plaintext secrets are forbidden on CLI argv; store secrets in fss-vault and pass --secret-id",
                ExitIdentity::MALFORMED_VALUE,
            );
        }
    }
    match verb {
        "preview" => exec_preview(args, control),
        "dispatch" => exec_dispatch(args, control),
        other => {
            let safe_verb = crate::redact::redact_argument(other);
            err_json(
                "ERR-CLI-UNKNOWN-COMMAND-001",
                &format!("unknown notify verb `{safe_verb}` (expected preview or dispatch)"),
                ExitIdentity::UNKNOWN_COMMAND,
            )
        }
    }
}

fn parse_notify_opts(
    verb: &str,
    tokens: &[ArgToken],
) -> Result<NotifyOpts, (String, ExitIdentity)> {
    let mut channel_raw: Option<String> = None;
    let mut target_id: Option<String> = None;
    let mut url: Option<String> = None;
    let mut topic: Option<String> = None;
    let mut smtp_host: Option<String> = None;
    let mut smtp_port: Option<u16> = None;
    let mut smtp_from: Option<String> = None;
    let mut smtp_to: Vec<String> = Vec::new();
    let mut smtp_ehlo = "fss.local".to_owned();
    let mut secret_id_raw: Option<String> = None;
    let mut secondary_secret_raw: Option<String> = None;
    let mut disclosure_raw = "references-v1".to_owned();
    let mut metadata_approval_raw: Option<String> = None;
    let mut event_id_raw: Option<String> = None;
    let mut event_root_raw: Option<String> = None;
    let mut event_rev_raw: Option<String> = None;
    let mut event_kind_raw: Option<String> = None;
    let mut event_lifecycle_raw: Option<String> = None;
    let mut event_rev_num: Option<u64> = None;
    let mut event_zones: Vec<String> = Vec::new();
    let mut event_summary: Option<String> = None;
    let mut op_id_raw: Option<String> = None;
    let mut idem_raw: Option<String> = None;
    let mut ca_pem: Option<PathBuf> = None;
    let mut pin_spki_raw: Option<String> = None;
    let mut system_roots = false;
    let mut approve_raw: Option<String> = None;
    let mut vault_dir: Option<PathBuf> = None;
    let mut passphrase_file: Option<PathBuf> = None;
    let mut effects_journal: Option<PathBuf> = None;
    let mut root: Option<PathBuf> = None;
    let mut resolve_entries: Vec<(String, SocketAddr)> = Vec::new();
    let mut timeout_ms = 10_000_u64;
    let mut principal = "principal:local-operator".to_owned();
    let mut priority: Option<i8> = None;

    let mut i = 0_usize;
    while i < tokens.len() {
        let raw = tokens[i].as_str();
        let (flag, inline) = match raw.split_once('=') {
            Some((k, v)) if k.starts_with('-') => (k, Some(v)),
            _ => (raw, None),
        };
        let next_val = |idx: &mut usize, name: &str| -> Result<String, (String, ExitIdentity)> {
            if let Some(v) = inline {
                return Ok(v.to_owned());
            }
            *idx += 1;
            let Some(tok) = tokens.get(*idx) else {
                return Err(err_json(
                    "ERR-CLI-MISSING-VALUE-001",
                    &format!("missing value for `{name}` in `fss notify {verb}`"),
                    ExitIdentity::MISSING_VALUE,
                ));
            };
            Ok(tok.as_str().to_owned())
        };
        match flag {
            "--channel" => channel_raw = Some(next_val(&mut i, "--channel")?),
            "--target-id" => target_id = Some(next_val(&mut i, "--target-id")?),
            "--url" => url = Some(next_val(&mut i, "--url")?),
            "--topic" => topic = Some(next_val(&mut i, "--topic")?),
            "--smtp-host" => smtp_host = Some(next_val(&mut i, "--smtp-host")?),
            "--smtp-port" => {
                let s = next_val(&mut i, "--smtp-port")?;
                smtp_port = Some(s.parse::<u16>().map_err(|_| {
                    err_json(
                        "ERR-CLI-MALFORMED-VALUE-001",
                        "invalid --smtp-port",
                        ExitIdentity::MALFORMED_VALUE,
                    )
                })?);
            }
            "--smtp-from" => smtp_from = Some(next_val(&mut i, "--smtp-from")?),
            "--smtp-to" => smtp_to.push(next_val(&mut i, "--smtp-to")?),
            "--smtp-ehlo" => smtp_ehlo = next_val(&mut i, "--smtp-ehlo")?,
            "--secret-id" => secret_id_raw = Some(next_val(&mut i, "--secret-id")?),
            "--secondary-secret-id" => {
                secondary_secret_raw = Some(next_val(&mut i, "--secondary-secret-id")?);
            }
            "--disclosure" => disclosure_raw = next_val(&mut i, "--disclosure")?,
            "--metadata-approval" => {
                metadata_approval_raw = Some(next_val(&mut i, "--metadata-approval")?);
            }
            "--event-id" => event_id_raw = Some(next_val(&mut i, "--event-id")?),
            "--event-root" => event_root_raw = Some(next_val(&mut i, "--event-root")?),
            "--event-revision" => event_rev_raw = Some(next_val(&mut i, "--event-revision")?),
            "--event-kind" => event_kind_raw = Some(next_val(&mut i, "--event-kind")?),
            "--event-lifecycle" => {
                event_lifecycle_raw = Some(next_val(&mut i, "--event-lifecycle")?);
            }
            "--event-revision-num" => {
                let s = next_val(&mut i, "--event-revision-num")?;
                let parsed = s.parse::<u64>().ok().filter(|n| *n >= 1).ok_or_else(|| {
                    err_json(
                        "ERR-CLI-MALFORMED-VALUE-001",
                        "--event-revision-num must be a positive integer",
                        ExitIdentity::MALFORMED_VALUE,
                    )
                })?;
                event_rev_num = Some(parsed);
            }
            "--zone" => event_zones.push(next_val(&mut i, "--zone")?),
            "--summary" => event_summary = Some(next_val(&mut i, "--summary")?),
            "--operation-id" => op_id_raw = Some(next_val(&mut i, "--operation-id")?),
            "--idempotency-key" => idem_raw = Some(next_val(&mut i, "--idempotency-key")?),
            "--ca-pem" => ca_pem = Some(PathBuf::from(next_val(&mut i, "--ca-pem")?)),
            "--pin-spki" => pin_spki_raw = Some(next_val(&mut i, "--pin-spki")?),
            "--system-roots" => {
                if inline.is_some() {
                    return Err(err_json(
                        "ERR-CLI-MALFORMED-VALUE-001",
                        "boolean flag `--system-roots` does not accept an inline value",
                        ExitIdentity::MALFORMED_VALUE,
                    ));
                }
                system_roots = true;
            }
            "--approve" => approve_raw = Some(next_val(&mut i, "--approve")?),
            "--vault-dir" => vault_dir = Some(PathBuf::from(next_val(&mut i, "--vault-dir")?)),
            "--passphrase-file" => {
                passphrase_file = Some(PathBuf::from(next_val(&mut i, "--passphrase-file")?));
            }
            "--effects-journal" => {
                effects_journal = Some(PathBuf::from(next_val(&mut i, "--effects-journal")?));
            }
            "--root" => root = Some(PathBuf::from(next_val(&mut i, "--root")?)),
            "--resolve" => {
                let entry = next_val(&mut i, "--resolve")?;
                let Some((host, addr_str)) = entry.split_once('=') else {
                    return Err(err_json(
                        "ERR-CLI-MALFORMED-VALUE-001",
                        "--resolve must be `host=ip:port`",
                        ExitIdentity::MALFORMED_VALUE,
                    ));
                };
                let host = host.trim();
                if host.is_empty()
                    || host.len() > 253
                    || !host.is_ascii()
                    || host
                        .bytes()
                        .any(|b| !(b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':')))
                {
                    return Err(err_json(
                        "ERR-CLI-MALFORMED-VALUE-001",
                        "invalid host name in --resolve",
                        ExitIdentity::MALFORMED_VALUE,
                    ));
                }
                let addr: SocketAddr = addr_str.parse().map_err(|_| {
                    err_json(
                        "ERR-CLI-MALFORMED-VALUE-001",
                        "invalid socket address in --resolve",
                        ExitIdentity::MALFORMED_VALUE,
                    )
                })?;
                if addr.port() == 0 {
                    return Err(err_json(
                        "ERR-CLI-MALFORMED-VALUE-001",
                        "--resolve port must be in 1..=65535",
                        ExitIdentity::MALFORMED_VALUE,
                    ));
                }
                resolve_entries.push((host.to_ascii_lowercase(), addr));
            }
            "--timeout-ms" => {
                let s = next_val(&mut i, "--timeout-ms")?;
                timeout_ms = s.parse::<u64>().map_err(|_| {
                    err_json(
                        "ERR-CLI-MALFORMED-VALUE-001",
                        "invalid --timeout-ms integer",
                        ExitIdentity::MALFORMED_VALUE,
                    )
                })?;
            }
            "--priority" => {
                let s = next_val(&mut i, "--priority")?;
                let parsed = s.parse::<i8>().map_err(|_| {
                    err_json(
                        "ERR-CLI-MALFORMED-VALUE-001",
                        "invalid --priority integer (expected ntfy 1..=5 or pushover -2..=2)",
                        ExitIdentity::MALFORMED_VALUE,
                    )
                })?;
                priority = Some(parsed);
            }
            "--principal" => principal = next_val(&mut i, "--principal")?,
            "--json" => {
                if inline.is_some() {
                    return Err(err_json(
                        "ERR-CLI-MALFORMED-VALUE-001",
                        "boolean flag `--json` does not accept an inline value",
                        ExitIdentity::MALFORMED_VALUE,
                    ));
                }
            }
            _ => {
                let safe = crate::redact::redact_argument(raw);
                return Err(err_json(
                    "ERR-CLI-UNKNOWN-OPTION-001",
                    &format!("unknown option `{safe}` for `fss notify {verb}`"),
                    ExitIdentity::UNKNOWN_OPTION,
                ));
            }
        }
        i += 1;
    }

    let channel = ChannelKind::parse(channel_raw.as_deref().unwrap_or("")).map_err(|m| {
        err_json(
            "ERR-CLI-MALFORMED-VALUE-001",
            m,
            ExitIdentity::MALFORMED_VALUE,
        )
    })?;
    let target_id = target_id.ok_or_else(|| {
        err_json(
            "ERR-CLI-MISSING-VALUE-001",
            "`--target-id <id>` is required",
            ExitIdentity::MISSING_VALUE,
        )
    })?;
    let secret_id = SecretId::parse(secret_id_raw.as_deref().ok_or_else(|| {
        err_json(
            "ERR-CLI-MISSING-VALUE-001",
            "`--secret-id <vault-secret-id>` is required",
            ExitIdentity::MISSING_VALUE,
        )
    })?)
    .map_err(|e| err_json(e.error_id(), &e.to_string(), ExitIdentity::MALFORMED_VALUE))?;
    let secondary_secret_id =
        match secondary_secret_raw {
            Some(raw) => Some(SecretId::parse(&raw).map_err(|e| {
                err_json(e.error_id(), &e.to_string(), ExitIdentity::MALFORMED_VALUE)
            })?),
            None => None,
        };
    let disclosure = DisclosureProfile::parse(&disclosure_raw)
        .map_err(|e| err_json(e.code, &e.to_string(), ExitIdentity::MALFORMED_VALUE))?;
    let metadata_approval = parse_opt_digest("--metadata-approval", metadata_approval_raw)?;
    let pin_spki = parse_opt_digest("--pin-spki", pin_spki_raw)?;
    if let Some(pin) = pin_spki
        && (pin.algorithm() != DigestAlgorithm::Sha256
            || pin.bytes() == [0_u8; 32]
            || pin.is_laboratory())
    {
        return Err(err_json(
            "ERR-CLI-MALFORMED-VALUE-001",
            "--pin-spki must be a non-zero non-laboratory SHA-256 digest",
            ExitIdentity::MALFORMED_VALUE,
        ));
    }
    if ca_pem.is_some() && system_roots {
        return Err(err_json(
            "ERR-CLI-MALFORMED-VALUE-001",
            "`--ca-pem` and `--system-roots` are mutually exclusive",
            ExitIdentity::MALFORMED_VALUE,
        ));
    }
    if root.is_some()
        && (event_kind_raw.is_some()
            || event_lifecycle_raw.is_some()
            || event_rev_num.is_some()
            || !event_zones.is_empty())
    {
        return Err(err_json(
            "ERR-CLI-MALFORMED-VALUE-001",
            "cannot combine `--root` with `--event-kind`, `--event-lifecycle`, `--event-revision-num`, or `--zone`; canonical ledger metadata is authoritative",
            ExitIdentity::MALFORMED_VALUE,
        ));
    }
    let approve = parse_opt_digest("--approve", approve_raw)?;
    let event_id = match event_id_raw {
        Some(raw) => Some(EventId::parse(raw).map_err(|_| {
            err_json(
                "ERR-CLI-MALFORMED-VALUE-001",
                "invalid --event-id",
                ExitIdentity::MALFORMED_VALUE,
            )
        })?),
        None => None,
    };
    let event_root = parse_opt_digest("--event-root", event_root_raw)?;
    let event_revision_digest = parse_opt_digest("--event-revision", event_rev_raw)?;
    if let Some(ref kind) = event_kind_raw
        && !matches!(
            kind.as_str(),
            "perimeter_breach"
                | "covert_approach"
                | "sensor_tamper"
                | "unknown_presence"
                | "benign_routine"
                | "unclassified"
        )
    {
        return Err(err_json(
            "ERR-CLI-MALFORMED-VALUE-001",
            "invalid --event-kind (expected canonical EventKind spelling)",
            ExitIdentity::MALFORMED_VALUE,
        ));
    }
    if let Some(ref lifecycle) = event_lifecycle_raw
        && !matches!(
            lifecycle.as_str(),
            "hypothesized"
                | "witnessed"
                | "corroborated"
                | "adjudicated"
                | "alert_delivered"
                | "resolved"
                | "indeterminate"
                | "rejected"
        )
    {
        return Err(err_json(
            "ERR-CLI-MALFORMED-VALUE-001",
            "invalid --event-lifecycle (expected canonical EventState spelling)",
            ExitIdentity::MALFORMED_VALUE,
        ));
    }
    let operation_id = OperationId::parse(op_id_raw.as_deref().ok_or_else(|| {
        err_json(
            "ERR-CLI-MISSING-VALUE-001",
            "`--operation-id <id>` is required",
            ExitIdentity::MISSING_VALUE,
        )
    })?)
    .map_err(|_| {
        err_json(
            "ERR-CLI-MALFORMED-VALUE-001",
            "invalid --operation-id",
            ExitIdentity::MALFORMED_VALUE,
        )
    })?;
    let idempotency_key = IdempotencyKey::parse(idem_raw.as_deref().ok_or_else(|| {
        err_json(
            "ERR-CLI-MISSING-VALUE-001",
            "`--idempotency-key <key>` is required",
            ExitIdentity::MISSING_VALUE,
        )
    })?)
    .map_err(|_| {
        err_json(
            "ERR-CLI-MALFORMED-VALUE-001",
            "invalid --idempotency-key",
            ExitIdentity::MALFORMED_VALUE,
        )
    })?;

    if timeout_ms == 0 || timeout_ms > 60_000 {
        return Err(err_json(
            "ERR-CLI-MALFORMED-VALUE-001",
            "--timeout-ms must be within 1..=60000",
            ExitIdentity::MALFORMED_VALUE,
        ));
    }

    Ok(NotifyOpts {
        channel,
        target_id,
        url,
        topic,
        smtp_host,
        smtp_port,
        smtp_from,
        smtp_to,
        smtp_ehlo,
        secret_id,
        secondary_secret_id,
        disclosure,
        metadata_approval,
        event_id,
        event_root,
        event_revision_digest,
        event_kind: event_kind_raw,
        event_lifecycle: event_lifecycle_raw,
        event_revision_num: event_rev_num,
        event_zones,
        event_summary,
        operation_id,
        idempotency_key,
        ca_pem,
        pin_spki,
        system_roots,
        approve,
        vault_dir,
        passphrase_file,
        effects_journal,
        root,
        resolve_entries,
        timeout_ms,
        principal,
        priority,
    })
}

enum BuiltTarget {
    HttpsWebhook(HttpsWebhookTarget),
    Ntfy(NtfyTarget),
    Pushover(PushoverTarget),
    SmtpTls(SmtpTlsTarget),
}

impl BuiltTarget {
    fn route_digest(&self) -> ContentDigest {
        match self {
            Self::HttpsWebhook(t) => t.route_digest,
            Self::Ntfy(t) => t.route_digest,
            Self::Pushover(t) => t.route_digest,
            Self::SmtpTls(t) => t.route_digest,
        }
    }

    fn secret_scope(&self) -> &fss_vault::SecretScope {
        match self {
            Self::HttpsWebhook(t) => &t.secret_scope,
            Self::Ntfy(t) => &t.secret_scope,
            Self::Pushover(t) => &t.secret_scope,
            Self::SmtpTls(t) => &t.secret_scope,
        }
    }

    fn as_channel_target(&self) -> NotificationChannelTarget<'_> {
        match self {
            Self::HttpsWebhook(t) => NotificationChannelTarget::HttpsWebhook(t),
            Self::Ntfy(t) => NotificationChannelTarget::Ntfy(t),
            Self::Pushover(t) => NotificationChannelTarget::Pushover(t),
            Self::SmtpTls(t) => NotificationChannelTarget::SmtpTls(t),
        }
    }
}

fn load_trust_policy(opts: &NotifyOpts) -> Result<TlsTrustPolicy, (String, ExitIdentity)> {
    let mut policy = if let Some(pem_path) = &opts.ca_pem {
        let meta = fs::symlink_metadata(pem_path).map_err(|err| {
            err_json(
                "ERR-NOTIFY-TLS-CERT-001",
                &format!("cannot stat --ca-pem: {err}"),
                ExitIdentity::RUNTIME_FAILURE,
            )
        })?;
        if meta.file_type().is_symlink()
            || !meta.is_file()
            || meta.len() > MAX_PEM_BUNDLE_BYTES as u64
        {
            return Err(err_json(
                "ERR-NOTIFY-TLS-CERT-001",
                "--ca-pem must be a regular non-symlink file <= 256 KiB",
                ExitIdentity::MALFORMED_VALUE,
            ));
        }
        let mut open_opts = OpenOptions::new();
        open_opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            open_opts.custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK);
        }
        let file = open_opts.open(pem_path).map_err(|err| {
            err_json(
                "ERR-NOTIFY-TLS-CERT-001",
                &format!("cannot open --ca-pem: {err}"),
                ExitIdentity::RUNTIME_FAILURE,
            )
        })?;
        let opened_meta = file.metadata().map_err(|err| {
            err_json(
                "ERR-NOTIFY-TLS-CERT-001",
                &format!("cannot stat --ca-pem: {err}"),
                ExitIdentity::RUNTIME_FAILURE,
            )
        })?;
        if !opened_meta.file_type().is_file() {
            return Err(err_json(
                "ERR-NOTIFY-TLS-CERT-001",
                "--ca-pem must be a regular non-symlink file <= 256 KiB",
                ExitIdentity::MALFORMED_VALUE,
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if (opened_meta.dev(), opened_meta.ino()) != (meta.dev(), meta.ino()) {
                return Err(err_json(
                    "ERR-NOTIFY-TLS-CERT-001",
                    "--ca-pem file identity changed during open (TOCTOU)",
                    ExitIdentity::RUNTIME_FAILURE,
                ));
            }
        }
        let mut pem_bytes = Vec::new();
        file.take((MAX_PEM_BUNDLE_BYTES as u64).saturating_add(1))
            .read_to_end(&mut pem_bytes)
            .map_err(|err| {
                err_json(
                    "ERR-NOTIFY-TLS-CERT-001",
                    &format!("cannot read --ca-pem: {err}"),
                    ExitIdentity::RUNTIME_FAILURE,
                )
            })?;
        if pem_bytes.len() > MAX_PEM_BUNDLE_BYTES {
            return Err(err_json(
                "ERR-NOTIFY-TLS-CERT-001",
                "--ca-pem exceeds 256 KiB bound",
                ExitIdentity::MALFORMED_VALUE,
            ));
        }
        let pem = String::from_utf8(pem_bytes).map_err(|_| {
            err_json(
                "ERR-NOTIFY-TLS-CERT-001",
                "--ca-pem must be valid UTF-8 PEM text",
                ExitIdentity::MALFORMED_VALUE,
            )
        })?;
        TlsTrustPolicy::from_pem_bundle(&pem).map_err(|err| {
            err_json(
                err.error_code(),
                &err.to_string(),
                ExitIdentity::MALFORMED_VALUE,
            )
        })?
    } else if opts.system_roots {
        TlsTrustPolicy::from_system_roots().map_err(|err| {
            err_json(
                err.error_code(),
                &err.to_string(),
                ExitIdentity::RUNTIME_FAILURE,
            )
        })?
    } else if let Some(pin) = opts.pin_spki {
        TlsTrustPolicy::from_pinned_leaf_spki(pin)
    } else {
        return Err(err_json(
            "ERR-NOTIFY-TLS-CERT-001",
            "explicit TLS 1.3 trust anchor required: supply `--ca-pem <file>`, `--pin-spki <sha256>`, or `--system-roots`",
            ExitIdentity::MISSING_VALUE,
        ));
    };
    if let Some(pin) = opts.pin_spki
        && (opts.ca_pem.is_some() || opts.system_roots)
    {
        policy = policy.with_pinned_leaf_spki(pin);
    }
    Ok(policy)
}

fn build_target(
    opts: &NotifyOpts,
    trust: TlsTrustPolicy,
) -> Result<BuiltTarget, (String, ExitIdentity)> {
    match opts.channel {
        ChannelKind::HttpsWebhook => {
            let url = opts.url.as_deref().ok_or_else(|| {
                err_json(
                    "ERR-CLI-MISSING-VALUE-001",
                    "https-webhook requires `--url https://...`",
                    ExitIdentity::MISSING_VALUE,
                )
            })?;
            HttpsWebhookTarget::new(
                &opts.target_id,
                url,
                opts.secret_id.clone(),
                trust,
                opts.disclosure,
                opts.metadata_approval,
                None,
            )
            .map(BuiltTarget::HttpsWebhook)
            .map_err(|e| err_json(e.code, &e.to_string(), ExitIdentity::MALFORMED_VALUE))
        }
        ChannelKind::Ntfy => {
            let url = opts.url.as_deref().ok_or_else(|| {
                err_json(
                    "ERR-CLI-MISSING-VALUE-001",
                    "ntfy requires `--url https://...`",
                    ExitIdentity::MISSING_VALUE,
                )
            })?;
            let topic = opts.topic.as_deref().ok_or_else(|| {
                err_json(
                    "ERR-CLI-MISSING-VALUE-001",
                    "ntfy requires `--topic <topic>`",
                    ExitIdentity::MISSING_VALUE,
                )
            })?;
            let ntfy_priority = match opts.priority {
                None => 4_u8,
                Some(p) => u8::try_from(p).map_err(|_| {
                    err_json(
                        "ERR-NOTIFY-TRANSPORT-001",
                        "ntfy priority must be in 1..=5",
                        ExitIdentity::MALFORMED_VALUE,
                    )
                })?,
            };
            NtfyTarget::new(
                &opts.target_id,
                url,
                topic,
                opts.secret_id.clone(),
                trust,
                opts.disclosure,
                opts.metadata_approval,
                None,
                ntfy_priority,
                Vec::new(),
            )
            .map(BuiltTarget::Ntfy)
            .map_err(|e| err_json(e.code, &e.to_string(), ExitIdentity::MALFORMED_VALUE))
        }
        ChannelKind::Pushover => {
            let url = opts
                .url
                .as_deref()
                .unwrap_or("https://api.pushover.net/1/messages.json");
            let user_secret_id = opts.secondary_secret_id.clone().ok_or_else(|| {
                err_json(
                    "ERR-CLI-MISSING-VALUE-001",
                    "pushover requires `--secondary-secret-id <user-key-secret-id>`",
                    ExitIdentity::MISSING_VALUE,
                )
            })?;
            let pushover_priority = opts.priority.unwrap_or(0);
            PushoverTarget::new(
                &opts.target_id,
                url,
                opts.secret_id.clone(),
                user_secret_id,
                trust,
                opts.disclosure,
                opts.metadata_approval,
                None,
                pushover_priority,
            )
            .map(BuiltTarget::Pushover)
            .map_err(|e| err_json(e.code, &e.to_string(), ExitIdentity::MALFORMED_VALUE))
        }
        ChannelKind::Smtps | ChannelKind::SmtpStartTls => {
            let host = opts.smtp_host.as_deref().ok_or_else(|| {
                err_json(
                    "ERR-CLI-MISSING-VALUE-001",
                    "smtp requires `--smtp-host <host>`",
                    ExitIdentity::MISSING_VALUE,
                )
            })?;
            let default_port = if opts.channel == ChannelKind::Smtps {
                465
            } else {
                587
            };
            let port = opts.smtp_port.unwrap_or(default_port);
            let from = opts.smtp_from.as_deref().ok_or_else(|| {
                err_json(
                    "ERR-CLI-MISSING-VALUE-001",
                    "smtp requires `--smtp-from <email>`",
                    ExitIdentity::MISSING_VALUE,
                )
            })?;
            let pass_secret = opts.secondary_secret_id.clone().ok_or_else(|| {
                err_json(
                    "ERR-CLI-MISSING-VALUE-001",
                    "smtp requires `--secondary-secret-id <password-secret-id>`",
                    ExitIdentity::MISSING_VALUE,
                )
            })?;
            let mode = if opts.channel == ChannelKind::Smtps {
                SmtpSecurityMode::ImplicitTls
            } else {
                SmtpSecurityMode::StartTls
            };
            SmtpTlsTarget::new(
                &opts.target_id,
                host,
                port,
                mode,
                &opts.smtp_ehlo,
                from,
                opts.smtp_to.clone(),
                opts.secret_id.clone(),
                pass_secret,
                trust,
                opts.disclosure,
                opts.metadata_approval,
                None,
            )
            .map(BuiltTarget::SmtpTls)
            .map_err(|e| err_json(e.code, &e.to_string(), ExitIdentity::MALFORMED_VALUE))
        }
    }
}

fn read_canonical_event(
    root: &Path,
    event_id: &EventId,
    opts: &NotifyOpts,
    control: &crate::RequestControl<'_>,
) -> Result<fss_reference::agent_orient::RetainedEvent, (String, ExitIdentity)> {
    if control.is_cancelled() {
        return Err(cancelled_notify());
    }
    let cancelled = || control.is_cancelled();
    let snapshot = fss_reference::agent_orient::read_deployment_cancellable(
        root,
        &fss_reference::agent_orient::OrientLimits::default(),
        &cancelled,
    )
    .map_err(|err| {
        if control.is_cancelled() {
            cancelled_notify()
        } else {
            err_json(
                "ERR-NOTIFY-EVENT-READ-001",
                &format!("failed reading canonical deployment ledger at --root: {err:?}"),
                ExitIdentity::RUNTIME_FAILURE,
            )
        }
    })?;
    if control.is_cancelled() {
        return Err(cancelled_notify());
    }
    let retained = snapshot
        .events
        .into_iter()
        .find(|row| row.event.event_id == *event_id)
        .ok_or_else(|| {
            err_json(
                "ERR-NOTIFY-EVENT-NOT-FOUND-001",
                &format!(
                    "event `{}` not found in canonical deployment ledger",
                    event_id.as_str()
                ),
                ExitIdentity::MALFORMED_VALUE,
            )
        })?;
    if let Some(expected_root) = opts.event_root
        && expected_root != retained.event_root
    {
        return Err(err_json(
            "ERR-NOTIFY-EVENT-MISMATCH-001",
            "--event-root does not match committed ledger event root",
            ExitIdentity::AGENT_REFUSED,
        ));
    }
    if let Some(expected_rev) = opts.event_revision_digest
        && expected_rev != retained.revision_digest
    {
        return Err(err_json(
            "ERR-NOTIFY-EVENT-MISMATCH-001",
            "--event-revision does not match committed ledger revision digest",
            ExitIdentity::AGENT_REFUSED,
        ));
    }
    Ok(retained)
}

fn format_honest_ledger_summary(
    lifecycle: &str,
    kind: &str,
    event_id: &EventId,
    custom: Option<&str>,
) -> String {
    if lifecycle == "corroborated" {
        custom.map_or_else(
            || format!("Corroborated {kind} event {}", event_id.as_str()),
            ToOwned::to_owned,
        )
    } else {
        let prefix = format!("[UNCORROBORATED · {lifecycle}] ");
        match custom {
            Some(text) if text.starts_with(&prefix) => text.to_owned(),
            Some(text) => format!("{prefix}{text}"),
            None => format!("{prefix}{kind} event {}", event_id.as_str()),
        }
    }
}

fn format_honest_standalone_summary(
    lifecycle: &str,
    kind: &str,
    event_id: &EventId,
    custom: Option<&str>,
) -> String {
    let prefix = format!("[UNVERIFIED · {lifecycle}] ");
    match custom {
        Some(text) if text.starts_with(&prefix) => text.to_owned(),
        Some(text) => format!("{prefix}{text}"),
        None => format!("{prefix}{kind} event {}", event_id.as_str()),
    }
}

fn build_payload(
    opts: &NotifyOpts,
    control: &crate::RequestControl<'_>,
) -> Result<NotifyPayload, (String, ExitIdentity)> {
    let fallback_root = opts
        .event_root
        .unwrap_or_else(|| ContentDigest::sha256(opts.target_id.as_bytes()));
    let fallback_rev = opts.event_revision_digest.unwrap_or(fallback_root);

    let (event_root, event_revision_digest, event_metadata) = match opts.disclosure {
        DisclosureProfile::ReferencesV1 => {
            if let Some(ref event_id) = opts.event_id {
                let Some(ref root) = opts.root else {
                    return Err(err_json(
                        "ERR-CLI-MISSING-VALUE-001",
                        "`--event-id` with `references-v1` requires `--root <deployment-dir>` to bind canonical event digests",
                        ExitIdentity::MISSING_VALUE,
                    ));
                };
                let retained = read_canonical_event(root, event_id, opts, control)?;
                (retained.event_root, retained.revision_digest, None)
            } else {
                (fallback_root, fallback_rev, None)
            }
        }
        DisclosureProfile::EventMetadataV1 | DisclosureProfile::EventMetadataVisualV1 => {
            let event_id = opts.event_id.clone().ok_or_else(|| {
                err_json(
                    "ERR-NOTIFY-DISCLOSURE-001",
                    "event-metadata disclosure requires `--event-id <id>`",
                    ExitIdentity::MISSING_VALUE,
                )
            })?;
            if let Some(ref root) = opts.root {
                let retained = read_canonical_event(root, &event_id, opts, control)?;
                let kind = retained.event.kind.as_str().to_owned();
                let lifecycle = retained.event.state.as_str().to_owned();
                let summary = format_honest_ledger_summary(
                    &lifecycle,
                    &kind,
                    &event_id,
                    opts.event_summary.as_deref(),
                );
                (
                    retained.event_root,
                    retained.revision_digest,
                    Some(NotifyEventMetadata {
                        event_id,
                        revision: retained.event.revision,
                        kind,
                        lifecycle,
                        zone_ids: retained.event.zone_ids,
                        summary,
                    }),
                )
            } else {
                // Standalone journal mode (no --root ledger to inspect): never fabricate
                // `"corroborated"` unless the caller explicitly declares it, and always preserve
                // the explicit `[UNVERIFIED · <lifecycle>] ` prefix.
                let kind = opts
                    .event_kind
                    .clone()
                    .unwrap_or_else(|| "unclassified".to_owned());
                let lifecycle = opts
                    .event_lifecycle
                    .clone()
                    .unwrap_or_else(|| "hypothesized".to_owned());
                let summary = format_honest_standalone_summary(
                    &lifecycle,
                    &kind,
                    &event_id,
                    opts.event_summary.as_deref(),
                );
                (
                    fallback_root,
                    fallback_rev,
                    Some(NotifyEventMetadata {
                        event_id,
                        revision: opts.event_revision_num.unwrap_or(1),
                        kind,
                        lifecycle,
                        zone_ids: opts.event_zones.clone(),
                        summary,
                    }),
                )
            }
        }
    };
    let payload = NotifyPayload {
        operation_id: opts.operation_id.clone(),
        idempotency_key: opts.idempotency_key.clone(),
        event_root,
        event_revision_digest,
        channel: opts.channel.as_str().to_owned(),
        event_metadata,
        visual_attachment: None,
    };
    payload
        .validate_for_profile(opts.disclosure)
        .map_err(|e| err_json(e.code, &e.to_string(), ExitIdentity::MALFORMED_VALUE))?;
    Ok(payload)
}

fn compute_cli_approval(
    opts: &NotifyOpts,
    payload: &NotifyPayload,
    route_digest: ContentDigest,
    trust_digest: ContentDigest,
) -> ContentDigest {
    let mut enc = CanonicalEncoder::new();
    enc.text("fss.canonical.v1");
    enc.text(NOTIFY_CLI_APPROVAL_DOMAIN);
    enc.text(opts.channel.as_str());
    enc.text(&opts.target_id);
    enc.digest(route_digest);
    enc.digest(trust_digest);
    enc.bool(opts.system_roots);
    let mut sorted_resolves: Vec<(&str, String)> = opts
        .resolve_entries
        .iter()
        .map(|(host, addr)| (host.as_str(), addr.to_string()))
        .collect();
    sorted_resolves.sort();
    sorted_resolves.dedup();
    enc.u64(sorted_resolves.len() as u64);
    for (host, addr) in sorted_resolves {
        enc.text(host);
        enc.text(&addr);
    }
    enc.text(opts.operation_id.as_str());
    enc.text(opts.idempotency_key.as_str());
    enc.digest(payload.event_root);
    enc.digest(payload.event_revision_digest);
    enc.text(opts.disclosure.as_str());
    enc.digest(compute_notification_request_digest(payload, route_digest));
    enc.text(&opts.principal);
    enc.u64(opts.timeout_ms);
    ContentDigest::sha256(&enc.finish())
}

fn exec_preview(args: &[ArgToken], control: &crate::RequestControl<'_>) -> (String, ExitIdentity) {
    let opts = match parse_notify_opts("preview", args) {
        Ok(o) => o,
        Err(e) => return e,
    };
    let trust = match load_trust_policy(&opts) {
        Ok(t) => t,
        Err(e) => return e,
    };
    let trust_digest = trust.digest();
    let target = match build_target(&opts, trust) {
        Ok(t) => t,
        Err(e) => return e,
    };
    let payload = match build_payload(&opts, control) {
        Ok(p) => p,
        Err(e) => return e,
    };
    let route_digest = target.route_digest();
    let request_digest = compute_notification_request_digest(&payload, route_digest);
    let approval_digest = compute_cli_approval(&opts, &payload, route_digest, trust_digest);
    let mut approve_cmd = format!(
        "fss notify dispatch --channel {} --target-id {} --secret-id {} --operation-id {} --idempotency-key {} --approve {} --effects-journal <journal-path> --vault-dir <vault-dir> --passphrase-file <0600-file>",
        opts.channel.as_str(),
        opts.target_id,
        opts.secret_id.as_str(),
        opts.operation_id.as_str(),
        opts.idempotency_key.as_str(),
        approval_digest.to_text(),
    );
    if opts.system_roots {
        approve_cmd.push_str(" --system-roots");
    }
    let mut canonical_resolves: Vec<(&str, String)> = opts
        .resolve_entries
        .iter()
        .map(|(host, addr)| (host.as_str(), addr.to_string()))
        .collect();
    canonical_resolves.sort();
    canonical_resolves.dedup();
    for (host, addr) in canonical_resolves {
        approve_cmd.push_str(&format!(" --resolve {host}={addr}"));
    }
    approve_cmd.push_str(" --json");
    (
        object(&[
            ("schema", string(NOTIFY_CLI_RESPONSE_SCHEMA)),
            ("action", string("preview")),
            ("network_io_executed", "false".to_owned()),
            ("channel", string(opts.channel.as_str())),
            ("target_id", string(&opts.target_id)),
            ("disclosure_profile", string(opts.disclosure.as_str())),
            ("tls_trust_digest", string(&trust_digest.to_text())),
            ("route_digest", string(&route_digest.to_text())),
            ("request_digest", string(&request_digest.to_text())),
            ("approval_digest", string(&approval_digest.to_text())),
            ("approve_command", string(&approve_cmd)),
        ]),
        ExitIdentity::SUCCESS,
    )
}

fn exec_dispatch(args: &[ArgToken], control: &crate::RequestControl<'_>) -> (String, ExitIdentity) {
    let opts = match parse_notify_opts("dispatch", args) {
        Ok(o) => o,
        Err(e) => return e,
    };
    let trust = match load_trust_policy(&opts) {
        Ok(t) => t,
        Err(e) => return e,
    };
    let trust_digest = trust.digest();
    let target = match build_target(&opts, trust) {
        Ok(t) => t,
        Err(e) => return e,
    };
    let payload = match build_payload(&opts, control) {
        Ok(p) => p,
        Err(e) => return e,
    };
    let route_digest = target.route_digest();
    let expected_approval = compute_cli_approval(&opts, &payload, route_digest, trust_digest);
    let Some(supplied_approval) = opts.approve else {
        return err_json(
            "ERR-NOTIFY-APPROVAL-REQUIRED-001",
            &format!(
                "missing `--approve {}`; run `fss notify preview` first",
                expected_approval.to_text()
            ),
            ExitIdentity::AGENT_REFUSED,
        );
    };
    if supplied_approval != expected_approval {
        return err_json(
            "ERR-NOTIFY-APPROVAL-MISMATCH-001",
            &format!(
                "`--approve` digest does not match canonical preview approval {}",
                expected_approval.to_text()
            ),
            ExitIdentity::AGENT_REFUSED,
        );
    }

    let journal_path = match (&opts.effects_journal, &opts.root) {
        (Some(path), None) => path.clone(),
        (None, Some(root)) => {
            if let Ok(root_meta) = fs::symlink_metadata(root)
                && (root_meta.file_type().is_symlink() || !root_meta.file_type().is_dir())
            {
                return err_json(
                    "ERR-NOTIFY-TRANSPORT-001",
                    "--root must be a real non-symlink directory",
                    ExitIdentity::RUNTIME_FAILURE,
                );
            }
            let effects_dir = root.join("effects");
            match fs::symlink_metadata(&effects_dir) {
                Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_dir() => {
                    return err_json(
                        "ERR-NOTIFY-TRANSPORT-001",
                        "refusing to open durable effect journal under symlinked or non-directory `effects` parent",
                        ExitIdentity::RUNTIME_FAILURE,
                    );
                }
                Ok(_) => {}
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                    if let Err(mkdir_err) = fs::create_dir_all(&effects_dir) {
                        return err_json(
                            "ERR-NOTIFY-TRANSPORT-001",
                            &format!("failed creating effects journal directory: {mkdir_err}"),
                            ExitIdentity::RUNTIME_FAILURE,
                        );
                    }
                    if let Ok(post_meta) = fs::symlink_metadata(&effects_dir)
                        && (post_meta.file_type().is_symlink() || !post_meta.file_type().is_dir())
                    {
                        return err_json(
                            "ERR-NOTIFY-TRANSPORT-001",
                            "refusing to open durable effect journal under symlinked or non-directory `effects` parent",
                            ExitIdentity::RUNTIME_FAILURE,
                        );
                    }
                }
                Err(err) => {
                    return err_json(
                        "ERR-NOTIFY-TRANSPORT-001",
                        &format!("failed inspecting effects journal directory: {err}"),
                        ExitIdentity::RUNTIME_FAILURE,
                    );
                }
            }
            effects_dir.join("journal.fssj")
        }
        (None, None) => {
            return err_json(
                "ERR-NOTIFY-JOURNAL-REQUIRED-001",
                "dispatch requires --effects-journal <path> or --root <deployment-root> for durable idempotency",
                ExitIdentity::MISSING_VALUE,
            );
        }
        (Some(_), Some(_)) => {
            return err_json(
                "ERR-CLI-MALFORMED-VALUE-001",
                "select exactly one of --effects-journal or --root",
                ExitIdentity::MALFORMED_VALUE,
            );
        }
    };
    if control.is_cancelled() {
        return cancelled_notify();
    }

    // The journal owns its lock and performs recovery and all writes through that same handle.
    // Aliases of this file cannot dispatch concurrently, and custody is checked before secrets.
    let mut journal = match DurableEffectJournal::open_exclusive(&journal_path) {
        Ok(journal) => journal,
        Err(error) => {
            return err_json(
                "ERR-NOTIFY-TRANSPORT-001",
                &format!("failed opening exclusive durable effect journal: {error}"),
                ExitIdentity::RUNTIME_FAILURE,
            );
        }
    };
    if control.is_cancelled() {
        return cancelled_notify();
    }

    let Some(vault_dir) = &opts.vault_dir else {
        return err_json(
            "ERR-NOTIFY-VAULT-001",
            "`--vault-dir <dir>` is required to fetch scoped relay credentials",
            ExitIdentity::MISSING_VALUE,
        );
    };
    let Some(pass_file) = &opts.passphrase_file else {
        return err_json(
            "ERR-NOTIFY-VAULT-001",
            "`--passphrase-file <0600-file>` is required to unlock the vault",
            ExitIdentity::MISSING_VALUE,
        );
    };
    let passphrase = match read_secret_file_0600(pass_file, false) {
        Ok(p) => p,
        Err(e) => return e,
    };
    if control.is_cancelled() {
        return cancelled_notify();
    }
    let mut vault = LocalEncryptedVault::open(vault_dir);
    if let Err(err) = vault.unlock(&passphrase) {
        return err_json(
            err.error_id(),
            &err.to_string(),
            ExitIdentity::RUNTIME_FAILURE,
        );
    }
    if control.is_cancelled() {
        vault.lock();
        return cancelled_notify();
    }
    let secret_cx = match build_secret_cx(
        &opts.principal,
        opts.operation_id.as_str(),
        &[CAP_SECRET_READ_001],
        target.secret_scope().clone(),
    ) {
        Ok(cx) => cx,
        Err(e) => {
            vault.lock();
            return e;
        }
    };

    let now = current_timestamp_ns();
    let cancelled = || control.is_cancelled();
    let deadline = match NotifyDeadlineCx::new(now, Duration::from_millis(opts.timeout_ms)) {
        Ok(d) => d.with_cancellation_probe(&cancelled),
        Err(err) => {
            vault.lock();
            return err_json(err.code, &err.to_string(), ExitIdentity::MALFORMED_VALUE);
        }
    };
    let mut pinned_dns = PinnedDnsResolver::new();
    let mut canonical_resolves: Vec<(String, String, SocketAddr)> = opts
        .resolve_entries
        .iter()
        .map(|(host, addr)| (host.clone(), addr.to_string(), *addr))
        .collect();
    canonical_resolves.sort_by(|a, b| (&a.0, &a.1).cmp(&(&b.0, &b.1)));
    canonical_resolves.dedup_by(|a, b| a.0 == b.0 && a.1 == b.1);
    for (host, _, addr) in canonical_resolves {
        pinned_dns = pinned_dns.with_entry(host, addr);
    }
    let dns: &dyn DnsResolver = if opts.resolve_entries.is_empty() {
        &SystemDnsResolver
    } else {
        &pinned_dns
    };
    let mut entropy = OsEntropy::new();
    let limits = NotifyLimits::default();
    // Hash the full identity: replacing ':' with '-' aliases distinct operations, and a shared
    // fallback obligation aliases every long operation ID.
    let ob_id = match ObligationId::parse(format!(
        "ob:notify:{}",
        ContentDigest::sha256(opts.operation_id.as_str().as_bytes()).to_text()
    )) {
        Ok(id) => id,
        Err(_) => {
            vault.lock();
            return err_json(
                "ERR-CLI-MALFORMED-VALUE-001",
                "failed to derive canonical notification obligation identifier",
                ExitIdentity::MALFORMED_VALUE,
            );
        }
    };

    if let Err(err) = deadline.remaining(false) {
        vault.lock();
        return err_json(err.code, &err.to_string(), ExitIdentity::RUNTIME_FAILURE);
    }
    if journal.store_pin().is_some() && !journal.store_pin_is_current() {
        vault.lock();
        return err_json(
            "ERR-NOTIFY-TRANSPORT-001",
            "durable effect journal changed after acquiring its dispatch lease",
            ExitIdentity::RUNTIME_FAILURE,
        );
    }
    if let Err(err) = deadline.remaining(false) {
        vault.lock();
        return err_json(err.code, &err.to_string(), ExitIdentity::RUNTIME_FAILURE);
    }
    // Revalidate the exact intent, including the approval precondition, on a prepared retry.
    // Other states go directly to the driver's terminal/indeterminate resend refusal.
    if journal
        .operation(&opts.operation_id)
        .is_none_or(|operation| operation.state == EffectState::Prepared)
        && let Err(err) = prepare_notification_effect(
            &mut journal,
            &payload,
            route_digest,
            expected_approval,
            ob_id,
            now,
        )
    {
        vault.lock();
        return err_json(err.code, &err.to_string(), ExitIdentity::RUNTIME_FAILURE);
    }
    let outcome = dispatch_prepared_notification(
        &mut journal,
        target.as_channel_target(),
        &payload,
        &vault,
        &secret_cx,
        dns,
        &deadline,
        limits,
        &mut entropy,
    );
    vault.lock();

    match outcome {
        Ok(dispatched) => (
            object(&[
                ("schema", string(NOTIFY_CLI_RESPONSE_SCHEMA)),
                ("action", string("dispatch")),
                ("durable_journal", "true".to_owned()),
                ("channel", string(opts.channel.as_str())),
                ("target_id", string(&opts.target_id)),
                ("operation_id", string(opts.operation_id.as_str())),
                (
                    "effect_state",
                    string(dispatched.operation_receipt.state.as_str()),
                ),
                ("route_digest", string(&route_digest.to_text())),
                (
                    "delivery_receipt_digest",
                    string(
                        &dispatched
                            .delivery_receipt
                            .observation
                            .observation_digest
                            .to_text(),
                    ),
                ),
                (
                    "response_status_code",
                    dispatched
                        .delivery_receipt
                        .observation
                        .protocol_status
                        .to_string(),
                ),
                (
                    "peer_spki_sha256",
                    string(
                        &dispatched
                            .delivery_receipt
                            .observation
                            .tls_peer_spki_sha256
                            .to_text(),
                    ),
                ),
            ]),
            ExitIdentity::SUCCESS,
        ),
        Err(err) => err_json(err.code, &err.to_string(), ExitIdentity::RUNTIME_FAILURE),
    }
}

fn cancelled_notify() -> (String, ExitIdentity) {
    err_json(
        "ERR-CLI-READ-CANCELLED-001",
        "notify operation cancelled before dispatch",
        ExitIdentity::RUNTIME_FAILURE,
    )
}

fn parse_opt_digest(
    flag: &str,
    raw: Option<String>,
) -> Result<Option<ContentDigest>, (String, ExitIdentity)> {
    match raw {
        None => Ok(None),
        Some(s) => ContentDigest::parse(&s).map(Some).map_err(|_| {
            err_json(
                "ERR-CLI-MALFORMED-VALUE-001",
                &format!("{flag} must be a canonical `sha256:<hex>` digest"),
                ExitIdentity::MALFORMED_VALUE,
            )
        }),
    }
}

fn err_json(code: &str, message: &str, exit: ExitIdentity) -> (String, ExitIdentity) {
    (
        object(&[
            ("schema", string("fss.notify_error.v1")),
            ("error_id", string(code)),
            ("message", string(message)),
        ]),
        exit,
    )
}

#[cfg(test)]
mod metadata_tests {
    use super::*;

    fn toks(items: &[&str]) -> Vec<ArgToken> {
        items
            .iter()
            .enumerate()
            .map(|(i, s)| ArgToken::new(i, (*s).to_owned()))
            .collect()
    }

    #[test]
    fn standalone_notify_defaults_honestly_instead_of_fabricating_corroborated()
    -> Result<(), Box<dyn std::error::Error>> {
        let pin = ContentDigest::sha256(b"leaf-spki").to_text();
        let meta_app = ContentDigest::sha256(b"meta-ok").to_text();
        let opts = parse_notify_opts(
            "preview",
            &toks(&[
                "--channel",
                "https-webhook",
                "--target-id",
                "hook-1",
                "--url",
                "https://hooks.example.test/a",
                "--secret-id",
                "secret:webhook:h1",
                "--operation-id",
                "op:n:1",
                "--idempotency-key",
                "idem:n:1",
                "--pin-spki",
                &pin,
                "--disclosure",
                "event-metadata-v1",
                "--metadata-approval",
                &meta_app,
                "--event-id",
                "evt:1",
            ]),
        )
        .map_err(|(m, _)| m)?;
        let control = crate::RequestControl::uncancelled();
        let payload = build_payload(&opts, &control).map_err(|(m, _)| m)?;
        let meta = payload.event_metadata.ok_or("missing event_metadata")?;
        assert_eq!(meta.kind, "unclassified");
        assert_eq!(meta.lifecycle, "hypothesized");
        assert!(meta.summary.contains("[UNVERIFIED"));

        // Explicit flags propagate accurately and invalid kind is rejected fail-closed.
        let opts2 = parse_notify_opts(
            "preview",
            &toks(&[
                "--channel",
                "https-webhook",
                "--target-id",
                "hook-1",
                "--url",
                "https://hooks.example.test/a",
                "--secret-id",
                "secret:webhook:h1",
                "--operation-id",
                "op:n:2",
                "--idempotency-key",
                "idem:n:2",
                "--pin-spki",
                &pin,
                "--disclosure",
                "event-metadata-v1",
                "--metadata-approval",
                &meta_app,
                "--event-id",
                "evt:2",
                "--event-kind",
                "perimeter_breach",
                "--event-lifecycle",
                "witnessed",
                "--event-revision-num",
                "3",
                "--zone",
                "zone:driveway",
                "--summary",
                "custom text",
            ]),
        )
        .map_err(|(m, _)| m)?;
        let meta2 = build_payload(&opts2, &control)
            .map_err(|(m, _)| m)?
            .event_metadata
            .ok_or("missing meta2")?;
        assert_eq!(meta2.kind, "perimeter_breach");
        assert_eq!(meta2.lifecycle, "witnessed");
        assert_eq!(meta2.revision, 3);
        assert_eq!(meta2.zone_ids, vec!["zone:driveway".to_owned()]);
        assert_eq!(meta2.summary, "[UNVERIFIED · witnessed] custom text");
        assert_eq!(
            format_honest_ledger_summary(
                "witnessed",
                "perimeter_breach",
                &EventId::parse("evt:2")?,
                Some("custom text"),
            ),
            "[UNCORROBORATED · witnessed] custom text"
        );

        let bad = parse_notify_opts(
            "preview",
            &toks(&[
                "--channel",
                "https-webhook",
                "--target-id",
                "hook-1",
                "--url",
                "https://hooks.example.test/a",
                "--secret-id",
                "secret:webhook:h1",
                "--operation-id",
                "op:n:3",
                "--idempotency-key",
                "idem:n:3",
                "--pin-spki",
                &pin,
                "--event-kind",
                "bogus_kind",
            ]),
        );
        assert!(bad.is_err());
        Ok(())
    }

    #[test]
    fn cli_approval_binds_trust_digest_system_roots_and_sorted_resolve_entries()
    -> Result<(), Box<dyn std::error::Error>> {
        let pin_a = ContentDigest::sha256(b"leaf-spki-a");
        let pin_b = ContentDigest::sha256(b"leaf-spki-b");
        let pin_a_str = pin_a.to_text();
        let control = crate::RequestControl::uncancelled();

        let base_opts = parse_notify_opts(
            "preview",
            &toks(&[
                "--channel",
                "https-webhook",
                "--target-id",
                "hook-1",
                "--url",
                "https://hooks.example.test/a",
                "--secret-id",
                "secret:webhook:h1",
                "--operation-id",
                "op:bind:1",
                "--idempotency-key",
                "idem:bind:1",
                "--pin-spki",
                &pin_a_str,
            ]),
        )
        .map_err(|(m, _)| m)?;
        let payload = build_payload(&base_opts, &control).map_err(|(m, _)| m)?;
        let trust_a = TlsTrustPolicy::from_pinned_leaf_spki(pin_a);
        let trust_b = TlsTrustPolicy::from_pinned_leaf_spki(pin_b);
        let route_digest = ContentDigest::sha256(b"route-fixed");

        let app_a = compute_cli_approval(&base_opts, &payload, route_digest, trust_a.digest());
        let app_b = compute_cli_approval(&base_opts, &payload, route_digest, trust_b.digest());
        assert_ne!(app_a, app_b, "approval must change when TLS trust changes");

        let mut sys_opts = parse_notify_opts(
            "preview",
            &toks(&[
                "--channel",
                "https-webhook",
                "--target-id",
                "hook-1",
                "--url",
                "https://hooks.example.test/a",
                "--secret-id",
                "secret:webhook:h1",
                "--operation-id",
                "op:bind:1",
                "--idempotency-key",
                "idem:bind:1",
                "--pin-spki",
                &pin_a_str,
                "--system-roots",
            ]),
        )
        .map_err(|(m, _)| m)?;
        let app_sys = compute_cli_approval(&sys_opts, &payload, route_digest, trust_a.digest());
        assert_ne!(app_a, app_sys, "approval must bind system_roots flag");

        // Adding --resolve alters approval; order of --resolve entries is canonicalized.
        sys_opts.resolve_entries = vec![
            ("b.example.test".to_owned(), "192.0.2.2:443".parse()?),
            ("a.example.test".to_owned(), "192.0.2.1:443".parse()?),
        ];
        let app_res1 = compute_cli_approval(&sys_opts, &payload, route_digest, trust_a.digest());
        assert_ne!(app_sys, app_res1, "approval must bind --resolve entries");
        sys_opts.resolve_entries.reverse();
        let app_res2 = compute_cli_approval(&sys_opts, &payload, route_digest, trust_a.digest());
        assert_eq!(app_res1, app_res2, "sorted --resolve entries must match");

        // Reject --ca-pem + --system-roots, --system-roots=false, --root + --event-kind,
        // and references-v1 --event-id without --root.
        let ca_plus_sys = parse_notify_opts(
            "preview",
            &toks(&[
                "--channel",
                "https-webhook",
                "--target-id",
                "h",
                "--secret-id",
                "secret:webhook:a",
                "--operation-id",
                "op:1",
                "--idempotency-key",
                "idem:1",
                "--ca-pem",
                "/tmp/ca.pem",
                "--system-roots",
            ]),
        );
        assert!(ca_plus_sys.is_err());
        let sys_false = parse_notify_opts(
            "preview",
            &toks(&[
                "--channel",
                "https-webhook",
                "--target-id",
                "h",
                "--secret-id",
                "secret:webhook:a",
                "--operation-id",
                "op:1",
                "--idempotency-key",
                "idem:1",
                "--system-roots=false",
            ]),
        );
        assert!(sys_false.is_err());
        let root_plus_kind = parse_notify_opts(
            "preview",
            &toks(&[
                "--channel",
                "https-webhook",
                "--target-id",
                "h",
                "--secret-id",
                "secret:webhook:a",
                "--operation-id",
                "op:1",
                "--idempotency-key",
                "idem:1",
                "--pin-spki",
                &pin_a_str,
                "--root",
                "/tmp/deploy",
                "--event-kind",
                "unclassified",
            ]),
        );
        assert!(root_plus_kind.is_err());
        let ref_with_event = parse_notify_opts(
            "preview",
            &toks(&[
                "--channel",
                "https-webhook",
                "--target-id",
                "h",
                "--secret-id",
                "secret:webhook:a",
                "--operation-id",
                "op:1",
                "--idempotency-key",
                "idem:1",
                "--pin-spki",
                &pin_a_str,
                "--event-id",
                "evt:1",
            ]),
        )
        .map_err(|(m, _)| m)?;
        assert!(build_payload(&ref_with_event, &control).is_err());
        Ok(())
    }

    #[test]
    fn unknown_verb_is_redacted_and_pushover_priority_is_wired()
    -> Result<(), Box<dyn std::error::Error>> {
        let control = crate::RequestControl::uncancelled();
        let (out, exit) = execute_notify_command("--token=SuperSecretVerb99", &[], &control);
        assert_eq!(exit, ExitIdentity::UNKNOWN_COMMAND);
        assert!(!out.contains("SuperSecretVerb99"), "{out}");
        assert!(out.contains("[REDACTED]"), "{out}");

        let pin = ContentDigest::sha256(b"pushover-spki").to_text();
        let base_args = [
            "--channel",
            "pushover",
            "--target-id",
            "po-1",
            "--secret-id",
            "secret:relay:app",
            "--secondary-secret-id",
            "secret:relay:user",
            "--operation-id",
            "op:po:1",
            "--idempotency-key",
            "idem:po:1",
            "--pin-spki",
            &pin,
        ];
        let (def_out, def_exit) = execute_notify_command("preview", &toks(&base_args), &control);
        assert_eq!(def_exit, ExitIdentity::SUCCESS, "{def_out}");

        let mut high_args = base_args.to_vec();
        high_args.extend(["--priority", "-2"]);
        let (neg_out, neg_exit) = execute_notify_command("preview", &toks(&high_args), &control);
        assert_eq!(neg_exit, ExitIdentity::SUCCESS, "{neg_out}");
        assert_ne!(
            def_out, neg_out,
            "pushover priority must change route/approval digest"
        );

        let mut bad_args = base_args.to_vec();
        bad_args.extend(["--priority", "4"]);
        let (_, bad_exit) = execute_notify_command("preview", &toks(&bad_args), &control);
        assert_eq!(bad_exit, ExitIdentity::MALFORMED_VALUE);
        Ok(())
    }
}
