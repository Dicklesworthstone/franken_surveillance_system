#![forbid(unsafe_code)]
//! Owner-scoped, journaled upload of one independently identified local object.
//!
//! Preparation never contacts a provider. Execution requires the independently
//! retained preparation pin; neither journal bytes nor endpoint discovery grant
//! authority. Provider object completion is not graph closure or retrievability.

#[path = "s3_observation.rs"]
mod observation;
#[path = "s3_resume.rs"]
mod resumption;
#[path = "s3_retrieval.rs"]
mod retrieval;
#[path = "s3_io.rs"]
mod s3_io;
#[path = "s3_verify.rs"]
mod verification;

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use fss_cli::agent_json::{budget, object, string};
use fss_cli::{
    ERR_CLI_DUPLICATE_OPTION, ERR_CLI_INVALID_UNICODE, ERR_CLI_MALFORMED_VALUE,
    ERR_CLI_MISSING_VALUE, ERR_CLI_RUNTIME_FAILURE, ERR_CLI_UNKNOWN_OPTION, ExitIdentity,
};
use fss_core::{
    BudgetVector, ContentDigest, DigestAlgorithm, ObligationState, OperationId, RegionId,
    RegionKind, RegionTree, RootAuthoritySpec, RuntimeGrant, TimestampNs,
};
use fss_object::multipart::{
    MultipartPhase, MultipartRecovery, MultipartSession, TransportCx, TransportOperation,
    UploadIntent, UploadJournalPin,
};
use fss_object::planner::{ChunkPolicy, MIN_PART_SIZE, plan_chunks};
use fss_object::upload_journal::{FileUploadJournal, UploadJournalLimits};
use fss_object::uploader::{StagedUpload, minimum_upload_budget};
use fss_cli::pack_archive_cmd::load_tls_trust_policy_inputs;
use fss_reference::s3_upload::{
    NativeS3Transport, S3AddressingStyle, S3Clock, S3Credentials, S3Endpoint, S3Error, S3Limits,
    S3ObjectLockMode, S3ObjectLockPolicy,
};
use fss_runtime::authority::AuthorityCx;
use fss_runtime::grant::GrantSet;

use s3_io::{RestoreOutputState, ScopedS3Io};

const MAX_SOURCE_BYTES: u64 = 64 * 1024 * 1024;
const MAX_REPORT_BYTES: usize = 16 * 1024;
const LOCAL_RUNTIME_NS: i128 = 600_000_000_000;
const PRINCIPAL: &str = "principal:archive-s3-operator";

pub(super) const HELP: &str = "fss-archive upload-s3-prepare | upload-s3-resume | upload-s3-abort | upload-s3-reconcile | upload-s3-verify | upload-s3-restore\n\
  Required: --source ABSOLUTE_FILE --source-sha256 sha256:HEX --source-bytes U64\n\
            --journal ABSOLUTE_DIR --host HOST[:PORT] --region NAME\n\
            --bucket NAME --key OBJECT_KEY --credentials ABSOLUTE_FILE\n\
            --operation OPERATION_ID --deadline-ns I128\n\
            --max-memory-bytes U64 --max-wire-bytes U64 --max-requests U64\n\
            --max-local-bytes U64 --max-local-operations U64\n\
  Plaintext route: --peer IP:PORT --plaintext-approval sha256:HEX (loopback/private only; --host accepts HOST[:PORT])\n\
  HTTPS TLS 1.3 route: --https [--peer IP:PORT] [--port 1..65535] (--host takes bare HOST without :PORT)\n\
            and >=1 trust anchor: --system-roots | --ca-pem ABSOLUTE_FILE | --pin-spki sha256:HEX\n\
  Optional: --part-bytes U64 (default 5 MiB, maximum 64 MiB)\n\
            --addressing-style path|virtual-hosted (default path)\n\
            --object-lock-mode GOVERNANCE|COMPLIANCE --object-lock-retain-until YYYY-MM-DDTHH:MM:SSZ\n\
  Resume/abort/reconcile/verify/restore additionally require: --minimum-sequence U64 --minimum-root sha256:HEX\n\
  Reconcile/verify/restore additionally require: --observation-operation OPERATION_ID\n\
                                  --observation-receipt NEW_ABSOLUTE_FILE\n\
  Verify/restore after indeterminate completion additionally accepts the paired options:\n\
            --completion-observation ABSOLUTE_FILE\n\
            --completion-observation-sha256 sha256:INDEPENDENT_RECEIPT_DIGEST\n\
  Prepare verifies the complete source and creates a durable pending journal without\n\
  provider contact. Independently retain its journal pin before resume or abort.\n\
  Resume skips acknowledged parts and completes the exact object without overwriting.\n\
  A lost part reply permits one bounded inventory check, then a durable cold reopen.\n\
  Only positive exact evidence permits forward work within the original allowance.\n\
  Abort addresses only known owned staging; an uncertain dispatch is never blindly retried.\n\
  Reconcile observes a locally closed indeterminate completion using a new read-only owner.\n\
  Its deadline and transfer bounds authorize only the new observation; the original upload\n\
  stays closed. The source file is not read. A separate immutable receipt records the result.\n\
  Verify reads a completed object's bounded ranges under fresh read-media authority, checks\n\
  each original part and the independent source digest, and retains a separate immutable\n\
  retrieval receipt. It needs neither the source file nor the original transfer allowance.\n\
  Restore additionally requires --output NEW_ABSOLUTE_FILE. It retains the verified bytes\n\
  under an extra object-sized memory allowance, creates a private output without overwriting,\n\
  verifies local readback and fsyncs the file and directory before writing its receipt.\n\
  Local write failures may leave an incomplete private output; inspect it before retrying.\n\
  Credentials file: access key, secret key, optional session token, one per LF-terminated\n\
  line. The file must be private to its owner. Credential values never enter argv/reports.\n\
  Supports explicitly approved loopback/private HTTP or verified RFC 8446 TLS 1.3 HTTPS\n\
  endpoints with optional DNS lookup and explicit trust anchors. Transfers at most 64 MiB.\n\
  Does not encrypt source bytes, publish an archive graph, or verify replicas.\n\n\
fss-archive verify-s3-object | restore-s3-object\n\
  Required: --object-sha256 sha256:HEX --object-bytes U64\n\
            --host HOST[:PORT] --region NAME --bucket NAME --key OBJECT_KEY\n\
            --credentials ABSOLUTE_FILE --operation OPERATION_ID\n\
            --deadline-ns I128 --receipt NEW_ABSOLUTE_FILE\n\
            --max-memory-bytes U64 --max-wire-bytes U64 --max-requests U64\n\
            --max-local-bytes U64 --max-local-operations U64\n\
  Plaintext route: --peer IP:PORT --plaintext-approval sha256:HEX\n\
  HTTPS TLS 1.3 route: --https [--peer IP:PORT] [--port 1..65535]\n\
            and >=1 trust anchor: --system-roots | --ca-pem ABSOLUTE_FILE | --pin-spki sha256:HEX\n\
  Optional: --addressing-style path|virtual-hosted (default path)\n\
  Reads every byte in bounded signed ranges and verifies the independently retained\n\
  full-object SHA-256 and length. A fresh read owner stores an immutable verification\n\
  receipt; no upload journal is opened or changed. Object reads require media authority.\n\
  Restore additionally requires --output NEW_ABSOLUTE_FILE. It retains the complete\n\
  independently verified object (including empty objects) under an extra object-sized\n\
  memory allowance, then writes a private exclusive output with exact readback and fsync.\n\
  Neither a local source nor an original upload journal is needed. Failed publication\n\
  may leave a private partial output; no existing file is overwritten or cleaned up.\n\
  This proves that one object was readable at that time, not future availability,\n\
  replica count, encryption or archive graph closure.\n";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Command {
    Prepare,
    Resume,
    Abort,
    Reconcile,
    Verify,
    Restore,
}
impl Command {
    fn name(self) -> &'static str {
        match self {
            Self::Prepare => "prepare",
            Self::Resume => "resume",
            Self::Abort => "abort",
            Self::Reconcile => "reconcile",
            Self::Verify => "verify",
            Self::Restore => "restore",
        }
    }
}
pub(super) fn handles(args: &[OsString]) -> bool {
    verification::handles(args)
        || args.first().is_some_and(|value| {
            [
                "upload-s3-prepare",
                "upload-s3-resume",
                "upload-s3-abort",
                "upload-s3-reconcile",
                "upload-s3-verify",
                "upload-s3-restore",
            ]
            .iter()
            .any(|name| value == OsStr::new(name))
        })
}

enum Error {
    Argument(&'static str, &'static str),
    Runtime(&'static str),
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Argument(_, message) | Self::Runtime(message) => f.write_str(message),
        }
    }
}
type Result<T> = std::result::Result<T, Error>;
fn malformed(message: &'static str) -> Error {
    Error::Argument(ERR_CLI_MALFORMED_VALUE, message)
}

struct Options {
    command: Command,
    source: PathBuf,
    source_digest: ContentDigest,
    source_bytes: u64,
    journal: PathBuf,
    credentials: PathBuf,
    endpoint: S3Endpoint,
    operation: OperationId,
    deadline: TimestampNs,
    policy: ChunkPolicy,
    transfer: BudgetVector,
    local: BudgetVector,
    minimum: Option<UploadJournalPin>,
    observation: Option<ObservationOptions>,
    completion_observation: Option<CompletionInput>,
    restore_output: Option<PathBuf>,
}

struct CompletionInput {
    path: PathBuf,
    digest: ContentDigest,
}

struct ObservationOptions {
    operation: OperationId,
    receipt: PathBuf,
}

fn transport_profile_label(endpoint: &S3Endpoint) -> &'static str {
    if endpoint.is_https() {
        "verified_tls13_https_sigv4"
    } else {
        "approved_local_plaintext_sigv4"
    }
}

fn parse_flag_map<'a>(
    args: &'a [OsString],
    allowed_value: &[&str],
    allowed_bool: &[&str],
) -> Result<(BTreeMap<&'a str, &'a OsStr>, BTreeSet<&'a str>)> {
    let max_args = 1 + allowed_value.len() * 2 + allowed_bool.len();
    if args.len() > max_args || args.iter().any(|arg| arg.as_encoded_bytes().len() > 4096) {
        return Err(malformed(
            "command, argument count or argument size refused",
        ));
    }
    let mut values = BTreeMap::new();
    let mut flags = BTreeSet::new();
    let mut i = 1_usize;
    while i < args.len() {
        let key = args[i].to_str().ok_or(Error::Argument(
            ERR_CLI_INVALID_UNICODE,
            "option name must be UTF-8",
        ))?;
        if allowed_bool.contains(&key) {
            if !flags.insert(key) {
                return Err(Error::Argument(
                    ERR_CLI_DUPLICATE_OPTION,
                    "duplicate option",
                ));
            }
            i += 1;
            continue;
        }
        if !allowed_value.contains(&key) {
            return Err(Error::Argument(ERR_CLI_UNKNOWN_OPTION, "unknown option"));
        }
        if values.contains_key(key) {
            return Err(Error::Argument(
                ERR_CLI_DUPLICATE_OPTION,
                "duplicate option",
            ));
        }
        let value = args
            .get(i + 1)
            .filter(|value| {
                !value.is_empty() && !value.to_str().is_some_and(|value| value.starts_with("--"))
            })
            .ok_or(Error::Argument(
                ERR_CLI_MISSING_VALUE,
                "missing option value",
            ))?;
        values.insert(key, value.as_os_str());
        i += 2;
    }
    Ok((values, flags))
}

fn parse_abs_path(raw: &str) -> Result<PathBuf> {
    let path = PathBuf::from(raw);
    if !path.is_absolute()
        || raw.chars().any(char::is_control)
        || path.components().any(|part| {
            matches!(
                part,
                std::path::Component::CurDir | std::path::Component::ParentDir
            )
        })
    {
        return Err(malformed("absolute normalized path required"));
    }
    Ok(path)
}

fn parse_sha256_digest(raw: &str) -> Result<ContentDigest> {
    let value =
        ContentDigest::parse(raw).map_err(|_| malformed("nonzero SHA-256 digest required"))?;
    if value.algorithm() != DigestAlgorithm::Sha256
        || value.is_laboratory()
        || value.bytes() == [0; 32]
    {
        return Err(malformed("nonzero canonical SHA-256 digest required"));
    }
    Ok(value)
}

fn paths_overlap(a: &std::path::Path, b: &std::path::Path) -> bool {
    a.starts_with(b) || b.starts_with(a)
}

fn parse_opt_ca_pem(values: &BTreeMap<&str, &OsStr>) -> Result<Option<PathBuf>> {
    values
        .get("--ca-pem")
        .map(|raw| {
            let text = (*raw).to_str().ok_or(Error::Argument(
                ERR_CLI_INVALID_UNICODE,
                "option value must be UTF-8",
            ))?;
            parse_abs_path(text)
        })
        .transpose()
}

fn parse_s3_endpoint<'a>(
    values: &BTreeMap<&str, &'a OsStr>,
    flags: &BTreeSet<&str>,
    ca_pem_path: Option<&std::path::Path>,
    allow_object_lock: bool,
    require_future_lock: bool,
) -> Result<S3Endpoint> {
    let text = |key: &str| -> Result<&'a str> {
        (*values.get(key).ok_or(Error::Argument(
            ERR_CLI_MISSING_VALUE,
            "required option missing",
        ))?)
        .to_str()
        .ok_or(Error::Argument(
            ERR_CLI_INVALID_UNICODE,
            "option value must be UTF-8",
        ))
    };
    let opt_text = |key: &str| -> Result<Option<&'a str>> {
        values
            .get(key)
            .map(|raw| {
                (*raw).to_str().ok_or(Error::Argument(
                    ERR_CLI_INVALID_UNICODE,
                    "option value must be UTF-8",
                ))
            })
            .transpose()
    };

    let host = text("--host")?;
    let region = text("--region")?;
    let bucket = text("--bucket")?;
    let key = text("--key")?;
    let use_https = flags.contains("--https")
        || flags.contains("--system-roots")
        || values.contains_key("--ca-pem")
        || values.contains_key("--pin-spki");
    let explicit_port = opt_text("--port")?
        .map(|raw| {
            if raw.is_empty()
                || raw.starts_with('0')
                || !raw.bytes().all(|b| b.is_ascii_digit())
            {
                return Err(malformed("--port must be an integer in 1..=65535"));
            }
            let p = raw
                .parse::<u16>()
                .map_err(|_| malformed("--port must be in 1..=65535"))?;
            if p == 0 {
                return Err(malformed("--port must be nonzero"));
            }
            Ok(p)
        })
        .transpose()?;
    let pinned_peer = opt_text("--peer")?
        .map(|raw| {
            raw.parse::<SocketAddr>()
                .map_err(|_| malformed("pinned IP address and port required"))
        })
        .transpose()?;

    let mut endpoint = if use_https {
        if values.contains_key("--plaintext-approval") {
            return Err(malformed(
                "--plaintext-approval cannot be combined with --https",
            ));
        }
        let port = match (pinned_peer, explicit_port) {
            (Some(peer), Some(p)) if peer.port() != p => {
                return Err(malformed("--port conflicts with --peer port"));
            }
            (Some(peer), _) => peer.port(),
            (None, Some(p)) => p,
            (None, None) => 443,
        };
        let pin_spki = opt_text("--pin-spki")?.map(parse_sha256_digest).transpose()?;
        let trust = load_tls_trust_policy_inputs(
            flags.contains("--system-roots"),
            ca_pem_path,
            pin_spki,
        )
        .map_err(|(_, _, exit)| {
            if exit == ExitIdentity::MISSING_VALUE {
                Error::Argument(
                    ERR_CLI_MISSING_VALUE,
                    "--https requires at least one trust anchor (--system-roots, --ca-pem, or --pin-spki)",
                )
            } else if exit == ExitIdentity::RUNTIME_FAILURE {
                Error::Runtime("OS system root CA bundle could not be loaded")
            } else {
                malformed("invalid TLS trust anchor configuration")
            }
        })?;
        S3Endpoint::new_https(pinned_peer, host, port, region, bucket, key, trust)
            .map_err(|_| malformed("HTTPS S3 endpoint configuration refused"))?
    } else {
        if explicit_port.is_some() {
            return Err(malformed("--port requires --https"));
        }
        let peer = pinned_peer.ok_or(Error::Argument(
            ERR_CLI_MISSING_VALUE,
            "required option missing",
        ))?;
        let approval = parse_sha256_digest(text("--plaintext-approval")?)?;
        S3Endpoint::new(peer, host, region, bucket, key, approval)
            .map_err(|_| malformed("local S3 endpoint or explicit plaintext approval refused"))?
    };

    if let Some(raw_style) = opt_text("--addressing-style")? {
        let style = S3AddressingStyle::parse(raw_style)
            .map_err(|_| malformed("invalid --addressing-style (expected path or virtual-hosted)"))?;
        endpoint = endpoint
            .with_addressing_style(style)
            .map_err(|_| malformed("endpoint or bucket incompatible with --addressing-style"))?;
    }

    if allow_object_lock {
        match (
            opt_text("--object-lock-mode")?,
            opt_text("--object-lock-retain-until")?,
        ) {
            (None, None) => {}
            (Some(raw_mode), Some(raw_until)) => {
                let mode = S3ObjectLockMode::parse(raw_mode).map_err(|_| {
                    malformed("invalid --object-lock-mode (expected GOVERNANCE or COMPLIANCE)")
                })?;
                let lock = S3ObjectLockPolicy::new(mode, raw_until).map_err(|_| {
                    malformed(
                        "invalid --object-lock-retain-until (expected YYYY-MM-DDTHH:MM:SSZ)",
                    )
                })?;
                if require_future_lock {
                    let now = wall_now()?;
                    lock.ensure_in_future(now).map_err(|_| {
                        malformed("--object-lock-retain-until must be strictly in the future")
                    })?;
                }
                endpoint = endpoint
                    .with_object_lock(lock)
                    .map_err(|_| malformed("S3 Object Lock policy refused"))?;
            }
            _ => {
                return Err(Error::Argument(
                    ERR_CLI_MISSING_VALUE,
                    "--object-lock-mode and --object-lock-retain-until must be supplied together",
                ));
            }
        }
    }

    Ok(endpoint)
}

fn parse(args: &[OsString]) -> Result<Options> {
    const ALLOWED_VALUE: [&str; 32] = [
        "--source",
        "--source-sha256",
        "--source-bytes",
        "--journal",
        "--peer",
        "--host",
        "--port",
        "--ca-pem",
        "--pin-spki",
        "--addressing-style",
        "--object-lock-mode",
        "--object-lock-retain-until",
        "--region",
        "--bucket",
        "--key",
        "--credentials",
        "--plaintext-approval",
        "--operation",
        "--deadline-ns",
        "--max-memory-bytes",
        "--max-wire-bytes",
        "--max-requests",
        "--max-local-bytes",
        "--max-local-operations",
        "--part-bytes",
        "--minimum-sequence",
        "--minimum-root",
        "--observation-operation",
        "--observation-receipt",
        "--completion-observation",
        "--completion-observation-sha256",
        "--output",
    ];
    const ALLOWED_BOOL: [&str; 2] = ["--https", "--system-roots"];
    if !handles(args) {
        return Err(malformed(
            "command, argument count or argument size refused",
        ));
    }
    let command = match args[0].to_str() {
        Some("upload-s3-prepare") => Command::Prepare,
        Some("upload-s3-resume") => Command::Resume,
        Some("upload-s3-abort") => Command::Abort,
        Some("upload-s3-reconcile") => Command::Reconcile,
        Some("upload-s3-verify") => Command::Verify,
        Some("upload-s3-restore") => Command::Restore,
        _ => return Err(malformed("unknown S3 upload command")),
    };
    let (values, flags) = parse_flag_map(args, &ALLOWED_VALUE, &ALLOWED_BOOL)?;
    let text = |key: &str| -> Result<&str> {
        values
            .get(key)
            .ok_or(Error::Argument(
                ERR_CLI_MISSING_VALUE,
                "required option missing",
            ))?
            .to_str()
            .ok_or(Error::Argument(
                ERR_CLI_INVALID_UNICODE,
                "option value must be UTF-8",
            ))
    };
    let number = |key: &str, minimum: u64, maximum: u64| -> Result<u64> {
        let raw = text(key)?;
        if raw.is_empty() || !raw.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(malformed("bounded unsigned decimal integer required"));
        }
        let value = raw
            .parse::<u64>()
            .map_err(|_| malformed("integer overflow"))?;
        if value < minimum || value > maximum {
            return Err(malformed("numeric bound refused"));
        }
        Ok(value)
    };
    let digest = |key: &str| -> Result<ContentDigest> { parse_sha256_digest(text(key)?) };
    let path = |key: &str| -> Result<PathBuf> { parse_abs_path(text(key)?) };
    let raw_deadline = text("--deadline-ns")?;
    if raw_deadline.is_empty() || !raw_deadline.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(malformed("positive decimal deadline required"));
    }
    let deadline = TimestampNs(
        raw_deadline
            .parse::<i128>()
            .map_err(|_| malformed("deadline overflow"))?,
    );
    if deadline.0 == 0 {
        return Err(malformed("positive deadline required"));
    }
    let minimum = match (
        values.contains_key("--minimum-sequence"),
        values.contains_key("--minimum-root"),
    ) {
        (false, false) if command == Command::Prepare => None,
        (true, true) if command != Command::Prepare => Some(UploadJournalPin {
            sequence: number("--minimum-sequence", 1, 65_536)?,
            root: digest("--minimum-root")?,
        }),
        _ => {
            return Err(malformed(
                "resume, abort, reconcile, verify and restore require an independently retained minimum pin",
            ));
        }
    };
    let ca_pem_path = parse_opt_ca_pem(&values)?;
    let source = path("--source")?;
    let credentials = path("--credentials")?;
    let journal = path("--journal")?;
    if paths_overlap(&source, &credentials)
        || paths_overlap(&source, &journal)
        || paths_overlap(&credentials, &journal)
    {
        return Err(malformed(
            "source, credentials and journal must have separate paths",
        ));
    }
    if let Some(ca_pem) = &ca_pem_path
        && [&source, &credentials, &journal]
            .iter()
            .any(|other| paths_overlap(ca_pem, other))
    {
        return Err(malformed(
            "--ca-pem must be separate from source, credentials and journal",
        ));
    }
    let operation = OperationId::parse(text("--operation")?)
        .map_err(|_| malformed("invalid stable operation identity"))?;
    let observation = if matches!(
        command,
        Command::Reconcile | Command::Verify | Command::Restore
    ) {
        let observation_operation = OperationId::parse(text("--observation-operation")?)
            .map_err(|_| malformed("invalid observation operation identity"))?;
        if observation_operation == operation {
            return Err(malformed(
                "observation requires a distinct operation identity",
            ));
        }
        let receipt = path("--observation-receipt")?;
        if [&source, &credentials, &journal]
            .into_iter()
            .chain(ca_pem_path.iter())
            .any(|other| paths_overlap(&receipt, other))
        {
            return Err(malformed("observation receipt must have a separate path"));
        }
        Some(ObservationOptions {
            operation: observation_operation,
            receipt,
        })
    } else {
        if values.contains_key("--observation-operation")
            || values.contains_key("--observation-receipt")
        {
            return Err(malformed(
                "observation options require upload-s3-reconcile, upload-s3-verify or upload-s3-restore",
            ));
        }
        None
    };
    let completion_observation = match (
        values.contains_key("--completion-observation"),
        values.contains_key("--completion-observation-sha256"),
    ) {
        (false, false) => None,
        (true, true) if matches!(command, Command::Verify | Command::Restore) => {
            let input = path("--completion-observation")?;
            let output = &observation
                .as_ref()
                .ok_or(malformed("retrieval options absent"))?
                .receipt;
            if [&source, &credentials, &journal, output]
                .into_iter()
                .chain(ca_pem_path.iter())
                .any(|other| paths_overlap(&input, other))
            {
                return Err(malformed(
                    "completion observation input must have a separate path",
                ));
            }
            Some(CompletionInput {
                path: input,
                digest: digest("--completion-observation-sha256")?,
            })
        }
        _ => {
            return Err(malformed(
                "paired completion observation input and independent digest require upload-s3-verify or upload-s3-restore",
            ));
        }
    };
    let restore_output = if command == Command::Restore {
        let output = path("--output")?;
        if [&source, &credentials, &journal]
            .into_iter()
            .chain(ca_pem_path.iter())
            .chain(observation.iter().map(|value| &value.receipt))
            .chain(completion_observation.iter().map(|value| &value.path))
            .any(|other| paths_overlap(&output, other))
        {
            return Err(malformed("restore output must have a separate new path"));
        }
        Some(output)
    } else {
        if values.contains_key("--output") {
            return Err(malformed("--output requires upload-s3-restore"));
        }
        None
    };
    // Perform endpoint construction (including `--ca-pem` / `--system-roots` trust I/O) only AFTER
    // all pairwise path-overlap checks succeed.
    let endpoint = parse_s3_endpoint(
        &values,
        &flags,
        ca_pem_path.as_deref(),
        true,
        command == Command::Prepare,
    )?;
    let part_size = if values.contains_key("--part-bytes") {
        number("--part-bytes", MIN_PART_SIZE, MAX_SOURCE_BYTES)?
    } else {
        MIN_PART_SIZE
    };
    let mut transfer = BudgetVector::ZERO;
    transfer.bytes = number("--max-memory-bytes", 1, 1024 * 1024 * 1024)?;
    transfer.network_bytes = number("--max-wire-bytes", 1, 1024 * 1024 * 1024)?;
    transfer.storage_operations = number(
        "--max-requests",
        if matches!(
            command,
            Command::Reconcile | Command::Verify | Command::Restore
        ) {
            1
        } else {
            4
        },
        65_536,
    )?;
    let mut local = BudgetVector::ZERO;
    local.latency_ms = (LOCAL_RUNTIME_NS / 1_000_000) as u64;
    local.bytes = number("--max-local-bytes", 1, 1024 * 1024 * 1024)?;
    local.storage_operations = number("--max-local-operations", 1, 4_000_000)?;
    Ok(Options {
        command,
        source,
        credentials,
        journal,
        endpoint,
        deadline,
        transfer,
        local,
        minimum,
        observation,
        completion_observation,
        restore_output,
        source_digest: digest("--source-sha256")?,
        source_bytes: number("--source-bytes", 0, MAX_SOURCE_BYTES)?,
        operation,
        policy: ChunkPolicy { part_size },
    })
}

fn wall_now() -> Result<TimestampNs> {
    let elapsed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::Runtime("host clock precedes the Unix epoch"))?;
    Ok(TimestampNs(
        i128::from(elapsed.as_secs()) * 1_000_000_000 + i128::from(elapsed.subsec_nanos()),
    ))
}
struct HostClock;
impl S3Clock for HostClock {
    fn now(&mut self, _cx: &TransportCx<'_>) -> std::result::Result<TimestampNs, S3Error> {
        wall_now().map_err(|_| S3Error::Clock)
    }
}

fn spec(
    options: &Options,
    allowance: BudgetVector,
    deadline: Option<TimestampNs>,
    capabilities: &[RuntimeGrant],
) -> RootAuthoritySpec {
    RootAuthoritySpec {
        trace_id: "trace:archive-s3-object".into(),
        operation_id: options.operation.clone(),
        principal: PRINCIPAL.into(),
        capabilities: capabilities
            .iter()
            .map(|grant| grant.as_str().to_owned())
            .collect(),
        deadline,
        priority: 10,
        budgets: allowance,
        privacy_scope: "privacy:owner-approved-local-object-store".into(),
        retention_scope: "retention:durable-upload-journal".into(),
        anchor_universe: options.source_digest,
        generation: 1,
    }
}

fn local_io(options: &Options, origin: TimestampNs, started: Instant) -> Result<Arc<ScopedS3Io>> {
    let mut grants = vec![
        RuntimeGrant::ReadMedia,
        RuntimeGrant::AdapterAuth,
        RuntimeGrant::ObjectStage,
    ];
    if options.completion_observation.is_some() {
        grants.push(RuntimeGrant::ObserveStatus);
    }
    let deadline = TimestampNs(
        origin
            .0
            .checked_add(LOCAL_RUNTIME_NS)
            .ok_or(Error::Runtime("local deadline overflow"))?,
    );
    let (mut authority, tree) = AuthorityCx::root(
        spec(options, options.local, Some(deadline), &grants),
        RegionId::new("region:archive-s3-local")
            .map_err(|_| Error::Runtime("local region identity refused"))?,
        RegionKind::Process,
        options.local,
        origin,
    )
    .map_err(|_| Error::Runtime("local file authority refused"))?;
    let mut scopes = GrantSet::empty();
    for (grant, path) in [
        (RuntimeGrant::ReadMedia, &options.source),
        (RuntimeGrant::AdapterAuth, &options.credentials),
    ] {
        let resource = path
            .to_str()
            .ok_or(Error::Runtime("path scope is not UTF-8"))?;
        scopes = scopes.with_scope(grant, [resource.to_owned()].into_iter().collect());
    }
    let mut output_scopes = std::collections::BTreeSet::from([options
        .journal
        .to_str()
        .ok_or(Error::Runtime("journal scope is not UTF-8"))?
        .to_owned()]);
    if let Some(observation) = &options.observation {
        output_scopes.insert(
            observation
                .receipt
                .to_str()
                .ok_or(Error::Runtime("observation scope is not UTF-8"))?
                .to_owned(),
        );
    }
    if let Some(output) = &options.restore_output {
        output_scopes.insert(
            output
                .to_str()
                .ok_or(Error::Runtime("restore output scope is not UTF-8"))?
                .to_owned(),
        );
    }
    scopes = scopes.with_scope(RuntimeGrant::ObjectStage, output_scopes);
    if let Some(input) = &options.completion_observation {
        scopes = scopes.with_scope(
            RuntimeGrant::ObserveStatus,
            std::collections::BTreeSet::from([input
                .path
                .to_str()
                .ok_or(Error::Runtime("completion observation scope is not UTF-8"))?
                .to_owned()]),
        );
    }
    authority
        .narrow_grants(scopes)
        .map_err(|_| Error::Runtime("local path scope refused"))?;
    Ok(Arc::new(
        ScopedS3Io::new(
            options.journal.clone(),
            options.source.clone(),
            options.credentials.clone(),
            options
                .observation
                .as_ref()
                .map(|value| value.receipt.clone()),
            options
                .completion_observation
                .as_ref()
                .map(|value| value.path.clone()),
            options
                .restore_output
                .clone()
                .map(|path| (path, options.deadline)),
            authority,
            tree,
            started,
            origin,
        )
        .map_err(|_| Error::Runtime("scoped local file admission refused"))?,
    ))
}

fn upload_authority(
    options: &Options,
    allowance: BudgetVector,
    now: TimestampNs,
) -> Result<(AuthorityCx, AuthorityCx, RegionTree, RootAuthoritySpec)> {
    let grants = [
        RuntimeGrant::ObjectStage,
        RuntimeGrant::ObjectPublish,
        RuntimeGrant::AdapterNet,
        RuntimeGrant::AdapterAuth,
    ];
    // The process/property owners may perform bounded cleanup after the original
    // transfer deadline. The upload child retains that original deadline.
    let owner_spec = spec(options, allowance, None, &grants);
    let (mut root, mut tree) = AuthorityCx::root(
        owner_spec.clone(),
        RegionId::new("region:archive-s3-process")
            .map_err(|_| Error::Runtime("upload process identity refused"))?,
        RegionKind::Process,
        allowance,
        now,
    )
    .map_err(|_| Error::Runtime("upload process authority refused"))?;
    let mut scopes = GrantSet::empty();
    for grant in grants {
        scopes = scopes.with_scope(
            grant,
            [options.endpoint.resource().to_owned()]
                .into_iter()
                .collect(),
        );
    }
    root.narrow_grants(scopes)
        .map_err(|_| Error::Runtime("upload resource scope refused"))?;
    let property = root
        .scope_down(
            &mut tree,
            RegionId::new("region:archive-s3-property")
                .map_err(|_| Error::Runtime("upload property identity refused"))?,
            RegionKind::Property,
            allowance,
            owner_spec,
            now,
        )
        .map_err(|_| Error::Runtime("upload property authority refused"))?;
    Ok((
        root,
        property,
        tree,
        spec(options, allowance, Some(options.deadline), &grants),
    ))
}

fn phase(phase: MultipartPhase) -> (&'static str, Option<&'static str>) {
    match phase {
        MultipartPhase::Prepared => ("prepared", None),
        MultipartPhase::Uploading => ("uploading", None),
        MultipartPhase::Completed => ("completed", None),
        MultipartPhase::Aborted => ("aborted", None),
        MultipartPhase::Uncertain(operation) => (
            "uncertain",
            Some(match operation {
                TransportOperation::Initiate => "initiate",
                TransportOperation::UploadPart => "upload_part",
                TransportOperation::Complete => "complete",
                TransportOperation::Abort => "abort",
                TransportOperation::Reconcile => "reconcile",
            }),
        ),
    }
}

struct Report {
    intent: UploadIntent,
    phase: MultipartPhase,
    confirmed: usize,
    total: usize,
    minimum: UploadJournalPin,
    head: UploadJournalPin,
    consumed: BudgetVector,
    remaining: BudgetVector,
    local_work: BudgetVector,
    receipt: Option<ContentDigest>,
    settled: bool,
    source_verified: bool,
    dispatch_requested: bool,
    failure: Option<&'static str>,
    durability_failed: bool,
    // Internal continuation only; never a provider success or public receipt.
    resume_after_reconciliation: bool,
}
impl Report {
    fn render(&self, options: &Options) -> Result<String> {
        let (state, uncertain) = phase(self.phase);
        let next = if self.durability_failed {
            "cold_reopen_from_retained_pin"
        } else if !self.settled
            && matches!(
                self.phase,
                MultipartPhase::Completed | MultipartPhase::Aborted
            )
        {
            "resume_local_settlement"
        } else {
            match self.phase {
                MultipartPhase::Prepared => "retain_minimum_pin_then_resume_or_abort",
                MultipartPhase::Uploading => "resume_or_abort_from_retained_pin",
                MultipartPhase::Uncertain(_) => "independent_provider_reconciliation_required",
                MultipartPhase::Completed => "independent_retrieval_verification_required",
                MultipartPhase::Aborted => "terminal",
            }
        };
        let mut report = object(&[
            ("schema", string("fss.s3_upload_cli.v1")),
            ("kind", string("s3_object_upload")),
            ("command", string(options.command.name())),
            ("resource", string(self.intent.resource())),
            ("intent_digest", string(&self.intent.digest().to_text())),
            ("operation", string(self.intent.operation().as_str())),
            ("source_digest", string(&options.source_digest.to_text())),
            ("source_bytes", options.source_bytes.to_string()),
            (
                "source_verified_this_invocation",
                self.source_verified.to_string(),
            ),
            ("plan_digest", string(&self.intent.plan_digest().to_text())),
            ("phase", string(state)),
            (
                "uncertain_operation",
                uncertain.map_or_else(|| "null".into(), string),
            ),
            ("confirmed_parts", self.confirmed.to_string()),
            ("total_parts", self.total.to_string()),
            ("minimum_sequence", self.minimum.sequence.to_string()),
            ("minimum_root", string(&self.minimum.root.to_text())),
            ("journal_sequence", self.head.sequence.to_string()),
            ("journal_head", string(&self.head.root.to_text())),
            ("upload_consumed", budget(&self.consumed)),
            ("upload_remaining", budget(&self.remaining)),
            ("local_work", budget(&self.local_work)),
            (
                "receipt_digest",
                self.receipt
                    .map_or_else(|| "null".into(), |value| string(&value.to_text())),
            ),
            ("locally_settled", self.settled.to_string()),
            (
                "journal_requires_cold_reopen",
                self.durability_failed.to_string(),
            ),
            (
                "provider_work_requested_this_invocation",
                self.dispatch_requested.to_string(),
            ),
            (
                "error_kind",
                self.failure.map_or_else(|| "null".into(), string),
            ),
            ("next_action", string(next)),
            (
                "transport_profile",
                string(transport_profile_label(&options.endpoint)),
            ),
            ("independent_retrievability_verified", "false".into()),
            ("graph_closure_verified", "false".into()),
            ("client_side_encryption_performed", "false".into()),
        ]);
        report.push('\n');
        if report.len() > MAX_REPORT_BYTES {
            return Err(Error::Runtime("upload report exceeds its bound"));
        }
        Ok(report)
    }
}

// Pure preparation and terminal local settlement cannot accidentally acquire a
// socket or require a readable credential file.
struct NoNetwork;
impl fss_object::multipart::MultipartTransport for NoNetwork {
    fn initiate(
        &mut self,
        _: &mut TransportCx<'_>,
        _: &UploadIntent,
    ) -> std::result::Result<fss_object::multipart::UploadId, String> {
        Err("provider operation unavailable in local preparation".into())
    }
    fn upload_part(
        &mut self,
        _: &mut TransportCx<'_>,
        _: &fss_object::multipart::UploadId,
        _: &fss_object::planner::PlannedChunk,
        _: &[u8],
        _: ContentDigest,
    ) -> std::result::Result<fss_object::multipart::PartReceipt, String> {
        Err("provider operation unavailable in local preparation".into())
    }
    fn complete(
        &mut self,
        _: &mut TransportCx<'_>,
        _: &fss_object::multipart::UploadId,
        _: &UploadIntent,
        _: &[fss_object::multipart::PartReceipt],
    ) -> std::result::Result<(), String> {
        Err("provider operation unavailable in local preparation".into())
    }
    fn abort(
        &mut self,
        _: &mut TransportCx<'_>,
        _: &fss_object::multipart::UploadId,
        _: &UploadIntent,
    ) -> std::result::Result<(), String> {
        Err("provider operation unavailable in local preparation".into())
    }
    fn reconcile(
        &mut self,
        _: &mut TransportCx<'_>,
        _: &UploadIntent,
    ) -> std::result::Result<fss_object::multipart::Reconciliation, String> {
        Err("provider operation unavailable in local preparation".into())
    }
}

fn expected_intent(options: &Options, now: TimestampNs) -> Result<UploadIntent> {
    let plan = plan_chunks(options.source_bytes, options.policy)
        .map_err(|_| Error::Runtime("object chunk plan refused"))?;
    let mut transport = NoNetwork;
    let session = MultipartSession::prepare(
        &mut transport,
        &plan,
        options.source_digest,
        options.operation.clone(),
        options.endpoint.resource(),
        now,
    )
    .map_err(|_| Error::Runtime("object upload intent refused"))?;
    Ok(session.intent().clone())
}

fn verify_source(options: &Options, local: &ScopedS3Io) -> Result<Vec<u8>> {
    let bytes = local
        .read_source(options.source_bytes)
        .map_err(|_| Error::Runtime("bounded immutable source read refused"))?;
    if ContentDigest::sha256(&bytes) != options.source_digest {
        return Err(Error::Runtime(
            "source checksum differs from the independently supplied digest",
        ));
    }
    local
        .check()
        .map_err(|_| Error::Runtime("source verification outlived local authority"))?;
    Ok(bytes)
}

fn journal_limits() -> UploadJournalLimits {
    UploadJournalLimits {
        max_total_bytes: 64 * 1024 * 1024,
        max_records: 65_536,
        max_checkpoint_bytes: 128 * 1024,
        max_read_bytes: 256 * 1024 * 1024,
    }
}

fn validate_transfer_allowance(options: &Options, limits: &S3Limits) -> Result<()> {
    let plan = plan_chunks(options.source_bytes, options.policy)
        .map_err(|_| Error::Runtime("object chunk plan refused"))?;
    let mut required = minimum_upload_budget(options.source_bytes, options.policy)
        .map_err(|_| Error::Runtime("minimum upload allowance refused"))?;
    let overhead = limits
        .overhead_budget(plan.chunks.len())
        .map_err(|_| Error::Runtime("native transport allowance overflow"))?;
    required.bytes = required
        .bytes
        .saturating_add(options.source_bytes)
        .saturating_add(overhead.bytes);
    required.network_bytes = required
        .network_bytes
        .saturating_add(overhead.network_bytes);
    required.storage_operations = required
        .storage_operations
        .saturating_add(plan.chunks.len() as u64)
        .saturating_add(overhead.storage_operations);
    if !required.fits_within(options.transfer) {
        return Err(Error::Runtime(
            "explicit allowance cannot cover source, wire framing and cleanup",
        ));
    }
    Ok(())
}

fn report_recovery(
    options: &Options,
    recovery: &MultipartRecovery,
    expected: UploadIntent,
) -> Result<Report> {
    let receipt = match recovery.phase() {
        MultipartPhase::Completed => recovery
            .completion_receipt()
            .ok()
            .map(|value| value.digest()),
        MultipartPhase::Aborted => recovery.abort_receipt().ok().map(|value| value.digest()),
        _ => None,
    };
    let state = recovery
        .owner_state()
        .map_err(|_| Error::Runtime("upload owner checkpoint refused"))?;
    Ok(Report {
        intent: expected,
        phase: recovery.phase(),
        confirmed: recovery.confirmed_parts(),
        total: recovery.plan().chunks.len(),
        minimum: options
            .minimum
            .ok_or(Error::Runtime("recovery minimum absent"))?,
        head: recovery.head(),
        consumed: recovery.consumed(),
        remaining: recovery.remaining_budget(),
        local_work: BudgetVector::ZERO,
        receipt,
        settled: state.is_some_and(|state| state != ObligationState::Pending),
        source_verified: false,
        dispatch_requested: false,
        durability_failed: false,
        resume_after_reconciliation: false,
        failure: Some("indeterminate_ownership_requires_independent_reconciliation"),
    })
}

fn close_parents(
    root: &mut AuthorityCx,
    property: &mut AuthorityCx,
    tree: &mut RegionTree,
    now: TimestampNs,
) -> Result<()> {
    property
        .request_cancellation(tree, now)
        .and_then(|()| property.begin_drain(tree, now))
        .and_then(|()| property.finalize(tree, now).map(|_| ()))
        .map_err(|_| Error::Runtime("upload property finalization refused"))?;
    root.release_scope_reservation(tree, property)
        .map_err(|_| Error::Runtime("upload property reservation remained owned"))?;
    root.request_cancellation(tree, now)
        .and_then(|()| root.begin_drain(tree, now))
        .and_then(|()| root.finalize(tree, now).map(|_| ()))
        .map_err(|_| Error::Runtime("upload process finalization refused"))
}

fn drive<T: fss_object::multipart::MultipartTransport>(
    options: &Options,
    journal: &mut FileUploadJournal,
    transport: &mut T,
    recovery: Option<MultipartRecovery>,
    expected: UploadIntent,
    source: Option<&[u8]>,
) -> Result<Report> {
    let now = wall_now()?;
    let allowance = recovery
        .as_ref()
        .map_or(options.transfer, |value| value.remaining_budget());
    let total_parts = plan_chunks(options.source_bytes, options.policy)
        .map_err(|_| Error::Runtime("object plan refused"))?
        .chunks
        .len();
    let (mut root, mut property, mut tree, child_spec) = upload_authority(options, allowance, now)?;
    let mut upload = if let Some(recovery) = recovery {
        StagedUpload::recover(
            &mut property,
            &mut tree,
            transport,
            journal,
            recovery,
            &expected,
            child_spec,
            now,
        )
        .map_err(|_| Error::Runtime("pinned upload recovery or fresh authority refused"))?
    } else {
        let mut owner = StagedUpload::stage(
            &mut property,
            &mut tree,
            transport,
            options.operation.clone(),
            options.source_bytes,
            options.policy,
            options.source_digest,
            child_spec,
            options.endpoint.resource(),
            now,
        )
        .map_err(|_| Error::Runtime("bounded upload preparation refused"))?;
        owner.attach_journal(&tree, now, journal).map_err(|_| {
            Error::Runtime("initial upload checkpoint could not be durably confirmed")
        })?;
        owner
    };
    let minimum = options
        .minimum
        .or_else(|| upload.journal_pin())
        .ok_or(Error::Runtime("durable minimum pin absent"))?;
    let mut failure = None;
    let mut receipt = None;
    let mut settled = false;
    let mut dispatch_requested = false;
    let mut resume_after_reconciliation = false;
    if options.command != Command::Prepare {
        let was_part_uncertain =
            upload.phase() == MultipartPhase::Uncertain(TransportOperation::UploadPart);
        let confirmed_before = upload.confirmed_parts();
        let result: std::result::Result<(), ()> = match upload.phase() {
            MultipartPhase::Completed => upload
                .finish(&mut tree, wall_now()?)
                .map(|value| {
                    receipt = Some(value.digest());
                    settled = true;
                })
                .map_err(|_| ()),
            MultipartPhase::Aborted => upload
                .cancel(&mut tree, wall_now()?)
                .map(|value| {
                    receipt = Some(value.digest());
                    settled = true;
                })
                .map_err(|_| ()),
            MultipartPhase::Uncertain(_) => {
                dispatch_requested = true;
                match upload.reconcile(&mut tree, wall_now()?) {
                    Ok(MultipartPhase::Completed) => upload
                        .finish(&mut tree, wall_now()?)
                        .map(|value| {
                            receipt = Some(value.digest());
                            settled = true;
                        })
                        .map_err(|_| ()),
                    Ok(MultipartPhase::Aborted) => upload
                        .cancel(&mut tree, wall_now()?)
                        .map(|value| {
                            receipt = Some(value.digest());
                            settled = true;
                        })
                        .map_err(|_| ()),
                    Ok(MultipartPhase::Uploading)
                        if options.command == Command::Resume && was_part_uncertain =>
                    {
                        if upload.durability_failed()
                            || upload.confirmed_parts() <= confirmed_before
                        {
                            Err(())
                        } else {
                            // The native adapter stays uncertain until this durable
                            // proof is independently recovered by a fresh owner.
                            resume_after_reconciliation = true;
                            Ok(())
                        }
                    }
                    Ok(_) => Ok(()),
                    Err(_) => Err(()),
                }
            }
            MultipartPhase::Prepared | MultipartPhase::Uploading
                if options.command == Command::Abort =>
            {
                dispatch_requested = upload.phase() == MultipartPhase::Uploading;
                match upload.request_cancellation(&mut tree, wall_now()?) {
                    Ok(()) => upload
                        .cancel(&mut tree, wall_now()?)
                        .map(|value| {
                            receipt = Some(value.digest());
                            settled = true;
                        })
                        .map_err(|_| ()),
                    Err(_) => Err(()),
                }
            }
            MultipartPhase::Prepared | MultipartPhase::Uploading => {
                dispatch_requested = true;
                let progress = if upload.phase() == MultipartPhase::Uploading
                    && upload.confirmed_parts() == total_parts
                {
                    // Every original source range already has durable provider proof.
                    // Finishing does not need to reopen or reread the local source.
                    upload
                        .finish(&mut tree, wall_now()?)
                        .map(resumption::Progress::Completed)
                        .map_err(|_| ())
                } else {
                    let bytes = source.ok_or(Error::Runtime("verified source is absent"))?;
                    resumption::upload_pass(&mut upload, &mut tree, bytes)
                };
                match progress {
                    Ok(resumption::Progress::Completed(value)) => {
                        receipt = Some(value.digest());
                        settled = true;
                        Ok(())
                    }
                    Ok(resumption::Progress::Reopen) => {
                        resume_after_reconciliation = true;
                        Ok(())
                    }
                    Err(()) => Err(()),
                }
            }
        };
        if result.is_err() {
            failure = Some("upload_operation_refused");
        }
        if matches!(upload.phase(), MultipartPhase::Uncertain(_)) && !upload.durability_failed() {
            // Close local ownership without claiming rollback or publication.
            // The pre-settlement journal head is the retained follow-up record.
            let follow_up = upload.journal_pin().ok_or(Error::Runtime(
                "uncertain upload has no retained follow-up pin",
            ))?;
            match upload.settle_indeterminate(
                &mut tree, wall_now()?,
                "Independently reconcile this journal-bound provider outcome before any new upload.",
                follow_up.root,
            ) {
                Ok(value) => { receipt = Some(value.digest()); settled = true; }
                Err(_) => failure = Some("indeterminate_local_settlement_refused"),
            }
            failure.get_or_insert("provider_outcome_indeterminate");
        }
        if upload.durability_failed() {
            failure = Some("journal_requires_cold_reopen");
        }
        if options.command == Command::Abort && upload.phase() == MultipartPhase::Completed {
            failure = Some("completed_object_cannot_be_aborted");
        }
        if options.command == Command::Resume && upload.phase() == MultipartPhase::Aborted {
            failure = Some("upload_already_aborted");
        }
    }
    let head = upload
        .journal_pin()
        .ok_or(Error::Runtime("confirmed journal head absent"))?;
    let report = Report {
        intent: upload.intent().clone(),
        phase: upload.phase(),
        confirmed: upload.confirmed_parts(),
        total: total_parts,
        minimum,
        head,
        consumed: upload
            .cumulative_consumed()
            .map_err(|_| Error::Runtime("cumulative upload accounting refused"))?,
        remaining: upload.budget().remaining(),
        local_work: BudgetVector::ZERO,
        receipt,
        settled,
        source_verified: source.is_some(),
        dispatch_requested,
        failure,
        durability_failed: upload.durability_failed(),
        resume_after_reconciliation,
    };
    drop(upload);
    if settled {
        close_parents(&mut root, &mut property, &mut tree, wall_now()?)?;
    }
    // Prepared or locally refused work remains explicitly pending in the
    // durable journal. No transport task, thread, or socket outlives this call.
    Ok(report)
}

fn execute_in(options: &Options, local: &Arc<ScopedS3Io>) -> Result<Report> {
    let now = wall_now()?;
    let expected = expected_intent(options, now)?;
    if options.command == Command::Prepare {
        if now >= options.deadline {
            return Err(Error::Runtime("preparation deadline has already expired"));
        }
        validate_transfer_allowance(options, &S3Limits::default())?;
        let source = verify_source(options, local)?;
        let mut journal =
            FileUploadJournal::create(&options.journal, journal_limits(), local.clone())
                .map_err(|_| Error::Runtime("new exclusive upload journal refused"))?;
        return drive(
            options,
            &mut journal,
            &mut NoNetwork,
            None,
            expected,
            Some(&source),
        );
    }
    resumption::execute(options, local, expected)
}

fn execute(options: &Options) -> Result<(String, bool)> {
    if options.command == Command::Reconcile {
        return observation::execute(options);
    }
    if matches!(options.command, Command::Verify | Command::Restore) {
        return retrieval::execute(options);
    }
    let started = Instant::now();
    let local = local_io(options, wall_now()?, started)?;
    let result = execute_in(options, &local);
    // Every journal and advisory lock has been dropped before local finalization.
    let work = local
        .consumed()
        .map_err(|_| Error::Runtime("local work accounting refused"))?;
    let finalized = local
        .finalize()
        .map_err(|_| Error::Runtime("local file authority could not finalize"));
    let mut report = result?;
    finalized?;
    report.local_work = work;
    let success = report.failure.is_none()
        && match options.command {
            Command::Prepare => report.phase == MultipartPhase::Prepared,
            Command::Resume => report.phase == MultipartPhase::Completed && report.settled,
            Command::Abort => report.phase == MultipartPhase::Aborted && report.settled,
            Command::Reconcile | Command::Verify | Command::Restore => false,
        };
    Ok((report.render(options)?, success))
}

pub(super) fn dispatch(args: &[OsString]) -> ExitCode {
    if verification::handles(args) {
        return verification::dispatch(args);
    }
    match parse(args).and_then(|options| execute(&options)) {
        Ok((report, success)) => {
            if super::emit(&mut io::stdout().lock(), report.as_bytes()).is_err() {
                eprintln!(
                    "{ERR_CLI_RUNTIME_FAILURE}: report output failed; retain the minimum pin and inspect the journal before retrying"
                );
                return ExitCode::from(ExitIdentity::RUNTIME_FAILURE.code);
            }
            ExitCode::from(if success {
                ExitIdentity::SUCCESS.code
            } else {
                ExitIdentity::RUNTIME_FAILURE.code
            })
        }
        Err(error) => {
            let (code, status) = match &error {
                Error::Argument(code, _) => (*code, ExitIdentity::MALFORMED_VALUE),
                Error::Runtime(_) => (ERR_CLI_RUNTIME_FAILURE, ExitIdentity::RUNTIME_FAILURE),
            };
            eprintln!("{code}: {error}");
            eprintln!(
                "Retain the original journal and minimum pin. Do not start a replacement upload after an uncertain outcome."
            );
            ExitCode::from(status.code)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn os_args(items: &[&str]) -> Vec<OsString> {
        items.iter().map(OsString::from).collect()
    }

    #[test]
    fn path_overlap_with_ca_pem_rejects_before_loading_tls_trust_inputs() {
        let digest = ContentDigest::sha256(b"pin").to_text();
        // `--ca-pem` equals `--credentials` (nonexistent path): must fail on path overlap,
        // NOT on reading `--ca-pem`.
        let prep_args = os_args(&[
            "upload-s3-prepare",
            "--deadline-ns",
            "1",
            "--source",
            "/nonexistent/fss-test/src",
            "--credentials",
            "/nonexistent/fss-test/shared",
            "--journal",
            "/nonexistent/fss-test/journal",
            "--ca-pem",
            "/nonexistent/fss-test/shared",
            "--operation",
            "op:archive:s3-prep",
            "--host",
            "s3.example.com",
            "--region",
            "us-east-1",
            "--bucket",
            "archive",
            "--key",
            "k",
        ]);
        assert!(matches!(
            parse(&prep_args),
            Err(Error::Argument(
                ERR_CLI_MALFORMED_VALUE,
                "--ca-pem must be separate from source, credentials and journal",
            ))
        ));

        // `--completion-observation` overlapping `--ca-pem` must also fail before TLS file I/O.
        let verify_args = os_args(&[
            "upload-s3-verify",
            "--deadline-ns",
            "1",
            "--minimum-sequence",
            "1",
            "--minimum-root",
            &digest,
            "--source",
            "/nonexistent/fss-test/src",
            "--credentials",
            "/nonexistent/fss-test/creds",
            "--journal",
            "/nonexistent/fss-test/journal",
            "--ca-pem",
            "/nonexistent/fss-test/ca.pem",
            "--operation",
            "op:archive:s3-op",
            "--observation-operation",
            "op:archive:s3-obs",
            "--observation-receipt",
            "/nonexistent/fss-test/receipt",
            "--completion-observation",
            "/nonexistent/fss-test/ca.pem",
            "--completion-observation-sha256",
            &digest,
            "--host",
            "s3.example.com",
            "--region",
            "us-east-1",
            "--bucket",
            "archive",
            "--key",
            "k",
        ]);
        assert!(matches!(
            parse(&verify_args),
            Err(Error::Argument(
                ERR_CLI_MALFORMED_VALUE,
                "completion observation input must have a separate path",
            ))
        ));
    }
}
