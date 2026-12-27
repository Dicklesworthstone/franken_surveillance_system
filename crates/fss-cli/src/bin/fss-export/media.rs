#![forbid(unsafe_code)]
//! Explicitly approved, whole-source footage export and independent offline verification.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};

use fss_cli::agent_json::{evidence_anchor, object, string};
use fss_core::region::{ContextAuthority, RootAuthoritySpec};
use fss_core::{
    BudgetVector, CaptureInterval, ContentDigest, EventId, OperationId, PrincipalId, TimestampNs,
};
use fss_reference::agent_orient::OrientLimits;
use fss_reference::evidence_export::{CAP_EXPORT_COMMIT, CAP_EXPORT_PREPARE, EventExportRequest};
use fss_reference::original_media_export::{
    CAP_EXPORT_ORIGINAL_MEDIA, MAX_ORIGINAL_MEDIA_BYTES, OriginalMediaExportError,
    OriginalMediaExportPreview, OriginalMediaExportRecord, OriginalMediaExportRequest,
    approve_original_media_export, preview_original_media_export, revalidate_original_media_export,
    verify_original_media_export,
};
use fss_reference::retained_source::ImmutableRetainedReadLimits;
use fss_reference::{DeploymentLayout, ReferenceDeployment, ReplayCx};

use super::{RunResult, digest, text};

#[path = "media/file.rs"]
pub(super) mod file;
#[path = "media/immutable.rs"]
mod immutable;

/// Operator help for the original media command.
pub const HELP: &str = "fss-export media --root DIR --site SITE --event-id ID\n\
  --expected-revision sha256:HEX --import-identity sha256:HEX\n\
  --expected-import-root sha256:HEX --recipient ID --purpose TEXT --expires-at-ns I128\n\
  --attested-now-ns EARLIEST:LATEST --whole-source yes --max-source-bytes U64 --out DIR\n\
  [--principal ID] [--approve sha256:HEX]\n\
  Preview only: [--max-read-bytes N] [--max-read-objects N] [--timeout-ms N]\n\
Previews a separate original-footage profile. Repeat the exact request with its approval_digest\n\
to write verified source media, canonical custody record and manifest; COMPLETE.json appears last.\n\
The ENTIRE selected source recording is disclosed, including time outside the event. No trimming\n\
or masking is performed. Only verified video-only native RTSP MP4 and omission-free MJPEG sources\n\
are supported, including native detector-package candidates and verified operator-reviewed\n\
long or package events. A package event's native origin remains uncalibrated, unclassified and\n\
indeterminate; the current review state is an operator assertion. Verification reruns no inference.\n\
Review chains bind the\n\
current revision to the original native event; operator assertions are not new sensor evidence.\n\
Masked, deleted, unsupported, stale or unverified sources are refused. At most 64 MiB.\n\
Approval binds the current event, source root, actor, recipient, purpose, expiry, clock attestation,\n\
byte bound and actual destination parent. Preview uses immutable custody alongside capture,\n\
without a writer lock, recovery or output. One shared allowance includes opening metadata,\n\
source reads and final custody validation: 1 GiB / 1000000 reads by default, at most 4 GiB /\n\
4000000 reads. The cooperative deadline defaults to 60000 ms, at most 600000 ms.\n\
New directories are 0700 and\n\
files 0600. Destination parent must exist outside the deployment and forbid group/world writes.\n\
Publication requires Linux x86-64/aarch64 and /proc. Existing exact complete exports are verified\n\
on retry; conflicting or incomplete directories are never overwritten. An interrupted write can\n\
leave a private incomplete directory. No external transfer or delivery authority row is created.\n\
\n\
fss-export media-verify --input DIR --export-root sha256:TRUSTED_ROOT\n\
  --recipient ID --attested-now-ns EARLIEST:LATEST\n\
Verifies complete package bytes offline against a root supplied through an independent channel.\n\
It opens no deployment. Recipient is a label, not authentication. The caller attests current time;\n\
both interval bounds must precede exclusive expiry. No ambient clock or current privacy state is\n\
consulted offline. Copies are plaintext; expiry or later deletion cannot erase exported copies.\n";

const MAX_REPORT_BYTES: usize = 512 * 1024;
const MAX_JOURNAL_BYTES: u64 = 64 * 1024 * 1024;
const DEFAULT_PREVIEW_READ_BYTES: u64 = 1024 * 1024 * 1024;
const MAX_PREVIEW_READ_BYTES: u64 = 4 * 1024 * 1024 * 1024;
const DEFAULT_PREVIEW_READ_OBJECTS: u64 = 1_000_000;
const MAX_PREVIEW_READ_OBJECTS: u64 = 4_000_000;

struct Options {
    root: PathBuf,
    site: String,
    principal: String,
    request: OriginalMediaExportRequest,
    output: PathBuf,
    approval: Option<ContentDigest>,
    read_limits: ImmutableRetainedReadLimits,
    timeout: Duration,
}

struct VerifyOptions {
    input: PathBuf,
    root: ContentDigest,
    recipient: String,
    now: CaptureInterval,
}

fn values(args: &[OsString], allowed: &[&str]) -> Result<BTreeMap<String, OsString>, String> {
    if args.len() > 1 + 2 * allowed.len() {
        return Err("command exceeds argument bound".into());
    }
    let mut values = BTreeMap::new();
    let mut index = 1;
    while index < args.len() {
        let key = args[index].to_str().ok_or("option names require UTF-8")?;
        if !allowed.contains(&key) {
            return Err(format!("unknown or inapplicable option {key}"));
        }
        let value = args
            .get(index + 1)
            .ok_or_else(|| format!("missing value for {key}"))?;
        if value.is_empty() || value.to_str().is_some_and(|v| v.starts_with("--")) {
            return Err(format!("missing value for {key}"));
        }
        if value.as_encoded_bytes().len() > 4096 {
            return Err("argument exceeds byte bound".into());
        }
        if values.insert(key.to_owned(), value.clone()).is_some() {
            return Err(format!("duplicate {key}"));
        }
        index += 2;
    }
    Ok(values)
}

fn path(values: &BTreeMap<String, OsString>, key: &str) -> Result<PathBuf, String> {
    values
        .get(key)
        .map(PathBuf::from)
        .ok_or_else(|| format!("required option {key}"))
}

pub(super) fn interval(value: &str) -> Result<CaptureInterval, String> {
    if value.len() > 81 {
        return Err("current-time interval exceeds bound".into());
    }
    let (earliest, latest) = value
        .split_once(':')
        .ok_or("current time requires EARLIEST:LATEST")?;
    let earliest = earliest
        .parse::<i128>()
        .map_err(|_| "invalid earliest current time")?;
    let latest = latest
        .parse::<i128>()
        .map_err(|_| "invalid latest current time")?;
    CaptureInterval::new(TimestampNs(earliest), TimestampNs(latest))
        .map_err(|_| "inverted current-time interval".into())
}

fn parse(args: &[OsString]) -> Result<Options, String> {
    let values = values(
        args,
        &[
            "--root",
            "--site",
            "--event-id",
            "--expected-revision",
            "--import-identity",
            "--expected-import-root",
            "--recipient",
            "--purpose",
            "--expires-at-ns",
            "--attested-now-ns",
            "--whole-source",
            "--max-source-bytes",
            "--out",
            "--principal",
            "--approve",
            "--max-read-bytes",
            "--max-read-objects",
            "--timeout-ms",
        ],
    )?;
    if text(&values, "--whole-source")? != "yes" {
        return Err(
            "--whole-source yes must explicitly authorize the entire selected recording".into(),
        );
    }
    let site = text(&values, "--site")?.to_owned();
    fss_reference::reference_deployment::validate_site_lineage(&site)
        .map_err(|_| "invalid site")?;
    let principal = values
        .get("--principal")
        .map(|_| text(&values, "--principal"))
        .transpose()?
        .unwrap_or("principal:local-operator")
        .to_owned();
    PrincipalId::parse(&principal).map_err(|_| "invalid principal")?;
    let request = OriginalMediaExportRequest {
        event: EventExportRequest {
            event_id: EventId::parse(text(&values, "--event-id")?).map_err(|_| "invalid event")?,
            expected_revision: digest(text(&values, "--expected-revision")?)?,
            recipient: text(&values, "--recipient")?.to_owned(),
            purpose: text(&values, "--purpose")?.to_owned(),
            expires_at: TimestampNs(
                text(&values, "--expires-at-ns")?
                    .parse::<i128>()
                    .map_err(|_| "expiry requires signed decimal i128")?,
            ),
        },
        import_identity: digest(text(&values, "--import-identity")?)?,
        expected_import_root: digest(text(&values, "--expected-import-root")?)?,
        whole_source_authorized: true,
        // Replaced with the held destination directory binding before core admission.
        destination_binding: ContentDigest::sha256(b"fss.original_media.unbound_cli_path.v1"),
        max_source_bytes: text(&values, "--max-source-bytes")?
            .parse::<u64>()
            .map_err(|_| "source byte bound requires unsigned decimal u64")?,
        attested_now: interval(text(&values, "--attested-now-ns")?)?,
    };
    request.validate().map_err(|e| e.to_string())?;
    let approval = values
        .get("--approve")
        .map(|_| text(&values, "--approve").and_then(digest))
        .transpose()?;
    if approval.is_some()
        && ["--max-read-bytes", "--max-read-objects", "--timeout-ms"]
            .iter()
            .any(|key| values.contains_key(*key))
    {
        return Err("immutable read limits apply only to an unapproved media preview".into());
    }
    let limit = |key: &str, default: u64, maximum: u64| -> Result<u64, String> {
        let value = if values.contains_key(key) {
            text(&values, key)?
                .parse::<u64>()
                .map_err(|_| format!("{key} requires a positive integer"))?
        } else {
            default
        };
        if value == 0 || value > maximum {
            return Err(format!("{key} must be in 1..={maximum}"));
        }
        Ok(value)
    };
    Ok(Options {
        root: path(&values, "--root")?,
        site,
        principal,
        request,
        output: path(&values, "--out")?,
        approval,
        read_limits: ImmutableRetainedReadLimits {
            snapshot: OrientLimits::default(),
            max_read_bytes: usize::try_from(limit(
                "--max-read-bytes",
                DEFAULT_PREVIEW_READ_BYTES,
                MAX_PREVIEW_READ_BYTES,
            )?)
            .map_err(|_| "read byte allowance exceeds address range")?,
            max_read_objects: usize::try_from(limit(
                "--max-read-objects",
                DEFAULT_PREVIEW_READ_OBJECTS,
                MAX_PREVIEW_READ_OBJECTS,
            )?)
            .map_err(|_| "read object allowance exceeds address range")?,
        },
        timeout: Duration::from_millis(limit("--timeout-ms", 60_000, 600_000)?),
    })
}

fn parse_verify(args: &[OsString]) -> Result<VerifyOptions, String> {
    let values = values(
        args,
        &[
            "--input",
            "--export-root",
            "--recipient",
            "--attested-now-ns",
        ],
    )?;
    Ok(VerifyOptions {
        input: path(&values, "--input")?,
        root: digest(text(&values, "--export-root")?)?,
        recipient: text(&values, "--recipient")?.to_owned(),
        now: interval(text(&values, "--attested-now-ns")?)?,
    })
}

fn preflight(root: &Path, site: &str) -> RunResult<PathBuf> {
    if !fs::symlink_metadata(root)?.file_type().is_dir() {
        return Err(io::Error::other("existing non-symlink deployment directory required").into());
    }
    let root = fs::canonicalize(root)?;
    let bytes = file::read_bounded(&root.join("LAYOUT"), 4096)?;
    let layout = DeploymentLayout::parse_canonical_text(std::str::from_utf8(&bytes)?)?;
    if layout.site_lineage != site {
        return Err(io::Error::other("deployment site mismatch").into());
    }
    for relative in [layout.ledger_relpath, layout.effects_relpath] {
        let metadata = fs::symlink_metadata(root.join(relative))?;
        if !metadata.file_type().is_file() || metadata.len() > MAX_JOURNAL_BYTES {
            return Err(io::Error::other("regular bounded existing journal required").into());
        }
    }
    Ok(root)
}

fn bounded_report(report: String) -> RunResult<String> {
    if report.len() > MAX_REPORT_BYTES {
        return Err(io::Error::other("media export report exceeds byte bound").into());
    }
    Ok(report)
}

fn completion(root: ContentDigest, digest: ContentDigest, filename: &str, bytes: usize) -> String {
    object(&[
        ("format", string("fss.original_media_export_complete.v1")),
        ("export_root", string(&root.to_text())),
        ("media_digest", string(&digest.to_text())),
        ("media_filename", string(filename)),
        ("media_bytes", bytes.to_string()),
        ("whole_source_included", "true".into()),
    ])
}

fn report(
    preview: &OriginalMediaExportPreview,
    output: &Path,
    status: &str,
    published: bool,
) -> RunResult<String> {
    bounded_report(object(&[
        ("format", string("fss.original_media_export_cli.v1")),
        ("status", string(status)),
        ("profile", string(preview.profile())),
        ("published", published.to_string()),
        ("approval_digest", string(&preview.approval().to_text())),
        ("export_root", string(&preview.root().to_text())),
        ("media_digest", string(&preview.media_digest().to_text())),
        ("media_filename", string(preview.media_filename())),
        ("media_bytes", preview.media_bytes().len().to_string()),
        (
            "output",
            output.to_str().map_or_else(|| "null".into(), string),
        ),
        ("authority_anchor", evidence_anchor(preview.basis())),
        ("record", preview.record_json()),
        ("external_transport_performed", "false".into()),
        ("delivery_receipt_in_deployment", "false".into()),
        ("whole_source_included", "true".into()),
        ("clip_trimmed", "false".into()),
        ("qualification", string("implemented_not_qualified")),
    ]))
}

fn run(mut options: Options) -> RunResult<String> {
    let start = Instant::now();
    let preview = options.approval.is_none();
    let root = if preview {
        if !fs::symlink_metadata(&options.root)?.file_type().is_dir() {
            return Err(
                io::Error::other("existing non-symlink deployment directory required").into(),
            );
        }
        fs::canonicalize(&options.root)?
    } else {
        preflight(&options.root, &options.site)?
    };
    options.root = root.clone();
    let target = file::Target::new(&options.output, &root)?;
    options.request.destination_binding = target.binding()?;
    let mut capabilities = vec![
        "ADP-REPLAY-001".into(),
        CAP_EXPORT_PREPARE.into(),
        CAP_EXPORT_ORIGINAL_MEDIA.into(),
    ];
    if options.approval.is_some() {
        capabilities.push(CAP_EXPORT_COMMIT.into());
    }
    let authority = ContextAuthority::new_root(RootAuthoritySpec {
        trace_id: "trace:original-media-export-cli".into(),
        operation_id: OperationId::parse("operation:original-media-export-cli")?,
        principal: options.principal.clone(),
        capabilities,
        deadline: None,
        priority: 10,
        budgets: BudgetVector::builder()
            .bytes(if preview {
                options.read_limits.max_read_bytes as u64
            } else {
                1024 * 1024 * 1024
            })
            .storage_operations(if preview {
                options.read_limits.max_read_objects as u64
            } else {
                65_536
            })
            .build()?,
        privacy_scope: "privacy:approved-whole-original-media-v1".into(),
        retention_scope: "retention:existing-deployment-policy".into(),
        anchor_universe: ContentDigest::sha256(options.site.as_bytes()),
        generation: 1,
    })?;
    authority.validate()?;
    let cx = if preview {
        ReplayCx::from_context_authority_read_only(&authority, root.clone())?
    } else {
        ReplayCx::from_context_authority(&authority, root.clone())?
    };
    let result = (|| -> RunResult<String> {
        if preview {
            return immutable::run_with(&options, target.path(), &authority, &cx, &|| {
                start.elapsed() >= options.timeout
            })
            .map(|(report, _)| report);
        }
        let deployment = ReferenceDeployment::open(&root, &options.site, &cx)?;
        let approval = options
            .approval
            .ok_or(OriginalMediaExportError::Unauthorized)?;
        let prepared = approve_original_media_export(
            &deployment,
            &options.request,
            approval,
            &authority,
            &cx,
        )?;
        let preview = prepared.preview();
        // Bound complete reports before any external output can become visible.
        let created = report(preview, target.path(), "exported_original_media", true)?;
        let existing = report(
            preview,
            target.path(),
            "already_exported_original_media",
            false,
        )?;
        let record_json = preview.record_json();
        let complete = completion(
            preview.root(),
            preview.media_digest(),
            preview.media_filename(),
            preview.media_bytes().len(),
        );
        let files = [
            (preview.media_filename(), preview.media_bytes()),
            ("record.canonical", preview.record_bytes()),
            ("manifest.canonical", preview.manifest_bytes()),
            ("record.json", record_json.as_bytes()),
        ];
        // The deployment owns its exclusive publisher/ledger lease for this entire operation.
        // Revalidate through that same owner immediately before completion: reopening while
        // still holding the lease would fail; dropping it would permit an avoidable privacy race.
        let receipt = file::publish(&target, &files, complete.as_bytes(), |stage| {
            cx.checkpoint(stage)?;
            if stage == "original_media:file_publish" {
                revalidate_original_media_export(&deployment, &prepared, &authority, &cx)?;
            }
            Ok(())
        })?;
        cx.checkpoint_post_commit("original_media:file_complete");
        Ok(if receipt.already_present {
            existing
        } else {
            created
        })
    })();
    cx.drain_and_finalize();
    result
}

pub(super) struct VerifiedCopy {
    pub record: OriginalMediaExportRecord,
    pub source: Vec<u8>,
    pub manifest: Vec<u8>,
    pub complete: Vec<u8>,
}

pub(super) struct Refusal {
    pub failure: super::Failure,
    cause: Box<dyn std::error::Error>,
}

impl Refusal {
    fn at(name: &'static str, error: impl std::error::Error + 'static) -> Self {
        Self {
            failure: super::Failure::Input(name),
            cause: Box::new(error),
        }
    }
}

/// Use the same authoritative decoder, scope, completion and display checks
/// for the original delivery and a new presentation of its exact contents.
pub(super) fn verified_copy(
    input: &file::Input,
    root: ContentDigest,
    recipient: &str,
    now: CaptureInterval,
    marker: &'static str,
    control: &crate::RequestControl<'_>,
) -> Result<VerifiedCopy, Refusal> {
    let check = || {
        super::input::control_point(control).map_err(|failure| Refusal {
            failure,
            cause: Box::new(failure),
        })
    };
    let read = |name| {
        input
            .read(name, MAX_REPORT_BYTES)
            .map_err(|e| Refusal::at(name, e))
    };
    check()?;
    let manifest = read("manifest.canonical")?;
    let record_bytes = read("record.canonical")?;
    let complete = read(marker)?;
    let display = read("record.json")?;
    // Reject a wrong pin or scope before reading a potentially large source.
    if ContentDigest::sha256(&manifest) != root {
        return Err(Refusal::at(
            "manifest.canonical",
            OriginalMediaExportError::CustodyMismatch,
        ));
    }
    let candidate = OriginalMediaExportRecord::from_bytes(&record_bytes)
        .map_err(|e| Refusal::at("record.canonical", e))?;
    if recipient != candidate.request().event.recipient
        || now.latest >= candidate.request().event.expires_at
    {
        return Err(Refusal::at(
            "scope",
            io::Error::other("recipient or exclusive expiry mismatch"),
        ));
    }
    if display != candidate.to_json().as_bytes() {
        return Err(Refusal::at(
            "record.json",
            io::Error::other("display record mismatch"),
        ));
    }
    check()?;
    let expected_name = candidate.media_filename();
    let (name, source) = input
        .media(MAX_ORIGINAL_MEDIA_BYTES as usize)
        .map_err(|e| Refusal::at(expected_name, e))?;
    check()?;
    let record =
        verify_original_media_export(&manifest, &record_bytes, &source, root).map_err(|error| {
            let failed = if candidate.media_digest() != ContentDigest::sha256(&source) {
                expected_name
            } else {
                "record.canonical"
            };
            Refusal::at(failed, error)
        })?;
    if name != record.media_filename() {
        return Err(Refusal::at(
            expected_name,
            io::Error::other("source profile mismatch"),
        ));
    }
    if complete != completion(root, record.media_digest(), &name, source.len()).as_bytes() {
        return Err(Refusal::at(
            marker,
            io::Error::other("export completion mismatch"),
        ));
    }
    input.check_current().map_err(|e| Refusal::at("media", e))?;
    check()?;
    Ok(VerifiedCopy {
        record,
        source,
        manifest,
        complete,
    })
}

fn run_verify(options: &VerifyOptions) -> RunResult<String> {
    let input = file::Input::open(&options.input)?;
    let VerifiedCopy {
        record,
        source: media,
        ..
    } = verified_copy(
        &input,
        options.root,
        &options.recipient,
        options.now,
        "COMPLETE.json",
        &crate::RequestControl::uncancelled(),
    )
    .map_err(|error| error.cause)?;
    let name = record.media_filename();
    bounded_report(object(&[
        ("format", string("fss.original_media_verification_cli.v1")),
        ("status", string("verified_original_media")),
        ("profile", string(record.profile())),
        ("export_root", string(&options.root.to_text())),
        ("media_digest", string(&record.media_digest().to_text())),
        ("media_filename", string(name)),
        ("media_bytes", media.len().to_string()),
        ("record", record.to_json()),
        ("root_trust", string("independently_supplied_by_caller")),
        ("current_deployment_state_checked", "false".into()),
        ("recipient_authenticated", "false".into()),
        ("delivery_proven", "false".into()),
        ("external_copies_auto_erased", "false".into()),
    ]))
}

/// Run the standalone original media command.
pub fn main(args: &[OsString]) -> ExitCode {
    let result = if args.first().and_then(|v| v.to_str()) == Some("media-verify") {
        match parse_verify(args) {
            Ok(options) => run_verify(&options),
            Err(error) => return malformed(&error),
        }
    } else {
        match parse(args) {
            Ok(options) => run(options),
            Err(error) => return malformed(&error),
        }
    };
    match result {
        Ok(report) => match writeln!(io::stdout().lock(), "{report}") {
            Ok(()) => ExitCode::SUCCESS,
            Err(_) => {
                eprintln!(
                    "ERR-EXPORT-STORAGE-001: report_output_failed_check_COMPLETE_before_retry"
                );
                ExitCode::from(1)
            }
        },
        Err(error) => {
            if let Some(error) = error.downcast_ref::<OriginalMediaExportError>() {
                eprintln!("{}: {error}", error.stable_id());
            } else if let Some(error) = error.downcast_ref::<file::FileError>() {
                eprintln!("ERR-EXPORT-STORAGE-001: {error}");
            } else {
                eprintln!("ERR-EXPORT-STORAGE-001: original_media_export_or_verification_refused");
            }
            ExitCode::from(1)
        }
    }
}

fn malformed(error: &str) -> ExitCode {
    eprintln!(
        "{}: {error}; use fss-export --help",
        fss_cli::ERR_CLI_MALFORMED_VALUE
    );
    ExitCode::from(2)
}
