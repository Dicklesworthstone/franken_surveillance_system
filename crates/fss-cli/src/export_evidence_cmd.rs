#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unreachable))]
//! Present only an exact, approved disclosure. This support command does
//! not open deployments, infer a privacy policy or issue a new export grant.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::PathBuf;
use std::time::Instant;

use crate::RequestControl;
use crate::error::ExitIdentity;
use crate::json_output::{object, string};
use crate::orient_cmd::{ExecutionDiagnostic, Recovery};
use fss_core::{ContentDigest, DigestAlgorithm, PrincipalId};

mod args;
mod input;
#[path = "bin/fss-export/media.rs"]
pub mod media;
mod report;
#[cfg(test)]
mod tests;

use args::Action;
pub use args::{ReportRequest, parse_export_evidence_args};
use input::{Approved, control_point};
use media::file;
use report::Report;

type RunResult<T> = std::result::Result<T, Box<dyn std::error::Error>>;
type Result<T> = std::result::Result<T, Failure>;

/// Retired identity. Only recognized to explain the migration.
pub const EVIDENCE_BUNDLE_FORMAT: &str = "fss-court-evidence-bundle/v1";
/// Retired v1 signature domain.
pub const EVIDENCE_BUNDLE_SIG_DOMAIN: &[u8] = b"fss-evidence-bundle-sig-v1\0";
/// Upper bound for one approved original recording.
pub const MAX_BUNDLE_GOP_BYTES: usize = 64 * 1024 * 1024;
/// Retired limit. Reports have a fixed file inventory.
pub const MAX_BUNDLE_GOP_CHUNKS: usize = 512;
/// A presentation of a separately approved export.
pub const REPORT_FORMAT: &str = "fss-evidence-report/v2";
const REPORT_SIG_DOMAIN: &[u8] = b"fss-evidence-report-sig-v2\0";
const UPGRADE: &str = "Keep legacy bundles private. Use fss-export event and fss-export-package pack for metadata, or fss-export media for an approved whole recording. Preview with --input, --out, --export-root, --recipient and --attested-now-ns.";

/// Parsed operator request. The two legacy shapes can only return refusals.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ExportEvidenceCommand {
    /// Retired deployment export.
    Export(ExportEvidenceArgs),
    /// Retired verification without an independent trust pin.
    Verify(VerifyEvidenceArgs),
    /// Approved disclosure, or its independent offline verification.
    Report(Box<ReportRequest>),
}

/// Legacy command fields retained for callers. No paths are opened.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExportEvidenceArgs {
    /// Former source deployment.
    pub root: PathBuf,
    /// Former destination.
    pub out: PathBuf,
    /// Former optional label.
    pub event_id: Option<String>,
    /// Retired field. Signing material is never accepted by this command.
    pub signing_seed_hex: Option<String>,
    /// Audit label.
    pub principal: PrincipalId,
    /// Request machine output.
    pub json: bool,
}

/// Legacy unpinned verification request.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifyEvidenceArgs {
    /// Former bundle path.
    pub bundle: PathBuf,
    /// Request machine output.
    pub json: bool,
}

impl ExportEvidenceCommand {
    /// Returns true if JSON output was requested.
    #[must_use]
    pub const fn is_json(&self) -> bool {
        match self {
            Self::Export(a) => a.json,
            Self::Verify(a) => a.json,
            Self::Report(a) => a.json,
        }
    }
}

/// Required UTF-8 option shared by both primary export profiles.
pub fn text<'a>(
    values: &'a BTreeMap<String, OsString>,
    key: &str,
) -> std::result::Result<&'a str, String> {
    values
        .get(key)
        .ok_or_else(|| format!("required option {key}"))?
        .to_str()
        .ok_or_else(|| format!("{key} requires UTF-8"))
}

/// Parse a mandatory export pin, excluding placeholder values.
pub fn digest(value: &str) -> std::result::Result<ContentDigest, String> {
    let digest = ContentDigest::parse(value).map_err(|_| "expected sha256:HEX".to_owned())?;
    if digest.algorithm() != DigestAlgorithm::Sha256 || digest.bytes() == [0; 32] {
        return Err("nonzero SHA-256 required".into());
    }
    Ok(digest)
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Computes binary SHA-256 Merkle tree root over ordered leaf hashes (`0x00` leaf, `0x01` inner).
#[must_use]
pub fn compute_merkle_root(leaf_hashes: &[ContentDigest]) -> ContentDigest {
    if leaf_hashes.is_empty() {
        return ContentDigest::sha256(b"fss-merkle-empty-v1");
    }
    let mut level: Vec<ContentDigest> = leaf_hashes.to_vec();
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        let mut idx = 0;
        while idx < level.len() {
            let left = level[idx];
            let right = if idx + 1 < level.len() {
                level[idx + 1]
            } else {
                left
            };
            let mut buf = [0_u8; 65];
            buf[0] = 0x01;
            buf[1..33].copy_from_slice(&left.bytes());
            buf[33..65].copy_from_slice(&right.bytes());
            next.push(ContentDigest::sha256(&buf));
            idx += 2;
        }
        level = next;
    }
    level[0]
}

fn merkle_leaf_digest(chunk_bytes: &[u8]) -> ContentDigest {
    let mut preimage = Vec::with_capacity(chunk_bytes.len() + 1);
    preimage.push(0x00);
    preimage.extend_from_slice(chunk_bytes);
    ContentDigest::sha256(&preimage)
}

#[derive(Debug, Clone, Copy)]
enum Failure {
    Legacy,
    Input(&'static str),
    Destination,
    Approval,
    Cancelled,
    Render,
    Write,
}

impl Failure {
    fn advice(self) -> (&'static str, &'static str) {
        match self {
            Self::Legacy => (
                "Deployment bundles and unpinned verification are retired.",
                UPGRADE,
            ),
            Self::Input(_) => (
                "Could not verify this disclosure at the supplied scope.",
                "Check the independently supplied export root, recipient, event, exclusive expiry and exact approved bytes. Keep legacy bundles private and rebuild them from an approved export.",
            ),
            Self::Destination => (
                "A separate private destination is required.",
                "Use a fresh directory name under an existing private parent outside the input. Do not overwrite a partial or conflicting report.",
            ),
            Self::Approval => (
                "The approval does not match this disclosure, recipient, time or destination.",
                "Review a new preview and repeat its exact arguments with the new --approve digest.",
            ),
            Self::Cancelled => (
                "Report cancelled before publication.",
                "Retry with a fresh read and a current time attestation.",
            ),
            Self::Render => (
                "The complete report could not be rendered within the format bounds.",
                "Keep the approved original and check the supported profile.",
            ),
            Self::Write => (
                "Could not confirm publication of all report files.",
                "Keep the directory private. Preserve partial files and use --verify with independent pins before retrying. Use a fresh destination for incomplete reports.",
            ),
        }
    }

    fn refusal(self) -> (String, ExitIdentity) {
        let diagnostic = if matches!(self, Self::Cancelled) {
            ExecutionDiagnostic::new(
                "export-evidence",
                crate::error::ERR_CLI_READ_CANCELLED,
                ExitIdentity::AGENT_REFUSED,
            )
            .recovery(Recovery::SafeReadRetry)
        } else {
            let diag = ExecutionDiagnostic::new(
                "export-evidence",
                "ERR-EVIDENCE-EXPORT-001",
                ExitIdentity::RUNTIME_FAILURE,
            );
            match self {
                Self::Write => diag.recovery(Recovery::WriteStarted),
                _ => diag.recovery(Recovery::NeverUnchanged),
            }
        };
        let (detail, hint) = self.advice();
        diagnostic.refusal(detail, hint)
    }

    fn verification(self) -> (String, ExitIdentity) {
        let path = match self {
            Self::Input(name) => string(name),
            _ => "null".into(),
        };
        let (detail, hint) = self.advice();
        let id = match self {
            Self::Input("signature.ed25519" | "verifying_key.hex") => {
                "ERR-EVIDENCE-SIGNATURE-INVALID-001"
            }
            Self::Input("merkle_tree.json") => "ERR-EVIDENCE-MERKLE-MISMATCH-001",
            Self::Cancelled => crate::error::ERR_CLI_READ_CANCELLED,
            _ => "ERR-EVIDENCE-REPORT-INVALID-001",
        };
        (
            object(&[
                ("format", string(REPORT_FORMAT)),
                ("action", string("verify")),
                ("verified", "false".into()),
                ("signatureValid", "false".into()),
                ("signerAuthenticated", "false".into()),
                ("offlineOnly", "true".into()),
                ("errorId", string(id)),
                ("failingPath", path),
                ("reason", string(detail)),
                ("recoveryHint", string(hint)),
            ]),
            ExitIdentity::AGENT_REFUSED,
        )
    }
}

impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.advice().0)
    }
}

impl std::error::Error for Failure {}

enum Outcome {
    Preview(ContentDigest),
    Written(bool),
    Verified,
}

fn summary(request: &ReportRequest, report: &Report, outcome: Outcome, start: Instant) -> String {
    let mut fields = vec![
        ("format", string(REPORT_FORMAT)),
        ("profile", string(report.profile)),
        ("eventId", string(&report.event)),
        ("eventRevisionDigest", string(&report.revision.to_text())),
        ("recipient", string(&request.scope.recipient)),
        ("expiresAtNs", string(&report.expires_at.0.to_string())),
        ("exportRoot", string(&request.root.to_text())),
        ("manifestDigest", string(&report.manifest.to_text())),
        ("merkleRoot", string(&report.merkle.to_text())),
        ("currentDeploymentStateChecked", "false".into()),
        ("signerAuthenticated", "false".into()),
        ("recipientAuthenticated", "false".into()),
        ("deliveryProven", "false".into()),
        ("rawMediaIncluded", request.whole_source.to_string()),
        ("mediaBytes", report.media_bytes.to_string()),
        (
            "contextOutsideEventMayBeIncluded",
            request.whole_source.to_string(),
        ),
        ("maskApplicationVerified", "false".into()),
        ("filesCount", report.count().to_string()),
        ("bytes", report.bytes.to_string()),
        ("elapsedMs", start.elapsed().as_millis().to_string()),
    ];
    match outcome {
        Outcome::Preview(approval) => fields.extend([
            ("action", string("preview")),
            ("verified", "false".into()),
            ("approvalDigest", string(&approval.to_text())),
        ]),
        Outcome::Written(existing) => fields.extend([
            ("action", string("export")),
            ("verified", "true".into()),
            ("alreadyPresent", existing.to_string()),
            ("offlineCapable", "true".into()),
        ]),
        Outcome::Verified => fields.extend([
            ("action", string("verify")),
            ("verified", "true".into()),
            ("signatureValid", "true".into()),
            ("offlineOnly", "true".into()),
            ("filesVerified", report.count().to_string()),
            ("failingPath", "null".into()),
        ]),
    }
    object(&fields)
}

fn execute(request: &ReportRequest, control: &RequestControl<'_>) -> Result<String> {
    let start = Instant::now();
    control_point(control)?;
    match &request.action {
        Action::Verify(path) => {
            let dir = file::Input::open(path).map_err(|_| Failure::Input("report"))?;
            let bound = Approved::from_report(request, &dir, control)?;
            let report = Report::render(bound, request.root, control)?;
            report.compare(&dir, control)?;
            Ok(summary(request, &report, Outcome::Verified, start))
        }
        Action::PrepareOrWrite {
            input,
            out,
            principal,
            approval,
        } => {
            let bound = Approved::open(request, input, control)?;
            let target = file::Target::new(out, input).map_err(|_| Failure::Destination)?;
            let report = Report::render(bound, request.root, control)?;
            let expected = report.approval(request, principal, &target)?;
            control_point(control)?;
            let Some(granted) = approval else {
                return Ok(summary(request, &report, Outcome::Preview(expected), start));
            };
            if *granted != expected {
                return Err(Failure::Approval);
            }
            let mut started = false;
            let receipt = file::publish_report(&target, &report, |stage| {
                started |= stage == "original_media:directory_created";
                control_point(control)?;
                if stage == "original_media:file_publish" {
                    // The source can disappear or change while payloads are
                    // staged. Recheck the exact approved bytes before visibility.
                    let fresh = Approved::open(request, input, control)?;
                    if !report.includes(&fresh)
                        || report.approval(request, principal, &target)? != expected
                    {
                        return Err(Failure::Approval.into());
                    }
                    control_point(control)?;
                }
                Ok(())
            })
            .map_err(|e| {
                if started {
                    Failure::Write
                } else if control.is_cancelled() {
                    Failure::Cancelled
                } else {
                    e.downcast_ref::<Failure>()
                        .copied()
                        .unwrap_or(Failure::Destination)
                }
            })?;
            Ok(summary(
                request,
                &report,
                Outcome::Written(receipt.already_present),
                start,
            ))
        }
    }
}

/// Execute a local synchronous report command.
#[must_use]
pub fn execute_export_evidence(cmd: &ExportEvidenceCommand) -> (String, ExitIdentity) {
    execute_export_evidence_with_control(cmd, &RequestControl::uncancelled())
}

/// Borrow the caller's cancellation state through final pre-publication revalidation.
#[must_use]
pub fn execute_export_evidence_with_control(
    cmd: &ExportEvidenceCommand,
    control: &RequestControl<'_>,
) -> (String, ExitIdentity) {
    match cmd {
        ExportEvidenceCommand::Export(_) => Failure::Legacy.refusal(),
        ExportEvidenceCommand::Verify(_) => Failure::Legacy.verification(),
        ExportEvidenceCommand::Report(request) => match execute(request, control) {
            Ok(doc) => (doc, ExitIdentity::SUCCESS),
            Err(e) if matches!(&request.action, Action::Verify(_)) => e.verification(),
            Err(e) => e.refusal(),
        },
    }
}
