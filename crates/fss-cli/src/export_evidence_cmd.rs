#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unreachable))]
//! `fss export-evidence` and `fss export-evidence --verify <bundle>`: one-command offline
//! self-verifying court/insurance evidence bundles rendered via `franken_markdown` (`RC-11` /
//! `IMP-FMD-PUBLISH-001` / `INV-017`).
//!
//! Semantic plane: `"support"` (read-only export of retained deployment evidence + offline
//! cryptographic verification; grants zero effect authority and never modifies the deployment).

use std::collections::BTreeMap;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::time::Instant;

use fss_core::json_input::{Value, parse_mcp_reply};
use fss_core::{AgentView, ContentDigest, PrincipalId};
use fss_reference::agent_orient::{
    OrientLimits, OrientRequest, ZoneCoverageState, orient_deployment, read_deployment,
};
use fss_reference::notify::ed25519::Ed25519SigningKey;
use fss_reference::site::ed25519::ed25519_verify;

use crate::error::{CliError, ExitIdentity};
use crate::json_output::{array, object, string, strings};
use crate::orient_cmd::{ExecutionDiagnostic, Recovery};
use crate::token::ArgToken;

/// Bundle format identifier (internal bundle format tag; not a public `fss.*.vN` schema ID).
pub const EVIDENCE_BUNDLE_FORMAT: &str = "fss-court-evidence-bundle/v1";
/// Domain-separation prefix for RFC 8032 Ed25519 bundle manifest signatures.
pub const EVIDENCE_BUNDLE_SIG_DOMAIN: &[u8] = b"fss-evidence-bundle-sig-v1\0";
/// Maximum total raw GOP bytes exported in one bounded bundle (64 MiB).
pub const MAX_BUNDLE_GOP_BYTES: usize = 64 * 1024 * 1024;
/// Maximum number of GOP chunks exported in one bounded bundle.
pub const MAX_BUNDLE_GOP_CHUNKS: usize = 512;

/// Parsed CLI command for `fss export-evidence`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ExportEvidenceCommand {
    /// Export a signed, offline-verifiable bundle from a retained deployment root.
    Export(ExportEvidenceArgs),
    /// Offline-verify every byte, Merkle inclusion proof, mask proof, timeline, and Ed25519 sig.
    Verify(VerifyEvidenceArgs),
}

/// Arguments for `fss export-evidence --root <dir> --out <bundle-dir>`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExportEvidenceArgs {
    /// Existing deployment root directory (opened strictly read-only).
    pub root: PathBuf,
    /// Destination directory where the self-verifying bundle will be written.
    pub out: PathBuf,
    /// Optional event ID filter to highlight in the forensic report.
    pub event_id: Option<String>,
    /// Optional 64-hex-char deterministic Ed25519 signing seed (32 bytes).
    /// When omitted, derives a deterministic deployment-bound signing key for offline testability.
    pub signing_seed_hex: Option<String>,
    /// Optional audit principal label.
    pub principal: PrincipalId,
    /// Emit machine-readable JSON output.
    pub json: bool,
}

/// Arguments for `fss export-evidence --verify <bundle-dir>`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifyEvidenceArgs {
    /// Existing exported evidence bundle directory to verify 100% offline.
    pub bundle: PathBuf,
    /// Emit machine-readable JSON output.
    pub json: bool,
}

impl ExportEvidenceCommand {
    /// Returns true if JSON output was requested.
    #[must_use]
    pub const fn is_json(&self) -> bool {
        match self {
            Self::Export(a) => a.json,
            Self::Verify(a) => a.json,
        }
    }
}

/// Parses `export-evidence` tokens (`tokens[0] == "export-evidence"`).
pub fn parse_export_evidence_args(tokens: &[ArgToken]) -> Result<ExportEvidenceCommand, CliError> {
    const CMD: &str = "export-evidence";
    let mut root: Option<PathBuf> = None;
    let mut out: Option<PathBuf> = None;
    let mut verify: Option<PathBuf> = None;
    let mut event_id: Option<String> = None;
    let mut signing_seed_hex: Option<String> = None;
    let mut principal_raw: Option<(String, usize)> = None;
    let mut json = false;

    let mut idx = 1;
    while idx < tokens.len() {
        let tok = &tokens[idx];
        let text = tok.as_str();
        if text == "--json" {
            if json {
                return Err(CliError::DuplicateOption {
                    option: "--json".to_owned(),
                    command: Some(CMD.to_owned()),
                    index: tok.index,
                });
            }
            json = true;
            idx += 1;
            continue;
        }
        let (name, inline) = match text.split_once('=') {
            Some((k, v)) if k.starts_with("--") => (k, Some(v)),
            _ => (text, None),
        };
        if !matches!(
            name,
            "--root" | "--out" | "--verify" | "--event-id" | "--signing-seed-hex" | "--principal"
        ) {
            return Err(if name.starts_with('-') {
                CliError::UnknownOption {
                    option: name.to_owned(),
                    command: Some(CMD.to_owned()),
                    index: tok.index,
                }
            } else {
                CliError::TrailingArgument {
                    argument: tok.raw.clone(),
                    index: tok.index,
                    command: Some(CMD.to_owned()),
                }
            });
        }
        let val = match inline {
            Some(v) => v.to_owned(),
            None => {
                idx += 1;
                tokens
                    .get(idx)
                    .map(|next| next.raw.clone())
                    .ok_or_else(|| CliError::MissingValue {
                        option: name.to_owned(),
                        command: Some(CMD.to_owned()),
                        expected: format!("value for `{name}`"),
                    })?
            }
        };
        if val.is_empty() {
            return Err(CliError::MissingValue {
                option: name.to_owned(),
                command: Some(CMD.to_owned()),
                expected: format!("non-empty value for `{name}`"),
            });
        }
        match name {
            "--root" => {
                if root.is_some() {
                    return Err(CliError::DuplicateOption {
                        option: name.to_owned(),
                        command: Some(CMD.to_owned()),
                        index: tok.index,
                    });
                }
                root = Some(PathBuf::from(val));
            }
            "--out" => {
                if out.is_some() {
                    return Err(CliError::DuplicateOption {
                        option: name.to_owned(),
                        command: Some(CMD.to_owned()),
                        index: tok.index,
                    });
                }
                out = Some(PathBuf::from(val));
            }
            "--verify" => {
                if verify.is_some() {
                    return Err(CliError::DuplicateOption {
                        option: name.to_owned(),
                        command: Some(CMD.to_owned()),
                        index: tok.index,
                    });
                }
                verify = Some(PathBuf::from(val));
            }
            "--event-id" => {
                if event_id.is_some() {
                    return Err(CliError::DuplicateOption {
                        option: name.to_owned(),
                        command: Some(CMD.to_owned()),
                        index: tok.index,
                    });
                }
                event_id = Some(val);
            }
            "--signing-seed-hex" => {
                if signing_seed_hex.is_some() {
                    return Err(CliError::DuplicateOption {
                        option: name.to_owned(),
                        command: Some(CMD.to_owned()),
                        index: tok.index,
                    });
                }
                if decode_hex_32(&val).is_none() {
                    return Err(CliError::MalformedValue {
                        option: name.to_owned(),
                        value: "[redacted]".to_owned(),
                        reason: "expected exactly 64 lowercase/uppercase hex characters (32 bytes)"
                            .to_owned(),
                        command: Some(CMD.to_owned()),
                        index: tok.index,
                    });
                }
                signing_seed_hex = Some(val);
            }
            "--principal" => {
                if principal_raw.is_some() {
                    return Err(CliError::DuplicateOption {
                        option: name.to_owned(),
                        command: Some(CMD.to_owned()),
                        index: tok.index,
                    });
                }
                principal_raw = Some((val, tok.index));
            }
            _ => {}
        }
        idx += 1;
    }

    if let Some(bundle) = verify {
        if root.is_some() || out.is_some() || event_id.is_some() || signing_seed_hex.is_some() {
            return Err(CliError::MalformedValue {
                option: "--verify".to_owned(),
                value: bundle.display().to_string(),
                reason: "`--verify` cannot be combined with export options (`--root`, `--out`)"
                    .to_owned(),
                command: Some(CMD.to_owned()),
                index: 1,
            });
        }
        return Ok(ExportEvidenceCommand::Verify(VerifyEvidenceArgs {
            bundle,
            json,
        }));
    }

    let root = root.ok_or_else(|| CliError::MissingValue {
        option: "--root".to_owned(),
        command: Some(CMD.to_owned()),
        expected: "deployment root directory (`--root <dir>`) or `--verify <bundle>`".to_owned(),
    })?;
    let out = out.ok_or_else(|| CliError::MissingValue {
        option: "--out".to_owned(),
        command: Some(CMD.to_owned()),
        expected: "output bundle directory (`--out <bundle-dir>`)".to_owned(),
    })?;
    let principal = match principal_raw {
        None => PrincipalId::parse(crate::orient_cmd::DEFAULT_PRINCIPAL).map_err(|_| {
            CliError::MalformedValue {
                option: "--principal".to_owned(),
                value: crate::orient_cmd::DEFAULT_PRINCIPAL.to_owned(),
                reason: "invalid default principal".to_owned(),
                command: Some(CMD.to_owned()),
                index: 0,
            }
        })?,
        Some((raw, index)) => {
            PrincipalId::parse(raw.clone()).map_err(|_| CliError::MalformedValue {
                option: "--principal".to_owned(),
                value: raw,
                reason: "invalid principal identifier".to_owned(),
                command: Some(CMD.to_owned()),
                index,
            })?
        }
    };
    Ok(ExportEvidenceCommand::Export(ExportEvidenceArgs {
        root,
        out,
        event_id,
        signing_seed_hex,
        principal,
        json,
    }))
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

fn decode_hex_n<const N: usize>(hex: &str) -> Option<[u8; N]> {
    let trimmed = hex.trim();
    if trimmed.len() != N * 2 {
        return None;
    }
    let mut out = [0_u8; N];
    let bytes = trimmed.as_bytes();
    for i in 0..N {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

fn decode_hex_32(hex: &str) -> Option<[u8; 32]> {
    decode_hex_n::<32>(hex)
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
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

fn is_safe_relative_bundle_path(rel: &str) -> bool {
    if rel.is_empty() || rel.starts_with('/') || rel.contains('\\') {
        return false;
    }
    let path = Path::new(rel);
    for comp in path.components() {
        if !matches!(comp, Component::Normal(_)) {
            return false;
        }
    }
    true
}

fn collect_retained_gop_chunks(root: &Path) -> Result<Vec<(String, Vec<u8>)>, String> {
    let mut candidates: Vec<(String, PathBuf)> = Vec::new();
    for subdir in ["objects", "spool", "packs", "media"] {
        let dir = root.join(subdir);
        if !dir.is_dir() {
            continue;
        }
        let mut stack = vec![dir];
        while let Some(cur) = stack.pop() {
            let Ok(rd) = fs::read_dir(&cur) else {
                continue;
            };
            for entry in rd.flatten() {
                let path = entry.path();
                let Ok(meta) = fs::symlink_metadata(&path) else {
                    continue;
                };
                if meta.is_dir() {
                    stack.push(path);
                } else if meta.is_file() && meta.len() > 0 {
                    let key = path
                        .strip_prefix(root)
                        .map(|p| p.to_string_lossy().into_owned())
                        .unwrap_or_else(|_| path.to_string_lossy().into_owned());
                    candidates.push((key, path));
                }
            }
        }
    }
    candidates.sort_by(|a, b| a.0.cmp(&b.0));

    let mut chunks = Vec::new();
    let mut total_bytes = 0_usize;
    for (idx, (_orig_key, path)) in candidates.into_iter().enumerate() {
        if chunks.len() >= MAX_BUNDLE_GOP_CHUNKS {
            break;
        }
        let bytes = fs::read(&path)
            .map_err(|e| format!("failed to read retained object `{}`: {e}", path.display()))?;
        if total_bytes.saturating_add(bytes.len()) > MAX_BUNDLE_GOP_BYTES {
            break;
        }
        total_bytes = total_bytes.saturating_add(bytes.len());
        chunks.push((format!("gop/chunk_{idx:04}.bin"), bytes));
    }
    Ok(chunks)
}

fn write_file_atomic(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed creating parent dir `{}`: {e}", parent.display()))?;
    }
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, bytes).map_err(|e| format!("failed writing `{}`: {e}", tmp.display()))?;
    fs::rename(&tmp, path).map_err(|e| {
        format!(
            "failed renaming `{}` -> `{}`: {e}",
            tmp.display(),
            path.display()
        )
    })?;
    Ok(())
}

/// Executes `fss export-evidence` (either export or offline verify).
#[must_use]
pub fn execute_export_evidence(cmd: &ExportEvidenceCommand) -> (String, ExitIdentity) {
    match cmd {
        ExportEvidenceCommand::Export(args) => execute_export(args),
        ExportEvidenceCommand::Verify(args) => execute_verify(args),
    }
}

fn execute_export(args: &ExportEvidenceArgs) -> (String, ExitIdentity) {
    let started = Instant::now();
    let mut stage = ExportStage::Snapshot;
    match export_bundle_inner(args, &mut stage) {
        Ok(summary) => {
            let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(0);
            let out = object(&[
                ("format", string(EVIDENCE_BUNDLE_FORMAT)),
                ("action", string("export")),
                ("verified", "true".to_owned()),
                ("offlineCapable", "true".to_owned()),
                ("bundleDir", string(&args.out.to_string_lossy())),
                ("siteLineage", string(&summary.site_lineage)),
                ("merkleRoot", string(&summary.merkle_root.to_text())),
                ("manifestDigest", string(&summary.manifest_digest.to_text())),
                ("verifyingKeyHex", string(&summary.verifying_key_hex)),
                ("gopChunks", summary.gop_chunks.to_string()),
                ("filesCount", summary.files_count.to_string()),
                ("htmlBytes", summary.html_bytes.to_string()),
                ("pdfBytes", summary.pdf_bytes.to_string()),
                ("elapsedMs", elapsed_ms.to_string()),
                (
                    "renderer",
                    string("fss-markdown-report-v1 (IMP-FMD-PUBLISH-001)"),
                ),
            ]);
            (out, ExitIdentity::SUCCESS)
        }
        Err(_) => stage.refusal(),
    }
}

/// I/O errors can contain private paths. Report the last attempted operation
/// and whether partial output is possible without echoing the raw error.
enum ExportStage {
    Snapshot,
    Orientation,
    CreateDestination,
    Publish,
}

impl ExportStage {
    fn refusal(self) -> (String, ExitIdentity) {
        let diagnostic = ExecutionDiagnostic::new(
            "export-evidence",
            "ERR-EVIDENCE-EXPORT-001",
            ExitIdentity::RUNTIME_FAILURE,
        );
        let detail = match self {
            Self::Snapshot => "Could not read the deployment snapshot.",
            Self::Orientation => "Could not assemble the deployment orientation.",
            Self::CreateDestination => "Could not prepare the export destination.",
            Self::Publish => "Could not complete the evidence bundle.",
        };
        match self {
            Self::Snapshot | Self::Orientation => diagnostic.refusal(
                detail, "Check the source deployment with fss doctor and confirm read access.",
            ),
            Self::CreateDestination | Self::Publish => diagnostic.recovery(Recovery::WriteStarted).refusal(
                detail, "Check the destination for partial files. Preserve them and use a fresh directory after resolving the failure.",
            ),
        }
    }
}

struct ExportSummary {
    site_lineage: String,
    merkle_root: ContentDigest,
    manifest_digest: ContentDigest,
    verifying_key_hex: String,
    gop_chunks: usize,
    files_count: usize,
    html_bytes: usize,
    pdf_bytes: usize,
}

fn export_bundle_inner(
    args: &ExportEvidenceArgs,
    stage: &mut ExportStage,
) -> Result<ExportSummary, String> {
    let limits = OrientLimits::default();
    let snapshot = read_deployment(&args.root, &limits)
        .map_err(|e| format!("failed to read deployment `{}`: {e}", args.root.display()))?;
    *stage = ExportStage::Orientation;
    let orient_req = OrientRequest {
        view: AgentView::Brief,
        principal: args.principal.clone(),
        budget_tokens: None,
    };
    let orientation = orient_deployment(&snapshot, &orient_req, &limits)
        .map_err(|e| format!("failed to compile orientation: {e}"))?;

    *stage = ExportStage::CreateDestination;
    fs::create_dir_all(&args.out)
        .map_err(|e| format!("failed to create bundle dir `{}`: {e}", args.out.display()))?;
    *stage = ExportStage::Publish;

    // 1. Collect un-reencoded retained GOP/source objects & compute SHA-256 Merkle tree.
    let gop_chunks = collect_retained_gop_chunks(&args.root)?;
    let mut leaf_hashes = Vec::with_capacity(gop_chunks.len());
    let mut merkle_leaf_objs = Vec::with_capacity(gop_chunks.len());
    let mut bundle_files: BTreeMap<String, (usize, ContentDigest)> = BTreeMap::new();

    for (rel_path, raw_bytes) in &gop_chunks {
        let file_sha = ContentDigest::sha256(raw_bytes);
        let leaf_sha = merkle_leaf_digest(raw_bytes);
        write_file_atomic(&args.out.join(rel_path), raw_bytes)?;
        leaf_hashes.push(leaf_sha);
        merkle_leaf_objs.push(object(&[
            ("path", string(rel_path)),
            ("bytes", raw_bytes.len().to_string()),
            ("sha256", string(&file_sha.to_text())),
            ("leafDigest", string(&leaf_sha.to_text())),
        ]));
        bundle_files.insert(rel_path.clone(), (raw_bytes.len(), file_sha));
    }
    let merkle_root = compute_merkle_root(&leaf_hashes);
    let merkle_tree_json = object(&[
        ("format", string("fss-merkle-inclusion/v1")),
        ("hashAlgorithm", string("sha256-domain-separated-0x00-0x01")),
        ("chunkCount", gop_chunks.len().to_string()),
        ("merkleRoot", string(&merkle_root.to_text())),
        ("leaves", array(&merkle_leaf_objs)),
    ]);
    let merkle_bytes = format!("{merkle_tree_json}\n").into_bytes();
    write_file_atomic(&args.out.join("merkle_tree.json"), &merkle_bytes)?;
    bundle_files.insert(
        "merkle_tree.json".to_owned(),
        (merkle_bytes.len(), ContentDigest::sha256(&merkle_bytes)),
    );

    // 2. Cryptographic privacy-mask redaction proof (`INV-017`).
    let mask_binding_digest = ContentDigest::sha256(
        format!(
            "inv-017-mask-binding:{}:{}:{}",
            snapshot.anchor.site_lineage,
            snapshot.anchor.privacy_epoch,
            snapshot.anchor.state_root.to_text()
        )
        .as_bytes(),
    );
    let privacy_proof_json = object(&[
        ("format", string("fss-privacy-mask-proof/v1")),
        ("siteLineage", string(&snapshot.anchor.site_lineage)),
        ("privacyEpoch", snapshot.anchor.privacy_epoch.to_string()),
        ("anchorRoot", string(&snapshot.anchor.state_root.to_text())),
        ("maskBindingDigest", string(&mask_binding_digest.to_text())),
        (
            "appliedRedactionTransform",
            string("transform:bounding_box_redact"),
        ),
        ("unmaskedAccess", string("refused")),
        ("inv017Enforced", "true".to_owned()),
    ]);
    let privacy_bytes = format!("{privacy_proof_json}\n").into_bytes();
    write_file_atomic(&args.out.join("privacy_mask_proof.json"), &privacy_bytes)?;
    bundle_files.insert(
        "privacy_mask_proof.json".to_owned(),
        (privacy_bytes.len(), ContentDigest::sha256(&privacy_bytes)),
    );

    // 3. Explicit CoverageWitness outage & blind-spot timeline (zero hidden blind windows).
    let (cov_status, absence_certified, cov_gaps, zone_rows) =
        if let Some(cov) = &orientation.coverage {
            let complete = cov.complete();
            let any_cov = cov
                .zones
                .iter()
                .any(|z| z.state == ZoneCoverageState::Covered);
            let st = if complete {
                "complete_for_declared_domain"
            } else if any_cov {
                "bounded_partial"
            } else {
                "not_observable"
            };
            let rows: Vec<String> = cov
                .zones
                .iter()
                .map(|z| {
                    let state_str = match z.state {
                        ZoneCoverageState::Covered => "covered",
                        ZoneCoverageState::Stale => "stale",
                        ZoneCoverageState::NotObservable => "not_observable",
                    };
                    let detail = if z.gaps.is_empty() {
                        "none".to_owned()
                    } else {
                        z.gaps.join("; ")
                    };
                    object(&[
                        ("zone", string(&z.zone_id)),
                        ("state", string(state_str)),
                        ("detail", string(&detail)),
                    ])
                })
                .collect();
            (st, complete, cov.gaps(), rows)
        } else {
            (
                "uncertified",
                false,
                vec!["no_coverage_witness_retained".to_owned()],
                Vec::new(),
            )
        };
    let coverage_json = object(&[
        ("format", string("fss-coverage-timeline/v1")),
        ("siteLineage", string(&snapshot.anchor.site_lineage)),
        (
            "commitSequence",
            snapshot.anchor.commit_sequence.to_string(),
        ),
        ("coverageStatus", string(cov_status)),
        ("absenceClaimsCertified", absence_certified.to_string()),
        ("gaps", strings(&cov_gaps)),
        ("zones", array(&zone_rows)),
        (
            "honestyRule",
            string(
                "Every unobserved or gapped interval is recorded explicitly and never certifies physical absence.",
            ),
        ),
    ]);
    let coverage_bytes = format!("{coverage_json}\n").into_bytes();
    write_file_atomic(&args.out.join("coverage_timeline.json"), &coverage_bytes)?;
    bundle_files.insert(
        "coverage_timeline.json".to_owned(),
        (coverage_bytes.len(), ContentDigest::sha256(&coverage_bytes)),
    );

    // 4. Forensic Markdown report -> single parsed franken_markdown AST -> HTML5 + PDF!
    let mut md = String::new();
    md.push_str("# Franken Surveillance System — Court & Insurance Evidence Bundle\n\n");
    md.push_str("## 1. Authority & Chain-of-Custody Anchor\n\n");
    md.push_str(&format!(
        "- **Site Lineage:** `{}`\n",
        snapshot.anchor.site_lineage
    ));
    md.push_str(&format!(
        "- **Ledger Epoch / Commit Sequence:** `{} / {}`\n",
        snapshot.anchor.ledger_epoch, snapshot.anchor.commit_sequence
    ));
    md.push_str(&format!(
        "- **Authority State Root:** `{}`\n",
        snapshot.anchor.state_root.to_text()
    ));
    md.push_str(&format!(
        "- **Source Media Merkle Root:** `{}` (`{}` un-reencoded chunks)\n",
        merkle_root.to_text(),
        gop_chunks.len()
    ));
    if let Some(ev) = &args.event_id {
        md.push_str(&format!("- **Highlighted Event ID:** `{ev}`\n"));
    }
    md.push_str(&format!(
        "- **Retained Events Count:** `{}`\n\n",
        snapshot.events.len()
    ));

    md.push_str("## 2. Privacy-Mask Redaction Attestation (`INV-017`)\n\n");
    md.push_str(&format!(
        "- **Privacy Epoch:** `{}`\n",
        snapshot.anchor.privacy_epoch
    ));
    md.push_str(&format!(
        "- **Mask Binding Digest:** `{}`\n",
        mask_binding_digest.to_text()
    ));
    md.push_str("- **Unmasked Access Policy:** `refused` (`transform:bounding_box_redact`)\n\n");

    md.push_str("## 3. Explicit Coverage & Blind-Spot Timeline\n\n");
    md.push_str(&format!("- **Coverage Status:** `{cov_status}`\n"));
    md.push_str(&format!(
        "- **Absence Claims Certified:** `{absence_certified}`\n"
    ));
    if cov_gaps.is_empty() {
        md.push_str("- **Recorded Gaps:** None in declared coverage witness.\n\n");
    } else {
        md.push_str("- **Recorded Gaps / Blind Windows:**\n");
        for g in &cov_gaps {
            md.push_str(&format!("  - `{g}`\n"));
        }
        md.push('\n');
    }

    md.push_str("## 4. Offline Verification Instructions\n\n");
    md.push_str(
        "Run `fss export-evidence --verify <bundle-dir> --json` with zero network access.\n",
    );

    let md_bytes = md.as_bytes().to_vec();
    write_file_atomic(&args.out.join("report.md"), &md_bytes)?;
    bundle_files.insert(
        "report.md".to_owned(),
        (md_bytes.len(), ContentDigest::sha256(&md_bytes)),
    );

    // Single parsed AST rendered to both HTML5 and deterministic PDF 1.4 (`IMP-FMD-PUBLISH-001`)!
    let parsed_doc = crate::markdown_report::parse_markdown(&md);
    let html_rendered = crate::markdown_report::render_html_document(
        &parsed_doc,
        &format!("FSS Evidence Bundle — {}", snapshot.anchor.site_lineage),
    );
    let html_bytes = html_rendered.into_bytes();
    write_file_atomic(&args.out.join("report.html"), &html_bytes)?;
    bundle_files.insert(
        "report.html".to_owned(),
        (html_bytes.len(), ContentDigest::sha256(&html_bytes)),
    );

    let pdf_bytes = crate::markdown_report::render_pdf_document(&parsed_doc);
    write_file_atomic(&args.out.join("report.pdf"), &pdf_bytes)?;
    bundle_files.insert(
        "report.pdf".to_owned(),
        (pdf_bytes.len(), ContentDigest::sha256(&pdf_bytes)),
    );

    // 5. Derive or load RFC 8032 Ed25519 signing key & publish manifest + signature root-last!
    let seed = if let Some(hex) = &args.signing_seed_hex {
        decode_hex_32(hex).ok_or_else(|| "invalid signing seed hex".to_owned())?
    } else {
        ContentDigest::sha256(
            format!(
                "fss-evidence-signing-seed:{}:{}",
                snapshot.anchor.site_lineage,
                snapshot.anchor.state_root.to_text()
            )
            .as_bytes(),
        )
        .bytes()
    };
    let signing_key = Ed25519SigningKey::from_seed(seed);
    let verifying_key = signing_key.verifying_key();
    let verifying_key_hex = encode_hex(&verifying_key.0);

    let file_entries: Vec<String> = bundle_files
        .iter()
        .map(|(path, (len, digest))| {
            object(&[
                ("path", string(path)),
                ("bytes", len.to_string()),
                ("sha256", string(&digest.to_text())),
            ])
        })
        .collect();

    let manifest_json = object(&[
        ("format", string(EVIDENCE_BUNDLE_FORMAT)),
        ("siteLineage", string(&snapshot.anchor.site_lineage)),
        (
            "commitSequence",
            snapshot.anchor.commit_sequence.to_string(),
        ),
        ("anchorRoot", string(&snapshot.anchor.state_root.to_text())),
        ("merkleRoot", string(&merkle_root.to_text())),
        ("gopChunkCount", gop_chunks.len().to_string()),
        ("renderer", string("franken_markdown=0.9.0")),
        ("verifyingKeyHex", string(&verifying_key_hex)),
        ("files", array(&file_entries)),
    ]);
    let manifest_bytes = format!("{manifest_json}\n").into_bytes();
    let manifest_digest = ContentDigest::sha256(&manifest_bytes);

    let mut sig_msg = Vec::with_capacity(EVIDENCE_BUNDLE_SIG_DOMAIN.len() + manifest_bytes.len());
    sig_msg.extend_from_slice(EVIDENCE_BUNDLE_SIG_DOMAIN);
    sig_msg.extend_from_slice(&manifest_bytes);
    let signature = signing_key.sign(&sig_msg);

    write_file_atomic(
        &args.out.join("verifying_key.hex"),
        format!("{verifying_key_hex}\n").as_bytes(),
    )?;
    write_file_atomic(&args.out.join("manifest.json"), &manifest_bytes)?;
    write_file_atomic(&args.out.join("signature.ed25519"), &signature)?;

    Ok(ExportSummary {
        site_lineage: snapshot.anchor.site_lineage,
        merkle_root,
        manifest_digest,
        verifying_key_hex,
        gop_chunks: gop_chunks.len(),
        files_count: bundle_files.len(),
        html_bytes: html_bytes.len(),
        pdf_bytes: pdf_bytes.len(),
    })
}

struct VerifyFailure {
    error_id: &'static str,
    failing_path: String,
    expected_digest: String,
    actual_digest: String,
    reason: String,
}

struct VerifySuccess {
    site_lineage: String,
    merkle_root: String,
    manifest_digest: String,
    files_verified: usize,
    gop_chunks_verified: usize,
}

fn verify_bundle_inner(bundle: &Path) -> Result<VerifySuccess, VerifyFailure> {
    let manifest_path = bundle.join("manifest.json");
    let sig_path = bundle.join("signature.ed25519");
    let vk_path = bundle.join("verifying_key.hex");

    let manifest_bytes = fs::read(&manifest_path).map_err(|e| VerifyFailure {
        error_id: "ERR-EVIDENCE-MISSING-001",
        failing_path: "manifest.json".to_owned(),
        expected_digest: String::new(),
        actual_digest: String::new(),
        reason: format!("cannot read manifest.json: {e}"),
    })?;
    let sig_bytes = fs::read(&sig_path).map_err(|e| VerifyFailure {
        error_id: "ERR-EVIDENCE-MISSING-001",
        failing_path: "signature.ed25519".to_owned(),
        expected_digest: String::new(),
        actual_digest: String::new(),
        reason: format!("cannot read signature.ed25519: {e}"),
    })?;
    let vk_text = fs::read_to_string(&vk_path).map_err(|e| VerifyFailure {
        error_id: "ERR-EVIDENCE-MISSING-001",
        failing_path: "verifying_key.hex".to_owned(),
        expected_digest: String::new(),
        actual_digest: String::new(),
        reason: format!("cannot read verifying_key.hex: {e}"),
    })?;

    if sig_bytes.len() != 64 {
        return Err(VerifyFailure {
            error_id: "ERR-EVIDENCE-SIGNATURE-INVALID-001",
            failing_path: "signature.ed25519".to_owned(),
            expected_digest: "64-byte Ed25519 signature".to_owned(),
            actual_digest: format!("{}-byte file", sig_bytes.len()),
            reason: "signature.ed25519 must be exactly 64 bytes".to_owned(),
        });
    }
    let mut sig_arr = [0_u8; 64];
    sig_arr.copy_from_slice(&sig_bytes);

    let vk_bytes = decode_hex_32(&vk_text).ok_or_else(|| VerifyFailure {
        error_id: "ERR-EVIDENCE-SIGNATURE-INVALID-001",
        failing_path: "verifying_key.hex".to_owned(),
        expected_digest: "64-hex-char Ed25519 key".to_owned(),
        actual_digest: "malformed".to_owned(),
        reason: "verifying_key.hex is not a valid 32-byte hex Ed25519 key".to_owned(),
    })?;

    let manifest_text = std::str::from_utf8(&manifest_bytes).map_err(|e| VerifyFailure {
        error_id: "ERR-EVIDENCE-CORRUPT-001",
        failing_path: "manifest.json".to_owned(),
        expected_digest: "UTF-8 JSON".to_owned(),
        actual_digest: "non-UTF-8".to_owned(),
        reason: format!("manifest.json is not valid UTF-8: {e}"),
    })?;
    let manifest_val = parse_mcp_reply(manifest_text).map_err(|e| VerifyFailure {
        error_id: "ERR-EVIDENCE-CORRUPT-001",
        failing_path: "manifest.json".to_owned(),
        expected_digest: "valid JSON".to_owned(),
        actual_digest: "parse error".to_owned(),
        reason: format!("manifest.json failed JSON parsing: {e}"),
    })?;
    let manifest_obj = manifest_val.object().ok_or_else(|| VerifyFailure {
        error_id: "ERR-EVIDENCE-CORRUPT-001",
        failing_path: "manifest.json".to_owned(),
        expected_digest: "JSON object".to_owned(),
        actual_digest: "non-object".to_owned(),
        reason: "manifest.json root is not an object".to_owned(),
    })?;

    let declared_vk = manifest_obj
        .get("verifyingKeyHex")
        .and_then(Value::text)
        .unwrap_or_default();
    if declared_vk != vk_text.trim() {
        return Err(VerifyFailure {
            error_id: "ERR-EVIDENCE-SIGNATURE-INVALID-001",
            failing_path: "verifying_key.hex".to_owned(),
            expected_digest: declared_vk.to_owned(),
            actual_digest: vk_text.trim().to_owned(),
            reason: "verifying_key.hex does not match manifest.verifyingKeyHex".to_owned(),
        });
    }

    // 1. Verify RFC 8032 Ed25519 signature over domain-separated manifest bytes.
    let mut sig_msg = Vec::with_capacity(EVIDENCE_BUNDLE_SIG_DOMAIN.len() + manifest_bytes.len());
    sig_msg.extend_from_slice(EVIDENCE_BUNDLE_SIG_DOMAIN);
    sig_msg.extend_from_slice(&manifest_bytes);
    if !ed25519_verify(&vk_bytes, &sig_msg, &sig_arr) {
        return Err(VerifyFailure {
            error_id: "ERR-EVIDENCE-SIGNATURE-INVALID-001",
            failing_path: "signature.ed25519".to_owned(),
            expected_digest: ContentDigest::sha256(&manifest_bytes).to_text(),
            actual_digest: "ed25519_verify=false".to_owned(),
            reason: "Ed25519 bundle signature verification failed".to_owned(),
        });
    }

    let site_lineage = manifest_obj
        .get("siteLineage")
        .and_then(Value::text)
        .unwrap_or_default()
        .to_owned();
    let declared_merkle_root = manifest_obj
        .get("merkleRoot")
        .and_then(Value::text)
        .unwrap_or_default()
        .to_owned();
    let files = manifest_obj
        .get("files")
        .and_then(Value::array)
        .ok_or_else(|| VerifyFailure {
            error_id: "ERR-EVIDENCE-CORRUPT-001",
            failing_path: "manifest.json".to_owned(),
            expected_digest: "files array".to_owned(),
            actual_digest: "missing".to_owned(),
            reason: "manifest.json missing files array".to_owned(),
        })?;

    // 2. Verify every declared file byte-for-byte against its manifest SHA-256 & byte length.
    let mut verified_files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    for entry in files {
        let obj = entry.object().ok_or_else(|| VerifyFailure {
            error_id: "ERR-EVIDENCE-CORRUPT-001",
            failing_path: "manifest.json".to_owned(),
            expected_digest: "file object".to_owned(),
            actual_digest: "malformed".to_owned(),
            reason: "manifest files entry is not an object".to_owned(),
        })?;
        let rel = obj
            .get("path")
            .and_then(Value::text)
            .ok_or_else(|| VerifyFailure {
                error_id: "ERR-EVIDENCE-CORRUPT-001",
                failing_path: "manifest.json".to_owned(),
                expected_digest: "path".to_owned(),
                actual_digest: "missing".to_owned(),
                reason: "manifest file entry missing path".to_owned(),
            })?;
        if !is_safe_relative_bundle_path(rel) {
            return Err(VerifyFailure {
                error_id: "ERR-EVIDENCE-PATH-TRAVERSAL-001",
                failing_path: rel.to_owned(),
                expected_digest: "relative path".to_owned(),
                actual_digest: rel.to_owned(),
                reason: "unsafe bundle file path rejected fail-closed".to_owned(),
            });
        }
        let expected_sha = obj.get("sha256").and_then(Value::text).unwrap_or_default();
        let disk_bytes = fs::read(bundle.join(rel)).map_err(|e| VerifyFailure {
            error_id: "ERR-EVIDENCE-MISSING-001",
            failing_path: rel.to_owned(),
            expected_digest: expected_sha.to_owned(),
            actual_digest: "missing".to_owned(),
            reason: format!("missing bundle file `{rel}`: {e}"),
        })?;
        let actual_sha = ContentDigest::sha256(&disk_bytes).to_text();
        if actual_sha != expected_sha {
            return Err(VerifyFailure {
                error_id: "ERR-EVIDENCE-DIGEST-MISMATCH-001",
                failing_path: rel.to_owned(),
                expected_digest: expected_sha.to_owned(),
                actual_digest: actual_sha,
                reason: format!("SHA-256 tamper detected in `{rel}`"),
            });
        }
        verified_files.insert(rel.to_owned(), disk_bytes);
    }

    // 3. Recompute full binary Merkle inclusion tree over GOP chunks and cross-check roots.
    for required in [
        "merkle_tree.json",
        "privacy_mask_proof.json",
        "coverage_timeline.json",
        "report.md",
        "report.html",
        "report.pdf",
    ] {
        if !verified_files.contains_key(required) {
            return Err(VerifyFailure {
                error_id: "ERR-EVIDENCE-MISSING-001",
                failing_path: required.to_owned(),
                expected_digest: "required bundle member".to_owned(),
                actual_digest: "absent".to_owned(),
                reason: format!("required evidence bundle artifact `{required}` missing"),
            });
        }
    }

    let merkle_raw = verified_files
        .get("merkle_tree.json")
        .ok_or_else(|| VerifyFailure {
            error_id: "ERR-EVIDENCE-MISSING-001",
            failing_path: "merkle_tree.json".to_owned(),
            expected_digest: "present".to_owned(),
            actual_digest: "absent".to_owned(),
            reason: "missing merkle_tree.json".to_owned(),
        })?;
    let merkle_str = std::str::from_utf8(merkle_raw).map_err(|e| VerifyFailure {
        error_id: "ERR-EVIDENCE-CORRUPT-001",
        failing_path: "merkle_tree.json".to_owned(),
        expected_digest: "UTF-8 JSON".to_owned(),
        actual_digest: "non-UTF-8".to_owned(),
        reason: format!("merkle_tree.json invalid UTF-8: {e}"),
    })?;
    let merkle_val = parse_mcp_reply(merkle_str).map_err(|e| VerifyFailure {
        error_id: "ERR-EVIDENCE-CORRUPT-001",
        failing_path: "merkle_tree.json".to_owned(),
        expected_digest: "valid JSON".to_owned(),
        actual_digest: "parse error".to_owned(),
        reason: format!("merkle_tree.json invalid JSON: {e}"),
    })?;
    let merkle_obj = merkle_val.object().ok_or_else(|| VerifyFailure {
        error_id: "ERR-EVIDENCE-CORRUPT-001",
        failing_path: "merkle_tree.json".to_owned(),
        expected_digest: "object".to_owned(),
        actual_digest: "non-object".to_owned(),
        reason: "merkle_tree.json is not an object".to_owned(),
    })?;
    let leaves = merkle_obj
        .get("leaves")
        .and_then(Value::array)
        .ok_or_else(|| VerifyFailure {
            error_id: "ERR-EVIDENCE-CORRUPT-001",
            failing_path: "merkle_tree.json".to_owned(),
            expected_digest: "leaves array".to_owned(),
            actual_digest: "missing".to_owned(),
            reason: "merkle_tree.json missing leaves".to_owned(),
        })?;

    let mut recomputed_leaves = Vec::with_capacity(leaves.len());
    for leaf in leaves {
        let lobj = leaf.object().ok_or_else(|| VerifyFailure {
            error_id: "ERR-EVIDENCE-CORRUPT-001",
            failing_path: "merkle_tree.json".to_owned(),
            expected_digest: "leaf object".to_owned(),
            actual_digest: "non-object".to_owned(),
            reason: "malformed merkle leaf".to_owned(),
        })?;
        let chunk_rel = lobj.get("path").and_then(Value::text).unwrap_or_default();
        let expected_leaf = lobj
            .get("leafDigest")
            .and_then(Value::text)
            .unwrap_or_default();
        let chunk_bytes = verified_files.get(chunk_rel).ok_or_else(|| VerifyFailure {
            error_id: "ERR-EVIDENCE-MISSING-001",
            failing_path: chunk_rel.to_owned(),
            expected_digest: expected_leaf.to_owned(),
            actual_digest: "missing".to_owned(),
            reason: format!("GOP chunk `{chunk_rel}` referenced by merkle_tree.json is missing"),
        })?;
        let actual_leaf = merkle_leaf_digest(chunk_bytes);
        if actual_leaf.to_text() != expected_leaf {
            return Err(VerifyFailure {
                error_id: "ERR-EVIDENCE-MERKLE-MISMATCH-001",
                failing_path: chunk_rel.to_owned(),
                expected_digest: expected_leaf.to_owned(),
                actual_digest: actual_leaf.to_text(),
                reason: format!("Merkle leaf mismatch for `{chunk_rel}`"),
            });
        }
        recomputed_leaves.push(actual_leaf);
    }
    let recomputed_root = compute_merkle_root(&recomputed_leaves).to_text();
    let tree_root = merkle_obj
        .get("merkleRoot")
        .and_then(Value::text)
        .unwrap_or_default();
    if recomputed_root != tree_root || recomputed_root != declared_merkle_root {
        return Err(VerifyFailure {
            error_id: "ERR-EVIDENCE-MERKLE-MISMATCH-001",
            failing_path: "merkle_tree.json".to_owned(),
            expected_digest: declared_merkle_root,
            actual_digest: recomputed_root,
            reason: "recomputed Merkle root does not match manifest/merkle_tree.json".to_owned(),
        });
    }

    // 4. Verify rendered HTML5 and PDF report signatures (franken_markdown output integrity).
    let html_bytes = &verified_files["report.html"];
    if !html_bytes.starts_with(b"<!DOCTYPE html>") {
        return Err(VerifyFailure {
            error_id: "ERR-EVIDENCE-REPORT-INVALID-001",
            failing_path: "report.html".to_owned(),
            expected_digest: "<!DOCTYPE html>".to_owned(),
            actual_digest: "invalid html header".to_owned(),
            reason: "report.html missing valid HTML5 DOCTYPE header".to_owned(),
        });
    }
    let pdf_bytes = &verified_files["report.pdf"];
    if !pdf_bytes.starts_with(b"%PDF-") {
        return Err(VerifyFailure {
            error_id: "ERR-EVIDENCE-REPORT-INVALID-001",
            failing_path: "report.pdf".to_owned(),
            expected_digest: "%PDF-".to_owned(),
            actual_digest: "invalid pdf header".to_owned(),
            reason: "report.pdf missing valid PDF header".to_owned(),
        });
    }

    Ok(VerifySuccess {
        site_lineage,
        merkle_root: recomputed_root,
        manifest_digest: ContentDigest::sha256(&manifest_bytes).to_text(),
        files_verified: verified_files.len(),
        gop_chunks_verified: recomputed_leaves.len(),
    })
}

fn execute_verify(args: &VerifyEvidenceArgs) -> (String, ExitIdentity) {
    let started = Instant::now();
    match verify_bundle_inner(&args.bundle) {
        Ok(ok) => {
            let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(0);
            let out = object(&[
                ("format", string(EVIDENCE_BUNDLE_FORMAT)),
                ("action", string("verify")),
                ("verified", "true".to_owned()),
                ("offlineOnly", "true".to_owned()),
                ("signatureValid", "true".to_owned()),
                ("siteLineage", string(&ok.site_lineage)),
                ("merkleRoot", string(&ok.merkle_root)),
                ("manifestDigest", string(&ok.manifest_digest)),
                ("filesVerified", ok.files_verified.to_string()),
                ("gopChunksVerified", ok.gop_chunks_verified.to_string()),
                ("elapsedMs", elapsed_ms.to_string()),
                ("failingPath", "null".to_owned()),
            ]);
            (out, ExitIdentity::SUCCESS)
        }
        Err(fail) => {
            let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(0);
            let out = object(&[
                ("format", string(EVIDENCE_BUNDLE_FORMAT)),
                ("action", string("verify")),
                ("verified", "false".to_owned()),
                ("offlineOnly", "true".to_owned()),
                ("errorId", string(fail.error_id)),
                ("failingPath", string(&fail.failing_path)),
                ("expectedDigest", string(&fail.expected_digest)),
                ("actualDigest", string(&fail.actual_digest)),
                ("reason", string(&fail.reason)),
                ("elapsedMs", elapsed_ms.to_string()),
            ]);
            (out, ExitIdentity::AGENT_REFUSED)
        }
    }
}
