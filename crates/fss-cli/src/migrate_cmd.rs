#![forbid(unsafe_code)]
//! Out-of-place migration with optional pinned, historical-only session transfer.
//!
//! Executes the non-destructive out-of-place v1-to-v2 deployment upgrader, emitting the canonical
//! `fss.migration_receipt.v1` JSON on stdout when `--json` is passed and optional single-line
//! `fss.migration_progress.v1` JSONL events on stderr when `--progress-jsonl` is requested.

use std::io::{self, Write};
use std::path::{Path, PathBuf};

use fss_core::{
    BudgetVector, ContentDigest, ContextAuthority, DigestAlgorithm, OperationId, RootAuthoritySpec,
};
use fss_reference::deployment_backup::{BackupAccess, BackupAuthority, BackupLimits};
use fss_reference::migration::{
    MigrationError, MigrationRequest, migrate_v1_to_v2_with_agent_history,
    migrate_v1_to_v2_with_progress,
};
use fss_reference::{ADP_REPLAY_ROW_ID, ReplayCx};

use crate::agent_json::{object, string};
use crate::error::{CliError, ExitIdentity};
use crate::token::ArgToken;

/// Parsed options for `fss migrate`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MigrateArgs {
    /// Existing v1 deployment root to read strictly read-only.
    pub from: PathBuf,
    /// Fresh non-existent destination path for the new v2 deployment.
    pub to: PathBuf,
    /// Explicit originals permission and independent source pin are required together.
    pub agent_history: Option<ContentDigest>,
    /// Emit canonical `fss.migration_receipt.v1` JSON on stdout (or diagnostic JSON on error).
    pub json: bool,
    /// Emit single-line `fss.migration_progress.v1` JSONL progress records on stderr.
    pub progress_jsonl: bool,
}

/// Parses `fss migrate --from <v1-root> --to <new-v2-root> [--allow-originals --agent-history <pin>]` with
/// exact option validation and total grammar exhaustion.
pub fn parse_migrate_args(tokens: &[ArgToken]) -> Result<MigrateArgs, CliError> {
    let mut from: Option<PathBuf> = None;
    let mut to: Option<PathBuf> = None;
    let mut agent_history = None;
    let mut allow_originals = false;
    let mut json = false;
    let mut progress_jsonl = false;
    let mut idx = 1;

    while idx < tokens.len() {
        let arg = &tokens[idx];
        match arg.as_str() {
            "--from" => {
                if from.is_some() {
                    return Err(CliError::DuplicateOption {
                        option: "--from".to_owned(),
                        command: Some("migrate".to_owned()),
                        index: arg.index,
                    });
                }
                idx += 1;
                if idx >= tokens.len() {
                    return Err(CliError::MissingValue {
                        option: "--from".to_owned(),
                        command: Some("migrate".to_owned()),
                        expected: "v1 deployment root path for `--from`".to_owned(),
                    });
                }
                let raw = tokens[idx].as_str();
                if raw.is_empty() {
                    return Err(CliError::MissingValue {
                        option: "--from".to_owned(),
                        command: Some("migrate".to_owned()),
                        expected: "non-empty v1 deployment root path for `--from`".to_owned(),
                    });
                }
                from = Some(PathBuf::from(raw));
                idx += 1;
            }
            s if s.starts_with("--from=") => {
                if from.is_some() {
                    return Err(CliError::DuplicateOption {
                        option: "--from".to_owned(),
                        command: Some("migrate".to_owned()),
                        index: arg.index,
                    });
                }
                let val = &s["--from=".len()..];
                if val.is_empty() {
                    return Err(CliError::MissingValue {
                        option: "--from".to_owned(),
                        command: Some("migrate".to_owned()),
                        expected: "non-empty v1 deployment root path for `--from`".to_owned(),
                    });
                }
                from = Some(PathBuf::from(val));
                idx += 1;
            }
            "--to" => {
                if to.is_some() {
                    return Err(CliError::DuplicateOption {
                        option: "--to".to_owned(),
                        command: Some("migrate".to_owned()),
                        index: arg.index,
                    });
                }
                idx += 1;
                if idx >= tokens.len() {
                    return Err(CliError::MissingValue {
                        option: "--to".to_owned(),
                        command: Some("migrate".to_owned()),
                        expected: "fresh v2 destination path for `--to`".to_owned(),
                    });
                }
                let raw = tokens[idx].as_str();
                if raw.is_empty() {
                    return Err(CliError::MissingValue {
                        option: "--to".to_owned(),
                        command: Some("migrate".to_owned()),
                        expected: "non-empty v2 destination path for `--to`".to_owned(),
                    });
                }
                to = Some(PathBuf::from(raw));
                idx += 1;
            }
            s if s.starts_with("--to=") => {
                if to.is_some() {
                    return Err(CliError::DuplicateOption {
                        option: "--to".to_owned(),
                        command: Some("migrate".to_owned()),
                        index: arg.index,
                    });
                }
                let val = &s["--to=".len()..];
                if val.is_empty() {
                    return Err(CliError::MissingValue {
                        option: "--to".to_owned(),
                        command: Some("migrate".to_owned()),
                        expected: "non-empty v2 destination path for `--to`".to_owned(),
                    });
                }
                to = Some(PathBuf::from(val));
                idx += 1;
            }
            "--allow-originals" => {
                if allow_originals {
                    return Err(CliError::DuplicateOption {
                        option: "--allow-originals".to_owned(),
                        command: Some("migrate".to_owned()),
                        index: arg.index,
                    });
                }
                allow_originals = true;
                idx += 1;
            }
            value if value == "--agent-history" || value.starts_with("--agent-history=") => {
                if agent_history.is_some() {
                    return Err(CliError::DuplicateOption {
                        option: "--agent-history".to_owned(),
                        command: Some("migrate".to_owned()),
                        index: arg.index,
                    });
                }
                let raw = if let Some(raw) = value.strip_prefix("--agent-history=") {
                    raw
                } else {
                    idx += 1;
                    tokens
                        .get(idx)
                        .ok_or_else(|| CliError::MissingValue {
                            option: "--agent-history".to_owned(),
                            command: Some("migrate".to_owned()),
                            expected: "the SHA-256 digest from fss backup plan".to_owned(),
                        })?
                        .as_str()
                };
                let pin = ContentDigest::parse(raw)
                    .ok()
                    .filter(|pin| {
                        pin.algorithm() == DigestAlgorithm::Sha256
                            && pin.bytes() != [0; 32]
                            && pin.to_text() == raw
                    })
                    .ok_or_else(|| CliError::MalformedValue {
                        option: "--agent-history".to_owned(),
                        value: raw.to_owned(),
                        reason:
                            "expected the canonical nonzero SHA-256 digest from fss backup plan"
                                .to_owned(),
                        command: Some("migrate".to_owned()),
                        index: arg.index,
                    })?;
                agent_history = Some(pin);
                idx += 1;
            }
            "--json" => {
                if json {
                    return Err(CliError::DuplicateOption {
                        option: "--json".to_owned(),
                        command: Some("migrate".to_owned()),
                        index: arg.index,
                    });
                }
                json = true;
                idx += 1;
            }
            "--progress-jsonl" => {
                if progress_jsonl {
                    return Err(CliError::DuplicateOption {
                        option: "--progress-jsonl".to_owned(),
                        command: Some("migrate".to_owned()),
                        index: arg.index,
                    });
                }
                progress_jsonl = true;
                idx += 1;
            }
            opt if opt.starts_with('-') => {
                return Err(CliError::UnknownOption {
                    option: opt.to_owned(),
                    command: Some("migrate".to_owned()),
                    index: arg.index,
                });
            }
            trailing => {
                return Err(CliError::TrailingArgument {
                    argument: trailing.to_owned(),
                    index: arg.index,
                    command: Some("migrate".to_owned()),
                });
            }
        }
    }

    let from = from.ok_or_else(|| CliError::MissingValue {
        option: "--from".to_owned(),
        command: Some("migrate".to_owned()),
        expected: "required source v1 deployment root path (`--from <v1-root>`)".to_owned(),
    })?;
    let to = to.ok_or_else(|| CliError::MissingValue {
        option: "--to".to_owned(),
        command: Some("migrate".to_owned()),
        expected: "required fresh v2 destination path (`--to <new-v2-root>`)".to_owned(),
    })?;

    if allow_originals != agent_history.is_some() {
        return Err(CliError::MissingValue {
            option: if allow_originals {
                "--agent-history"
            } else {
                "--allow-originals"
            }
            .to_owned(),
            command: Some("migrate".to_owned()),
            expected: "both --allow-originals and --agent-history <backup-plan-sha256>".to_owned(),
        });
    }
    Ok(MigrateArgs {
        from,
        to,
        agent_history,
        json,
        progress_jsonl,
    })
}

struct ReadOriginals<'a>(&'a Path);

impl BackupAuthority for ReadOriginals<'_> {
    fn permit(&self, access: BackupAccess<'_>) -> bool {
        matches!(access, BackupAccess::ReadDeployment { source } if source == self.0)
    }
}

fn historical_context(root: &Path, pin: ContentDigest) -> Result<ReplayCx, MigrationError> {
    let limits = BackupLimits::default();
    let denied = || MigrationError::AgentHistory("original read context unavailable");
    let authority = ContextAuthority::new_root(RootAuthoritySpec {
        trace_id: "trace:agent-migration".into(),
        operation_id: OperationId::parse("operation:agent-migration").map_err(|_| denied())?,
        principal: "principal:local-migration-operator".into(),
        capabilities: vec![ADP_REPLAY_ROW_ID.to_owned()],
        deadline: None,
        priority: 10,
        budgets: BudgetVector::builder()
            .bytes(limits.max_total_bytes * 16 + limits.max_manifest_bytes as u64 * 4)
            .storage_operations(limits.max_files as u64 * 128 + 10_000)
            .build()
            .map_err(|_| denied())?,
        privacy_scope: "privacy:local-explicit-originals".into(),
        retention_scope: "retention:local-explicit-migration-history".into(),
        anchor_universe: pin,
        generation: 1,
    })
    .map_err(|_| denied())?;
    ReplayCx::from_context_authority_read_only(&authority, root).map_err(|_| denied())
}

/// Executes `fss migrate` with an uncancelled control handle.
#[must_use]
pub fn execute_migrate(args: &MigrateArgs) -> (String, ExitIdentity) {
    execute_migrate_with_control(args, &crate::RequestControl::uncancelled())
}

/// Executes `fss migrate` under an explicit cooperative cancellation handle.
#[must_use]
pub(crate) fn execute_migrate_with_control(
    args: &MigrateArgs,
    control: &crate::RequestControl<'_>,
) -> (String, ExitIdentity) {
    let mut request = MigrationRequest::new(&args.from, &args.to);
    let mut progress_sink = |event: fss_reference::migration::MigrationProgressEvent| {
        if args.progress_jsonl {
            let mut stderr = io::stderr().lock();
            let _ = writeln!(stderr, "{}", event.to_jsonl());
        }
    };

    let cancelled = || control.is_cancelled();
    let result = match args.agent_history {
        Some(pin) => (|| {
            // The replay context requires an absolute root. Bind the same
            // spelling to the request and grant without following a leaf link.
            request.source_v1_root = std::path::absolute(&args.from)
                .map_err(|_| MigrationError::AgentHistory("original path unavailable"))?;
            let cx = historical_context(&request.source_v1_root, pin)?;
            let result = migrate_v1_to_v2_with_agent_history(
                &request,
                pin,
                &ReadOriginals(&request.source_v1_root),
                &cx,
                &cancelled,
                &mut progress_sink,
            );
            cx.drain_and_finalize();
            result
        })(),
        None => migrate_v1_to_v2_with_progress(&request, &cancelled, &mut progress_sink),
    };
    match result {
        Ok(receipt) => {
            if args.json {
                (receipt.to_json(), ExitIdentity::SUCCESS)
            } else {
                let mut human = format!(
                    "Migrated v1 deployment '{}' -> v2 deployment '{}'\n  site_lineage: {}\n  batches_migrated: {}\n  objects_migrated: {}\n  roots_migrated: {}\n  events_migrated: {}\n  holds_migrated: {}\n  masks_migrated: {}\n  tombstones_migrated: {}\n  source_unreferenced_orphans: {}\n  effects_verified: {}\n  semantic_equivalence_verified: {}\n  receipt_digest: {}",
                    args.from.display(),
                    args.to.display(),
                    receipt.site_lineage,
                    receipt.batches_migrated,
                    receipt.objects_migrated,
                    receipt.roots_migrated,
                    receipt.events_migrated,
                    receipt.holds_migrated,
                    receipt.masks_migrated,
                    receipt.tombstones_migrated,
                    receipt.source_unreferenced_orphans.len(),
                    receipt.effects_verified,
                    receipt.semantic_equivalence_verified,
                    receipt.receipt_digest.to_text(),
                );
                if args.agent_history.is_some() {
                    human.push_str("\n  Copied sessions are historical only. With permission, use fss backup agent-inspect --root <v2-root> --allow-originals.");
                }
                (human, ExitIdentity::SUCCESS)
            }
        }
        Err(error) => render_migration_failure(args, &error),
    }
}

fn render_migration_failure(args: &MigrateArgs, error: &MigrationError) -> (String, ExitIdentity) {
    let exit_id = match error {
        MigrationError::NotADeployment { .. } => ExitIdentity::DOCTOR_NOT_A_DEPLOYMENT,
        _ => ExitIdentity::RUNTIME_FAILURE,
    };
    let error_id = error.stable_id();
    let repair = migration_repair_guidance(error);
    if args.json {
        // Storage diagnostics can contain file names, private paths and untrusted
        // marker contents. Keep the stable identity and a bounded operator reason.
        let reason = match error {
            MigrationError::DestinationExists { .. } => "the new destination already exists",
            MigrationError::InvalidPath { .. } => "the migration paths are invalid or overlap",
            MigrationError::InvalidLayout(_) => "the site layout is invalid",
            MigrationError::SourceNotClean { .. } => "the V1 source is incomplete or inconsistent",
            MigrationError::AgentHistory(reason) => reason,
            MigrationError::SourceAlreadyV2 { .. } => "the source already uses V2",
            MigrationError::NotADeployment { .. } => "no valid deployment was found",
            MigrationError::UnsupportedV1Format(_) => "the requested operation requires V2",
            MigrationError::IncompleteMigration { .. } => {
                "the deployment has an incomplete migration"
            }
            MigrationError::Cancelled { stage } => stage,
            MigrationError::Ledger(_) => "ledger conversion failed",
            MigrationError::Pack(_) => "pack conversion failed",
            MigrationError::Projection(_) => "projection rebuild failed",
            MigrationError::VerificationFailed { .. } => "the migrated copy did not verify",
            MigrationError::Io { operation, .. } => operation,
        };
        let json = object(&[
            ("schema", string("fss.cli_diagnostic.v1")),
            ("phase", string("execution")),
            ("binary", string("fss")),
            ("command", string("migrate")),
            ("argument_index", "null".to_owned()),
            ("redacted_input", string("[redacted]")),
            ("error_id", string(error_id)),
            ("exit_id", string(exit_id.identifier)),
            ("exit_code", exit_id.code.to_string()),
            ("reason", string(reason)),
            ("repair", string(repair)),
            ("contract_basis", string("fss/1")),
            ("effect_started", "false".to_owned()),
            ("retryable", "false".to_owned()),
            ("recovery_class", string("operator_action_required")),
        ]);
        (json, exit_id)
    } else {
        let human = format!(
            "fss: error[{error_id}]: {error}\n  exit identity: {} (code {})\n  repair: {repair}",
            exit_id.identifier, exit_id.code
        );
        (human, exit_id)
    }
}

const fn migration_repair_guidance(error: &MigrationError) -> &'static str {
    match error {
        MigrationError::DestinationExists { .. } => {
            "choose a brand-new, non-existent `--to <new-v2-root>` path; existing directories are never overwritten"
        }
        MigrationError::SourceNotClean { .. } => {
            "inspect the v1 root with `fss doctor --json --root <v1-root>` and complete any required recovery before migrating"
        }
        MigrationError::AgentHistory(_) => {
            "Keep the V1 original. Stop writers and check custody. With original-read permission, run fss backup plan --root <v1-root> --allow-originals --json. For a verified with-agent source, review the manifest digest and use --allow-originals --agent-history <digest> with a fresh destination. Copied sessions remain historical only."
        }
        MigrationError::SourceAlreadyV2 { .. } => {
            "source directory is already in v2 format; no migration is required"
        }
        MigrationError::IncompleteMigration { .. } => {
            "leave the incomplete site offline. Verify the original V1 and re-run `fss migrate` to a fresh destination"
        }
        MigrationError::Cancelled { .. } => {
            "migration stopped before completion. Keep any incomplete copy offline and re-run to a fresh path"
        }
        MigrationError::NotADeployment { .. } => {
            "verify `--from` points to an existing v1 deployment root containing a canonical LAYOUT file"
        }
        _ => "inspect the reported error and verify filesystem permissions and source integrity",
    }
}
