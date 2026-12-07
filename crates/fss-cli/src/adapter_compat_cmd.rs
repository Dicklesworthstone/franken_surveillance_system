#![forbid(unsafe_code)]
//! Canonical CLI surface `fss adapter-compat` for exact-tuple compatibility claims,
//! expiry, drift detection, shadow/quarantine lifecycle, authorized promotion/rollback,
//! schema migration, and crash recovery (`DOC-028` / `fss-x4a.5.28`).
//!
//! All I/O, time (`--now-unix-ns`), authority (`--principal`, `--capability`), and work budgets
//! are explicit. Raw credentials, tokens, PEM keys, credentialed URIs, raw media data URIs,
//! and Luhn-valid PANs are refused fail-closed with zero input echo.

use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::Read;
use std::path::{Path, PathBuf};

use fss_core::{ContentDigest, ResourcePressure};
use fss_reference::adapter_compatibility::{
    CompatibilityAccessLevel, CompatibilityAuthority, CompatibilityBudget, CompatibilityError,
    CompatibilityStore, ERR_COMPAT_INPUT, ERR_COMPAT_LIMIT, ERR_COMPAT_SENSITIVE,
    MAX_COMPAT_INPUT_BYTES, migrate_certificate_v1_to_v2, parse_certificate_json,
    parse_observation_json, parse_sha256_digest, reject_sensitive_material,
};
use fss_reference::ns_4_exact_tuple_drift::{
    Ns4RunConfig, run_and_publish_ns4_proof_bundle, verify_ns4_proof_bundle,
};

use crate::error::{CliError, ExitIdentity};
use crate::orient_cmd::{collect_options_with_repeatable, take};
use crate::token::ArgToken;

/// Maximum complete CLI JSON output bytes (refused rather than truncated).
pub const MAX_ADAPTER_COMPAT_OUTPUT_BYTES: usize = 2 * 1024 * 1024;
const MAX_CAPABILITY_FLAGS: usize = 16;
const DEFAULT_POLICY_GENERATION: &str = "gen:fss1:policy-v1";
const DEFAULT_EVIDENCE_GENERATION: &str = "gen:fss1:evidence-v1";

/// Parsed subcommands for `fss adapter-compat`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AdapterCompatCommand {
    /// Register a `v2` exact-tuple compatibility certificate root-last.
    Register {
        /// Deployment root directory (`<root>/compat/`).
        root: PathBuf,
        /// Path to `fss.adapter_compatibility_certificate.v2` JSON file.
        cert: PathBuf,
        /// Explicit caller authority context.
        authority: CompatibilityAuthority,
        /// Idempotency key for safe retry/conflict detection.
        idempotency_key: String,
        /// Explicit caller UTC nanoseconds.
        now_unix_ns: u64,
        /// Optional expected store head sequence for optimistic concurrency fencing.
        expected_seq: Option<u64>,
        /// Explicit work budget & pressure context.
        budget: CompatibilityBudget,
    },
    /// Migrate a legacy `v1` certificate to `v2` and register it root-last.
    Migrate {
        /// Deployment root directory (`<root>/compat/`).
        root: PathBuf,
        /// Path to legacy `fss.adapter_compatibility_certificate.v1` JSON file.
        cert: PathBuf,
        /// Explicit UTC expiry timestamp assigned during migration.
        valid_until_unix_ns: u64,
        /// Explicit deployment/service region pin.
        region: String,
        /// Optional explicit non-secret account generation pin.
        account_generation: Option<String>,
        /// Explicit evidence generation pin.
        evidence_generation: String,
        /// Explicit caller authority context.
        authority: CompatibilityAuthority,
        /// Idempotency key.
        idempotency_key: String,
        /// Explicit caller UTC nanoseconds.
        now_unix_ns: u64,
        /// Explicit work budget & pressure context.
        budget: CompatibilityBudget,
    },
    /// Evaluate an observed device tuple against a registered certificate.
    Evaluate {
        /// Deployment root directory (`<root>/compat/`).
        root: PathBuf,
        /// Target registered certificate ID.
        cert_id: String,
        /// Path to `fss.adapter_compatibility_observation.v1` JSON file.
        observed: PathBuf,
        /// Explicit caller authority context.
        authority: CompatibilityAuthority,
        /// Idempotency key.
        idempotency_key: String,
        /// Optional expected store head sequence.
        expected_seq: Option<u64>,
        /// Explicit work budget & pressure context.
        budget: CompatibilityBudget,
    },
    /// Inspect privacy-projected read-only compatibility status.
    Status {
        /// Deployment root directory (`<root>/compat/`).
        root: PathBuf,
        /// Target registered certificate ID.
        cert_id: String,
        /// Explicit caller authority context.
        authority: CompatibilityAuthority,
        /// Explicit caller UTC nanoseconds.
        now_unix_ns: u64,
        /// Explicit work budget & pressure context.
        budget: CompatibilityBudget,
    },
    /// Move a certificate into read-only shadow observation mode.
    Shadow {
        /// Deployment root directory (`<root>/compat/`).
        root: PathBuf,
        /// Target registered certificate ID.
        cert_id: String,
        /// Explicit caller authority context.
        authority: CompatibilityAuthority,
        /// Idempotency key.
        idempotency_key: String,
        /// Explicit caller UTC nanoseconds.
        now_unix_ns: u64,
        /// Explicit work budget & pressure context.
        budget: CompatibilityBudget,
    },
    /// Promote a `shadow` certificate under `EFFECT-ADAPTER-UPGRADE-001`.
    Promote {
        /// Deployment root directory (`<root>/compat/`).
        root: PathBuf,
        /// Target registered certificate ID.
        cert_id: String,
        /// Bound shadow/soak qualification receipt digest.
        shadow_receipt: ContentDigest,
        /// Explicit caller authority context.
        authority: CompatibilityAuthority,
        /// Idempotency key.
        idempotency_key: String,
        /// Explicit caller UTC nanoseconds.
        now_unix_ns: u64,
        /// Explicit work budget & pressure context.
        budget: CompatibilityBudget,
    },
    /// Roll back under explicit authority to a verified unexpired prior certificate.
    Rollback {
        /// Deployment root directory (`<root>/compat/`).
        root: PathBuf,
        /// Current/quarantined certificate ID.
        cert_id: String,
        /// Target prior verified certificate ID.
        target_cert_id: String,
        /// Explicit caller authority context.
        authority: CompatibilityAuthority,
        /// Idempotency key.
        idempotency_key: String,
        /// Explicit caller UTC nanoseconds.
        now_unix_ns: u64,
        /// Explicit work budget & pressure context.
        budget: CompatibilityBudget,
    },
    /// Permanently revoke and tombstone a certificate.
    Revoke {
        /// Deployment root directory (`<root>/compat/`).
        root: PathBuf,
        /// Target registered certificate ID.
        cert_id: String,
        /// Non-secret revocation reason.
        reason: String,
        /// Explicit caller authority context.
        authority: CompatibilityAuthority,
        /// Idempotency key.
        idempotency_key: String,
        /// Explicit caller UTC nanoseconds.
        now_unix_ns: u64,
        /// Explicit work budget & pressure context.
        budget: CompatibilityBudget,
    },
    /// Recover a crashed, torn-tail, or unflipped-root compatibility store cleanly.
    Recover {
        /// Deployment root directory (`<root>/compat/`).
        root: PathBuf,
        /// Explicit caller authority context.
        authority: CompatibilityAuthority,
        /// Explicit work budget & pressure context.
        budget: CompatibilityBudget,
    },
    /// Execute and publish the 18-step North Star `NS-4` exact-tuple firmware drift proof bundle root-last.
    ProveNs4 {
        /// Isolated workspace root directory for NS-4 compatibility stores.
        root: PathBuf,
        /// Target directory where `artifacts/`, `events.jsonl`, `manifest.json`, and `PROOF_ROOT` are published.
        bundle_dir: PathBuf,
        /// Deterministic schedule seed.
        seed: u64,
        /// Explicit caller authority context.
        authority: CompatibilityAuthority,
        /// Explicit caller UTC nanoseconds.
        now_unix_ns: u64,
        /// Explicit work budget & pressure context.
        budget: CompatibilityBudget,
    },
    /// Verify a persisted root-last `NS-4` proof bundle fail-closed.
    VerifyNs4 {
        /// Bundle directory containing `PROOF_ROOT`, `manifest.json`, `events.jsonl`, and `artifacts/`.
        bundle_dir: PathBuf,
        /// Explicit caller authority context.
        authority: CompatibilityAuthority,
        /// Explicit caller UTC nanoseconds for expiry verification.
        now_unix_ns: u64,
    },
}

/// Parses `fss adapter-compat <action> ... --json` with exact grammar exhaustion.
pub fn parse_adapter_compat_args(tokens: &[ArgToken]) -> Result<AdapterCompatCommand, CliError> {
    let action = tokens.get(1).ok_or_else(|| CliError::MissingValue {
        option: "adapter-compat".to_owned(),
        command: Some("adapter-compat".to_owned()),
        expected: "register, migrate, evaluate, status, shadow, promote, rollback, revoke, recover, prove-ns4 or verify-ns4"
            .to_owned(),
    })?;
    let action_name = action.as_str();
    let command_label = match action_name {
        "register" => "adapter-compat register",
        "migrate" => "adapter-compat migrate",
        "evaluate" => "adapter-compat evaluate",
        "status" => "adapter-compat status",
        "shadow" => "adapter-compat shadow",
        "promote" => "adapter-compat promote",
        "rollback" => "adapter-compat rollback",
        "revoke" => "adapter-compat revoke",
        "recover" => "adapter-compat recover",
        "prove-ns4" => "adapter-compat prove-ns4",
        "verify-ns4" => "adapter-compat verify-ns4",
        _ => {
            return Err(CliError::UnknownCommand {
                command: "adapter-compat: unsupported subcommand".to_owned(),
                context: Some("adapter-compat".to_owned()),
                index: action.index,
            });
        }
    };

    let allowed: &[&str] = match action_name {
        "register" => &[
            "--root",
            "--cert",
            "--principal",
            "--capability",
            "--access-level",
            "--authority-anchor",
            "--contract-basis",
            "--policy-generation",
            "--idempotency-key",
            "--now-unix-ns",
            "--expected-seq",
            "--max-work-units",
            "--pressure",
        ],
        "migrate" => &[
            "--root",
            "--cert",
            "--valid-until-unix-ns",
            "--region",
            "--account-generation",
            "--evidence-generation",
            "--principal",
            "--capability",
            "--access-level",
            "--authority-anchor",
            "--contract-basis",
            "--policy-generation",
            "--idempotency-key",
            "--now-unix-ns",
            "--max-work-units",
            "--pressure",
        ],
        "evaluate" => &[
            "--root",
            "--cert-id",
            "--observed",
            "--principal",
            "--capability",
            "--access-level",
            "--authority-anchor",
            "--contract-basis",
            "--policy-generation",
            "--idempotency-key",
            "--expected-seq",
            "--max-work-units",
            "--pressure",
        ],
        "status" => &[
            "--root",
            "--cert-id",
            "--principal",
            "--capability",
            "--access-level",
            "--authority-anchor",
            "--contract-basis",
            "--policy-generation",
            "--now-unix-ns",
            "--max-work-units",
            "--pressure",
        ],
        "shadow" => &[
            "--root",
            "--cert-id",
            "--principal",
            "--capability",
            "--access-level",
            "--authority-anchor",
            "--contract-basis",
            "--policy-generation",
            "--idempotency-key",
            "--now-unix-ns",
            "--max-work-units",
            "--pressure",
        ],
        "promote" => &[
            "--root",
            "--cert-id",
            "--shadow-receipt",
            "--principal",
            "--capability",
            "--access-level",
            "--authority-anchor",
            "--contract-basis",
            "--policy-generation",
            "--idempotency-key",
            "--now-unix-ns",
            "--max-work-units",
            "--pressure",
        ],
        "rollback" => &[
            "--root",
            "--cert-id",
            "--target-cert-id",
            "--principal",
            "--capability",
            "--access-level",
            "--authority-anchor",
            "--contract-basis",
            "--policy-generation",
            "--idempotency-key",
            "--now-unix-ns",
            "--max-work-units",
            "--pressure",
        ],
        "revoke" => &[
            "--root",
            "--cert-id",
            "--reason",
            "--principal",
            "--capability",
            "--access-level",
            "--authority-anchor",
            "--contract-basis",
            "--policy-generation",
            "--idempotency-key",
            "--now-unix-ns",
            "--max-work-units",
            "--pressure",
        ],
        "recover" => &[
            "--root",
            "--principal",
            "--capability",
            "--access-level",
            "--authority-anchor",
            "--contract-basis",
            "--policy-generation",
            "--max-work-units",
            "--pressure",
        ],
        "prove-ns4" => &[
            "--root",
            "--bundle-dir",
            "--seed",
            "--principal",
            "--capability",
            "--access-level",
            "--authority-anchor",
            "--contract-basis",
            "--policy-generation",
            "--now-unix-ns",
            "--max-work-units",
            "--pressure",
        ],
        "verify-ns4" => &[
            "--bundle-dir",
            "--principal",
            "--capability",
            "--access-level",
            "--authority-anchor",
            "--contract-basis",
            "--policy-generation",
            "--now-unix-ns",
            "--max-work-units",
            "--pressure",
        ],
        _ => &[],
    };

    let options = collect_options_with_repeatable(
        command_label,
        &tokens[1..],
        allowed,
        &[("--capability", MAX_CAPABILITY_FLAGS)],
    )?;

    let authority = parse_authority_options(&options, command_label)?;
    let budget = parse_budget_options(&options, command_label)?;

    if action_name == "verify-ns4" {
        return Ok(AdapterCompatCommand::VerifyNs4 {
            bundle_dir: PathBuf::from(req_opt(
                &options,
                "--bundle-dir",
                command_label,
                "NS-4 proof bundle directory",
            )?),
            authority,
            now_unix_ns: req_u64_opt(&options, "--now-unix-ns", command_label)?,
        });
    }

    let root = PathBuf::from(req_opt(
        &options,
        "--root",
        command_label,
        "deployment root directory",
    )?);

    match action_name {
        "register" => Ok(AdapterCompatCommand::Register {
            root,
            cert: PathBuf::from(req_opt(
                &options,
                "--cert",
                command_label,
                "v2 certificate JSON file",
            )?),
            authority,
            idempotency_key: req_opt(
                &options,
                "--idempotency-key",
                command_label,
                "idempotency key",
            )?,
            now_unix_ns: req_u64_opt(&options, "--now-unix-ns", command_label)?,
            expected_seq: opt_u64_opt(&options, "--expected-seq", command_label)?,
            budget,
        }),
        "migrate" => Ok(AdapterCompatCommand::Migrate {
            root,
            cert: PathBuf::from(req_opt(
                &options,
                "--cert",
                command_label,
                "v1 certificate JSON file",
            )?),
            valid_until_unix_ns: req_u64_opt(&options, "--valid-until-unix-ns", command_label)?,
            region: req_opt(
                &options,
                "--region",
                command_label,
                "exact deployment region",
            )?,
            account_generation: take(&options, "--account-generation").map(|(_, v, _)| v.clone()),
            evidence_generation: take(&options, "--evidence-generation").map_or_else(
                || DEFAULT_EVIDENCE_GENERATION.to_owned(),
                |(_, v, _)| v.clone(),
            ),
            authority,
            idempotency_key: req_opt(
                &options,
                "--idempotency-key",
                command_label,
                "idempotency key",
            )?,
            now_unix_ns: req_u64_opt(&options, "--now-unix-ns", command_label)?,
            budget,
        }),
        "evaluate" => Ok(AdapterCompatCommand::Evaluate {
            root,
            cert_id: req_opt(&options, "--cert-id", command_label, "certificate ID")?,
            observed: PathBuf::from(req_opt(
                &options,
                "--observed",
                command_label,
                "observed tuple JSON file",
            )?),
            authority,
            idempotency_key: req_opt(
                &options,
                "--idempotency-key",
                command_label,
                "idempotency key",
            )?,
            expected_seq: opt_u64_opt(&options, "--expected-seq", command_label)?,
            budget,
        }),
        "status" => Ok(AdapterCompatCommand::Status {
            root,
            cert_id: req_opt(&options, "--cert-id", command_label, "certificate ID")?,
            authority,
            now_unix_ns: req_u64_opt(&options, "--now-unix-ns", command_label)?,
            budget,
        }),
        "shadow" => Ok(AdapterCompatCommand::Shadow {
            root,
            cert_id: req_opt(&options, "--cert-id", command_label, "certificate ID")?,
            authority,
            idempotency_key: req_opt(
                &options,
                "--idempotency-key",
                command_label,
                "idempotency key",
            )?,
            now_unix_ns: req_u64_opt(&options, "--now-unix-ns", command_label)?,
            budget,
        }),
        "promote" => {
            let (_, raw_rec, idx) =
                take(&options, "--shadow-receipt").ok_or_else(|| CliError::MissingValue {
                    option: "--shadow-receipt".to_owned(),
                    command: Some(command_label.to_owned()),
                    expected: "sha256:<64 lowercase hex> soak receipt digest".to_owned(),
                })?;
            let shadow_receipt = parse_sha256_digest("shadowReceipt", raw_rec).map_err(|_| {
                CliError::MalformedValue {
                    option: "--shadow-receipt".to_owned(),
                    value: sanitize_cli_err_value(raw_rec),
                    reason: "must be sha256:<64 lowercase hex>".to_owned(),
                    command: Some(command_label.to_owned()),
                    index: *idx,
                }
            })?;
            Ok(AdapterCompatCommand::Promote {
                root,
                cert_id: req_opt(&options, "--cert-id", command_label, "certificate ID")?,
                shadow_receipt,
                authority,
                idempotency_key: req_opt(
                    &options,
                    "--idempotency-key",
                    command_label,
                    "idempotency key",
                )?,
                now_unix_ns: req_u64_opt(&options, "--now-unix-ns", command_label)?,
                budget,
            })
        }
        "rollback" => Ok(AdapterCompatCommand::Rollback {
            root,
            cert_id: req_opt(
                &options,
                "--cert-id",
                command_label,
                "current certificate ID",
            )?,
            target_cert_id: req_opt(
                &options,
                "--target-cert-id",
                command_label,
                "prior verified certificate ID",
            )?,
            authority,
            idempotency_key: req_opt(
                &options,
                "--idempotency-key",
                command_label,
                "idempotency key",
            )?,
            now_unix_ns: req_u64_opt(&options, "--now-unix-ns", command_label)?,
            budget,
        }),
        "revoke" => Ok(AdapterCompatCommand::Revoke {
            root,
            cert_id: req_opt(&options, "--cert-id", command_label, "certificate ID")?,
            reason: req_opt(&options, "--reason", command_label, "revocation reason")?,
            authority,
            idempotency_key: req_opt(
                &options,
                "--idempotency-key",
                command_label,
                "idempotency key",
            )?,
            now_unix_ns: req_u64_opt(&options, "--now-unix-ns", command_label)?,
            budget,
        }),
        "recover" => Ok(AdapterCompatCommand::Recover {
            root,
            authority,
            budget,
        }),
        "prove-ns4" => Ok(AdapterCompatCommand::ProveNs4 {
            root,
            bundle_dir: PathBuf::from(req_opt(
                &options,
                "--bundle-dir",
                command_label,
                "NS-4 proof bundle directory",
            )?),
            seed: opt_u64_opt(&options, "--seed", command_label)?.unwrap_or(20_261_124),
            authority,
            now_unix_ns: req_u64_opt(&options, "--now-unix-ns", command_label)?,
            budget: if take(&options, "--max-work-units").is_none() {
                let mut b = budget;
                b.max_work_units = 2_000;
                b
            } else {
                budget
            },
        }),
        _ => Err(CliError::UnknownCommand {
            command: "adapter-compat: unsupported subcommand".to_owned(),
            context: Some("adapter-compat".to_owned()),
            index: action.index,
        }),
    }
}

/// Executes one validated `fss adapter-compat` command and returns JSON + exit identity.
#[must_use]
pub fn execute_adapter_compat(command: &AdapterCompatCommand) -> (String, ExitIdentity) {
    match execute_inner(command) {
        Ok((json, exit)) => {
            if json.len() > MAX_ADAPTER_COMPAT_OUTPUT_BYTES {
                let err = CompatibilityError::new(
                    ERR_COMPAT_LIMIT,
                    "serialized compatibility output exceeded 2 MiB ceiling",
                    "reduce requested payload size; never truncate structured JSON",
                );
                (err.to_json(), ExitIdentity::RUNTIME_FAILURE)
            } else {
                (json, exit)
            }
        }
        Err(err) => (err.to_json(), ExitIdentity::RUNTIME_FAILURE),
    }
}

fn execute_inner(
    command: &AdapterCompatCommand,
) -> Result<(String, ExitIdentity), CompatibilityError> {
    match command {
        AdapterCompatCommand::Register {
            root,
            cert,
            authority,
            idempotency_key,
            now_unix_ns,
            expected_seq,
            budget,
        } => {
            let text = read_bounded_utf8(cert)?;
            let parsed = parse_certificate_json(&text)?;
            let mut store = CompatibilityStore::open_or_init(root)?;
            let mut b = budget.clone();
            let receipt = store.register_certificate(
                &parsed,
                authority,
                idempotency_key,
                *expected_seq,
                *now_unix_ns,
                &mut b,
            )?;
            Ok((receipt.to_json(), ExitIdentity::SUCCESS))
        }
        AdapterCompatCommand::Migrate {
            root,
            cert,
            valid_until_unix_ns,
            region,
            account_generation,
            evidence_generation,
            authority,
            idempotency_key,
            now_unix_ns,
            budget,
        } => {
            let text = read_bounded_utf8(cert)?;
            let (migrated_cert, migration_receipt) = migrate_certificate_v1_to_v2(
                &text,
                *valid_until_unix_ns,
                authority.expected_contract_basis,
                &authority.expected_policy_generation,
                evidence_generation,
                region,
                account_generation.as_deref(),
            )?;
            let mut store = CompatibilityStore::open_or_init(root)?;
            let mut b = budget.clone();
            let reg_receipt = store.register_certificate(
                &migrated_cert,
                authority,
                idempotency_key,
                None,
                *now_unix_ns,
                &mut b,
            )?;
            let out = format!(
                "{{\"schema\":\"fss.adapter_compatibility_migration.v1\",\"requirementId\":\"DOC-028\",\"sourceV1Digest\":{},\"migratedV2Digest\":{},\"certificateId\":{},\"assignedValidUntilNs\":{},\"registrationReceipt\":{}}}",
                crate::agent_json::string(&migration_receipt.source_v1_digest.to_text()),
                crate::agent_json::string(&migration_receipt.migrated_v2_digest.to_text()),
                crate::agent_json::string(&migration_receipt.certificate_id),
                migration_receipt.assigned_valid_until_ns,
                reg_receipt.to_json(),
            );
            Ok((out, ExitIdentity::SUCCESS))
        }
        AdapterCompatCommand::Evaluate {
            root,
            cert_id,
            observed,
            authority,
            idempotency_key,
            expected_seq,
            budget,
        } => {
            let text = read_bounded_utf8(observed)?;
            let obs = parse_observation_json(&text)?;
            let mut store = CompatibilityStore::open_or_init(root)?;
            let mut b = budget.clone();
            let receipt = store.evaluate_and_record(
                cert_id,
                &obs,
                authority,
                idempotency_key,
                *expected_seq,
                &mut b,
            )?;
            // Admitted or declared degraded returns SUCCESS; fail-closed quarantine/expiry/revoked returns AGENT_REFUSED (exit 5) with complete structured JSON receipt!
            let exit = if receipt.error_id.is_none()
                || receipt.lifecycle_state
                    == fss_reference::adapter_compatibility::CompatibilityLifecycleState::DeclaredDegraded
            {
                ExitIdentity::SUCCESS
            } else {
                ExitIdentity::AGENT_REFUSED
            };
            Ok((receipt.to_json(), exit))
        }
        AdapterCompatCommand::Status {
            root,
            cert_id,
            authority,
            now_unix_ns,
            budget,
        } => {
            let store = CompatibilityStore::open_read_only(root)?;
            let mut b = budget.clone();
            let receipt = store.inspect_status(cert_id, authority, *now_unix_ns, &mut b)?;
            Ok((receipt.to_json(), ExitIdentity::SUCCESS))
        }
        AdapterCompatCommand::Shadow {
            root,
            cert_id,
            authority,
            idempotency_key,
            now_unix_ns,
            budget,
        } => {
            let mut store = CompatibilityStore::open_or_init(root)?;
            let mut b = budget.clone();
            let receipt =
                store.enter_shadow(cert_id, authority, idempotency_key, *now_unix_ns, &mut b)?;
            Ok((receipt.to_json(), ExitIdentity::SUCCESS))
        }
        AdapterCompatCommand::Promote {
            root,
            cert_id,
            shadow_receipt,
            authority,
            idempotency_key,
            now_unix_ns,
            budget,
        } => {
            let mut store = CompatibilityStore::open_or_init(root)?;
            let mut b = budget.clone();
            let receipt = store.promote_from_shadow(
                cert_id,
                *shadow_receipt,
                authority,
                idempotency_key,
                *now_unix_ns,
                &mut b,
            )?;
            Ok((receipt.to_json(), ExitIdentity::SUCCESS))
        }
        AdapterCompatCommand::Rollback {
            root,
            cert_id,
            target_cert_id,
            authority,
            idempotency_key,
            now_unix_ns,
            budget,
        } => {
            let mut store = CompatibilityStore::open_or_init(root)?;
            let mut b = budget.clone();
            let receipt = store.rollback_to_certificate(
                cert_id,
                target_cert_id,
                authority,
                idempotency_key,
                *now_unix_ns,
                &mut b,
            )?;
            Ok((receipt.to_json(), ExitIdentity::SUCCESS))
        }
        AdapterCompatCommand::Revoke {
            root,
            cert_id,
            reason,
            authority,
            idempotency_key,
            now_unix_ns,
            budget,
        } => {
            let mut store = CompatibilityStore::open_or_init(root)?;
            let mut b = budget.clone();
            let receipt = store.revoke_certificate(
                cert_id,
                reason,
                authority,
                idempotency_key,
                *now_unix_ns,
                &mut b,
            )?;
            Ok((receipt.to_json(), ExitIdentity::SUCCESS))
        }
        AdapterCompatCommand::Recover {
            root,
            authority,
            budget,
        } => {
            let mut b = budget.clone();
            let report = CompatibilityStore::recover(root, authority, &mut b)?;
            Ok((report.to_json(), ExitIdentity::SUCCESS))
        }
        AdapterCompatCommand::ProveNs4 {
            root,
            bundle_dir,
            seed,
            authority,
            now_unix_ns,
            budget,
        } => {
            authority
                .require_capability(fss_reference::adapter_compatibility::CAP_COMPAT_EVALUATE)?;
            let mut cfg = Ns4RunConfig::reference_default(*now_unix_ns);
            cfg.seed = *seed;
            cfg.principal_id = authority.principal_id.clone();
            cfg.authority_anchor = authority.authority_anchor;
            cfg.contract_basis_digest = authority.expected_contract_basis;
            cfg.policy_generation = authority.expected_policy_generation.clone();
            cfg.max_work_units = budget.max_work_units;
            let manifest = run_and_publish_ns4_proof_bundle(root, bundle_dir, &cfg)?;
            Ok((manifest.to_json(), ExitIdentity::SUCCESS))
        }
        AdapterCompatCommand::VerifyNs4 {
            bundle_dir,
            authority,
            now_unix_ns,
        } => {
            let verdict = verify_ns4_proof_bundle(
                bundle_dir,
                *now_unix_ns,
                authority.expected_contract_basis,
            )?;
            Ok((verdict.to_json(), ExitIdentity::SUCCESS))
        }
    }
}

fn read_bounded_utf8(path: &Path) -> Result<String, CompatibilityError> {
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(CompatibilityError::new(
            ERR_COMPAT_INPUT,
            "symlink refused for compatibility input file",
            "supply a regular local JSON file path",
        ));
    }
    let file = OpenOptions::new().read(true).open(path).map_err(|_| {
        CompatibilityError::new(
            ERR_COMPAT_INPUT,
            "unable to open compatibility input file",
            "verify file path exists and is readable",
        )
    })?;
    let mut bytes = Vec::new();
    file.take((MAX_COMPAT_INPUT_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| {
            CompatibilityError::new(
                ERR_COMPAT_INPUT,
                "failed reading compatibility input file",
                "verify file readability",
            )
        })?;
    if bytes.len() > MAX_COMPAT_INPUT_BYTES {
        return Err(CompatibilityError::new(
            ERR_COMPAT_LIMIT,
            "compatibility input file exceeded 256 KiB bound",
            "bound compatibility JSON inputs <= 256 KiB",
        ));
    }
    let text = String::from_utf8(bytes).map_err(|_| {
        CompatibilityError::new(
            ERR_COMPAT_INPUT,
            "compatibility input file is not valid UTF-8",
            "encode compatibility JSON inputs in UTF-8",
        )
    })?;
    reject_sensitive_material("input_file", &text)
        .map_err(|e| CompatibilityError::new(ERR_COMPAT_SENSITIVE, e.detail, e.repair_guidance))?;
    Ok(text)
}

fn parse_authority_options(
    options: &[(String, String, usize)],
    command: &str,
) -> Result<CompatibilityAuthority, CliError> {
    let principal_id = req_opt(options, "--principal", command, "principal identity")?;
    let mut capabilities = BTreeSet::new();
    for (name, val, _) in options {
        if name == "--capability" {
            capabilities.insert(val.clone());
        }
    }
    let access_level = match take(options, "--access-level") {
        None => CompatibilityAccessLevel::Owner,
        Some((_, raw, idx)) => {
            CompatibilityAccessLevel::parse(raw).map_err(|_| CliError::MalformedValue {
                option: "--access-level".to_owned(),
                value: sanitize_cli_err_value(raw),
                reason: "must be owner or operator".to_owned(),
                command: Some(command.to_owned()),
                index: *idx,
            })?
        }
    };
    let authority_anchor = match take(options, "--authority-anchor") {
        None => ContentDigest::sha256(b"fss.adapter_compat.default_authority_anchor.v1"),
        Some((_, raw, idx)) => {
            parse_sha256_digest("authorityAnchor", raw).map_err(|_| CliError::MalformedValue {
                option: "--authority-anchor".to_owned(),
                value: sanitize_cli_err_value(raw),
                reason: "must be sha256:<64 lowercase hex>".to_owned(),
                command: Some(command.to_owned()),
                index: *idx,
            })?
        }
    };
    let expected_contract_basis = match take(options, "--contract-basis") {
        None => ContentDigest::sha256(b"fss.contract_basis.reference.v1"),
        Some((_, raw, idx)) => {
            parse_sha256_digest("contractBasis", raw).map_err(|_| CliError::MalformedValue {
                option: "--contract-basis".to_owned(),
                value: sanitize_cli_err_value(raw),
                reason: "must be sha256:<64 lowercase hex>".to_owned(),
                command: Some(command.to_owned()),
                index: *idx,
            })?
        }
    };
    let expected_policy_generation = take(options, "--policy-generation").map_or_else(
        || DEFAULT_POLICY_GENERATION.to_owned(),
        |(_, v, _)| v.clone(),
    );
    Ok(CompatibilityAuthority {
        principal_id,
        capabilities,
        access_level,
        authority_anchor,
        expected_contract_basis,
        expected_policy_generation,
    })
}

fn parse_budget_options(
    options: &[(String, String, usize)],
    command: &str,
) -> Result<CompatibilityBudget, CliError> {
    let max_work_units = match take(options, "--max-work-units") {
        None => 100,
        Some((_, raw, idx)) => raw.parse::<u64>().map_err(|_| CliError::MalformedValue {
            option: "--max-work-units".to_owned(),
            value: sanitize_cli_err_value(raw),
            reason: "must be a non-negative integer".to_owned(),
            command: Some(command.to_owned()),
            index: *idx,
        })?,
    };
    let pressure = match take(options, "--pressure") {
        None => ResourcePressure::Nominal,
        Some((_, raw, idx)) => match raw.as_str() {
            "nominal" => ResourcePressure::Nominal,
            "elevated" => ResourcePressure::Elevated,
            "constrained" => ResourcePressure::Constrained,
            "critical" => ResourcePressure::Critical,
            _ => {
                return Err(CliError::MalformedValue {
                    option: "--pressure".to_owned(),
                    value: sanitize_cli_err_value(raw),
                    reason: "must be nominal, elevated, constrained or critical".to_owned(),
                    command: Some(command.to_owned()),
                    index: *idx,
                });
            }
        },
    };
    let mut b = CompatibilityBudget::nominal(max_work_units);
    b.pressure = pressure;
    Ok(b)
}

fn req_opt(
    options: &[(String, String, usize)],
    name: &str,
    command: &str,
    expected: &str,
) -> Result<String, CliError> {
    take(options, name)
        .map(|(_, v, _)| v.clone())
        .ok_or_else(|| CliError::MissingValue {
            option: name.to_owned(),
            command: Some(command.to_owned()),
            expected: expected.to_owned(),
        })
}

fn req_u64_opt(
    options: &[(String, String, usize)],
    name: &str,
    command: &str,
) -> Result<u64, CliError> {
    let (_, raw, idx) = take(options, name).ok_or_else(|| CliError::MissingValue {
        option: name.to_owned(),
        command: Some(command.to_owned()),
        expected: "unsigned 64-bit integer".to_owned(),
    })?;
    raw.parse::<u64>().map_err(|_| CliError::MalformedValue {
        option: name.to_owned(),
        value: sanitize_cli_err_value(raw),
        reason: "must be a valid unsigned 64-bit integer".to_owned(),
        command: Some(command.to_owned()),
        index: *idx,
    })
}

fn opt_u64_opt(
    options: &[(String, String, usize)],
    name: &str,
    command: &str,
) -> Result<Option<u64>, CliError> {
    match take(options, name) {
        None => Ok(None),
        Some((_, raw, idx)) => raw
            .parse::<u64>()
            .map(Some)
            .map_err(|_| CliError::MalformedValue {
                option: name.to_owned(),
                value: sanitize_cli_err_value(raw),
                reason: "must be a valid unsigned 64-bit integer".to_owned(),
                command: Some(command.to_owned()),
                index: *idx,
            }),
    }
}

fn sanitize_cli_err_value(raw: &str) -> String {
    if reject_sensitive_material("cli_arg", raw).is_err() {
        "<redacted-sensitive-input>".to_owned()
    } else {
        raw.to_owned()
    }
}
