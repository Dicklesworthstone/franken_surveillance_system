#![forbid(unsafe_code)]
//! `fss archive <seal|verify|upload|restore|crypto-erase>` — ChaCha20-Poly1305 AEAD sealed
//! packfile encryption, S3/R2/B2 cold-tier archival & restore, and cryptographic DEK erasure
//! (`PRIV-010`), wired directly to `fss-pack` and `fss-vault`.
//!
//! Semantic plane: `"authority"`.
//!
//! # Safety & Security Invariants
//! - Never accepts raw secret/KEK/passphrase/S3-key flags on CLI argv
//!   (`ERR-SECRET-INVALID-INPUT-001`).
//! - All KEK (`AdapterFamily::StorageKek`) and S3 (`AdapterFamily::ArchiveS3`) material is fetched
//!   strictly from `fss-vault` under exact `SecretAccessCx` scopes and zeroized on exit.
//! - Cold upload (`upload`) and irreversible DEK destruction (`crypto-erase`) enforce two-step
//!   preview -> `--approve <sha256>` (`fss.pack_archive.cli_approval.v1`).
//! - `verify` on plaintext sealed packs is strictly read-only and lock-free.

use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs};
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use fss_core::{CanonicalEncoder, ContentDigest, DigestAlgorithm, TimestampNs};
use fss_pack::crypto::pack_io::{decrypt_and_verify_sealed_pack_file, encrypt_pack_file_with_pin};
use fss_pack::packfile::{verify_sealed_pack_bytes, verify_sealed_pack_with_digest};
use fss_pack::{
    ColdArchivePolicy, ColdObjectLockMode, ColdObjectLockPolicy, ColdPackArchiveManifest,
    ColdProviderKind, ColdS3AddressingStyle, ColdS3Credentials, ColdS3Endpoint, ColdS3Limits,
    ColdStorageTier, ColdStream, ColdStreamConnector, ColdUploadMode,
    DEFAULT_ENCRYPTION_CHUNK_BYTES, DekId, DurabilityMode, ERR_CRYPTO_AUTH_FAILED_001,
    ERR_CRYPTO_KEY_ERASED_001, EncryptedStreamKind, KeyEncryptionKey, KeyEnvelopeCatalog, KeyEpoch,
    MAX_COLD_MANIFEST_DOWNLOAD_BYTES, PackConfig, PackError, PackId, PackStore,
    S3CompatiblePackTransport, SCHEMA_EPOCH_PACKFILE, archive_sealed_pack_with_pin,
    decrypt_and_verify_pack_bytes, fetch_cold_pack_manifest, restore_cold_pack_to_dir,
    verify_sealed_pack,
};
use fss_reference::notify::tls13::{MAX_TLS_PLAINTEXT_LEN, Tls13Error, Tls13Stream};
use fss_reference::notify::x509::{TlsTrustPolicy, parse_x509_der};
use fss_vault::{
    AdapterFamily, CAP_SECRET_READ_001, ERR_SECRET_INVALID_INPUT_001, LocalEncryptedVault,
    OsEntropy, SecretId, SecretScope,
};

use crate::agent_json::{array, object, optional_string, string};
use crate::error::ExitIdentity;
use crate::token::ArgToken;
use crate::vault_cmd::{build_secret_cx, current_timestamp_ns, read_secret_file_0600};

/// Canonical JSON response schema for `fss archive <seal|verify|upload|restore|crypto-erase>`.
pub const PACK_ARCHIVE_CLI_SCHEMA: &str = "fss.pack_archive_response.v1";
/// Canonical digest domain for two-step `fss archive upload|crypto-erase` CLI approvals.
pub const PACK_ARCHIVE_CLI_APPROVAL_DOMAIN: &str = "fss.pack_archive.cli_approval.v1";

mod audit;
mod local_restore;
mod replica;

const FORBIDDEN_SECRET_FLAGS: &[&str] = &[
    "--secret",
    "--password",
    "--passphrase",
    "--kek",
    "--s3-secret",
    "--secret-access-key",
    "--token",
];

struct ArchiveOpts {
    root: Option<PathBuf>,
    packs_dir: Option<PathBuf>,
    pack_id: Option<PackId>,
    out_file: Option<PathBuf>,
    enc_file: Option<PathBuf>,
    manifest_file: Option<PathBuf>,
    manifest_object_key: Option<String>,
    expected_manifest: Option<ContentDigest>,
    local_manifest_dir: Option<PathBuf>,
    key_catalog: Option<PathBuf>,
    vault_dir: Option<PathBuf>,
    passphrase_file: Option<PathBuf>,
    kek_secret_id: Option<SecretId>,
    kek_epoch: u32,
    kek_endpoint: Option<String>,
    site_id: String,
    s3_peer: Option<SocketAddr>,
    s3_host: Option<String>,
    s3_port: Option<u16>,
    s3_https: bool,
    s3_addressing_style: ColdS3AddressingStyle,
    tls_system_roots: bool,
    tls_ca_pem: Option<PathBuf>,
    tls_pin_spki: Option<ContentDigest>,
    object_lock_mode: Option<ColdObjectLockMode>,
    object_lock_retain_until: Option<String>,
    s3_region: String,
    s3_bucket: Option<String>,
    s3_provider: ColdProviderKind,
    s3_tier: ColdStorageTier,
    s3_access_key_id: Option<String>,
    s3_secret_id: Option<SecretId>,
    s3_target_id: Option<String>,
    s3_endpoint_scope: Option<String>,
    endpoint_approval: Option<ContentDigest>,
    min_pack_bytes: Option<u64>,
    multipart_threshold_bytes: Option<u64>,
    multipart_part_bytes: Option<usize>,
    key_prefix: Option<String>,
    dek_id: Option<DekId>,
    reason: Option<String>,
    principal: String,
    approve: Option<ContentDigest>,
    audit_download_limit: Option<usize>,
}

/// Executes an in-process `fss archive <seal|verify|upload|restore|crypto-erase>` command.
#[must_use]
pub fn execute_pack_archive_command(
    verb: &str,
    args: &[ArgToken],
    control: &crate::RequestControl<'_>,
) -> (String, ExitIdentity) {
    if control.is_cancelled() {
        return err_json(
            "ERR-CLI-READ-CANCELLED-001",
            "archive operation cancelled before dispatch",
            ExitIdentity::RUNTIME_FAILURE,
        );
    }
    for tok in args {
        let s = tok.as_str();
        let flag = s.split_once('=').map_or(s, |(k, _)| k);
        if FORBIDDEN_SECRET_FLAGS.contains(&flag) {
            return err_json(
                ERR_SECRET_INVALID_INPUT_001,
                "plaintext secrets, passphrases, and keys are forbidden on CLI argv; use fss-vault",
                ExitIdentity::MALFORMED_VALUE,
            );
        }
    }
    match verb {
        "seal" => exec_seal(args),
        "verify" => exec_verify(args),
        "audit" => audit::execute(args, control),
        "pin-root" | "verify-replica" | "copy-root" => replica::execute(verb, args, control),
        "upload" => exec_upload(args, control),
        "restore" => exec_restore(args, control),
        "crypto-erase" => exec_crypto_erase(args),
        other => err_json(
            "ERR-CLI-UNKNOWN-COMMAND-001",
            &format!(
                "unknown archive verb `{other}` (expected seal, verify, pin-root, copy-root, verify-replica, upload, audit, restore, or crypto-erase)"
            ),
            ExitIdentity::UNKNOWN_COMMAND,
        ),
    }
}

fn parse_archive_opts(
    verb: &str,
    tokens: &[ArgToken],
) -> Result<ArchiveOpts, (String, ExitIdentity)> {
    let mut opts = ArchiveOpts {
        root: None,
        packs_dir: None,
        pack_id: None,
        out_file: None,
        enc_file: None,
        manifest_file: None,
        manifest_object_key: None,
        expected_manifest: None,
        local_manifest_dir: None,
        key_catalog: None,
        vault_dir: None,
        passphrase_file: None,
        kek_secret_id: None,
        kek_epoch: 1,
        kek_endpoint: None,
        site_id: "site:default".to_owned(),
        s3_peer: None,
        s3_host: None,
        s3_port: None,
        s3_https: false,
        s3_addressing_style: ColdS3AddressingStyle::PathStyle,
        tls_system_roots: false,
        tls_ca_pem: None,
        tls_pin_spki: None,
        object_lock_mode: None,
        object_lock_retain_until: None,
        s3_region: "us-east-1".to_owned(),
        s3_bucket: None,
        s3_provider: ColdProviderKind::LocalS3Compatible,
        s3_tier: ColdStorageTier::Standard,
        s3_access_key_id: None,
        s3_secret_id: None,
        s3_target_id: None,
        s3_endpoint_scope: None,
        endpoint_approval: None,
        min_pack_bytes: None,
        multipart_threshold_bytes: None,
        multipart_part_bytes: None,
        key_prefix: None,
        dek_id: None,
        reason: None,
        principal: "principal:local-operator".to_owned(),
        approve: None,
        audit_download_limit: None,
    };

    let mut seen_https = false;
    let mut seen_system_roots = false;
    let mut seen_addressing_style = false;
    let mut seen_region = false;
    let mut seen_provider = false;
    let mut seen_tier = false;
    let dup_err = |name: &str| {
        err_json(
            "ERR-CLI-MALFORMED-VALUE-001",
            &format!("{name} must be supplied at most once"),
            ExitIdentity::MALFORMED_VALUE,
        )
    };
    let mut i = 0_usize;
    while i < tokens.len() {
        let raw = tokens[i].as_str();
        let (flag, inline) = match raw.split_once('=') {
            Some((k, v)) => (k, Some(v)),
            None => (raw, None),
        };
        let next_val = |idx: &mut usize, name: &str| -> Result<String, (String, ExitIdentity)> {
            if let Some(v) = inline {
                return Ok(v.to_owned());
            }
            *idx += 1;
            let Some(tok) = tokens.get(*idx) else {
                return Err(err_json(
                    "ERR-CLI-MISSING-VALUE-001",
                    &format!("missing value for `{name}` in `fss archive {verb}`"),
                    ExitIdentity::MISSING_VALUE,
                ));
            };
            Ok(tok.as_str().to_owned())
        };

        match flag {
            "--root" => opts.root = Some(PathBuf::from(next_val(&mut i, "--root")?)),
            "--packs-dir" => opts.packs_dir = Some(PathBuf::from(next_val(&mut i, "--packs-dir")?)),
            "--pack-id" => opts.pack_id = Some(parse_pack_id(&next_val(&mut i, "--pack-id")?)?),
            "--out" => opts.out_file = Some(PathBuf::from(next_val(&mut i, "--out")?)),
            "--enc-file" => opts.enc_file = Some(PathBuf::from(next_val(&mut i, "--enc-file")?)),
            "--manifest-file" => {
                if opts.manifest_file.is_some() {
                    return Err(err_json(
                        "ERR-CLI-MALFORMED-VALUE-001",
                        "--manifest-file must be supplied once",
                        ExitIdentity::MALFORMED_VALUE,
                    ));
                }
                opts.manifest_file = Some(PathBuf::from(next_val(&mut i, "--manifest-file")?));
            }
            "--manifest-object-key" if matches!(verb, "audit" | "restore") => {
                if opts.manifest_object_key.is_some() {
                    return Err(err_json(
                        "ERR-CLI-MALFORMED-VALUE-001",
                        "--manifest-object-key must be supplied once",
                        ExitIdentity::MALFORMED_VALUE,
                    ));
                }
                let key = next_val(&mut i, "--manifest-object-key")?;
                if key.is_empty() || key.len() > 1024 || key.chars().any(char::is_control) {
                    return Err(err_json(
                        "ERR-CLI-MALFORMED-VALUE-001",
                        "--manifest-object-key must be a bounded nonempty object key",
                        ExitIdentity::MALFORMED_VALUE,
                    ));
                }
                opts.manifest_object_key = Some(key);
            }
            "--expected-manifest" if matches!(verb, "audit" | "restore") => {
                if opts.expected_manifest.is_some() {
                    return Err(err_json(
                        "ERR-CLI-MALFORMED-VALUE-001",
                        "--expected-manifest must be supplied once",
                        ExitIdentity::MALFORMED_VALUE,
                    ));
                }
                let digest = parse_canonical_sha256(
                    "--expected-manifest",
                    &next_val(&mut i, "--expected-manifest")?,
                )?;
                opts.expected_manifest = Some(digest);
            }
            "--max-download-bytes" if verb == "audit" => {
                let parsed = next_val(&mut i, flag)?.parse::<usize>().ok();
                let max = fss_pack::ColdAuditConfig::default().max_download_bytes;
                if opts.audit_download_limit.is_some()
                    || !parsed.is_some_and(|n| (1..=max).contains(&n))
                {
                    return Err(err_json(
                        "ERR-CLI-MALFORMED-VALUE-001",
                        "--max-download-bytes must be supplied once and within 1..=268435456",
                        ExitIdentity::MALFORMED_VALUE,
                    ));
                }
                opts.audit_download_limit = parsed;
            }
            "--local-manifest-dir" => {
                opts.local_manifest_dir =
                    Some(PathBuf::from(next_val(&mut i, "--local-manifest-dir")?));
            }
            "--key-catalog" => {
                opts.key_catalog = Some(PathBuf::from(next_val(&mut i, "--key-catalog")?));
            }
            "--vault-dir" => opts.vault_dir = Some(PathBuf::from(next_val(&mut i, "--vault-dir")?)),
            "--passphrase-file" => {
                opts.passphrase_file = Some(PathBuf::from(next_val(&mut i, "--passphrase-file")?));
            }
            "--kek-secret-id" => {
                let s = next_val(&mut i, "--kek-secret-id")?;
                opts.kek_secret_id = Some(SecretId::parse(&s).map_err(|e| {
                    err_json(e.error_id(), &e.to_string(), ExitIdentity::MALFORMED_VALUE)
                })?);
            }
            "--kek-epoch" => {
                let s = next_val(&mut i, "--kek-epoch")?;
                opts.kek_epoch = s.parse::<u32>().map_err(|_| {
                    err_json(
                        "ERR-CLI-MALFORMED-VALUE-001",
                        "invalid --kek-epoch (expected integer >= 1)",
                        ExitIdentity::MALFORMED_VALUE,
                    )
                })?;
            }
            "--kek-endpoint" => opts.kek_endpoint = Some(next_val(&mut i, "--kek-endpoint")?),
            "--site" | "--site-id" => opts.site_id = next_val(&mut i, "--site")?,
            "--peer" => {
                if opts.s3_peer.is_some() {
                    return Err(dup_err("--peer"));
                }
                let s = next_val(&mut i, "--peer")?;
                opts.s3_peer = Some(s.parse::<SocketAddr>().map_err(|_| {
                    err_json(
                        "ERR-CLI-MALFORMED-VALUE-001",
                        "invalid --peer socket address (expected ip:port)",
                        ExitIdentity::MALFORMED_VALUE,
                    )
                })?);
            }
            "--host" => {
                if opts.s3_host.is_some() {
                    return Err(dup_err("--host"));
                }
                opts.s3_host = Some(next_val(&mut i, "--host")?);
            }
            "--port" if matches!(verb, "upload" | "audit" | "restore") => {
                if opts.s3_port.is_some() {
                    return Err(dup_err("--port"));
                }
                let s = next_val(&mut i, "--port")?;
                let port = if !s.is_empty()
                    && !s.starts_with('0')
                    && s.bytes().all(|b| b.is_ascii_digit())
                {
                    s.parse::<u16>().ok()
                } else {
                    None
                }
                .ok_or_else(|| {
                    err_json(
                        "ERR-CLI-MALFORMED-VALUE-001",
                        "invalid --port (expected 1..=65535)",
                        ExitIdentity::MALFORMED_VALUE,
                    )
                })?;
                if port == 0 {
                    return Err(err_json(
                        "ERR-CLI-MALFORMED-VALUE-001",
                        "--port must be nonzero (1..=65535)",
                        ExitIdentity::MALFORMED_VALUE,
                    ));
                }
                opts.s3_port = Some(port);
            }
            "--https" if matches!(verb, "upload" | "audit" | "restore") => {
                if inline.is_some() {
                    return Err(err_json(
                        "ERR-CLI-MALFORMED-VALUE-001",
                        "`--https` takes no value",
                        ExitIdentity::MALFORMED_VALUE,
                    ));
                }
                if seen_https {
                    return Err(dup_err("--https"));
                }
                seen_https = true;
                opts.s3_https = true;
            }
            "--system-roots" if matches!(verb, "upload" | "audit" | "restore") => {
                if inline.is_some() {
                    return Err(err_json(
                        "ERR-CLI-MALFORMED-VALUE-001",
                        "`--system-roots` takes no value",
                        ExitIdentity::MALFORMED_VALUE,
                    ));
                }
                if seen_system_roots {
                    return Err(dup_err("--system-roots"));
                }
                seen_system_roots = true;
                opts.tls_system_roots = true;
                opts.s3_https = true;
            }
            "--ca-pem" if matches!(verb, "upload" | "audit" | "restore") => {
                if opts.tls_ca_pem.is_some() {
                    return Err(dup_err("--ca-pem"));
                }
                opts.tls_ca_pem = Some(PathBuf::from(next_val(&mut i, "--ca-pem")?));
                opts.s3_https = true;
            }
            "--pin-spki" if matches!(verb, "upload" | "audit" | "restore") => {
                if opts.tls_pin_spki.is_some() {
                    return Err(dup_err("--pin-spki"));
                }
                let pin = parse_canonical_sha256("--pin-spki", &next_val(&mut i, "--pin-spki")?)?;
                opts.tls_pin_spki = Some(pin);
                opts.s3_https = true;
            }
            "--addressing-style" if matches!(verb, "upload" | "audit" | "restore") => {
                if seen_addressing_style {
                    return Err(dup_err("--addressing-style"));
                }
                seen_addressing_style = true;
                let raw = next_val(&mut i, "--addressing-style")?;
                opts.s3_addressing_style =
                    ColdS3AddressingStyle::parse(&raw).map_err(pack_err_to_json)?;
            }
            "--object-lock-mode" if verb == "upload" => {
                if opts.object_lock_mode.is_some() {
                    return Err(dup_err("--object-lock-mode"));
                }
                let raw = next_val(&mut i, "--object-lock-mode")?;
                opts.object_lock_mode =
                    Some(ColdObjectLockMode::parse(&raw).map_err(pack_err_to_json)?);
            }
            "--object-lock-retain-until" if verb == "upload" => {
                if opts.object_lock_retain_until.is_some() {
                    return Err(dup_err("--object-lock-retain-until"));
                }
                opts.object_lock_retain_until =
                    Some(next_val(&mut i, "--object-lock-retain-until")?);
            }
            "--region" => {
                if seen_region {
                    return Err(dup_err("--region"));
                }
                seen_region = true;
                opts.s3_region = next_val(&mut i, "--region")?;
            }
            "--bucket" => {
                if opts.s3_bucket.is_some() {
                    return Err(dup_err("--bucket"));
                }
                opts.s3_bucket = Some(next_val(&mut i, "--bucket")?);
            }
            "--provider" => {
                if seen_provider {
                    return Err(dup_err("--provider"));
                }
                seen_provider = true;
                let s = next_val(&mut i, "--provider")?;
                opts.s3_provider = match s.as_str() {
                    "aws-s3" | "aws_s3" => ColdProviderKind::AwsS3,
                    "cloudflare-r2" | "cloudflare_r2" | "r2" => ColdProviderKind::CloudflareR2,
                    "backblaze-b2" | "backblaze_b2" | "b2" => ColdProviderKind::BackblazeB2,
                    "local" | "local-s3" | "local_s3_compatible" => {
                        ColdProviderKind::LocalS3Compatible
                    }
                    _ => {
                        return Err(err_json(
                            "ERR-CLI-MALFORMED-VALUE-001",
                            "unknown --provider (expected local-s3, aws-s3, cloudflare-r2, or backblaze-b2)",
                            ExitIdentity::MALFORMED_VALUE,
                        ));
                    }
                };
            }
            "--tier" => {
                if seen_tier {
                    return Err(dup_err("--tier"));
                }
                seen_tier = true;
                let s = next_val(&mut i, "--tier")?;
                opts.s3_tier = match s.as_str() {
                    "standard" => ColdStorageTier::Standard,
                    "infrequent-access" | "infrequent_access" => ColdStorageTier::InfrequentAccess,
                    "cold-archive" | "cold_archive" => ColdStorageTier::ColdArchive,
                    "cloudflare-r2" | "cloudflare_r2" | "r2" => ColdStorageTier::CloudflareR2,
                    "backblaze-b2" | "backblaze_b2" | "b2" => ColdStorageTier::BackblazeB2,
                    _ => {
                        return Err(err_json(
                            "ERR-CLI-MALFORMED-VALUE-001",
                            "unknown --tier (expected standard, infrequent-access, cold-archive, cloudflare-r2, or backblaze-b2)",
                            ExitIdentity::MALFORMED_VALUE,
                        ));
                    }
                };
            }
            "--access-key-id" => opts.s3_access_key_id = Some(next_val(&mut i, "--access-key-id")?),
            "--s3-secret-id" => {
                let s = next_val(&mut i, "--s3-secret-id")?;
                opts.s3_secret_id = Some(SecretId::parse(&s).map_err(|e| {
                    err_json(e.error_id(), &e.to_string(), ExitIdentity::MALFORMED_VALUE)
                })?);
            }
            "--s3-target" => opts.s3_target_id = Some(next_val(&mut i, "--s3-target")?),
            "--s3-endpoint-scope" => {
                opts.s3_endpoint_scope = Some(next_val(&mut i, "--s3-endpoint-scope")?);
            }
            "--endpoint-approval" => {
                if opts.endpoint_approval.is_some() {
                    return Err(dup_err("--endpoint-approval"));
                }
                opts.endpoint_approval = Some(parse_canonical_sha256(
                    "--endpoint-approval",
                    &next_val(&mut i, "--endpoint-approval")?,
                )?);
            }
            "--min-pack-bytes" => {
                if opts.min_pack_bytes.is_some() {
                    return Err(dup_err("--min-pack-bytes"));
                }
                opts.min_pack_bytes = Some(
                    next_val(&mut i, "--min-pack-bytes")?
                        .parse::<u64>()
                        .map_err(|_| {
                            err_json(
                                "ERR-CLI-MALFORMED-VALUE-001",
                                "invalid --min-pack-bytes",
                                ExitIdentity::MALFORMED_VALUE,
                            )
                        })?,
                );
            }
            "--multipart-threshold-bytes" => {
                if opts.multipart_threshold_bytes.is_some() {
                    return Err(dup_err("--multipart-threshold-bytes"));
                }
                opts.multipart_threshold_bytes = Some(
                    next_val(&mut i, "--multipart-threshold-bytes")?
                        .parse::<u64>()
                        .map_err(|_| {
                            err_json(
                                "ERR-CLI-MALFORMED-VALUE-001",
                                "invalid --multipart-threshold-bytes",
                                ExitIdentity::MALFORMED_VALUE,
                            )
                        })?,
                );
            }
            "--multipart-part-bytes" => {
                if opts.multipart_part_bytes.is_some() {
                    return Err(dup_err("--multipart-part-bytes"));
                }
                opts.multipart_part_bytes = Some(
                    next_val(&mut i, "--multipart-part-bytes")?
                        .parse::<usize>()
                        .map_err(|_| {
                            err_json(
                                "ERR-CLI-MALFORMED-VALUE-001",
                                "invalid --multipart-part-bytes",
                                ExitIdentity::MALFORMED_VALUE,
                            )
                        })?,
                );
            }
            "--key-prefix" => {
                if opts.key_prefix.is_some() {
                    return Err(dup_err("--key-prefix"));
                }
                opts.key_prefix = Some(next_val(&mut i, "--key-prefix")?);
            }
            "--dek-id" => {
                let s = next_val(&mut i, "--dek-id")?;
                opts.dek_id = Some(DekId::from_hex(&s).map_err(pack_err_to_json)?);
            }
            "--reason" => opts.reason = Some(next_val(&mut i, "--reason")?),
            "--principal" => opts.principal = next_val(&mut i, "--principal")?,
            "--approve" => {
                if opts.approve.is_some() {
                    return Err(dup_err("--approve"));
                }
                opts.approve = Some(parse_canonical_sha256(
                    "--approve",
                    &next_val(&mut i, "--approve")?,
                )?);
            }
            "--json" => {
                if inline.is_some() {
                    return Err(err_json(
                        "ERR-CLI-MALFORMED-VALUE-001",
                        "`--json` takes no value",
                        ExitIdentity::MALFORMED_VALUE,
                    ));
                }
            }
            other => {
                return Err(err_json(
                    "ERR-CLI-UNKNOWN-OPTION-001",
                    &format!("unknown option `{other}` for `fss archive {verb}`"),
                    ExitIdentity::UNKNOWN_OPTION,
                ));
            }
        }
        i += 1;
    }

    if verb == "audit" {
        if opts.expected_manifest.is_none()
            || (opts.manifest_file.is_none() && opts.manifest_object_key.is_none())
        {
            return Err(err_json(
                "ERR-CLI-MISSING-VALUE-001",
                "audit requires --expected-manifest and one manifest source",
                ExitIdentity::MISSING_VALUE,
            ));
        }
        if opts.manifest_file.is_some() && opts.manifest_object_key.is_some() {
            return Err(err_json(
                "ERR-CLI-MALFORMED-VALUE-001",
                "audit accepts exactly one of --manifest-file or --manifest-object-key",
                ExitIdentity::MALFORMED_VALUE,
            ));
        }
    }
    if verb == "restore" && opts.enc_file.is_some() {
        local_restore::validate(tokens, &opts)?;
    } else if verb == "restore" {
        match (
            &opts.manifest_file,
            &opts.manifest_object_key,
            opts.expected_manifest,
        ) {
            (Some(_), None, None) | (None, Some(_), Some(_)) => {}
            (None, None, None) => {
                return Err(err_json(
                    "ERR-CLI-MISSING-VALUE-001",
                    "restore requires --manifest-file or both --manifest-object-key and --expected-manifest",
                    ExitIdentity::MISSING_VALUE,
                ));
            }
            _ => {
                return Err(err_json(
                    "ERR-CLI-MALFORMED-VALUE-001",
                    "restore requires either --manifest-file or both --manifest-object-key and --expected-manifest",
                    ExitIdentity::MALFORMED_VALUE,
                ));
            }
        }
    }
    if opts.s3_port.is_some() && !opts.s3_https {
        return Err(err_json(
            "ERR-CLI-MALFORMED-VALUE-001",
            "`--port` requires `--https` (plaintext routes take the port from `--peer <ip:port>`)",
            ExitIdentity::MALFORMED_VALUE,
        ));
    }
    if let (Some(peer), Some(port)) = (opts.s3_peer, opts.s3_port)
        && peer.port() != port
    {
        return Err(err_json(
            "ERR-CLI-MALFORMED-VALUE-001",
            &format!(
                "`--port {port}` conflicts with `--peer` port {}",
                peer.port()
            ),
            ExitIdentity::MALFORMED_VALUE,
        ));
    }
    Ok(opts)
}

fn exec_seal(args: &[ArgToken]) -> (String, ExitIdentity) {
    let opts = match parse_archive_opts("seal", args) {
        Ok(o) => o,
        Err(e) => return e,
    };

    // Mode B: encrypt a sealed `.fssp` packfile into an authenticated `.fsep` file.
    if let Some(out_path) = &opts.out_file {
        let packs_dir = match resolve_packs_dir(&opts) {
            Ok(d) => d,
            Err(e) => return e,
        };
        let Some(pack_id) = opts.pack_id else {
            return err_json(
                "ERR-CLI-MISSING-VALUE-001",
                "encrypting a sealed pack requires `--pack-id <epoch:seq>`",
                ExitIdentity::MISSING_VALUE,
            );
        };
        let (_, source_digest) = match verify_sealed_pack_with_digest(&packs_dir, pack_id) {
            Ok(verified) => verified,
            Err(err) => return pack_err_to_json(err),
        };
        let Some(catalog_path) = &opts.key_catalog else {
            return err_json(
                "ERR-CLI-MISSING-VALUE-001",
                "encrypting a sealed pack requires `--key-catalog <file.fskc>`",
                ExitIdentity::MISSING_VALUE,
            );
        };
        let (mut vault, kek, kek_scope) = match load_kek_from_vault(&opts, "op:archive:seal") {
            Ok(v) => v,
            Err(e) => return e,
        };
        let now = current_timestamp_ns();
        let mut entropy = OsEntropy::new();
        let mut catalog = match KeyEnvelopeCatalog::open_or_create(
            catalog_path,
            kek.epoch(),
            &kek_scope,
            DurabilityMode::Fsync,
        ) {
            Ok(c) => c,
            Err(err) => {
                vault.lock();
                return pack_err_to_json(err);
            }
        };
        let (dek, env) = match catalog.create_and_wrap_dek(&kek, &mut entropy, &[pack_id], now) {
            Ok(pair) => pair,
            Err(err) => {
                vault.lock();
                return pack_err_to_json(err);
            }
        };
        let src_pack = packs_dir.join(pack_id.file_name());
        let receipt = match encrypt_pack_file_with_pin(
            &src_pack,
            out_path,
            pack_id,
            SCHEMA_EPOCH_PACKFILE,
            dek,
            env.origin_key_epoch,
            DEFAULT_ENCRYPTION_CHUNK_BYTES,
            &mut entropy,
            DurabilityMode::Fsync,
            Some(source_digest),
        ) {
            Ok(r) => r,
            Err(err) => {
                vault.lock();
                return pack_err_to_json(err);
            }
        };
        vault.lock();
        return (
            object(&[
                ("schema", string(PACK_ARCHIVE_CLI_SCHEMA)),
                ("action", string("seal_encrypt")),
                ("pack_id", string(&pack_id.to_string())),
                ("dek_id", string(&receipt.dek_id.to_hex())),
                ("origin_key_epoch", receipt.origin_key_epoch.0.to_string()),
                ("frame_count", receipt.frame_count.to_string()),
                ("plaintext_bytes", receipt.plaintext_bytes.to_string()),
                (
                    "plaintext_sha256",
                    string(&receipt.plaintext_sha256.to_text()),
                ),
                ("ciphertext_bytes", receipt.ciphertext_bytes.to_string()),
                (
                    "ciphertext_sha256",
                    string(&receipt.ciphertext_sha256.to_text()),
                ),
                ("output_file", string(&out_path.display().to_string())),
            ]),
            ExitIdentity::SUCCESS,
        );
    }

    // Mode A: seal active open packfile inside a quiescent deployment root.
    let Some(root) = &opts.root else {
        return err_json(
            "ERR-CLI-MISSING-VALUE-001",
            "`--root <deployment-dir>` is required to seal the active packfile",
            ExitIdentity::MISSING_VALUE,
        );
    };
    let store = match PackStore::open(root, PackConfig::default()) {
        Ok(s) => s,
        Err(err) => return pack_err_to_json(err),
    };
    match store.seal_active_pack() {
        Ok(Some(receipt)) => (
            object(&[
                ("schema", string(PACK_ARCHIVE_CLI_SCHEMA)),
                ("action", string("seal")),
                ("sealed", "true".to_owned()),
                ("pack_id", string(&receipt.pack_id.to_string())),
                ("pack_file", string(&receipt.pack_id.file_name())),
                ("object_count", receipt.entry_count.to_string()),
                ("footer_offset", receipt.footer_offset.to_string()),
                ("total_bytes", receipt.total_bytes.to_string()),
                (
                    "whole_pack_sha256",
                    string(&receipt.whole_pack_digest.to_text()),
                ),
            ]),
            ExitIdentity::SUCCESS,
        ),
        Ok(None) => (
            object(&[
                ("schema", string(PACK_ARCHIVE_CLI_SCHEMA)),
                ("action", string("seal")),
                ("sealed", "false".to_owned()),
                ("reason", string("no_nonempty_active_pack")),
            ]),
            ExitIdentity::SUCCESS,
        ),
        Err(err) => pack_err_to_json(err),
    }
}

fn exec_verify(args: &[ArgToken]) -> (String, ExitIdentity) {
    let opts = match parse_archive_opts("verify", args) {
        Ok(o) => o,
        Err(e) => return e,
    };
    let Some(pack_id) = opts.pack_id else {
        return err_json(
            "ERR-CLI-MISSING-VALUE-001",
            "`--pack-id <epoch:seq>` is required",
            ExitIdentity::MISSING_VALUE,
        );
    };

    // Encrypted `.fsep` verification (and optional atomic decryption to `--out`).
    if let Some(enc_path) = &opts.enc_file {
        let Some(catalog_path) = &opts.key_catalog else {
            return err_json(
                "ERR-CLI-MISSING-VALUE-001",
                "verifying an encrypted .fsep file requires `--key-catalog <file.fskc>`",
                ExitIdentity::MISSING_VALUE,
            );
        };
        let (mut vault, kek, _) = match load_kek_from_vault(&opts, "op:archive:verify") {
            Ok(v) => v,
            Err(e) => return e,
        };
        let catalog = match KeyEnvelopeCatalog::open_existing(catalog_path, DurabilityMode::Fsync) {
            Ok(c) => c,
            Err(err) => {
                vault.lock();
                return pack_err_to_json(err);
            }
        };
        let dec = if let Some(out_path) = &opts.out_file {
            decrypt_and_verify_sealed_pack_file(
                enc_path,
                out_path,
                pack_id,
                SCHEMA_EPOCH_PACKFILE,
                &catalog,
                &kek,
                DurabilityMode::Fsync,
            )
        } else {
            match read_bounded_regular_file(enc_path, 256 * 1024 * 1024, "encrypted pack") {
                Ok(bytes) => decrypt_and_verify_pack_bytes(
                    &bytes,
                    pack_id,
                    EncryptedStreamKind::SealedPackChunks,
                    SCHEMA_EPOCH_PACKFILE,
                    &catalog,
                    &kek,
                )
                .and_then(|(plaintext, receipt)| {
                    verify_sealed_pack_bytes(pack_id, &plaintext)?;
                    Ok(receipt)
                }),
                Err(err) => {
                    vault.lock();
                    return err;
                }
            }
        };
        vault.lock();
        return match dec {
            Ok(receipt) => (
                object(&[
                    ("schema", string(PACK_ARCHIVE_CLI_SCHEMA)),
                    ("action", string("verify_encrypted")),
                    ("verified", "true".to_owned()),
                    ("pack_id", string(&receipt.pack_id.to_string())),
                    ("dek_id", string(&receipt.dek_id.to_hex())),
                    ("frame_count", receipt.frame_count.to_string()),
                    ("plaintext_bytes", receipt.plaintext_bytes.to_string()),
                    (
                        "plaintext_sha256",
                        string(&receipt.plaintext_sha256.to_text()),
                    ),
                    (
                        "ciphertext_sha256",
                        string(&receipt.ciphertext_sha256.to_text()),
                    ),
                    (
                        "decrypted_output_file",
                        optional_string(
                            opts.out_file
                                .as_ref()
                                .map(|p| p.display().to_string())
                                .as_deref(),
                        ),
                    ),
                ]),
                ExitIdentity::SUCCESS,
            ),
            Err(err) => pack_err_to_json(err),
        };
    }

    // Plaintext sealed `.fssp` verification — strictly read-only, lock-free!
    let packs_dir = match resolve_packs_dir(&opts) {
        Ok(d) => d,
        Err(e) => return e,
    };
    match verify_sealed_pack(&packs_dir, pack_id) {
        Ok(footer) => (
            object(&[
                ("schema", string(PACK_ARCHIVE_CLI_SCHEMA)),
                ("action", string("verify")),
                ("verified", "true".to_owned()),
                ("pack_id", string(&pack_id.to_string())),
                ("object_count", footer.entries.len().to_string()),
                ("footer_offset", footer.footer_offset.to_string()),
                (
                    "whole_pack_sha256",
                    string(
                        &ContentDigest::new(DigestAlgorithm::Sha256, footer.whole_pack_sha256)
                            .to_text(),
                    ),
                ),
            ]),
            ExitIdentity::SUCCESS,
        ),
        Err(err) => pack_err_to_json(err),
    }
}

fn exec_upload(args: &[ArgToken], control: &crate::RequestControl<'_>) -> (String, ExitIdentity) {
    let opts = match parse_archive_opts("upload", args) {
        Ok(o) => o,
        Err(e) => return e,
    };
    let packs_dir = match resolve_packs_dir(&opts) {
        Ok(d) => d,
        Err(e) => return e,
    };
    let Some(pack_id) = opts.pack_id else {
        return err_json(
            "ERR-CLI-MISSING-VALUE-001",
            "`--pack-id <epoch:seq>` is required",
            ExitIdentity::MISSING_VALUE,
        );
    };
    let footer = match verify_sealed_pack(&packs_dir, pack_id) {
        Ok(f) => f,
        Err(err) => return pack_err_to_json(err),
    };
    let whole_sha = ContentDigest::new(DigestAlgorithm::Sha256, footer.whole_pack_sha256);
    let (endpoint, tls_trust) = match build_s3_endpoint_with_trust(&opts) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let now = current_timestamp_ns();
    let object_lock = match build_object_lock_policy(&opts, now) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let policy = match build_archive_policy(&opts) {
        Ok(p) => p,
        Err(e) => return e,
    };
    let expected_approval = compute_upload_approval(
        pack_id,
        whole_sha,
        endpoint.endpoint_digest(),
        &policy,
        object_lock.as_ref(),
    );

    let Some(supplied) = opts.approve else {
        let approve_cmd = format_upload_approve_command(
            &packs_dir,
            pack_id,
            &opts,
            &endpoint,
            &policy,
            object_lock.as_ref(),
            expected_approval,
        );
        return (
            object(&[
                ("schema", string(PACK_ARCHIVE_CLI_SCHEMA)),
                ("action", string("upload_preview")),
                ("network_io_executed", "false".to_owned()),
                ("pack_id", string(&pack_id.to_string())),
                ("whole_pack_sha256", string(&whole_sha.to_text())),
                (
                    "endpoint_digest",
                    string(&endpoint.endpoint_digest().to_text()),
                ),
                ("https", endpoint.is_https().to_string()),
                (
                    "addressing_style",
                    string(endpoint.addressing_style().as_str()),
                ),
                (
                    "object_lock_mode",
                    optional_string(object_lock.as_ref().map(|l| l.mode().as_str())),
                ),
                (
                    "object_lock_retain_until",
                    optional_string(
                        object_lock
                            .as_ref()
                            .map(ColdObjectLockPolicy::retain_until_utc),
                    ),
                ),
                ("storage_tier", string(policy.storage_tier.as_str())),
                ("approval_digest", string(&expected_approval.to_text())),
                ("approve_command", string(&approve_cmd)),
            ]),
            ExitIdentity::SUCCESS,
        );
    };
    if supplied != expected_approval {
        return err_json(
            "ERR-ARCHIVE-APPROVAL-MISMATCH-001",
            &format!(
                "`--approve` digest does not match expected upload approval {}",
                expected_approval.to_text()
            ),
            ExitIdentity::AGENT_REFUSED,
        );
    }
    if control.is_cancelled() {
        return err_json(
            "ERR-CLI-READ-CANCELLED-001",
            "archive upload cancelled before vault unlock",
            ExitIdentity::RUNTIME_FAILURE,
        );
    }

    let Some(catalog_path) = &opts.key_catalog else {
        return err_json(
            "ERR-CLI-MISSING-VALUE-001",
            "`--key-catalog <file.fskc>` is required for cold archive upload",
            ExitIdentity::MISSING_VALUE,
        );
    };
    let (mut vault, kek, kek_scope, s3_creds) =
        match load_kek_and_s3_from_vault(&opts, &endpoint, "op:archive:upload") {
            Ok(v) => v,
            Err(e) => return e,
        };
    let mut catalog = match KeyEnvelopeCatalog::open_or_create(
        catalog_path,
        kek.epoch(),
        &kek_scope,
        DurabilityMode::Fsync,
    ) {
        Ok(c) => c,
        Err(err) => {
            vault.lock();
            return pack_err_to_json(err);
        }
    };
    let cancel_flag = Arc::new(AtomicBool::new(control.is_cancelled()));
    let mut transport = match build_s3_transport_with_cancel(
        endpoint,
        s3_creds,
        tls_trust,
        object_lock,
        Some(cancel_flag),
    ) {
        Ok(t) => t,
        Err(err) => {
            vault.lock();
            return err;
        }
    };
    if control.is_cancelled() {
        vault.lock();
        return err_json(
            "ERR-CLI-READ-CANCELLED-001",
            "archive upload cancelled before upload",
            ExitIdentity::RUNTIME_FAILURE,
        );
    }
    let mut entropy = OsEntropy::new();
    let now = current_timestamp_ns();
    let res = archive_sealed_pack_with_pin(
        &packs_dir,
        pack_id,
        Some(whole_sha),
        &policy,
        &mut catalog,
        &kek,
        &mut transport,
        &mut entropy,
        opts.local_manifest_dir.as_deref(),
        DurabilityMode::Fsync,
        now,
    );
    vault.lock();
    match res {
        Ok(receipt) => {
            let mode_str = match receipt.upload_mode {
                ColdUploadMode::SinglePut => "single_put".to_owned(),
                ColdUploadMode::Multipart { part_count } => format!("multipart:{part_count}"),
            };
            (
                object(&[
                    ("schema", string(PACK_ARCHIVE_CLI_SCHEMA)),
                    ("action", string("upload")),
                    ("pack_id", string(&receipt.manifest.pack_id.to_string())),
                    ("dek_id", string(&receipt.manifest.dek_id.to_hex())),
                    ("upload_mode", string(&mode_str)),
                    ("pack_object_key", string(&receipt.manifest.object_key)),
                    ("manifest_object_key", string(&receipt.manifest_object_key)),
                    ("manifest_etag", string(&receipt.manifest_etag)),
                    (
                        "manifest_digest",
                        string(&receipt.manifest.manifest_digest.to_text()),
                    ),
                    (
                        "plaintext_pack_sha256",
                        string(&receipt.manifest.plaintext_pack_sha256.to_text()),
                    ),
                    (
                        "ciphertext_sha256",
                        string(&receipt.manifest.ciphertext_sha256.to_text()),
                    ),
                    (
                        "ciphertext_bytes",
                        receipt.manifest.ciphertext_bytes.to_string(),
                    ),
                    (
                        "encryption_frame_count",
                        receipt.encryption_frame_count.to_string(),
                    ),
                ]),
                ExitIdentity::SUCCESS,
            )
        }
        Err(err) => pack_err_to_json(err),
    }
}

fn exec_restore(args: &[ArgToken], control: &crate::RequestControl<'_>) -> (String, ExitIdentity) {
    let opts = match parse_archive_opts("restore", args) {
        Ok(o) => o,
        Err(e) => return e,
    };
    if opts.enc_file.is_some() {
        return local_restore::execute(&opts, control).unwrap_or_else(|error| error);
    }
    let packs_dir = match resolve_packs_dir(&opts) {
        Ok(d) => d,
        Err(e) => return e,
    };
    let Some(catalog_path) = &opts.key_catalog else {
        return err_json(
            "ERR-CLI-MISSING-VALUE-001",
            "`--key-catalog <file.fskc>` is required",
            ExitIdentity::MISSING_VALUE,
        );
    };
    let local_manifest = match &opts.manifest_file {
        Some(path) => {
            let bytes = match read_bounded_regular_file(path, 1024 * 1024, "cold archive manifest")
            {
                Ok(bytes) => bytes,
                Err(err) => return err,
            };
            match ColdPackArchiveManifest::from_canonical_bytes(&bytes) {
                Ok(manifest) => Some(manifest),
                Err(err) => return pack_err_to_json(err),
            }
        }
        None => None,
    };
    let (endpoint, tls_trust) = match build_s3_endpoint_with_trust(&opts) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let (mut vault, kek, _kek_scope, s3_creds) =
        match load_kek_and_s3_from_vault(&opts, &endpoint, "op:archive:restore") {
            Ok(v) => v,
            Err(e) => return e,
        };
    let catalog = match KeyEnvelopeCatalog::open_existing(catalog_path, DurabilityMode::Fsync) {
        Ok(c) => c,
        Err(err) => {
            vault.lock();
            return pack_err_to_json(err);
        }
    };
    let cancel_flag = Arc::new(AtomicBool::new(control.is_cancelled()));
    let mut transport =
        match build_s3_transport_with_cancel(endpoint, s3_creds, tls_trust, None, Some(cancel_flag))
        {
            Ok(t) => t,
            Err(err) => {
                vault.lock();
                return err;
            }
        };
    if control.is_cancelled() {
        vault.lock();
        return err_json(
            "ERR-CLI-READ-CANCELLED-001",
            "archive restore cancelled before download",
            ExitIdentity::RUNTIME_FAILURE,
        );
    }
    let now = current_timestamp_ns();
    let manifest = match local_manifest {
        Some(manifest) => manifest,
        None => {
            // The parser admits this branch only with one remote key and an independent pin.
            let (Some(key), Some(pin)) = (&opts.manifest_object_key, opts.expected_manifest) else {
                vault.lock();
                return err_json(
                    "ERR-CLI-MISSING-VALUE-001",
                    "remote manifest recovery requires its object key and independent digest",
                    ExitIdentity::MISSING_VALUE,
                );
            };
            match fetch_cold_pack_manifest(&mut transport, key, pin, now) {
                Ok(manifest) => manifest,
                Err(err) => {
                    vault.lock();
                    return pack_err_to_json(err);
                }
            }
        }
    };
    if control.is_cancelled() {
        vault.lock();
        return err_json(
            "ERR-CLI-READ-CANCELLED-001",
            "archive restore cancelled before ciphertext download",
            ExitIdentity::RUNTIME_FAILURE,
        );
    }
    let res = restore_cold_pack_to_dir(
        &mut transport,
        &manifest,
        &catalog,
        &kek,
        &packs_dir,
        DurabilityMode::Fsync,
        256 * 1024 * 1024,
        now,
    );
    vault.lock();
    match res {
        Ok(digests) => {
            let restored_path = packs_dir.join(manifest.pack_id.file_name());
            (
                object(&[
                    ("schema", string(PACK_ARCHIVE_CLI_SCHEMA)),
                    ("action", string("restore")),
                    (
                        "manifest_source",
                        string(if opts.manifest_object_key.is_some() {
                            "remote_object"
                        } else {
                            "local_file"
                        }),
                    ),
                    (
                        "manifest_object_key",
                        optional_string(opts.manifest_object_key.as_deref()),
                    ),
                    (
                        "manifest_pin_verified",
                        opts.expected_manifest.is_some().to_string(),
                    ),
                    (
                        "manifest_download_limit_bytes",
                        if opts.manifest_object_key.is_some() {
                            MAX_COLD_MANIFEST_DOWNLOAD_BYTES
                        } else {
                            0
                        }
                        .to_string(),
                    ),
                    ("pack_id", string(&manifest.pack_id.to_string())),
                    (
                        "manifest_digest",
                        string(&manifest.manifest_digest.to_text()),
                    ),
                    ("restored_object_count", digests.len().to_string()),
                    (
                        "restored_pack_path",
                        string(&restored_path.display().to_string()),
                    ),
                    (
                        "plaintext_pack_sha256",
                        string(&manifest.plaintext_pack_sha256.to_text()),
                    ),
                ]),
                ExitIdentity::SUCCESS,
            )
        }
        Err(err) => pack_err_to_json(err),
    }
}

fn exec_crypto_erase(args: &[ArgToken]) -> (String, ExitIdentity) {
    let opts = match parse_archive_opts("crypto-erase", args) {
        Ok(o) => o,
        Err(e) => return e,
    };
    let Some(catalog_path) = &opts.key_catalog else {
        return err_json(
            "ERR-CLI-MISSING-VALUE-001",
            "`--key-catalog <file.fskc>` is required",
            ExitIdentity::MISSING_VALUE,
        );
    };
    let Some(dek_id) = opts.dek_id else {
        return err_json(
            "ERR-CLI-MISSING-VALUE-001",
            "`--dek-id <32-hex>` is required",
            ExitIdentity::MISSING_VALUE,
        );
    };
    let reason = opts.reason.as_deref().unwrap_or("operator_crypto_erase");
    let mut catalog = match KeyEnvelopeCatalog::open_existing(catalog_path, DurabilityMode::Fsync) {
        Ok(c) => c,
        Err(err) => return pack_err_to_json(err),
    };
    let Some(env) = catalog.get_envelope(dek_id) else {
        if let Some(tomb) = catalog.get_tombstone(dek_id) {
            return err_json(
                ERR_CRYPTO_KEY_ERASED_001,
                &format!("DEK {} is already erased: {}", dek_id.to_hex(), tomb.reason),
                ExitIdentity::AGENT_REFUSED,
            );
        }
        return err_json(
            ERR_CRYPTO_AUTH_FAILED_001,
            &format!("DEK {} not found in key catalog", dek_id.to_hex()),
            ExitIdentity::MALFORMED_VALUE,
        );
    };
    let expected_approval = compute_erasure_approval(
        dek_id,
        env.envelope_digest(),
        catalog.scope_digest(),
        reason,
        &opts.principal,
    );
    let affected: Vec<String> = env
        .bound_pack_ids
        .iter()
        .map(|p| string(&p.to_string()))
        .collect();

    let Some(supplied) = opts.approve else {
        let approve_cmd = format_crypto_erase_approve_command(
            catalog_path,
            dek_id,
            reason,
            &opts.principal,
            expected_approval,
            &opts.site_id,
        );
        return (
            object(&[
                ("schema", string(PACK_ARCHIVE_CLI_SCHEMA)),
                ("action", string("crypto_erase_preview")),
                ("irreversible", "true".to_owned()),
                ("dek_id", string(&dek_id.to_hex())),
                ("affected_pack_ids", array(&affected)),
                ("approval_digest", string(&expected_approval.to_text())),
                ("approve_command", string(&approve_cmd)),
            ]),
            ExitIdentity::SUCCESS,
        );
    };
    if supplied != expected_approval {
        return err_json(
            "ERR-ARCHIVE-APPROVAL-MISMATCH-001",
            &format!(
                "`--approve` digest does not match expected crypto-erase approval {}",
                expected_approval.to_text()
            ),
            ExitIdentity::AGENT_REFUSED,
        );
    }

    let (mut vault, kek, _) = match load_kek_from_vault(&opts, "op:archive:crypto-erase") {
        Ok(v) => v,
        Err(e) => return e,
    };
    let now = current_timestamp_ns();
    let res = catalog.crypto_erase_dek_signed(dek_id, &kek, reason, &opts.principal, now);
    vault.lock();
    match res {
        Ok(receipt) => {
            let erased_packs: Vec<String> = receipt
                .affected_pack_ids
                .iter()
                .map(|p| string(&p.to_string()))
                .collect();
            (
                object(&[
                    ("schema", string(PACK_ARCHIVE_CLI_SCHEMA)),
                    ("action", string("crypto_erase")),
                    (
                        "cryptographic_erasure",
                        receipt.cryptographic_erasure.to_string(),
                    ),
                    ("dek_id", string(&receipt.dek_id.to_hex())),
                    ("signed_with_kek", receipt.signed_with_kek.to_string()),
                    ("affected_pack_ids", array(&erased_packs)),
                    ("receipt_digest", string(&receipt.receipt_digest.to_text())),
                ]),
                ExitIdentity::SUCCESS,
            )
        }
        Err(err) => pack_err_to_json(err),
    }
}

fn resolve_packs_dir(opts: &ArchiveOpts) -> Result<PathBuf, (String, ExitIdentity)> {
    if let Some(dir) = &opts.packs_dir {
        Ok(dir.clone())
    } else if let Some(root) = &opts.root {
        Ok(root.join("objects").join("packs"))
    } else {
        Err(err_json(
            "ERR-CLI-MISSING-VALUE-001",
            "supply `--root <deployment-dir>` or `--packs-dir <packs-dir>`",
            ExitIdentity::MISSING_VALUE,
        ))
    }
}

const MAX_CA_PEM_BYTES: u64 = 256 * 1024;
const MAX_RESOLVED_COLD_ADDRS: usize = 8;

fn provider_cli_name(provider: ColdProviderKind) -> &'static str {
    match provider {
        ColdProviderKind::AwsS3 => "aws-s3",
        ColdProviderKind::CloudflareR2 => "cloudflare-r2",
        ColdProviderKind::BackblazeB2 => "backblaze-b2",
        ColdProviderKind::LocalS3Compatible => "local-s3",
    }
}

fn shell_quote_if_needed(raw: &str) -> String {
    if !raw.is_empty()
        && !raw.starts_with('=')
        && raw.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(b, b'_' | b'.' | b'/' | b':' | b'@' | b'=' | b'+' | b'-')
        })
    {
        return raw.to_owned();
    }
    let mut quoted = String::with_capacity(raw.len() + 2);
    quoted.push('\'');
    for ch in raw.chars() {
        if ch == '\'' {
            quoted.push_str("'\\''");
        } else {
            quoted.push(ch);
        }
    }
    quoted.push('\'');
    quoted
}

fn format_crypto_erase_approve_command(
    catalog_path: &Path,
    dek_id: DekId,
    reason: &str,
    principal: &str,
    expected_approval: ContentDigest,
    site_id: &str,
) -> String {
    format!(
        "fss archive crypto-erase --key-catalog {} --dek-id {} --reason {} --principal {} --approve {} --vault-dir <vault-dir> --passphrase-file <0600-file> --kek-secret-id <id> --site {} --json",
        shell_quote_if_needed(&catalog_path.to_string_lossy()),
        dek_id.to_hex(),
        shell_quote_if_needed(reason),
        shell_quote_if_needed(principal),
        expected_approval.to_text(),
        shell_quote_if_needed(site_id),
    )
}

fn format_upload_approve_command(
    packs_dir: &Path,
    pack_id: PackId,
    opts: &ArchiveOpts,
    endpoint: &ColdS3Endpoint,
    policy: &ColdArchivePolicy,
    object_lock: Option<&ColdObjectLockPolicy>,
    expected_approval: ContentDigest,
) -> String {
    let packs_arg = shell_quote_if_needed(&packs_dir.to_string_lossy());
    let mut parts = vec![
        "fss archive upload".to_owned(),
        format!("--packs-dir {packs_arg}"),
        format!("--pack-id {pack_id}"),
    ];
    if endpoint.is_https() {
        parts.push("--https".to_owned());
        if let Some(peer) = endpoint.pinned_peer() {
            parts.push(format!("--peer {}", shell_quote_if_needed(&peer.to_string())));
        }
        parts.push(format!("--host {}", shell_quote_if_needed(endpoint.base_host())));
        parts.push(format!("--port {}", endpoint.port()));
        if opts.tls_system_roots {
            parts.push("--system-roots".to_owned());
        }
        if let Some(ca_pem) = &opts.tls_ca_pem {
            parts.push(format!(
                "--ca-pem {}",
                shell_quote_if_needed(&ca_pem.to_string_lossy())
            ));
        }
        if let Some(pin) = opts.tls_pin_spki {
            parts.push(format!("--pin-spki {}", pin.to_text()));
        }
    } else {
        if let Some(peer) = endpoint.pinned_peer() {
            parts.push(format!("--peer {}", shell_quote_if_needed(&peer.to_string())));
        }
        let base_plain_host = opts.s3_host.as_deref().unwrap_or_else(|| endpoint.host());
        parts.push(format!("--host {}", shell_quote_if_needed(base_plain_host)));
    }
    parts.push(format!(
        "--addressing-style {}",
        endpoint.addressing_style().as_str()
    ));
    parts.push(format!(
        "--provider {}",
        provider_cli_name(endpoint.provider())
    ));
    parts.push(format!("--tier {}", policy.storage_tier.as_str()));
    if let Some(prefix) = &opts.key_prefix {
        parts.push(format!("--key-prefix {}", shell_quote_if_needed(prefix)));
    }
    if let Some(min_b) = opts.min_pack_bytes {
        parts.push(format!("--min-pack-bytes {min_b}"));
    }
    if let Some(mp_t) = opts.multipart_threshold_bytes {
        parts.push(format!("--multipart-threshold-bytes {mp_t}"));
    }
    if let Some(mp_p) = opts.multipart_part_bytes {
        parts.push(format!("--multipart-part-bytes {mp_p}"));
    }
    if let Some(ep_approval) = opts.endpoint_approval {
        parts.push(format!("--endpoint-approval {}", ep_approval.to_text()));
    }
    if let Some(lock) = object_lock {
        parts.push(format!("--object-lock-mode {}", lock.mode().as_str()));
        parts.push(format!(
            "--object-lock-retain-until {}",
            lock.retain_until_utc()
        ));
    }
    parts.push(format!("--bucket {}", endpoint.bucket()));
    parts.push(format!("--region {}", endpoint.region()));
    parts.push(format!("--approve {}", expected_approval.to_text()));
    parts.push("--key-catalog <file.fskc> --vault-dir <vault-dir> --passphrase-file <0600-file> --kek-secret-id <id> --s3-secret-id <id> --access-key-id <id> --json".to_owned());
    parts.join(" ")
}

fn is_forbidden_cli_ip(ip: IpAddr) -> bool {
    let normalized = match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        IpAddr::V4(v4) => IpAddr::V4(v4),
    };
    match normalized {
        IpAddr::V4(v4) => v4.is_unspecified() || v4.is_multicast() || v4.is_broadcast(),
        IpAddr::V6(v6) => v6.is_unspecified() || v6.is_multicast(),
    }
}

fn is_numeric_or_hex_dns_label(label: &str) -> bool {
    !label.is_empty()
        && (label.bytes().all(|b| b.is_ascii_digit())
            || label
                .strip_prefix("0x")
                .is_some_and(|hex| !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit())))
}

fn normalize_cli_https_host(raw: &str) -> Result<String, (String, ExitIdentity)> {
    let invalid = || {
        err_json(
            "ERR-CLI-MALFORMED-VALUE-001",
            "invalid HTTPS `--host` (expected DNS hostname or non-unspecified/non-multicast/non-broadcast IP literal)",
            ExitIdentity::MALFORMED_VALUE,
        )
    };
    if raw.is_empty() || raw.len() > 253 {
        return Err(invalid());
    }
    if let Some(after_open) = raw.strip_prefix('[') {
        let Some(inner) = after_open.strip_suffix(']') else {
            return Err(invalid());
        };
        let ip = inner.parse::<Ipv6Addr>().map_err(|_| invalid())?;
        let addr = IpAddr::V6(ip);
        if is_forbidden_cli_ip(addr) {
            return Err(invalid());
        }
        return Ok(ip.to_string());
    }
    if raw.contains('[') || raw.contains(']') {
        return Err(invalid());
    }
    if let Ok(ip) = raw.parse::<IpAddr>() {
        if is_forbidden_cli_ip(ip) {
            return Err(invalid());
        }
        return Ok(ip.to_string());
    }
    let lower = raw.to_ascii_lowercase();
    if lower.starts_with('.') || lower.ends_with('.') || lower.contains("..") {
        return Err(invalid());
    }
    let Some(last_label) = lower.rsplit('.').next() else {
        return Err(invalid());
    };
    if is_numeric_or_hex_dns_label(last_label) {
        return Err(invalid());
    }
    if lower.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    }) {
        Ok(lower)
    } else {
        Err(invalid())
    }
}

struct Tls13ColdStream(Tls13Stream<TcpStream>);

impl Read for Tls13ColdStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.0.read_application_data(buf).map_err(|err| match err {
            // Never return ErrorKind::Interrupted so callers do not retry mid-TLS-record.
            Tls13Error::Io(io_err) if io_err.kind() == std::io::ErrorKind::Interrupted => {
                std::io::Error::other("TLS 1.3 read interrupted mid-record")
            }
            Tls13Error::Io(io_err) => io_err,
            other => std::io::Error::other(other.to_string()),
        })
    }
}

impl Write for Tls13ColdStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let take = buf.len().min(MAX_TLS_PLAINTEXT_LEN);
        self.0
            .write_application_data(&buf[..take])
            .map_err(|err| match err {
                // Never return ErrorKind::Interrupted after write_application_data may have
                // advanced the TLS record sequence number or emitted partial ciphertext.
                Tls13Error::Io(io_err) if io_err.kind() == std::io::ErrorKind::Interrupted => {
                    std::io::Error::other("TLS 1.3 write interrupted mid-record")
                }
                Tls13Error::Io(io_err) => io_err,
                other => std::io::Error::other(other.to_string()),
            })?;
        Ok(take)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Verified RFC 8446 TLS 1.3 [`ColdStreamConnector`] with shared connect/handshake deadline,
/// cooperative cancellation checks across DNS candidates, and bounded 16 KiB TLS writes.
pub struct Tls13ColdStreamConnector {
    trust: TlsTrustPolicy,
    cancel: Option<Arc<AtomicBool>>,
}

impl Tls13ColdStreamConnector {
    /// Constructs a connector bound to explicit [`TlsTrustPolicy`] anchors.
    #[must_use]
    pub const fn new(trust: TlsTrustPolicy) -> Self {
        Self {
            trust,
            cancel: None,
        }
    }

    /// Constructs a connector that polls `cancel` before DNS lookup, each candidate connect,
    /// and the TLS 1.3 handshake.
    #[must_use]
    pub const fn with_cancel(trust: TlsTrustPolicy, cancel: Arc<AtomicBool>) -> Self {
        Self {
            trust,
            cancel: Some(cancel),
        }
    }

    fn is_cancelled(&self) -> bool {
        self.cancel
            .as_ref()
            .is_some_and(|flag| flag.load(Ordering::Acquire))
    }
}

impl ColdStreamConnector for Tls13ColdStreamConnector {
    fn connect(
        &self,
        endpoint: &ColdS3Endpoint,
        connect_timeout: Duration,
        io_timeout: Duration,
        now_ns: TimestampNs,
    ) -> Result<Box<dyn ColdStream>, PackError> {
        if self.is_cancelled() {
            return Err(PackError::Cancelled);
        }
        let Some(connect_deadline) = Instant::now().checked_add(connect_timeout) else {
            return Err(PackError::InvalidConfig {
                detail: "connect timeout overflows monotonic clock".to_owned(),
            });
        };
        let candidates: Vec<SocketAddr> = if let Some(addr) = endpoint.pinned_peer() {
            vec![addr]
        } else {
            let resolved: Vec<SocketAddr> = (endpoint.sni_host(), endpoint.port())
                .to_socket_addrs()
                .map_err(|_| PackError::ArchiveTransport {
                    detail: "DNS resolution for HTTPS cold S3 endpoint failed".to_owned(),
                })?
                .filter(|addr| !is_forbidden_cli_ip(addr.ip()))
                .take(MAX_RESOLVED_COLD_ADDRS)
                .collect();
            if resolved.is_empty() {
                return Err(PackError::ArchiveTransport {
                    detail: "DNS resolution returned zero addresses for HTTPS cold S3 endpoint"
                        .to_owned(),
                });
            }
            resolved
        };
        let mut connected = None;
        for addr in candidates {
            if self.is_cancelled() {
                return Err(PackError::Cancelled);
            }
            let Some(remaining) = connect_deadline.checked_duration_since(Instant::now()) else {
                break;
            };
            if remaining.is_zero() {
                break;
            }
            if let Ok(sock) = TcpStream::connect_timeout(&addr, remaining) {
                connected = Some(sock);
                break;
            }
        }
        let tcp = connected.ok_or_else(|| PackError::ArchiveTransport {
            detail: "TCP connect to HTTPS cold S3 endpoint failed".to_owned(),
        })?;
        if self.is_cancelled() {
            return Err(PackError::Cancelled);
        }
        // Apply remaining connect timeout strictly during the TLS 1.3 handshake, then switch
        // the underlying socket to `io_timeout` once application data begins.
        let hs_timeout = connect_deadline
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or_else(|| PackError::ArchiveTransport {
                detail: "HTTPS cold S3 connect timeout expired before TLS handshake".to_owned(),
            })?;
        tcp.set_read_timeout(Some(hs_timeout))
            .map_err(|_| PackError::ArchiveTransport {
                detail: "failed to configure HTTPS handshake read timeout".to_owned(),
            })?;
        tcp.set_write_timeout(Some(hs_timeout))
            .map_err(|_| PackError::ArchiveTransport {
                detail: "failed to configure HTTPS handshake write timeout".to_owned(),
            })?;
        let mut entropy = OsEntropy::new();
        let tls = Tls13Stream::connect_client_with_alpn(
            tcp,
            endpoint.sni_host(),
            &self.trust,
            now_ns,
            &mut entropy,
            &[b"http/1.1"],
        )
        .map_err(|err| PackError::ArchiveTransport {
            detail: format!("TLS 1.3 handshake/verification failed for cold S3 endpoint: {err}"),
        })?;
        tls.get_ref()
            .set_read_timeout(Some(io_timeout))
            .map_err(|_| PackError::ArchiveTransport {
                detail: "failed to configure HTTPS socket read timeout".to_owned(),
            })?;
        tls.get_ref()
            .set_write_timeout(Some(io_timeout))
            .map_err(|_| PackError::ArchiveTransport {
                detail: "failed to configure HTTPS socket write timeout".to_owned(),
            })?;
        Ok(Box::new(Tls13ColdStream(tls)))
    }
}

/// Securely builds a [`TlsTrustPolicy`] from CLI flags (`--system-roots`, `--ca-pem`, `--pin-spki`).
///
/// Opens `--ca-pem` with `O_NOFOLLOW | O_NONBLOCK` on Unix, verifies the opened file descriptor
/// refers to a regular file within `1..=262144` bytes, parses the PEM bundle, validates every
/// certificate with [`parse_x509_der`], and rejects non-SHA-256, zero, or laboratory SPKI pins.
pub fn load_tls_trust_policy_inputs(
    system_roots: bool,
    ca_pem_path: Option<&Path>,
    pin_spki: Option<ContentDigest>,
) -> Result<TlsTrustPolicy, (&'static str, String, ExitIdentity)> {
    let mut trusted_ca_certs_der = Vec::new();
    let mut pinned_leaf_spki_sha256 = Vec::new();
    if system_roots {
        let sys = TlsTrustPolicy::from_system_roots().map_err(|err| {
            (
                "ERR-NOTIFY-TLS-CERT-001",
                format!("failed to load OS system root CA bundle: {err}"),
                ExitIdentity::RUNTIME_FAILURE,
            )
        })?;
        trusted_ca_certs_der.extend(sys.trusted_ca_certs_der);
    }
    if let Some(ca_path) = ca_pem_path {
        let mut open = OpenOptions::new();
        open.read(true);
        #[cfg(unix)]
        open.custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK);
        #[cfg(not(unix))]
        {
            let sym_meta = fs::symlink_metadata(ca_path).map_err(|err| {
                (
                    "ERR-CLI-MALFORMED-VALUE-001",
                    format!("cannot read `--ca-pem`: {err}"),
                    ExitIdentity::MALFORMED_VALUE,
                )
            })?;
            if sym_meta.file_type().is_symlink() || !sym_meta.file_type().is_file() {
                return Err((
                    "ERR-CLI-MALFORMED-VALUE-001",
                    "`--ca-pem` must be a regular non-symlink file in 1..=262144 bytes".to_owned(),
                    ExitIdentity::MALFORMED_VALUE,
                ));
            }
        }
        let file = open.open(ca_path).map_err(|err| {
            (
                "ERR-CLI-MALFORMED-VALUE-001",
                format!("cannot open `--ca-pem`: {err}"),
                ExitIdentity::MALFORMED_VALUE,
            )
        })?;
        let meta = file.metadata().map_err(|err| {
            (
                "ERR-CLI-MALFORMED-VALUE-001",
                format!("cannot stat `--ca-pem`: {err}"),
                ExitIdentity::MALFORMED_VALUE,
            )
        })?;
        if !meta.file_type().is_file() {
            return Err((
                "ERR-CLI-MALFORMED-VALUE-001",
                "`--ca-pem` must be a regular non-symlink file".to_owned(),
                ExitIdentity::MALFORMED_VALUE,
            ));
        }
        struct ZeroizingBytes(Vec<u8>);
        impl Drop for ZeroizingBytes {
            fn drop(&mut self) {
                self.0.fill(0);
                std::hint::black_box(self.0.as_slice());
                std::sync::atomic::compiler_fence(Ordering::SeqCst);
            }
        }
        let mut raw = ZeroizingBytes(Vec::new());
        file.take(MAX_CA_PEM_BYTES + 1)
            .read_to_end(&mut raw.0)
            .map_err(|err| {
                (
                    "ERR-CLI-MALFORMED-VALUE-001",
                    format!("failed reading `--ca-pem`: {err}"),
                    ExitIdentity::MALFORMED_VALUE,
                )
            })?;
        if raw.0.is_empty() || raw.0.len() as u64 > MAX_CA_PEM_BYTES {
            return Err((
                "ERR-CLI-MALFORMED-VALUE-001",
                "`--ca-pem` must contain 1..=262144 bytes".to_owned(),
                ExitIdentity::MALFORMED_VALUE,
            ));
        }
        let pem = std::str::from_utf8(&raw.0).map_err(|_| {
            (
                "ERR-CLI-MALFORMED-VALUE-001",
                "`--ca-pem` must be valid UTF-8 PEM text".to_owned(),
                ExitIdentity::MALFORMED_VALUE,
            )
        })?;
        let bundle = TlsTrustPolicy::from_pem_bundle(pem).map_err(|err| {
            (
                "ERR-NOTIFY-TLS-CERT-001",
                format!("invalid `--ca-pem` bundle: {err}"),
                ExitIdentity::MALFORMED_VALUE,
            )
        })?;
        for der in &bundle.trusted_ca_certs_der {
            parse_x509_der(der).map_err(|err| {
                (
                    "ERR-NOTIFY-TLS-CERT-001",
                    format!("invalid X.509 certificate in `--ca-pem`: {err}"),
                    ExitIdentity::MALFORMED_VALUE,
                )
            })?;
        }
        trusted_ca_certs_der.extend(bundle.trusted_ca_certs_der);
    }
    if let Some(pin) = pin_spki {
        if pin.algorithm() != DigestAlgorithm::Sha256
            || pin.is_laboratory()
            || pin.bytes() == [0; 32]
        {
            return Err((
                "ERR-CLI-MALFORMED-VALUE-001",
                "`--pin-spki` requires a nonzero non-laboratory `sha256:<hex>` digest".to_owned(),
                ExitIdentity::MALFORMED_VALUE,
            ));
        }
        pinned_leaf_spki_sha256.push(pin);
    }
    if trusted_ca_certs_der.is_empty() && pinned_leaf_spki_sha256.is_empty() {
        return Err((
            "ERR-CLI-MISSING-VALUE-001",
            "`--https` requires at least one trust anchor (`--system-roots`, `--ca-pem <file>`, or `--pin-spki <sha256>`)"
                .to_owned(),
            ExitIdentity::MISSING_VALUE,
        ));
    }
    Ok(TlsTrustPolicy {
        trusted_ca_certs_der,
        pinned_leaf_spki_sha256,
    })
}

fn load_tls_trust_policy(opts: &ArchiveOpts) -> Result<TlsTrustPolicy, (String, ExitIdentity)> {
    load_tls_trust_policy_inputs(
        opts.tls_system_roots,
        opts.tls_ca_pem.as_deref(),
        opts.tls_pin_spki,
    )
    .map_err(|(code, msg, exit)| err_json(code, &msg, exit))
}

fn build_object_lock_policy(
    opts: &ArchiveOpts,
    now_ns: TimestampNs,
) -> Result<Option<ColdObjectLockPolicy>, (String, ExitIdentity)> {
    match (&opts.object_lock_mode, &opts.object_lock_retain_until) {
        (None, None) => Ok(None),
        (Some(mode), Some(until)) => {
            if opts.s3_provider == ColdProviderKind::CloudflareR2 {
                return Err(err_json(
                    "ERR-CLI-MALFORMED-VALUE-001",
                    "Cloudflare R2 does not support S3 Object Lock WORM retention headers",
                    ExitIdentity::MALFORMED_VALUE,
                ));
            }
            let policy = ColdObjectLockPolicy::new(*mode, until).map_err(pack_err_to_json)?;
            policy.ensure_in_future(now_ns).map_err(pack_err_to_json)?;
            Ok(Some(policy))
        }
        _ => Err(err_json(
            "ERR-CLI-MISSING-VALUE-001",
            "`--object-lock-mode` and `--object-lock-retain-until` must be supplied together",
            ExitIdentity::MISSING_VALUE,
        )),
    }
}

fn build_s3_endpoint_with_trust(
    opts: &ArchiveOpts,
) -> Result<(ColdS3Endpoint, Option<TlsTrustPolicy>), (String, ExitIdentity)> {
    let host = opts.s3_host.as_deref().ok_or_else(|| {
        err_json(
            "ERR-CLI-MISSING-VALUE-001",
            "`--host <hostname>` is required for S3-compatible cold transport",
            ExitIdentity::MISSING_VALUE,
        )
    })?;
    let bucket = opts.s3_bucket.as_deref().ok_or_else(|| {
        err_json(
            "ERR-CLI-MISSING-VALUE-001",
            "`--bucket <bucket-name>` is required",
            ExitIdentity::MISSING_VALUE,
        )
    })?;
    if opts.s3_https {
        let normalized_host = normalize_cli_https_host(host)?;
        let trust = load_tls_trust_policy(opts)?;
        let trust_binding = trust.digest();
        let port = match (opts.s3_peer, opts.s3_port) {
            (Some(peer), Some(p)) if peer.port() != p => {
                return Err(err_json(
                    "ERR-CLI-MALFORMED-VALUE-001",
                    &format!("`--port {p}` conflicts with `--peer` port {}", peer.port()),
                    ExitIdentity::MALFORMED_VALUE,
                ));
            }
            (Some(peer), _) => peer.port(),
            (None, Some(p)) => p,
            (None, None) => 443,
        };
        let approval = opts.endpoint_approval.unwrap_or_else(|| {
            let mut enc = CanonicalEncoder::new();
            enc.text("fss.canonical.v1");
            enc.text(PACK_ARCHIVE_CLI_APPROVAL_DOMAIN);
            enc.text("https_endpoint");
            if let Some(peer) = opts.s3_peer {
                enc.bool(true);
                enc.text(&peer.to_string());
            } else {
                enc.bool(false);
            }
            enc.text(&normalized_host);
            enc.u64(u64::from(port));
            enc.text(&opts.s3_region);
            enc.text(bucket);
            enc.digest(trust_binding);
            ContentDigest::sha256(&enc.finish())
        });
        let endpoint = ColdS3Endpoint::new_https_approved(
            opts.s3_provider,
            opts.s3_peer,
            &normalized_host,
            port,
            &opts.s3_region,
            bucket,
            trust_binding,
            approval,
        )
        .and_then(|ep| ep.with_addressing_style(opts.s3_addressing_style))
        .map_err(pack_err_to_json)?;
        return Ok((endpoint, Some(trust)));
    }
    let peer = opts.s3_peer.ok_or_else(|| {
        err_json(
            "ERR-CLI-MISSING-VALUE-001",
            "`--peer <ip:port>` is required for plaintext S3 transport (or pass `--https` with `--system-roots` / `--ca-pem` / `--pin-spki`)",
            ExitIdentity::MISSING_VALUE,
        )
    })?;
    let approval = opts.endpoint_approval.unwrap_or_else(|| {
        let mut enc = CanonicalEncoder::new();
        enc.text("fss.canonical.v1");
        enc.text(PACK_ARCHIVE_CLI_APPROVAL_DOMAIN);
        enc.text("endpoint");
        enc.text(&peer.to_string());
        enc.text(host);
        enc.text(&opts.s3_region);
        enc.text(bucket);
        ContentDigest::sha256(&enc.finish())
    });
    let endpoint = ColdS3Endpoint::new_local_approved(
        opts.s3_provider,
        peer,
        host,
        &opts.s3_region,
        bucket,
        approval,
    )
    .and_then(|ep| ep.with_addressing_style(opts.s3_addressing_style))
    .map_err(pack_err_to_json)?;
    Ok((endpoint, None))
}

fn build_s3_transport(
    endpoint: ColdS3Endpoint,
    credentials: ColdS3Credentials,
    tls_trust: Option<TlsTrustPolicy>,
    object_lock: Option<ColdObjectLockPolicy>,
) -> Result<S3CompatiblePackTransport, (String, ExitIdentity)> {
    build_s3_transport_with_cancel(endpoint, credentials, tls_trust, object_lock, None)
}

fn build_s3_transport_with_cancel(
    endpoint: ColdS3Endpoint,
    credentials: ColdS3Credentials,
    tls_trust: Option<TlsTrustPolicy>,
    object_lock: Option<ColdObjectLockPolicy>,
    cancel: Option<Arc<AtomicBool>>,
) -> Result<S3CompatiblePackTransport, (String, ExitIdentity)> {
    let mut transport = if let Some(trust) = tls_trust {
        let connector = match cancel {
            Some(flag) => Tls13ColdStreamConnector::with_cancel(trust, flag),
            None => Tls13ColdStreamConnector::new(trust),
        };
        S3CompatiblePackTransport::with_connector(
            endpoint,
            credentials,
            ColdS3Limits::default(),
            Box::new(connector),
        )
    } else {
        S3CompatiblePackTransport::new(endpoint, credentials, ColdS3Limits::default())
    }
    .map_err(pack_err_to_json)?;
    if let Some(lock) = object_lock {
        transport = transport.with_object_lock(lock).map_err(pack_err_to_json)?;
    }
    Ok(transport)
}

fn build_archive_policy(opts: &ArchiveOpts) -> Result<ColdArchivePolicy, (String, ExitIdentity)> {
    let mut policy = ColdArchivePolicy::production_default(opts.s3_tier);
    if let Some(min_b) = opts.min_pack_bytes {
        policy.min_pack_bytes = min_b;
    }
    if let Some(mp_thresh) = opts.multipart_threshold_bytes {
        policy.multipart_threshold_bytes = mp_thresh;
    }
    if let Some(mp_part) = opts.multipart_part_bytes {
        policy.multipart_part_bytes = mp_part;
    }
    if let Some(prefix) = &opts.key_prefix {
        policy.key_prefix = prefix.clone();
    }
    policy.validate().map_err(pack_err_to_json)?;
    Ok(policy)
}

fn open_archive_vault(opts: &ArchiveOpts) -> Result<LocalEncryptedVault, (String, ExitIdentity)> {
    let vault_dir = opts.vault_dir.as_ref().ok_or_else(|| {
        err_json(
            "ERR-CLI-MISSING-VALUE-001",
            "`--vault-dir <dir>` is required",
            ExitIdentity::MISSING_VALUE,
        )
    })?;
    let pass_file = opts.passphrase_file.as_ref().ok_or_else(|| {
        err_json(
            "ERR-CLI-MISSING-VALUE-001",
            "`--passphrase-file <0600-file>` is required",
            ExitIdentity::MISSING_VALUE,
        )
    })?;
    let passphrase = read_secret_file_0600(pass_file, false)?;
    let mut vault = LocalEncryptedVault::open(vault_dir);
    if let Err(err) = vault.unlock(&passphrase) {
        return Err(err_json(
            err.error_id(),
            &err.to_string(),
            ExitIdentity::RUNTIME_FAILURE,
        ));
    }
    Ok(vault)
}

fn load_kek_from_vault(
    opts: &ArchiveOpts,
    op_id: &str,
) -> Result<(LocalEncryptedVault, KeyEncryptionKey, SecretScope), (String, ExitIdentity)> {
    let kek_secret_id = opts.kek_secret_id.as_ref().ok_or_else(|| {
        err_json(
            "ERR-CLI-MISSING-VALUE-001",
            "`--kek-secret-id <vault-secret-id>` is required",
            ExitIdentity::MISSING_VALUE,
        )
    })?;
    let kek_endpoint = opts
        .kek_endpoint
        .clone()
        .unwrap_or_else(|| format!("storage-kek://{}/epoch-{}", opts.site_id, opts.kek_epoch));
    let kek_scope = SecretScope::new(AdapterFamily::StorageKek, &opts.site_id, &kek_endpoint)
        .map_err(|e| err_json(e.error_id(), &e.to_string(), ExitIdentity::MALFORMED_VALUE))?;
    let mut vault = open_archive_vault(opts)?;
    let cx = match build_secret_cx(
        &opts.principal,
        op_id,
        &[CAP_SECRET_READ_001],
        kek_scope.clone(),
    ) {
        Ok(c) => c,
        Err(e) => {
            vault.lock();
            return Err(e);
        }
    };
    let epoch = KeyEpoch::new(opts.kek_epoch).map_err(|e| {
        vault.lock();
        pack_err_to_json(e)
    })?;
    let kek = match KeyEncryptionKey::from_vault(&vault, &cx, kek_secret_id, epoch) {
        Ok(k) => k,
        Err(err) => {
            vault.lock();
            return Err(pack_err_to_json(err));
        }
    };
    Ok((vault, kek, kek_scope))
}

fn load_kek_and_s3_from_vault(
    opts: &ArchiveOpts,
    endpoint: &ColdS3Endpoint,
    op_id: &str,
) -> Result<
    (
        LocalEncryptedVault,
        KeyEncryptionKey,
        SecretScope,
        ColdS3Credentials,
    ),
    (String, ExitIdentity),
> {
    let (mut vault, kek, kek_scope) = load_kek_from_vault(opts, op_id)?;
    match load_s3_credentials(opts, endpoint, op_id, &vault) {
        Ok(creds) => Ok((vault, kek, kek_scope, creds)),
        Err(err) => {
            vault.lock();
            Err(err)
        }
    }
}

fn load_s3_credentials(
    opts: &ArchiveOpts,
    endpoint: &ColdS3Endpoint,
    op_id: &str,
    vault: &LocalEncryptedVault,
) -> Result<ColdS3Credentials, (String, ExitIdentity)> {
    let Some(access_key_id) = opts.s3_access_key_id.as_deref() else {
        return Err(err_json(
            "ERR-CLI-MISSING-VALUE-001",
            "`--access-key-id <id>` is required",
            ExitIdentity::MISSING_VALUE,
        ));
    };
    let Some(s3_secret_id) = opts.s3_secret_id.as_ref() else {
        return Err(err_json(
            "ERR-CLI-MISSING-VALUE-001",
            "`--s3-secret-id <vault-secret-id>` is required",
            ExitIdentity::MISSING_VALUE,
        ));
    };
    let s3_target = opts
        .s3_target_id
        .as_deref()
        .unwrap_or_else(|| endpoint.bucket());
    let s3_endpoint_scope = opts
        .s3_endpoint_scope
        .clone()
        .unwrap_or_else(|| format!("s3://{}/{}", endpoint.host(), endpoint.bucket()));
    let s3_scope = SecretScope::new(AdapterFamily::ArchiveS3, s3_target, &s3_endpoint_scope)
        .map_err(|e| err_json(e.error_id(), &e.to_string(), ExitIdentity::MALFORMED_VALUE))?;
    let s3_cx = build_secret_cx(
        &opts.principal,
        &format!("{op_id}:s3"),
        &[CAP_SECRET_READ_001],
        s3_scope,
    )?;
    ColdS3Credentials::from_vault(vault, &s3_cx, access_key_id, s3_secret_id, None)
        .map_err(pack_err_to_json)
}

fn compute_upload_approval(
    pack_id: PackId,
    whole_pack_sha256: ContentDigest,
    endpoint_digest: ContentDigest,
    policy: &ColdArchivePolicy,
    object_lock: Option<&ColdObjectLockPolicy>,
) -> ContentDigest {
    let mut enc = CanonicalEncoder::new();
    enc.text("fss.canonical.v1");
    enc.text(PACK_ARCHIVE_CLI_APPROVAL_DOMAIN);
    enc.text("upload");
    enc.u32(pack_id.epoch);
    enc.u64(pack_id.seq);
    enc.digest(whole_pack_sha256);
    enc.digest(endpoint_digest);
    enc.text(policy.storage_tier.as_str());
    enc.text(&policy.key_prefix);
    if let Some(lock) = object_lock {
        enc.text("object_lock_v1");
        enc.text(lock.mode().as_str());
        enc.text(lock.retain_until_utc());
    }
    ContentDigest::sha256(&enc.finish())
}

fn compute_erasure_approval(
    dek_id: DekId,
    envelope_digest: ContentDigest,
    catalog_scope_digest: ContentDigest,
    reason: &str,
    principal: &str,
) -> ContentDigest {
    let mut enc = CanonicalEncoder::new();
    enc.text("fss.canonical.v1");
    enc.text(PACK_ARCHIVE_CLI_APPROVAL_DOMAIN);
    enc.text("crypto_erase");
    enc.text(&dek_id.to_hex());
    enc.digest(envelope_digest);
    enc.digest(catalog_scope_digest);
    enc.text(reason);
    enc.text(principal);
    ContentDigest::sha256(&enc.finish())
}

fn parse_pack_id(raw: &str) -> Result<PackId, (String, ExitIdentity)> {
    if let Some(rest) = raw.strip_prefix("pack-") {
        let trimmed = rest.strip_suffix(".fssp").unwrap_or(rest);
        if let Some((ep_hex, seq_hex)) = trimmed.split_once('-')
            && let (Ok(epoch), Ok(seq)) = (
                u32::from_str_radix(ep_hex, 16),
                u64::from_str_radix(seq_hex, 16),
            )
        {
            return Ok(PackId::new(epoch, seq));
        }
        return Err(err_json(
            "ERR-CLI-MALFORMED-VALUE-001",
            "--pack-id must be `pack-<epoch_hex>-<seq_hex>` or `<epoch>:<seq>` (e.g. `1:1`)",
            ExitIdentity::MALFORMED_VALUE,
        ));
    }
    let Some((ep_str, seq_str)) = raw.split_once(':').or_else(|| raw.split_once('-')) else {
        return Err(err_json(
            "ERR-CLI-MALFORMED-VALUE-001",
            "--pack-id must be `pack-<epoch_hex>-<seq_hex>` or `<epoch>:<seq>` (e.g. `1:1`)",
            ExitIdentity::MALFORMED_VALUE,
        ));
    };
    let epoch = ep_str.parse::<u32>().map_err(|_| {
        err_json(
            "ERR-CLI-MALFORMED-VALUE-001",
            "invalid epoch in --pack-id",
            ExitIdentity::MALFORMED_VALUE,
        )
    })?;
    let seq = seq_str.parse::<u64>().map_err(|_| {
        err_json(
            "ERR-CLI-MALFORMED-VALUE-001",
            "invalid seq in --pack-id",
            ExitIdentity::MALFORMED_VALUE,
        )
    })?;
    Ok(PackId::new(epoch, seq))
}

fn parse_digest(flag: &str, raw: &str) -> Result<ContentDigest, (String, ExitIdentity)> {
    ContentDigest::parse(raw).map_err(|_| {
        err_json(
            "ERR-CLI-MALFORMED-VALUE-001",
            &format!("{flag} must be a canonical `sha256:<hex>` digest"),
            ExitIdentity::MALFORMED_VALUE,
        )
    })
}

fn parse_canonical_sha256(flag: &str, raw: &str) -> Result<ContentDigest, (String, ExitIdentity)> {
    let digest = parse_digest(flag, raw)?;
    if digest.algorithm() != DigestAlgorithm::Sha256
        || digest.is_laboratory()
        || digest.bytes() == [0; 32]
    {
        return Err(err_json(
            "ERR-CLI-MALFORMED-VALUE-001",
            &format!("{flag} requires a nonzero non-laboratory `sha256:<hex>` digest"),
            ExitIdentity::MALFORMED_VALUE,
        ));
    }
    Ok(digest)
}

fn pack_err_to_json(err: PackError) -> (String, ExitIdentity) {
    let (code, exit) = match &err {
        PackError::CryptoKeyErased { .. } => {
            (ERR_CRYPTO_KEY_ERASED_001, ExitIdentity::RUNTIME_FAILURE)
        }
        PackError::CryptoAuthFailed { .. }
        | PackError::CryptoAuthority { .. }
        | PackError::CryptoKeyNotFound { .. } => {
            (ERR_CRYPTO_AUTH_FAILED_001, ExitIdentity::RUNTIME_FAILURE)
        }
        PackError::StoreLocked => ("ERR-PACK-STORE-LOCKED-001", ExitIdentity::RUNTIME_FAILURE),
        PackError::InvalidConfig { .. } => {
            ("ERR-CLI-MALFORMED-VALUE-001", ExitIdentity::MALFORMED_VALUE)
        }
        PackError::Cancelled => ("ERR-CLI-READ-CANCELLED-001", ExitIdentity::RUNTIME_FAILURE),
        _ => ("ERR-PACK-ARCHIVE-001", ExitIdentity::RUNTIME_FAILURE),
    };
    err_json(code, &err.to_string(), exit)
}

fn read_bounded_regular_file(
    path: &Path,
    max_bytes: u64,
    label: &str,
) -> Result<Vec<u8>, (String, ExitIdentity)> {
    let meta = fs::symlink_metadata(path).map_err(|err| {
        err_json(
            "ERR-CLI-RUNTIME-FAILURE-001",
            &format!("failed stating {label}: {err}"),
            ExitIdentity::RUNTIME_FAILURE,
        )
    })?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(err_json(
            "ERR-CLI-MALFORMED-VALUE-001",
            &format!("{label} must be a regular non-symlink file"),
            ExitIdentity::MALFORMED_VALUE,
        ));
    }
    if meta.len() > max_bytes {
        return Err(err_json(
            "ERR-CLI-MALFORMED-VALUE-001",
            &format!("{label} exceeds maximum read bound of {max_bytes} bytes"),
            ExitIdentity::MALFORMED_VALUE,
        ));
    }
    let mut open = OpenOptions::new();
    open.read(true);
    #[cfg(unix)]
    open.custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK);
    let file = open.open(path).map_err(|err| {
        err_json(
            "ERR-CLI-RUNTIME-FAILURE-001",
            &format!("failed opening {label}: {err}"),
            ExitIdentity::RUNTIME_FAILURE,
        )
    })?;
    let fd_meta = file.metadata().map_err(|err| {
        err_json(
            "ERR-CLI-RUNTIME-FAILURE-001",
            &format!("failed stating opened {label}: {err}"),
            ExitIdentity::RUNTIME_FAILURE,
        )
    })?;
    if !fd_meta.file_type().is_file() {
        return Err(err_json(
            "ERR-CLI-MALFORMED-VALUE-001",
            &format!("{label} must be a regular non-symlink file"),
            ExitIdentity::MALFORMED_VALUE,
        ));
    }
    #[cfg(unix)]
    if fd_meta.dev() != meta.dev() || fd_meta.ino() != meta.ino() {
        return Err(err_json(
            "ERR-CLI-MALFORMED-VALUE-001",
            &format!("{label} changed identity during open"),
            ExitIdentity::MALFORMED_VALUE,
        ));
    }
    if fd_meta.len() > max_bytes {
        return Err(err_json(
            "ERR-CLI-MALFORMED-VALUE-001",
            &format!("{label} exceeds maximum read bound of {max_bytes} bytes"),
            ExitIdentity::MALFORMED_VALUE,
        ));
    }
    let mut buf = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|err| {
            err_json(
                "ERR-CLI-RUNTIME-FAILURE-001",
                &format!("failed reading {label}: {err}"),
                ExitIdentity::RUNTIME_FAILURE,
            )
        })?;
    if u64::try_from(buf.len()).unwrap_or(u64::MAX) > max_bytes {
        return Err(err_json(
            "ERR-CLI-MALFORMED-VALUE-001",
            &format!("{label} grew past maximum read bound of {max_bytes} bytes"),
            ExitIdentity::MALFORMED_VALUE,
        ));
    }
    Ok(buf)
}

fn err_json(code: &str, message: &str, exit: ExitIdentity) -> (String, ExitIdentity) {
    (
        object(&[
            ("schema", string("fss.pack_archive_error.v1")),
            ("error_id", string(code)),
            ("message", string(message)),
        ]),
        exit,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn toks(items: &[&str]) -> Vec<ArgToken> {
        items
            .iter()
            .enumerate()
            .map(|(i, s)| ArgToken::new(i, (*s).to_owned()))
            .collect()
    }

    #[test]
    fn crypto_erase_approve_command_quotes_shell_metachars_and_includes_principal() {
        let cmd = format_crypto_erase_approve_command(
            Path::new("/tmp/my catalog/it's.fskc"),
            DekId([0xab_u8; 16]),
            "gdpr $(rm -rf /); it's done",
            "=principal:ops user",
            ContentDigest::sha256(b"erase-approval"),
            "site:a b",
        );
        assert!(cmd.contains("--key-catalog '/tmp/my catalog/it'\\''s.fskc'"));
        assert!(cmd.contains("--reason 'gdpr $(rm -rf /); it'\\''s done'"));
        assert!(cmd.contains("--principal '=principal:ops user'"));
        assert!(cmd.contains("--site 'site:a b'"));
        assert_eq!(shell_quote_if_needed("=cmd"), "'=cmd'");
        assert_eq!(shell_quote_if_needed("[::1]:8443"), "'[::1]:8443'");
        assert_eq!(shell_quote_if_needed("127.0.0.1:8443"), "127.0.0.1:8443");
    }

    #[test]
    fn cancelled_mapping_json_inline_refusal_manifest_and_host_hardening() {
        let (body, exit) = pack_err_to_json(PackError::Cancelled);
        assert_eq!(exit, ExitIdentity::RUNTIME_FAILURE);
        assert!(body.contains("ERR-CLI-READ-CANCELLED-001"), "{body}");

        let inline_json = parse_archive_opts("verify", &toks(&["--json=true"]));
        assert!(inline_json.is_err());

        let leading_zero_port = parse_archive_opts("upload", &toks(&["--port", "0443"]));
        assert!(leading_zero_port.is_err());

        let zero_digest = format!("sha256:{}", "0".repeat(64));
        let bad_manifest = parse_archive_opts(
            "audit",
            &toks(&["--expected-manifest", &zero_digest, "--manifest-file", "/tmp/m"]),
        );
        assert!(bad_manifest.is_err());

        for bad_host in ["::ffff:0.0.0.0", "255.255.255.255", "127.1", "0x7f000001"] {
            assert!(
                normalize_cli_https_host(bad_host).is_err(),
                "host `{bad_host}` must be rejected"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn read_bounded_regular_file_reads_regular_and_refuses_symlink()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::symlink;
        use std::time::{SystemTime, UNIX_EPOCH};

        let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let base = std::env::temp_dir().join(format!(
            "fss-cli-read-bound-{}-{:x}",
            std::process::id(),
            nanos as u64
        ));
        fs::create_dir_all(&base)?;
        let file = base.join("ok.bin");
        fs::write(&file, b"hello")?;
        let link = base.join("link.bin");
        symlink(&file, &link)?;

        let bytes = read_bounded_regular_file(&file, 16, "test file")
            .map_err(|(_, exit)| format!("unexpected exit {}", exit.code))?;
        assert_eq!(bytes, b"hello");
        assert!(read_bounded_regular_file(&link, 16, "test link").is_err());

        let _ = fs::remove_dir_all(&base);
        Ok(())
    }
}
