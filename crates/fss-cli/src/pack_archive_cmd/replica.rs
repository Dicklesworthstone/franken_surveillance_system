#![forbid(unsafe_code)]
//! Source pins and independent offline verification for native pack replicas.

mod copy;

use std::collections::BTreeMap;
use std::path::Path;

use super::{PACK_ARCHIVE_CLI_SCHEMA, err_json, object, parse_digest, string};
use crate::{ArgToken, ExitIdentity, RequestControl};
use fss_core::{ContentDigest, DigestAlgorithm};
use fss_object::independent_reconstruct::{MAX_RECONSTRUCT_NODES, MAX_RECONSTRUCT_TOTAL_BYTES};
use fss_pack::{PackError, PackStore};

type Response = (String, ExitIdentity);
type Result<T> = std::result::Result<T, Response>;

struct Options<'a> {
    root: &'a Path,
    root_id: &'a str,
    destination: Option<&'a Path>,
    expected: Option<ContentDigest>,
    max_objects: usize,
    max_bytes: u64,
}

fn malformed(message: &str) -> Response {
    err_json(
        "ERR-CLI-MALFORMED-VALUE-001",
        message,
        ExitIdentity::MALFORMED_VALUE,
    )
}

fn parse<'a>(verb: &str, args: &'a [ArgToken]) -> Result<Options<'a>> {
    let mut flags = BTreeMap::new();
    let mut allow_originals = false;
    let mut tokens = args.iter().map(ArgToken::as_str);
    while let Some(raw) = tokens.next() {
        if raw == "--allow-originals" && verb == "copy-root" {
            if allow_originals {
                return Err(malformed("duplicate original-custody grant"));
            }
            allow_originals = true;
            continue;
        }
        if raw == "--json" {
            continue;
        }
        let (key, inline) = raw
            .split_once('=')
            .map_or((raw, None), |(k, v)| (k, Some(v)));
        if !matches!(
            key,
            "--root" | "--root-id" | "--max-objects" | "--max-read-bytes"
        ) && !(key == "--expected-record" && verb != "pin-root")
            && !(key == "--destination" && verb == "copy-root")
        {
            return Err(malformed("unknown or inapplicable replica option"));
        }
        let value = inline
            .or_else(|| tokens.next())
            .filter(|v| !v.is_empty() && !v.starts_with("--"))
            .ok_or_else(|| malformed("replica option requires a value"))?;
        if flags.insert(key, value).is_some() {
            return Err(malformed("duplicate replica option"));
        }
    }
    let required = |key| {
        flags.get(key).copied().ok_or_else(|| {
            err_json(
                "ERR-CLI-MISSING-VALUE-001",
                key,
                ExitIdentity::MISSING_VALUE,
            )
        })
    };
    let root = Path::new(required("--root")?);
    let root_id = required("--root-id")?;
    fss_pack::validate_root_id(root_id).map_err(|_| malformed("invalid pack root identifier"))?;
    let destination = if verb == "copy-root" {
        if !allow_originals {
            return Err(malformed(
                "--allow-originals is required to copy original evidence",
            ));
        }
        Some(Path::new(required("--destination")?))
    } else {
        None
    };
    let expected = if verb != "pin-root" {
        let pin = parse_digest("--expected-record", required("--expected-record")?)?;
        if pin.algorithm() != DigestAlgorithm::Sha256 || pin.bytes() == [0; 32] {
            return Err(malformed("expected a nonzero SHA-256 root record pin"));
        }
        Some(pin)
    } else {
        None
    };
    let max_objects = flags
        .get("--max-objects")
        .copied()
        .unwrap_or("4096")
        .parse::<usize>()
        .ok()
        .filter(|n| (1..=MAX_RECONSTRUCT_NODES).contains(n))
        .ok_or_else(|| malformed("max-objects must be in 1..=65536"))?;
    let max_bytes = flags
        .get("--max-read-bytes")
        .copied()
        .unwrap_or("67108864")
        .parse::<u64>()
        .ok()
        .filter(|n| (1..=MAX_RECONSTRUCT_TOTAL_BYTES).contains(n))
        .ok_or_else(|| malformed("max-read-bytes must be in 1..=1073741824"))?;
    Ok(Options {
        root,
        root_id,
        destination,
        expected,
        max_objects,
        max_bytes,
    })
}

fn storage_failure(error: PackError) -> Response {
    // Underlying decoder and filesystem diagnostics can contain private paths or identifiers.
    let (id, reason) = match error {
        PackError::Cancelled => ("ERR-CLI-READ-CANCELLED-001", "replica inspection cancelled"),
        PackError::StoreLocked => (
            "ERR-PACK-STORE-LOCKED-001",
            "an offline pack store is required",
        ),
        PackError::EvidenceDeleted { .. } => {
            ("ERR-EVIDENCE-DELETED-001", "selected evidence was deleted")
        }
        PackError::RootNotFound(_) => (
            "ERR-PACK-ARCHIVE-001",
            "root identifier absent from the verified catalog",
        ),
        PackError::RootNotLive(_) => ("ERR-PACK-ARCHIVE-001", "catalog descriptor is retired"),
        PackError::MissingObject(_) => (
            "ERR-PACK-ARCHIVE-001",
            "reachable object is missing from the offline copy",
        ),
        PackError::ReadLimitExceeded { .. } => (
            "ERR-PACK-ARCHIVE-001",
            "catalog, inventory, or record reads exceed the supplied byte allowance",
        ),
        PackError::InvalidConfig { .. } => (
            "ERR-PACK-ARCHIVE-001",
            "replica inspection exceeds the selected object limit or allowed profile",
        ),
        PackError::DigestMismatch { .. } => (
            "ERR-PACK-ARCHIVE-001",
            "root pin or reachable content digest mismatch",
        ),
        PackError::CorruptCatalog { .. } => (
            "ERR-PACK-ARCHIVE-001",
            "catalog or deletion history is incomplete or corrupt",
        ),
        PackError::CorruptPack { .. }
        | PackError::CrcMismatch { .. }
        | PackError::InvalidMediaChunk { .. } => (
            "ERR-PACK-ARCHIVE-001",
            "pack or media record integrity check failed",
        ),
        PackError::InvalidRootRecord { .. } => (
            "ERR-PACK-ARCHIVE-001",
            "unsupported or inconsistent pack layout or root closure",
        ),
        PackError::Io {
            kind: std::io::ErrorKind::NotFound,
            ..
        } => (
            "ERR-PACK-ARCHIVE-001",
            "required store file or deletion history is missing",
        ),
        _ => (
            "ERR-PACK-ARCHIVE-001",
            "offline source could not be verified",
        ),
    };
    err_json(id, reason, ExitIdentity::RUNTIME_FAILURE)
}

fn inspect(verb: &str, args: &[ArgToken], control: &RequestControl<'_>) -> Result<Response> {
    let options = parse(verb, args)?;
    let check = || {
        if control.is_cancelled() {
            Err(PackError::Cancelled)
        } else {
            Ok(())
        }
    };
    let receipt = if let (Some(destination), Some(pin)) = (options.destination, options.expected) {
        copy::execute(&options, destination, pin, check)?
    } else {
        PackStore::inspect_replica_offline(
            options.root,
            options.root_id,
            options.expected,
            options.max_objects,
            options.max_bytes,
            check,
        )
        .map_err(storage_failure)?
    };
    Ok((
        object(&[
            ("schema", string(PACK_ARCHIVE_CLI_SCHEMA)),
            ("action", string(verb)),
            ("verification", string("local_pack_root_closure")),
            (
                "independent_pin_supplied",
                options.expected.is_some().to_string(),
            ),
            (
                "root_record_digest",
                string(&receipt.root_record_digest.to_text()),
            ),
            ("root_digest", string(&receipt.root_digest.to_text())),
            ("verified_objects", receipt.objects_verified.to_string()),
            ("payload_bytes", receipt.payload_bytes.to_string()),
        ]),
        ExitIdentity::SUCCESS,
    ))
}

pub(super) fn execute(verb: &str, args: &[ArgToken], control: &RequestControl<'_>) -> Response {
    inspect(verb, args, control).unwrap_or_else(|error| error)
}
