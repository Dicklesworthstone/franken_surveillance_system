#![forbid(unsafe_code)]
//! Source pins and independent offline verification for native pack replicas.

use std::collections::BTreeMap;
use std::path::Path;

use super::{PACK_ARCHIVE_CLI_SCHEMA, err_json, object, parse_digest, string};
use crate::{ArgToken, ExitIdentity, RequestControl};
use fss_core::{ContentDigest, DigestAlgorithm};
use fss_object::independent_reconstruct::{MAX_RECONSTRUCT_NODES, MAX_RECONSTRUCT_TOTAL_BYTES};
use fss_pack::{PackConfig, PackError, PackStore};

type Response = (String, ExitIdentity);
type Result<T> = std::result::Result<T, Response>;

struct Options<'a> {
    root: &'a Path,
    root_id: &'a str,
    expected: Option<ContentDigest>,
    max_objects: usize,
    max_bytes: u64,
}

fn malformed(message: &str) -> Response {
    err_json("ERR-CLI-MALFORMED-VALUE-001", message, ExitIdentity::MALFORMED_VALUE)
}

fn parse<'a>(verb: &str, args: &'a [ArgToken]) -> Result<Options<'a>> {
    let mut flags = BTreeMap::new();
    let mut tokens = args.iter().map(ArgToken::as_str);
    while let Some(raw) = tokens.next() {
        if raw == "--json" {
            continue;
        }
        let (key, inline) = raw.split_once('=').map_or((raw, None), |(k, v)| (k, Some(v)));
        if !matches!(key, "--root" | "--root-id" | "--max-objects" | "--max-read-bytes")
            && !(key == "--expected-record" && verb == "verify-replica")
        {
            return Err(malformed("unknown or inapplicable replica option"));
        }
        let value = inline.or_else(|| tokens.next())
            .filter(|v| !v.is_empty() && !v.starts_with("--"))
            .ok_or_else(|| malformed("replica option requires a value"))?;
        if flags.insert(key, value).is_some() {
            return Err(malformed("duplicate replica option"));
        }
    }
    let required = |key| flags.get(key).copied().ok_or_else(||
        err_json("ERR-CLI-MISSING-VALUE-001", key, ExitIdentity::MISSING_VALUE));
    let root = Path::new(required("--root")?);
    let root_id = required("--root-id")?;
    fss_pack::validate_root_id(root_id).map_err(|_| malformed("invalid pack root identifier"))?;
    let expected = if verb == "verify-replica" {
        let pin = parse_digest("--expected-record", required("--expected-record")?)?;
        if pin.algorithm() != DigestAlgorithm::Sha256 || pin.bytes() == [0; 32] {
            return Err(malformed("expected a nonzero SHA-256 root record pin"));
        }
        Some(pin)
    } else {
        None
    };
    let max_objects = flags.get("--max-objects").copied().unwrap_or("4096").parse::<usize>()
        .ok().filter(|n| (1..=MAX_RECONSTRUCT_NODES).contains(n))
        .ok_or_else(|| malformed("max-objects must be in 1..=65536"))?;
    let max_bytes = flags.get("--max-read-bytes").copied().unwrap_or("67108864").parse::<u64>()
        .ok().filter(|n| (1..=MAX_RECONSTRUCT_TOTAL_BYTES).contains(n))
        .ok_or_else(|| malformed("max-read-bytes must be in 1..=1073741824"))?;
    Ok(Options { root, root_id, expected, max_objects, max_bytes })
}

fn storage_failure(error: PackError) -> Response {
    // Underlying decoder and filesystem diagnostics can contain private paths or identifiers.
    let (id, reason) = match error {
        PackError::Cancelled => ("ERR-CLI-READ-CANCELLED-001", "replica inspection cancelled"),
        PackError::StoreLocked => ("ERR-PACK-STORE-LOCKED-001", "an offline pack store is required"),
        PackError::EvidenceDeleted { .. } => ("ERR-EVIDENCE-DELETED-001", "selected evidence was deleted"),
        _ => ("ERR-PACK-ARCHIVE-001", "unable to verify the selected live root and its contents within the supplied bounds"),
    };
    err_json(id, reason, ExitIdentity::RUNTIME_FAILURE)
}

fn existing_pack_store(root: &Path) -> bool {
    root.symlink_metadata().is_ok_and(|m| m.is_dir())
        && ["objects", "objects/packs", "objects/index", "objects/roots"].iter()
            .all(|name| root.join(name).symlink_metadata().is_ok_and(|m| m.is_dir()))
        && ["LOCK", "objects/roots/catalog.fssr"].iter()
            .all(|name| root.join(name).symlink_metadata().is_ok_and(|m| m.is_file()))
}

fn inspect(verb: &str, args: &[ArgToken], control: &RequestControl<'_>) -> Result<Response> {
    let options = parse(verb, args)?;
    // Native open can recover an interrupted store. Never initialize a missing one here.
    if !existing_pack_store(options.root) {
        return Err(err_json("ERR-PACK-ARCHIVE-001", "an existing offline pack store is required", ExitIdentity::RUNTIME_FAILURE));
    }
    let check = || if control.is_cancelled() { Err(PackError::Cancelled) } else { Ok(()) };
    check().map_err(storage_failure)?;
    let store = PackStore::open(options.root, PackConfig::default()).map_err(storage_failure)?;
    let expected = match options.expected {
        Some(pin) => pin,
        None => store.inspect_live_root(options.root_id, |record| Ok::<_, PackError>(record.record_digest()))
            .map_err(storage_failure)?
            .ok_or_else(|| storage_failure(PackError::RootNotLive(options.root_id.to_owned())))?,
    };
    let receipt = store.verify_replica_root(
        options.root_id, expected, options.max_objects, options.max_bytes, check,
    ).map_err(storage_failure)?;
    Ok((object(&[
        ("schema", string(PACK_ARCHIVE_CLI_SCHEMA)),
        ("action", string(verb)),
        ("verification", string("local_pack_root_closure")),
        ("independent_pin_supplied", options.expected.is_some().to_string()),
        ("root_record_digest", string(&receipt.root_record_digest.to_text())),
        ("root_digest", string(&receipt.root_digest.to_text())),
        ("verified_objects", receipt.objects_verified.to_string()),
        ("payload_bytes", receipt.payload_bytes.to_string()),
    ]), ExitIdentity::SUCCESS))
}

pub(super) fn execute(verb: &str, args: &[ArgToken], control: &RequestControl<'_>) -> Response {
    inspect(verb, args, control).unwrap_or_else(|error| error)
}
