#![forbid(unsafe_code)]
//! Recover a pinned pack from offline mirror files using the site's vault-held KEK.

use super::*;
use std::collections::BTreeSet;

type Response = (String, ExitIdentity);

pub(super) fn validate(tokens: &[ArgToken], opts: &ArchiveOpts) -> Result<(), Response> {
    let mut seen = BTreeSet::new();
    let mut tokens = tokens.iter();
    while let Some(token) = tokens.next() {
        let raw = token.as_str();
        let (key, value) = raw
            .split_once('=')
            .map_or((raw, None), |(k, v)| (k, Some(v)));
        let key = if key == "--site-id" { "--site" } else { key };
        if key == "--json" && value.is_none() && seen.insert(key) {
            continue;
        }
        if !matches!(
            key,
            "--enc-file"
                | "--manifest-file"
                | "--expected-manifest"
                | "--packs-dir"
                | "--key-catalog"
                | "--vault-dir"
                | "--passphrase-file"
                | "--kek-secret-id"
                | "--kek-epoch"
                | "--kek-endpoint"
                | "--site"
                | "--principal"
        ) || !seen.insert(key)
        {
            return Err(err_json(
                "ERR-CLI-MALFORMED-VALUE-001",
                "unexpected or repeated argument to local mirror restore",
                ExitIdentity::MALFORMED_VALUE,
            ));
        }
        if value.is_none() {
            tokens.next();
        }
    }
    if opts.expected_manifest.is_none() || opts.manifest_file.is_none() || opts.packs_dir.is_none()
    {
        return Err(err_json(
            "ERR-CLI-MISSING-VALUE-001",
            "local ciphertext restore requires --manifest-file, --expected-manifest and --packs-dir",
            ExitIdentity::MISSING_VALUE,
        ));
    }
    Ok(())
}

pub(super) fn execute(
    opts: &ArchiveOpts,
    control: &crate::RequestControl<'_>,
) -> Result<Response, Response> {
    let (Some(manifest_path), Some(pin), Some(cipher), Some(dir), Some(keys)) = (
        &opts.manifest_file,
        opts.expected_manifest,
        &opts.enc_file,
        &opts.packs_dir,
        &opts.key_catalog,
    ) else {
        return Err(err_json(
            "ERR-CLI-MISSING-VALUE-001",
            "missing local restore files, manifest pin, recovery directory or key catalog",
            ExitIdentity::MISSING_VALUE,
        ));
    };
    let (mut vault, kek, _) = load_kek_from_vault(opts, "op:archive:restore")?;
    vault.lock();
    let catalog =
        KeyEnvelopeCatalog::open_existing(keys, DurabilityMode::Fsync).map_err(pack_err_to_json)?;
    let (manifest, count) = fss_pack::archive::mirror::restore_mirrored_pack(
        manifest_path,
        pin,
        cipher,
        dir,
        &catalog,
        &kek,
        || {
            if control.is_cancelled() {
                Err(PackError::Cancelled)
            } else {
                Ok(())
            }
        },
    )
    .map_err(pack_err_to_json)?;
    Ok((
        object(&[
            ("schema", string(PACK_ARCHIVE_CLI_SCHEMA)),
            ("action", string("restore")),
            ("manifest_source", string("local_mirror")),
            ("manifest_pin_verified", "true".to_owned()),
            ("manifest_digest", string(&pin.to_text())),
            ("pack_id", string(&manifest.pack_id.to_string())),
            (
                "restored_pack_path",
                string(&dir.join(manifest.pack_id.file_name()).display().to_string()),
            ),
            ("restored_object_count", count.to_string()),
            (
                "plaintext_pack_sha256",
                string(&manifest.plaintext_pack_sha256.to_text()),
            ),
            (
                "ciphertext_sha256",
                string(&manifest.ciphertext_sha256.to_text()),
            ),
        ]),
        ExitIdentity::SUCCESS,
    ))
}
