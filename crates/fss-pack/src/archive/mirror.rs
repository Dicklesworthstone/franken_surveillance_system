#![forbid(unsafe_code)]
//! Owner-selected, keyless local mirror of an independently pinned cold pack.

use std::fs::{self, File};
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};

use fss_core::ContentDigest;
use fss_vault::fs_guard::{validate_secure_dir, validate_secure_file};

use super::{ColdPackArchiveManifest, MAX_COLD_MANIFEST_DOWNLOAD_BYTES};
use crate::crypto::envelope::{
    AEAD_FRAME_HEADER_LEN, AeadFrameHeader, SCHEMA_EPOCH_PACKFILE, encode_hex_lower,
};
use crate::crypto::pack_io::{
    ENCRYPTED_PACK_HEADER_LEN, ENCRYPTED_PACK_TRAILER_LEN, EncryptedPackHeader,
    EncryptedPackTrailer, EncryptedStreamKind, publish_immutable_file, verify_immutable_file,
};
use crate::{DurabilityMode, PackError, PackIoOperation};

/// Maximum encrypted bytes read from disk per pack.
pub const MAX_MIRROR_CIPHERTEXT_BYTES: u64 = 256 * 1024 * 1024;

/// Canonical files can be moved together and opened later using an independently held pin.
#[derive(Debug)]
pub struct SealedMirrorReceipt {
    /// Content-addressed ciphertext filename within the selected directory.
    pub ciphertext_name: String,
    /// Content-addressed canonical manifest filename (published last).
    pub manifest_name: String,
    /// Exact pinned manifest identity.
    pub manifest_digest: ContentDigest,
    /// SHA-256 of the verified encrypted pack.
    pub ciphertext_digest: ContentDigest,
    /// Number of encrypted pack bytes verified.
    pub ciphertext_bytes: u64,
}

fn invalid(detail: &str) -> PackError {
    PackError::ArchiveIntegrity {
        detail: detail.to_owned(),
    }
}

fn canonical(path: &Path) -> Result<PathBuf, PackError> {
    fs::canonicalize(path).map_err(|e| PackError::io(PackIoOperation::Metadata, e))
}

fn read_source(path: &Path, limit: u64) -> Result<Vec<u8>, PackError> {
    let meta =
        fs::symlink_metadata(path).map_err(|e| PackError::io(PackIoOperation::Metadata, e))?;
    if !meta.is_file() || meta.len() > limit {
        return Err(invalid("mirror input must be a bounded regular file"));
    }
    let input = File::open(path).map_err(|e| PackError::io(PackIoOperation::Open, e))?;
    let opened = input
        .metadata()
        .map_err(|e| PackError::io(PackIoOperation::Metadata, e))?;
    if !opened.is_file() || opened.len() != meta.len() {
        return Err(invalid("mirror input changed during open"));
    }
    let mut bytes = Vec::with_capacity(opened.len() as usize);
    input
        .take(opened.len() + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| PackError::io(PackIoOperation::Read, e))?;
    if bytes.len() as u64 != opened.len() {
        return Err(invalid("mirror input changed during read"));
    }
    Ok(bytes)
}

fn exists_private(path: &Path) -> Result<bool, PackError> {
    match fs::symlink_metadata(path) {
        Ok(_) => {
            validate_secure_file(path)
                .map_err(|_| invalid("mirror destination file must be private and regular"))?;
            Ok(true)
        }
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
        Err(e) => Err(PackError::io(PackIoOperation::Metadata, e)),
    }
}

/// Copies an already encrypted cold pack and its canonical manifest into an existing private
/// offline directory. Names derive only from verified digests. FullSync and byte readback of
/// the ciphertext precede manifest publication. An interruption may leave an unreferenced
/// ciphertext that a retry can reuse. A visible manifest with a missing child is refused.
/// The caller supplies cancellation and authority checks and owns source and destination
/// admission. Verifies ciphertext custody and framing; AEAD decryption requires the key catalog.
pub fn mirror_sealed_pack(
    manifest_path: &Path,
    expected_manifest: ContentDigest,
    ciphertext_path: &Path,
    destination: &Path,
    check: impl Fn() -> Result<(), PackError>,
) -> Result<SealedMirrorReceipt, PackError> {
    check()?;
    let dir = admit_destination(manifest_path, ciphertext_path, destination)?;
    let (raw_manifest, manifest) = read_pinned_manifest(manifest_path, expected_manifest)?;
    check()?;
    let ciphertext = read_source(ciphertext_path, manifest.ciphertext_bytes)?;
    check_ciphertext(&ciphertext, &manifest, &check)?;

    let ciphertext_name = format!(
        "{}.fsep",
        encode_hex_lower(&manifest.ciphertext_sha256.bytes())
    );
    let manifest_name = format!("{}.manifest", encode_hex_lower(&expected_manifest.bytes()));
    let child = dir.join(&ciphertext_name);
    let root = dir.join(&manifest_name);
    let durable = DurabilityMode::FullSync;
    let root_exists = exists_private(&root)?;
    if root_exists {
        verify_immutable_file(&root, &raw_manifest, durable)?;
    }
    let child_exists = exists_private(&child)?;
    if root_exists && !child_exists {
        return Err(invalid("published mirror manifest has no ciphertext child"));
    }
    check()?;
    publish_immutable_file(&dir, &child, &ciphertext, durable)?;
    validate_secure_file(&child).map_err(|_| invalid("published mirror child is not private"))?;
    verify_immutable_file(&child, &ciphertext, durable)?;
    check()?;
    publish_immutable_file(&dir, &root, &raw_manifest, durable)?;
    validate_secure_file(&root).map_err(|_| invalid("published mirror manifest is not private"))?;
    verify_immutable_file(&root, &raw_manifest, durable)?;
    Ok(SealedMirrorReceipt {
        ciphertext_name,
        manifest_name,
        manifest_digest: expected_manifest,
        ciphertext_digest: manifest.ciphertext_sha256,
        ciphertext_bytes: manifest.ciphertext_bytes,
    })
}

fn admit_destination(
    manifest_path: &Path,
    ciphertext_path: &Path,
    destination: &Path,
) -> Result<PathBuf, PackError> {
    validate_secure_dir(destination)
        .map_err(|_| invalid("mirror requires an existing private destination directory"))?;
    let dir = canonical(destination)?;
    let source_manifest = canonical(manifest_path)?;
    let source_ciphertext = canonical(ciphertext_path)?;
    if source_manifest == source_ciphertext
        || source_manifest.starts_with(&dir)
        || source_ciphertext.starts_with(&dir)
    {
        return Err(invalid(
            "mirror inputs must be distinct files outside the destination",
        ));
    }
    Ok(dir)
}

fn read_pinned_manifest(
    manifest_path: &Path,
    expected_manifest: ContentDigest,
) -> Result<(Vec<u8>, ColdPackArchiveManifest), PackError> {
    let raw_manifest = read_source(manifest_path, MAX_COLD_MANIFEST_DOWNLOAD_BYTES as u64)?;
    let manifest = ColdPackArchiveManifest::from_canonical_bytes(&raw_manifest)?;
    if manifest.manifest_digest != expected_manifest {
        return Err(PackError::DigestMismatch {
            expected: expected_manifest,
            actual: manifest.manifest_digest,
        });
    }
    if manifest.to_canonical_bytes()? != raw_manifest
        || manifest.ciphertext_bytes > MAX_MIRROR_CIPHERTEXT_BYTES
    {
        return Err(invalid(
            "noncanonical manifest or ciphertext over the mirror limit",
        ));
    }
    Ok((raw_manifest, manifest))
}

/// Restores one mirrored cold pack to an existing private recovery directory. Uses the
/// separately recovered key catalog/KEK and verifies every AEAD frame and inner FSSP object
/// before publishing the plaintext file without replacing a conflicting destination.
#[allow(clippy::too_many_arguments)]
pub fn restore_mirrored_pack(
    manifest_path: &Path,
    expected_manifest: ContentDigest,
    ciphertext_path: &Path,
    destination: &Path,
    catalog: &crate::KeyEnvelopeCatalog,
    kek: &crate::KeyEncryptionKey,
    check: impl Fn() -> Result<(), PackError>,
) -> Result<(ColdPackArchiveManifest, usize), PackError> {
    check()?;
    let dir = admit_destination(manifest_path, ciphertext_path, destination)?;
    if dir.ends_with(Path::new("objects").join("packs")) {
        return Err(invalid(
            "choose a standalone recovery directory outside a managed pack store",
        ));
    }
    let (_, manifest) = read_pinned_manifest(manifest_path, expected_manifest)?;
    let ciphertext = read_source(ciphertext_path, manifest.ciphertext_bytes)?;
    check_ciphertext(&ciphertext, &manifest, &check)?;
    check()?;
    let (plaintext, receipt) = crate::decrypt_and_verify_pack_bytes(
        &ciphertext,
        manifest.pack_id,
        EncryptedStreamKind::SealedPackChunks,
        SCHEMA_EPOCH_PACKFILE,
        catalog,
        kek,
    )?;
    if receipt.plaintext_sha256 != manifest.plaintext_pack_sha256
        || plaintext.len() as u64 != manifest.plaintext_bytes
    {
        return Err(invalid(
            "decrypted pack identity differs from pinned cold manifest",
        ));
    }
    drop(ciphertext);
    let footer = crate::packfile::verify_sealed_pack_bytes(manifest.pack_id, &plaintext)?;
    check()?;
    let path = dir.join(manifest.pack_id.file_name());
    exists_private(&path)?;
    let durable = DurabilityMode::FullSync;
    publish_immutable_file(&dir, &path, &plaintext, durable)?;
    validate_secure_file(&path)
        .map_err(|_| invalid("recovered pack must be a private regular file"))?;
    verify_immutable_file(&path, &plaintext, durable)?;
    Ok((manifest, footer.entries.len()))
}

fn check_ciphertext(
    bytes: &[u8],
    manifest: &ColdPackArchiveManifest,
    check: &impl Fn() -> Result<(), PackError>,
) -> Result<(), PackError> {
    check()?;
    if bytes.len() as u64 != manifest.ciphertext_bytes
        || bytes.len() < ENCRYPTED_PACK_HEADER_LEN + ENCRYPTED_PACK_TRAILER_LEN
    {
        return Err(invalid(
            "encrypted pack length differs from manifest or FSEP minimum",
        ));
    }
    let digest = ContentDigest::sha256(bytes);
    if digest != manifest.ciphertext_sha256 {
        return Err(PackError::DigestMismatch {
            expected: manifest.ciphertext_sha256,
            actual: digest,
        });
    }
    let trailer_at = bytes.len() - ENCRYPTED_PACK_TRAILER_LEN;
    let header = EncryptedPackHeader::decode(
        bytes[..ENCRYPTED_PACK_HEADER_LEN]
            .try_into()
            .map_err(|_| invalid("invalid FSEP header"))?,
    )?;
    let trailer = EncryptedPackTrailer::decode(
        bytes[trailer_at..]
            .try_into()
            .map_err(|_| invalid("invalid FSEP trailer"))?,
    )?;
    if header.stream_kind != EncryptedStreamKind::SealedPackChunks
        || header.schema_epoch != SCHEMA_EPOCH_PACKFILE
        || header.pack_id != manifest.pack_id
        || header.key_epoch != manifest.key_epoch
        || header.dek_id != manifest.dek_id
        || trailer.total_plaintext_bytes != manifest.plaintext_bytes
        || trailer.plaintext_stream_sha256 != manifest.plaintext_pack_sha256.bytes()
        || ContentDigest::sha256(&bytes[..bytes.len() - 36]).bytes()
            != trailer.ciphertext_prefix_sha256
    {
        return Err(invalid(
            "FSEP identity, epochs or trailer disagree with pinned cold pack",
        ));
    }
    let mut remaining = &bytes[ENCRYPTED_PACK_HEADER_LEN..trailer_at];
    let mut count = 0u64;
    let mut plaintext = 0u64;
    while !remaining.is_empty() {
        check()?;
        let raw = remaining
            .first_chunk::<AEAD_FRAME_HEADER_LEN>()
            .ok_or_else(|| invalid("truncated encrypted frame"))?;
        let frame = AeadFrameHeader::decode(raw)?;
        if frame.key_epoch != header.key_epoch
            || frame.dek_id != header.dek_id
            || frame.schema_epoch != header.schema_epoch
        {
            return Err(invalid("encrypted frame disagrees with FSEP key or schema"));
        }
        let length =
            usize::try_from(frame.frame_total_len()?).map_err(|_| PackError::ArithmeticOverflow)?;
        remaining = remaining
            .get(length..)
            .ok_or_else(|| invalid("encrypted frame exceeds FSEP boundary"))?;
        plaintext = plaintext
            .checked_add(frame.plaintext_len)
            .ok_or(PackError::ArithmeticOverflow)?;
        count += 1;
    }
    if count == 0 || count != trailer.frame_count || plaintext != trailer.total_plaintext_bytes {
        return Err(invalid(
            "FSEP frame count or plaintext length disagrees with trailer",
        ));
    }
    Ok(())
}
