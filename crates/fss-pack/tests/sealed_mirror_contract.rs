#![forbid(unsafe_code)]
//! Operator-local ciphertext mirror and interruption/recovery contracts.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use fss_core::{ContentDigest, TimestampNs};
use fss_pack::archive::mirror::{mirror_sealed_pack, restore_mirrored_pack};
use fss_pack::{
    ColdPackArchiveManifest, ColdStorageTier, DurabilityMode, EncryptedStreamKind,
    KeyEncryptionKey, KeyEnvelopeCatalog, KeyEpoch, PACK_KIND_RAW_PAYLOAD, PackConfig, PackError,
    PackObjectInput, PackStore, SCHEMA_EPOCH_PACKFILE, encrypt_pack_bytes,
};
use fss_vault::fs_guard::ensure_secure_dir;
use fss_vault::{AdapterFamily, LabEntropy, SecretBytes, SecretScope};

type TestResult = Result<(), Box<dyn std::error::Error>>;
static NEXT: AtomicU64 = AtomicU64::new(0);

struct Fixture {
    dir: PathBuf,
    destination: PathBuf,
    cipher_file: PathBuf,
    manifest_file: PathBuf,
    manifest: ColdPackArchiveManifest,
    kek: KeyEncryptionKey,
}

impl Fixture {
    fn new() -> Result<Self, Box<dyn std::error::Error>> {
        let serial = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("fss-cipher-mirror-{}-{serial}", std::process::id()));
        fs::create_dir(&dir)?;
        let destination = dir.join("private-copy");
        ensure_secure_dir(&destination)?;
        let store = PackStore::open(dir.join("source-store"), PackConfig::default())?;
        store.append_batch(&[PackObjectInput::new(
            PACK_KIND_RAW_PAYLOAD,
            0,
            b"a retained frame",
        )])?;
        let sealed = store.seal_active_pack()?.ok_or("pack did not seal")?;
        let bytes = fs::read(store.packs_dir().join(sealed.pack_id.file_name()))?;
        let mut entropy = LabEntropy::from_seed([73; 32]);
        let scope = SecretScope::new(AdapterFamily::StorageKek, "site-mirror", "archive")?;
        let kek = KeyEncryptionKey::from_secret_bytes(
            KeyEpoch(1),
            scope,
            SecretBytes::from_slice(&[83; 32])?,
        )?;
        let mut keys = KeyEnvelopeCatalog::open_or_create(
            dir.join("vault-keys.fskc"),
            KeyEpoch(1),
            kek.scope(),
            DurabilityMode::Fsync,
        )?;
        let (dek, wrapped) =
            keys.create_and_wrap_dek(&kek, &mut entropy, &[sealed.pack_id], TimestampNs(1))?;
        let (cipher, receipt) = encrypt_pack_bytes(
            sealed.pack_id,
            EncryptedStreamKind::SealedPackChunks,
            SCHEMA_EPOCH_PACKFILE,
            &bytes,
            &dek,
            KeyEpoch(1),
            31,
            &mut entropy,
        )?;
        let manifest = ColdPackArchiveManifest::build(
            sealed.pack_id,
            KeyEpoch(1),
            dek.dek_id(),
            wrapped.envelope_digest(),
            receipt.plaintext_sha256,
            receipt.plaintext_bytes,
            receipt.ciphertext_sha256,
            receipt.ciphertext_bytes,
            "remote/key/only.fsep".to_owned(),
            "etag".to_owned(),
            ColdStorageTier::Standard,
            1,
            TimestampNs(1),
        )?;
        let cipher_file = dir.join("original.fsep");
        let manifest_file = dir.join("original.manifest");
        fs::write(&cipher_file, cipher)?;
        fs::write(&manifest_file, manifest.to_canonical_bytes()?)?;
        Ok(Self {
            dir,
            destination,
            cipher_file,
            manifest_file,
            manifest,
            kek,
        })
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn count_files(dir: &Path) -> std::io::Result<usize> {
    Ok(fs::read_dir(dir)?.collect::<Result<Vec<_>, _>>()?.len())
}

#[test]
fn staged_ciphertext_survives_cancellation_and_retry_publishes_exact_manifest_last() -> TestResult {
    let f = Fixture::new()?;
    let pin = f.manifest.manifest_digest;
    let cut = mirror_sealed_pack(
        &f.manifest_file,
        pin,
        &f.cipher_file,
        &f.destination,
        || {
            if fs::read_dir(&f.destination).is_ok_and(|entries| entries.count() > 0) {
                Err(PackError::Cancelled)
            } else {
                Ok(())
            }
        },
    );
    assert!(matches!(cut, Err(PackError::Cancelled)));
    let staged = fs::read_dir(&f.destination)?
        .next()
        .ok_or("no staged ciphertext")??;
    assert_eq!(
        staged.path().extension().and_then(|v| v.to_str()),
        Some("fsep")
    );
    assert_eq!(count_files(&f.destination)?, 1);
    let done = mirror_sealed_pack(
        &f.manifest_file,
        pin,
        &f.cipher_file,
        &f.destination,
        || Ok(()),
    )?;
    assert_eq!(count_files(&f.destination)?, 2);
    let child = f.destination.join(&done.ciphertext_name);
    let root = f.destination.join(&done.manifest_name);
    assert_eq!(fs::read(&root)?, fs::read(&f.manifest_file)?);
    assert_eq!(fs::read(&child)?, fs::read(&f.cipher_file)?);
    mirror_sealed_pack(
        &f.manifest_file,
        pin,
        &f.cipher_file,
        &f.destination,
        || Ok(()),
    )?;
    assert_eq!(count_files(&f.destination)?, 2);
    fs::remove_file(&child)?;
    assert!(
        mirror_sealed_pack(
            &f.manifest_file,
            pin,
            &f.cipher_file,
            &f.destination,
            || Ok(())
        )
        .is_err()
    );
    assert!(!child.exists());
    Ok(())
}

#[test]
fn changed_pin_or_ciphertext_and_colliding_output_refuse_without_overwrite() -> TestResult {
    let f = Fixture::new()?;
    let pin = f.manifest.manifest_digest;
    assert!(
        mirror_sealed_pack(
            &f.manifest_file,
            ContentDigest::sha256(b"wrong pin"),
            &f.cipher_file,
            &f.destination,
            || Ok(())
        )
        .is_err()
    );
    let mut cipher = fs::read(&f.cipher_file)?;
    cipher[0] ^= 1;
    fs::write(&f.cipher_file, &cipher)?;
    assert!(
        mirror_sealed_pack(
            &f.manifest_file,
            pin,
            &f.cipher_file,
            &f.destination,
            || Ok(())
        )
        .is_err()
    );
    assert_eq!(count_files(&f.destination)?, 0);
    cipher[0] ^= 1;
    fs::write(&f.cipher_file, &cipher)?;
    let done = mirror_sealed_pack(
        &f.manifest_file,
        pin,
        &f.cipher_file,
        &f.destination,
        || Ok(()),
    )?;
    let child = f.destination.join(done.ciphertext_name);
    fs::write(&child, b"conflicting copy")?;
    assert!(
        mirror_sealed_pack(
            &f.manifest_file,
            pin,
            &f.cipher_file,
            &f.destination,
            || Ok(())
        )
        .is_err()
    );
    assert_eq!(fs::read(&child)?, b"conflicting copy");
    Ok(())
}

#[test]
fn mirror_can_be_copied_again_after_original_inputs_are_gone() -> TestResult {
    let f = Fixture::new()?;
    let pin = f.manifest.manifest_digest;
    let done = mirror_sealed_pack(
        &f.manifest_file,
        pin,
        &f.cipher_file,
        &f.destination,
        || Ok(()),
    )?;
    fs::remove_file(&f.manifest_file)?;
    fs::remove_file(&f.cipher_file)?;
    let manifest = f.destination.join(&done.manifest_name);
    let ciphertext = f.destination.join(&done.ciphertext_name);
    assert!(mirror_sealed_pack(&manifest, pin, &ciphertext, &f.destination, || Ok(())).is_err());
    let replacement = f.dir.join("replacement");
    ensure_secure_dir(&replacement)?;
    let cold = mirror_sealed_pack(&manifest, pin, &ciphertext, &replacement, || Ok(()))?;
    assert_eq!(cold.manifest_digest, pin);
    assert_eq!(
        ContentDigest::sha256(&fs::read(replacement.join(cold.ciphertext_name))?),
        f.manifest.ciphertext_sha256
    );
    Ok(())
}

#[test]
fn even_a_matching_file_digest_cannot_admit_an_unencrypted_blob() -> TestResult {
    let f = Fixture::new()?;
    let unencrypted = vec![b'X'; 512];
    let m = &f.manifest;
    let forged = ColdPackArchiveManifest::build(
        m.pack_id,
        m.key_epoch,
        m.dek_id,
        m.wrapped_dek_digest,
        m.plaintext_pack_sha256,
        m.plaintext_bytes,
        ContentDigest::sha256(&unencrypted),
        unencrypted.len() as u64,
        m.object_key.clone(),
        m.etag.clone(),
        m.storage_tier,
        m.part_count,
        m.published_at_ns,
    )?;
    fs::write(&f.manifest_file, forged.to_canonical_bytes()?)?;
    fs::write(&f.cipher_file, unencrypted)?;
    assert!(
        mirror_sealed_pack(
            &f.manifest_file,
            forged.manifest_digest,
            &f.cipher_file,
            &f.destination,
            || Ok(())
        )
        .is_err()
    );
    assert_eq!(count_files(&f.destination)?, 0);
    Ok(())
}

#[test]
fn restore_from_mirror_after_source_loss_authenticates_and_preserves_all_pack_bytes() -> TestResult
{
    let f = Fixture::new()?;
    let pin = f.manifest.manifest_digest;
    let mirror = mirror_sealed_pack(
        &f.manifest_file,
        pin,
        &f.cipher_file,
        &f.destination,
        || Ok(()),
    )?;
    let file_name = f.manifest.pack_id.file_name();
    let original = fs::read(f.dir.join("source-store/objects/packs").join(&file_name))?;
    fs::remove_dir_all(f.dir.join("source-store"))?;
    fs::remove_file(&f.cipher_file)?;
    fs::remove_file(&f.manifest_file)?;
    let root = f.destination.join(mirror.manifest_name);
    let cipher = f.destination.join(mirror.ciphertext_name);
    let recovered = f.dir.join("recovered");
    ensure_secure_dir(&recovered)?;
    let catalog =
        KeyEnvelopeCatalog::open_existing(f.dir.join("vault-keys.fskc"), DurabilityMode::Fsync)?;
    let wrong = KeyEncryptionKey::from_secret_bytes(
        KeyEpoch(1),
        f.kek.scope().clone(),
        SecretBytes::from_slice(&[84; 32])?,
    )?;
    assert!(
        restore_mirrored_pack(&root, pin, &cipher, &recovered, &catalog, &wrong, || Ok(()))
            .is_err()
    );
    assert!(
        restore_mirrored_pack(
            &root,
            ContentDigest::sha256(b"stale"),
            &cipher,
            &recovered,
            &catalog,
            &f.kek,
            || Ok(())
        )
        .is_err()
    );
    assert_eq!(count_files(&recovered)?, 0);
    let (verified, objects) =
        restore_mirrored_pack(&root, pin, &cipher, &recovered, &catalog, &f.kek, || Ok(()))?;
    assert_eq!(objects, 1);
    assert_eq!(verified.manifest_digest, pin);
    assert_eq!(fs::read(recovered.join(&file_name))?, original);
    restore_mirrored_pack(&root, pin, &cipher, &recovered, &catalog, &f.kek, || Ok(()))?;
    fs::write(recovered.join(&file_name), b"keep conflicting file")?;
    assert!(
        restore_mirrored_pack(&root, pin, &cipher, &recovered, &catalog, &f.kek, || Ok(()))
            .is_err()
    );
    assert_eq!(
        fs::read(recovered.join(&file_name))?,
        b"keep conflicting file"
    );
    Ok(())
}
