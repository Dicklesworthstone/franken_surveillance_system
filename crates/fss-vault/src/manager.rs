#![forbid(unsafe_code)]
//! [`VaultManager`] composing OS Keychain/Keyring KEK custody with [`LocalEncryptedVault`].

use core::fmt;
use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

use crate::crypto::{AEAD_KEY_LEN, EntropySource, KdfParams, OsEntropy};
use crate::error::SecretError;
use crate::local_vault::LocalEncryptedVault;
#[cfg(target_os = "linux")]
use crate::os_backend::LinuxKeyringBackend;
#[cfg(target_os = "macos")]
use crate::os_backend::MacOsKeychainBackend;
#[cfg(target_os = "linux")]
use crate::os_transport::LinuxDbusSecretServiceTransport;
#[cfg(target_os = "macos")]
use crate::os_transport::SecurityCliKeychainTransport;
use crate::os_transport::{OsKekCustodian, validate_os_label};
use crate::scope::{SecretAccessCx, SecretBackendKind, SecretHandle};
use crate::secret::{SecretBytes, SecretId};
use crate::store::{FetchedSecret, SecretStore};

/// Explicit backend selection policy passed to [`VaultManager::open_with_policy`].
///
/// Prevents silent downgrade behind the operator's back: `OsKeychain` fails closed when the host
/// OS backend is unavailable or locked, `LocalEncrypted` never touches the OS keychain, and `Auto`
/// only falls back to a passphrase on [`SecretError::BackendUnavailable`] (never when an OS
/// keyring is locked).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum VaultBackendPolicy {
    /// Prefer host OS keychain/keyring KEK custody when available; fall back to local encrypted
    /// passphrase strictly on [`SecretError::BackendUnavailable`].
    #[default]
    Auto,
    /// Require host OS keychain / Linux D-Bus Secret-Service KEK custody; fail closed if
    /// unavailable, headless, refused, or locked (zero silent fallback).
    OsKeychain,
    /// Use the passphrase-backed [`LocalEncryptedVault`] directly without probing OS keychains.
    LocalEncrypted,
}

impl VaultBackendPolicy {
    /// Parses a CLI backend flag value (`auto`, `os-keychain`, `local-encrypted`).
    pub fn parse(raw: &str) -> Result<Self, SecretError> {
        match raw.trim() {
            "auto" => Ok(Self::Auto),
            "os-keychain" | "os_keychain" => Ok(Self::OsKeychain),
            "local-encrypted" | "local_encrypted" => Ok(Self::LocalEncrypted),
            _ => Err(SecretError::InvalidInput {
                detail:
                    "invalid vault backend policy (expected auto, os-keychain, or local-encrypted)"
                        .to_owned(),
            }),
        }
    }

    /// Returns the canonical CLI spelling for this backend policy.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::OsKeychain => "os-keychain",
            Self::LocalEncrypted => "local-encrypted",
        }
    }
}

/// Host-native [`OsKekCustodian`] dispatching to pure-Rust Linux D-Bus Secret-Service on Linux
/// and gated `/usr/bin/security -i` Keychain on macOS.
pub struct HostOsKekCustodian {
    service_name: String,
}

impl HostOsKekCustodian {
    /// Creates a host OS KEK custodian bound to `service_name`.
    pub fn new(service_name: impl Into<String>) -> Result<Self, SecretError> {
        let service_name = service_name.into();
        validate_os_label("service_name", &service_name)?;
        Ok(Self { service_name })
    }
}

impl OsKekCustodian for HostOsKekCustodian {
    fn os_backend_kind(&self) -> SecretBackendKind {
        #[cfg(target_os = "macos")]
        {
            SecretBackendKind::MacOsKeychain
        }
        #[cfg(target_os = "linux")]
        {
            SecretBackendKind::LinuxSecretService
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        {
            SecretBackendKind::LocalEncryptedVault
        }
    }

    fn store_kek(&self, vault_id: &str, kek: &[u8; AEAD_KEY_LEN]) -> Result<(), SecretError> {
        #[cfg(target_os = "macos")]
        {
            let backend = MacOsKeychainBackend::new(
                self.service_name.clone(),
                Zeroizing::new([0_u8; AEAD_KEY_LEN]),
                SecurityCliKeychainTransport,
                OsEntropy::new(),
            )?;
            backend.store_kek(vault_id, kek)
        }
        #[cfg(target_os = "linux")]
        {
            let backend = LinuxKeyringBackend::new(
                self.service_name.clone(),
                Zeroizing::new([0_u8; AEAD_KEY_LEN]),
                LinuxDbusSecretServiceTransport::default(),
                OsEntropy::new(),
            )?;
            backend.store_kek(vault_id, kek)
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        {
            let _ = (vault_id, kek);
            Err(SecretError::BackendUnavailable {
                backend: "os_kek_custodian",
                detail: "no native OS keychain backend on this target platform".to_owned(),
            })
        }
    }

    fn load_kek(
        &self,
        vault_id: &str,
    ) -> Result<Option<Zeroizing<[u8; AEAD_KEY_LEN]>>, SecretError> {
        #[cfg(target_os = "macos")]
        {
            let backend = MacOsKeychainBackend::new(
                self.service_name.clone(),
                Zeroizing::new([0_u8; AEAD_KEY_LEN]),
                SecurityCliKeychainTransport,
                OsEntropy::new(),
            )?;
            backend.load_kek(vault_id)
        }
        #[cfg(target_os = "linux")]
        {
            let backend = LinuxKeyringBackend::new(
                self.service_name.clone(),
                Zeroizing::new([0_u8; AEAD_KEY_LEN]),
                LinuxDbusSecretServiceTransport::default(),
                OsEntropy::new(),
            )?;
            backend.load_kek(vault_id)
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        {
            let _ = vault_id;
            Err(SecretError::BackendUnavailable {
                backend: "os_kek_custodian",
                detail: "no native OS keychain backend on this target platform".to_owned(),
            })
        }
    }

    fn delete_kek(&self, vault_id: &str) -> Result<(), SecretError> {
        #[cfg(target_os = "macos")]
        {
            let backend = MacOsKeychainBackend::new(
                self.service_name.clone(),
                Zeroizing::new([0_u8; AEAD_KEY_LEN]),
                SecurityCliKeychainTransport,
                OsEntropy::new(),
            )?;
            backend.delete_kek(vault_id)
        }
        #[cfg(target_os = "linux")]
        {
            let backend = LinuxKeyringBackend::new(
                self.service_name.clone(),
                Zeroizing::new([0_u8; AEAD_KEY_LEN]),
                LinuxDbusSecretServiceTransport::default(),
                OsEntropy::new(),
            )?;
            backend.delete_kek(vault_id)
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        {
            let _ = vault_id;
            Err(SecretError::BackendUnavailable {
                backend: "os_kek_custodian",
                detail: "no native OS keychain backend on this target platform".to_owned(),
            })
        }
    }
}

/// Composes an OS Keychain / Secret-Service KEK custodian with [`LocalEncryptedVault`],
/// falling back cleanly to passphrase-backed local encryption when the OS backend is unavailable.
pub struct VaultManager<E: EntropySource = OsEntropy> {
    vault: LocalEncryptedVault<E>,
    used_os_kek: bool,
}

impl<E: EntropySource> VaultManager<E> {
    /// Opens or initializes a managed vault: prefers OS-wrapped KEK via `os_custodian`,
    /// falling back to `fallback_passphrase` ONLY on [`SecretError::BackendUnavailable`].
    pub fn open_with_os_kek_or_fallback(
        vault_dir: impl Into<PathBuf>,
        vault_id: &str,
        os_custodian: &dyn OsKekCustodian,
        fallback_passphrase: Option<&SecretBytes>,
        kdf_params: KdfParams,
        mut entropy: E,
    ) -> Result<Self, SecretError> {
        validate_os_label("vault_id", vault_id)?;
        let vault_dir = vault_dir.into();

        match os_custodian.load_kek(vault_id) {
            Ok(Some(kek)) => {
                let mut vault =
                    LocalEncryptedVault::open_with_entropy(vault_dir, kdf_params, entropy);
                vault.set_backend_kind(SecretBackendKind::ComposedOsKekLocalVault);
                if vault.exists() {
                    vault.unlock_with_kek(kek)?;
                } else {
                    vault.initialize_with_kek(kek)?;
                }
                Ok(Self {
                    vault,
                    used_os_kek: true,
                })
            }
            Ok(None) => {
                let mut raw_kek = Zeroizing::new([0_u8; AEAD_KEY_LEN]);
                entropy.fill_bytes(&mut *raw_kek)?;
                match os_custodian.store_kek(vault_id, &raw_kek) {
                    Ok(()) => {
                        let mut vault =
                            LocalEncryptedVault::open_with_entropy(vault_dir, kdf_params, entropy);
                        vault.set_backend_kind(SecretBackendKind::ComposedOsKekLocalVault);
                        vault.initialize_with_kek(raw_kek)?;
                        Ok(Self {
                            vault,
                            used_os_kek: true,
                        })
                    }
                    Err(SecretError::BackendUnavailable { .. }) => {
                        Self::open_fallback(vault_dir, fallback_passphrase, kdf_params, entropy)
                    }
                    Err(err) => Err(err),
                }
            }
            Err(SecretError::BackendUnavailable { .. }) => {
                Self::open_fallback(vault_dir, fallback_passphrase, kdf_params, entropy)
            }
            Err(err) => Err(err),
        }
    }

    fn open_fallback(
        vault_dir: PathBuf,
        fallback_passphrase: Option<&SecretBytes>,
        kdf_params: KdfParams,
        entropy: E,
    ) -> Result<Self, SecretError> {
        let passphrase = fallback_passphrase.ok_or_else(|| SecretError::BackendUnavailable {
            backend: "os_kek_custodian",
            detail: "OS backend unavailable and no fallback passphrase supplied".to_string(),
        })?;
        let mut vault = LocalEncryptedVault::open_with_entropy(vault_dir, kdf_params, entropy);
        if vault.exists() {
            vault.unlock(passphrase)?;
        } else {
            vault.initialize(passphrase)?;
        }
        Ok(Self {
            vault,
            used_os_kek: false,
        })
    }

    /// Opens or initializes a managed vault honoring explicit [`VaultBackendPolicy`]:
    /// - [`VaultBackendPolicy::LocalEncrypted`]: uses `fallback_passphrase` directly with zero OS
    ///   keychain I/O (`allow_create` controls whether a missing vault file may be initialized).
    /// - [`VaultBackendPolicy::OsKeychain`]: requires `os_custodian` KEK custody; **never** falls
    ///   back to a passphrase on headless/unavailable/locked hosts.
    /// - [`VaultBackendPolicy::Auto`]: prefers `os_custodian`, falling back to `fallback_passphrase`
    ///   strictly on [`SecretError::BackendUnavailable`] (never on [`SecretError::VaultLocked`]).
    #[allow(clippy::too_many_arguments)]
    pub fn open_with_policy(
        vault_dir: impl Into<PathBuf>,
        vault_id: &str,
        policy: VaultBackendPolicy,
        os_custodian: &dyn OsKekCustodian,
        fallback_passphrase: Option<&SecretBytes>,
        allow_create: bool,
        kdf_params: KdfParams,
        entropy: E,
    ) -> Result<Self, SecretError> {
        validate_os_label("vault_id", vault_id)?;
        let vault_dir = vault_dir.into();
        match policy {
            VaultBackendPolicy::LocalEncrypted => Self::open_local_strict(
                vault_dir,
                fallback_passphrase,
                allow_create,
                kdf_params,
                entropy,
            ),
            VaultBackendPolicy::OsKeychain => Self::open_with_os_kek_strict(
                vault_dir,
                vault_id,
                os_custodian,
                allow_create,
                kdf_params,
                entropy,
            ),
            VaultBackendPolicy::Auto => {
                if !allow_create {
                    // For existing vaults without auto-create, try OS KEK first and fall back
                    // strictly on BackendUnavailable (never on VaultLocked or AuthFailed).
                    match os_custodian.load_kek(vault_id) {
                        Ok(Some(kek)) => {
                            let mut vault = LocalEncryptedVault::open_with_entropy(
                                vault_dir, kdf_params, entropy,
                            );
                            vault.set_backend_kind(SecretBackendKind::ComposedOsKekLocalVault);
                            vault.unlock_with_kek(kek)?;
                            Ok(Self {
                                vault,
                                used_os_kek: true,
                            })
                        }
                        Ok(None) | Err(SecretError::BackendUnavailable { .. }) => {
                            Self::open_local_strict(
                                vault_dir,
                                fallback_passphrase,
                                false,
                                kdf_params,
                                entropy,
                            )
                        }
                        Err(err) => Err(err),
                    }
                } else {
                    Self::open_with_os_kek_or_fallback(
                        vault_dir,
                        vault_id,
                        os_custodian,
                        fallback_passphrase,
                        kdf_params,
                        entropy,
                    )
                }
            }
        }
    }

    fn open_with_os_kek_strict(
        vault_dir: PathBuf,
        vault_id: &str,
        os_custodian: &dyn OsKekCustodian,
        allow_create: bool,
        kdf_params: KdfParams,
        mut entropy: E,
    ) -> Result<Self, SecretError> {
        match os_custodian.load_kek(vault_id)? {
            Some(kek) => {
                let mut vault =
                    LocalEncryptedVault::open_with_entropy(vault_dir, kdf_params, entropy);
                vault.set_backend_kind(SecretBackendKind::ComposedOsKekLocalVault);
                if vault.exists() {
                    vault.unlock_with_kek(kek)?;
                } else if allow_create {
                    vault.initialize_with_kek(kek)?;
                } else {
                    return Err(SecretError::NotFound {
                        secret_id: "vault.fssv".to_owned(),
                    });
                }
                Ok(Self {
                    vault,
                    used_os_kek: true,
                })
            }
            None => {
                if !allow_create {
                    return Err(SecretError::NotFound {
                        secret_id: format!("kek:{vault_id}"),
                    });
                }
                let mut raw_kek = Zeroizing::new([0_u8; AEAD_KEY_LEN]);
                entropy.fill_bytes(&mut *raw_kek)?;
                os_custodian.store_kek(vault_id, &raw_kek)?;
                let mut vault =
                    LocalEncryptedVault::open_with_entropy(vault_dir, kdf_params, entropy);
                vault.set_backend_kind(SecretBackendKind::ComposedOsKekLocalVault);
                vault.initialize_with_kek(raw_kek)?;
                Ok(Self {
                    vault,
                    used_os_kek: true,
                })
            }
        }
    }

    fn open_local_strict(
        vault_dir: PathBuf,
        passphrase: Option<&SecretBytes>,
        allow_create: bool,
        kdf_params: KdfParams,
        entropy: E,
    ) -> Result<Self, SecretError> {
        let passphrase = passphrase.ok_or_else(|| SecretError::InvalidInput {
            detail: "local-encrypted vault requires a passphrase".to_owned(),
        })?;
        let mut vault = LocalEncryptedVault::open_with_entropy(vault_dir, kdf_params, entropy);
        if vault.exists() {
            vault.unlock(passphrase)?;
        } else if allow_create {
            vault.initialize(passphrase)?;
        } else {
            // Let LocalEncryptedVault::unlock report the exact missing/uninitialized error.
            vault.unlock(passphrase)?;
        }
        Ok(Self {
            vault,
            used_os_kek: false,
        })
    }

    /// Returns the filesystem path to the underlying encrypted vault file (`vault.fssv`).
    #[must_use]
    pub fn vault_path(&self) -> &Path {
        self.vault.vault_path()
    }

    /// Returns `true` if the OS keychain/keyring supplied the local vault KEK.
    #[must_use]
    pub const fn used_os_kek(&self) -> bool {
        self.used_os_kek
    }

    /// Locks the underlying local vault, zeroizing in-memory key material.
    pub fn lock(&mut self) {
        self.vault.lock();
    }

    /// Returns `true` if the underlying vault is currently unlocked.
    #[must_use]
    pub const fn is_unlocked(&self) -> bool {
        self.vault.is_unlocked()
    }
}

impl<E: EntropySource> fmt::Debug for VaultManager<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultManager")
            .field("used_os_kek", &self.used_os_kek)
            .field("vault", &self.vault)
            .finish()
    }
}

impl<E: EntropySource> SecretStore for VaultManager<E> {
    fn backend_kind(&self) -> SecretBackendKind {
        self.vault.backend_kind()
    }

    fn store(
        &mut self,
        cx: &SecretAccessCx,
        secret_id: &SecretId,
        value: SecretBytes,
    ) -> Result<SecretHandle, SecretError> {
        self.vault.store(cx, secret_id, value)
    }

    fn fetch(
        &self,
        cx: &SecretAccessCx,
        secret_id: &SecretId,
    ) -> Result<FetchedSecret, SecretError> {
        self.vault.fetch(cx, secret_id)
    }

    fn rotate(
        &mut self,
        cx: &SecretAccessCx,
        secret_id: &SecretId,
        new_value: SecretBytes,
    ) -> Result<SecretHandle, SecretError> {
        self.vault.rotate(cx, secret_id, new_value)
    }

    fn revoke(
        &mut self,
        cx: &SecretAccessCx,
        secret_id: &SecretId,
    ) -> Result<SecretHandle, SecretError> {
        self.vault.revoke(cx, secret_id)
    }

    fn list_handles(&self, cx: &SecretAccessCx) -> Result<Vec<SecretHandle>, SecretError> {
        self.vault.list_handles(cx)
    }
}
