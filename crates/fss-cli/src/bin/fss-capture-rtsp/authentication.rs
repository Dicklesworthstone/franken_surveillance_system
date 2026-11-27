#![forbid(unsafe_code)]
//! The operator's exact private-file credential lease and Linux/macOS entropy boundary.
//! Parsing an AuthPlan performs no I/O. Credential values never enter the plan,
//! debug output, progress, archive, or command line. Allocation clearing below
//! is best effort, not a certified zeroization or protected-memory primitive.

use std::path::{Path, PathBuf};

use fss_reference::rtsp::authentication::DigestCredentials;

#[path = "authentication_plan.rs"]
pub(crate) mod plan;
pub(super) use plan::{AuthPlan, MAX_CREDENTIAL_BYTES, MAX_SECRET_IO_CALLS};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SecretError {
    Credentials,
    Revoked,
    Entropy,
    Authority,
    Deadline,
}
impl std::fmt::Display for SecretError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "RTSP private credential/entropy boundary refused: {self:?}"
        )
    }
}
impl std::error::Error for SecretError {}

struct SecretBytes(Vec<u8>);
impl Drop for SecretBytes {
    fn drop(&mut self) {
        self.0.fill(0);
    }
}

fn credential_ranges(bytes: &[u8]) -> Result<(usize, usize), SecretError> {
    if bytes.len() > MAX_CREDENTIAL_BYTES || bytes.last() != Some(&b'\n') {
        return Err(SecretError::Credentials);
    }
    let user_end = bytes
        .iter()
        .position(|b| *b == b'\n')
        .ok_or(SecretError::Credentials)?;
    let password_end = bytes.len() - 1;
    if user_end >= password_end {
        return Err(SecretError::Credentials);
    }
    let username = std::str::from_utf8(&bytes[..user_end]).map_err(|_| SecretError::Credentials)?;
    let password = std::str::from_utf8(&bytes[user_end + 1..password_end])
        .map_err(|_| SecretError::Credentials)?;
    DigestCredentials::new(username, password).map_err(|_| SecretError::Credentials)?;
    Ok((user_end, password_end))
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
mod native {
    use super::*;
    use fss_cli::digest_platform::{
        AuthTargetPlatform, CredentialFileSnapshot, CredentialFingerprint, DeviceNodeSnapshot,
        verify_non_degenerate_entropy_sample, verify_private_credential_file,
    };
    use std::fs::{File, Metadata, OpenOptions};
    use std::io::{self, Read};
    use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt};

    fn open_flags() -> Result<i32, SecretError> {
        AuthTargetPlatform::current()
            .open_flags()
            .ok_or(SecretError::Credentials)
    }

    fn credential_snapshot(meta: &Metadata) -> CredentialFileSnapshot {
        CredentialFileSnapshot {
            is_regular_file: meta.is_file(),
            is_symlink: meta.file_type().is_symlink(),
            dev: meta.dev(),
            ino: meta.ino(),
            uid: meta.uid(),
            gid: meta.gid(),
            mode: meta.mode(),
            nlink: meta.nlink(),
            len: meta.len(),
            mtime: (meta.mtime(), meta.mtime_nsec()),
            ctime: (meta.ctime(), meta.ctime_nsec()),
        }
    }

    fn private_file_fingerprint(meta: &Metadata) -> Result<CredentialFingerprint, SecretError> {
        verify_private_credential_file(&credential_snapshot(meta), MAX_CREDENTIAL_BYTES)
            .map_err(|_| SecretError::Credentials)
    }

    fn device_snapshot(meta: &Metadata, canonical_matches: bool) -> DeviceNodeSnapshot {
        DeviceNodeSnapshot {
            is_char_device: meta.file_type().is_char_device(),
            is_symlink: meta.file_type().is_symlink(),
            dev: meta.dev(),
            ino: meta.ino(),
            rdev: meta.rdev(),
            uid: meta.uid(),
            mode: meta.mode(),
            canonical_matches,
        }
    }

    fn inspect_dev_node(path: &str) -> Result<DeviceNodeSnapshot, SecretError> {
        let meta = std::fs::symlink_metadata(path).map_err(|_| SecretError::Entropy)?;
        let canonical_matches = std::fs::canonicalize(path)
            .map(|p| p == Path::new(path))
            .unwrap_or(false);
        Ok(device_snapshot(&meta, canonical_matches))
    }

    pub(crate) struct CredentialLease {
        path: PathBuf,
        file: File,
        identity: CredentialFingerprint,
        secret: SecretBytes,
        user_end: usize,
        password_end: usize,
    }
    impl CredentialLease {
        pub(crate) fn load(
            path: &Path,
            check: &impl Fn() -> Result<(), SecretError>,
        ) -> Result<Self, SecretError> {
            let flags = open_flags()?;
            check()?;
            let identity = private_file_fingerprint(
                &std::fs::symlink_metadata(path).map_err(|_| SecretError::Credentials)?,
            )?;
            check()?;
            let mut file = OpenOptions::new()
                .read(true)
                .custom_flags(flags)
                .open(path)
                .map_err(|_| SecretError::Credentials)?;
            check()?;
            if private_file_fingerprint(&file.metadata().map_err(|_| SecretError::Credentials)?)?
                != identity
            {
                return Err(SecretError::Revoked);
            }
            check()?;
            let mut secret = SecretBytes(Vec::new());
            secret
                .0
                .try_reserve_exact(MAX_CREDENTIAL_BYTES + 1)
                .map_err(|_| SecretError::Credentials)?;
            secret.0.resize(MAX_CREDENTIAL_BYTES + 1, 0);
            let mut length = 0;
            let mut ended = false;
            for _ in 0..MAX_SECRET_IO_CALLS {
                check()?;
                let read = file.read(&mut secret.0[length..]);
                check()?;
                match read {
                    Ok(0) => {
                        ended = true;
                        break;
                    }
                    Ok(n) => {
                        length += n;
                        if length > MAX_CREDENTIAL_BYTES {
                            return Err(SecretError::Credentials);
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(_) => return Err(SecretError::Credentials),
                }
            }
            if !ended || length as u64 != identity.bytes {
                return Err(SecretError::Credentials);
            }
            // Never truncate away nonzero secret bytes: the unused reservation is already zero.
            secret.0.truncate(length);
            let (user_end, password_end) = credential_ranges(&secret.0)?;
            let lease = Self {
                path: path.to_owned(),
                file,
                identity,
                secret,
                user_end,
                password_end,
            };
            lease.revalidate(check)?;
            Ok(lease)
        }

        /// Check before and after every socket operation. Rotation is revocation:
        /// a new run needs a newly resolved lease, never a silent credential refresh.
        pub(crate) fn revalidate(
            &self,
            check: &impl Fn() -> Result<(), SecretError>,
        ) -> Result<(), SecretError> {
            check()?;
            let current =
                std::fs::symlink_metadata(&self.path).map_err(|_| SecretError::Revoked)?;
            check()?;
            let held = self.file.metadata().map_err(|_| SecretError::Revoked)?;
            check()?;
            if private_file_fingerprint(&current).ok() != Some(self.identity)
                || private_file_fingerprint(&held).ok() != Some(self.identity)
            {
                return Err(SecretError::Revoked);
            }
            Ok(())
        }

        pub(crate) fn credentials(&self) -> Result<DigestCredentials<'_>, SecretError> {
            let username = std::str::from_utf8(&self.secret.0[..self.user_end])
                .map_err(|_| SecretError::Credentials)?;
            let password =
                std::str::from_utf8(&self.secret.0[self.user_end + 1..self.password_end])
                    .map_err(|_| SecretError::Credentials)?;
            DigestCredentials::new(username, password).map_err(|_| SecretError::Credentials)
        }
    }

    pub(crate) struct Entropy(File);
    impl Entropy {
        pub(crate) fn open(
            check: &impl Fn() -> Result<(), SecretError>,
        ) -> Result<Self, SecretError> {
            let flags = open_flags().map_err(|_| SecretError::Entropy)?;
            check()?;
            let urandom_lstat = inspect_dev_node("/dev/urandom")?;
            check()?;
            let file = OpenOptions::new()
                .read(true)
                .custom_flags(flags)
                .open("/dev/urandom")
                .map_err(|_| SecretError::Entropy)?;
            check()?;
            let fstat_meta = file.metadata().map_err(|_| SecretError::Entropy)?;
            check()?;
            let urandom_fstat = device_snapshot(&fstat_meta, urandom_lstat.canonical_matches);

            #[cfg(target_os = "linux")]
            {
                fss_cli::digest_platform::verify_linux_urandom(&urandom_lstat, &urandom_fstat)
                    .map_err(|_| SecretError::Entropy)?;
            }
            #[cfg(target_os = "macos")]
            {
                check()?;
                let random_lstat = inspect_dev_node("/dev/random")?;
                check()?;
                let null_lstat = inspect_dev_node("/dev/null").ok();
                let zero_lstat = inspect_dev_node("/dev/zero").ok();
                let ctx = fss_cli::digest_platform::DarwinEntropyContext {
                    urandom_lstat,
                    urandom_fstat,
                    random_lstat,
                    null_lstat,
                    zero_lstat,
                };
                fss_cli::digest_platform::verify_darwin_urandom(&ctx)
                    .map_err(|_| SecretError::Entropy)?;
            }
            Ok(Self(file))
        }

        pub(crate) fn next(
            &mut self,
            check: &impl Fn() -> Result<(), SecretError>,
        ) -> Result<[u8; 16], SecretError> {
            let mut value = [0; 16];
            let mut offset = 0;
            for _ in 0..MAX_SECRET_IO_CALLS {
                check()?;
                let read = self.0.read(&mut value[offset..]);
                check()?;
                match read {
                    Ok(0) => return Err(SecretError::Entropy),
                    Ok(n) => {
                        offset += n;
                        if offset == value.len() {
                            verify_non_degenerate_entropy_sample(&value)
                                .map_err(|_| SecretError::Entropy)?;
                            return Ok(value);
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(_) => return Err(SecretError::Entropy),
                }
            }
            Err(SecretError::Entropy)
        }
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
mod native {
    use super::*;

    pub(crate) struct CredentialLease;
    impl CredentialLease {
        pub(crate) fn load(
            _: &Path,
            check: &impl Fn() -> Result<(), SecretError>,
        ) -> Result<Self, SecretError> {
            check()?;
            Err(SecretError::Credentials)
        }
        pub(crate) fn revalidate(
            &self,
            check: &impl Fn() -> Result<(), SecretError>,
        ) -> Result<(), SecretError> {
            check()?;
            Err(SecretError::Revoked)
        }
        pub(crate) fn credentials(&self) -> Result<DigestCredentials<'_>, SecretError> {
            Err(SecretError::Credentials)
        }
    }

    pub(crate) struct Entropy;
    impl Entropy {
        pub(crate) fn open(
            check: &impl Fn() -> Result<(), SecretError>,
        ) -> Result<Self, SecretError> {
            check()?;
            Err(SecretError::Entropy)
        }
        pub(crate) fn next(
            &mut self,
            check: &impl Fn() -> Result<(), SecretError>,
        ) -> Result<[u8; 16], SecretError> {
            check()?;
            Err(SecretError::Entropy)
        }
    }
}

pub(crate) use native::{CredentialLease, Entropy};

#[cfg(test)]
#[path = "authentication_tests.rs"]
mod tests;
