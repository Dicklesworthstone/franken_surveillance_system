#![forbid(unsafe_code)]
//! Platform-explicit Digest credential-file and `/dev/urandom` entropy verification
//! boundary shared by RTSP capture, ONVIF onboarding/metadata, and site probes (`VIT-007`).
//!
//! This module performs zero I/O and grants no ambient capability. Native OS callers
//! collect `lstat`/`fstat`/canonicalization metadata under explicit authority and pass
//! snapshots here so both Linux and Darwin/macOS verification rules are deterministic,
//! auditable, and testable on any host without weakening entropy verification or falling
//! back to HTTP/RTSP Basic authentication.

use fss_core::{CanonicalEncoder, ContentDigest};

/// Canonical digest domain for `DigestPlatformEvidence` (`SCHEMA-DOMAIN-DIGEST-PLATFORM-EVIDENCE-001`).
pub const DIGEST_PLATFORM_EVIDENCE_DOMAIN: &str = "fss.digest_platform_evidence.v1";

/// Linux UAPI `O_NONBLOCK | O_NOFOLLOW` for the compiled target architecture.
///
/// Uses `nix::libc` on Linux targets because `O_NOFOLLOW` differs across Linux architectures
/// (for example `0o400000` on `x86_64` vs `0o100000` on `aarch64`, where `0o400000` is
/// `O_LARGEFILE`). On non-Linux hosts (where Linux open flags are never passed to the kernel),
/// retains the architecture-appropriate Linux UAPI bitmask for deterministic evidence inspection.
#[cfg(target_os = "linux")]
pub const LINUX_OPEN_FLAGS: i32 = nix::libc::O_NONBLOCK | nix::libc::O_NOFOLLOW;
/// Linux UAPI `O_NONBLOCK | O_NOFOLLOW` (`0o4000 | 0o100000` on `aarch64`).
#[cfg(all(not(target_os = "linux"), target_arch = "aarch64"))]
pub const LINUX_OPEN_FLAGS: i32 = 0o4000 | 0o100000;
/// Linux UAPI `O_NONBLOCK | O_NOFOLLOW` (`0o4000 | 0o400000` on non-`aarch64` hosts).
#[cfg(all(not(target_os = "linux"), not(target_arch = "aarch64")))]
pub const LINUX_OPEN_FLAGS: i32 = 0o4000 | 0o400000;

/// Darwin/macOS `<sys/fcntl.h>` `O_NONBLOCK | O_NOFOLLOW` (`0x0004 | 0x0100`).
///
/// NOTE: `0o4000` (`0x0800`) on Darwin is `O_EXCL`, NOT `O_NONBLOCK`, and omitting
/// `0x0100` omits `O_NOFOLLOW`. Always use this exact Darwin bitmask on macOS.
pub const DARWIN_OPEN_FLAGS: i32 = 0x0004 | 0x0100;

/// Linux `/dev/urandom` device ID (`makedev(1, 9) == 0x109`).
pub const LINUX_URANDOM_RDEV: u64 = 0x109;

/// XNU `bsd/dev/random/randomdev.c` minor number for `/dev/random`.
pub const DARWIN_RANDOM_MINOR: u32 = 0;

/// XNU `bsd/dev/random/randomdev.c` minor number for `/dev/urandom`.
pub const DARWIN_URANDOM_MINOR: u32 = 1;

/// Supported native target classification for RTSP/ONVIF Digest credential and entropy I/O.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuthTargetPlatform {
    /// Linux host using architecture-exact `O_NONBLOCK | O_NOFOLLOW` (`LINUX_OPEN_FLAGS`) and `/dev/urandom` (`0x109`).
    Linux,
    /// Darwin/macOS host using `O_NONBLOCK | O_NOFOLLOW` (`0x0004 | 0x0100`) and XNU devfs verification.
    MacOs,
    /// Unsupported host platform (fails closed before opening credentials or entropy devices).
    Unsupported,
}

impl AuthTargetPlatform {
    /// Compile-time target platform classification.
    #[must_use]
    pub const fn current() -> Self {
        #[cfg(target_os = "linux")]
        {
            Self::Linux
        }
        #[cfg(target_os = "macos")]
        {
            Self::MacOs
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            Self::Unsupported
        }
    }

    /// Stable machine label for the credential-file backend emitted in plans and previews.
    #[must_use]
    pub const fn credential_backend_label(self) -> &'static str {
        match self {
            Self::Linux => "linux_private_regular_file",
            Self::MacOs => "darwin_private_regular_file",
            Self::Unsupported => "unsupported_target",
        }
    }

    /// Stable machine label for the CSPRNG entropy backend emitted in plans and previews.
    #[must_use]
    pub const fn entropy_backend_label(self) -> &'static str {
        match self {
            Self::Linux => "linux_urandom",
            Self::MacOs => "darwin_urandom",
            Self::Unsupported => "unsupported_target",
        }
    }

    /// Exact `O_NONBLOCK | O_NOFOLLOW` open flags for the platform, or `None` when unsupported.
    #[must_use]
    pub const fn open_flags(self) -> Option<i32> {
        match self {
            Self::Linux => Some(LINUX_OPEN_FLAGS),
            Self::MacOs => Some(DARWIN_OPEN_FLAGS),
            Self::Unsupported => None,
        }
    }

    /// Stable text identifier for canonical digests and diagnostics.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Linux => "linux",
            Self::MacOs => "macos",
            Self::Unsupported => "unsupported",
        }
    }
}

/// Extract XNU/Darwin `major(dev_t)` (`(rdev >> 24) & 0xff`).
#[must_use]
pub const fn darwin_major(rdev: u64) -> u32 {
    ((rdev >> 24) & 0xff) as u32
}

/// Extract XNU/Darwin `minor(dev_t)` (`rdev & 0x00ff_ffff`).
#[must_use]
pub const fn darwin_minor(rdev: u64) -> u32 {
    (rdev & 0x00ff_ffff) as u32
}

/// Compose a Darwin `dev_t` from `(major, minor)` for deterministic tests and comparisons.
#[must_use]
pub const fn darwin_makedev(major: u32, minor: u32) -> u64 {
    (((major & 0xff) as u64) << 24) | ((minor & 0x00ff_ffff) as u64)
}

/// Metadata snapshot of a `/dev/*` node gathered from `lstat` or `fstat`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DeviceNodeSnapshot {
    /// True iff the file mode indicates a character device (`S_IFCHR`).
    pub is_char_device: bool,
    /// True iff `lstat` observed a symbolic link (`S_IFLNK`).
    pub is_symlink: bool,
    /// Containing filesystem device ID (`st_dev`).
    pub dev: u64,
    /// Inode number (`st_ino`).
    pub ino: u64,
    /// Character device major/minor identifier (`st_rdev`).
    pub rdev: u64,
    /// Owner UID (`st_uid`); must be `0` (`root`).
    pub uid: u32,
    /// Raw POSIX mode bits (`st_mode`).
    pub mode: u32,
    /// True iff `canonicalize(path) == path`.
    pub canonical_matches: bool,
}

impl DeviceNodeSnapshot {
    fn identity_tuple(self) -> (u64, u64, u64, u32, u32) {
        (self.dev, self.ino, self.rdev, self.uid, self.mode)
    }
}

/// Cross-checked Darwin devfs context for `/dev/urandom` verification.
///
/// Darwin assigns the `random` `cdevsw` major number dynamically at boot (`bsd/dev/random/randomdev.c`),
/// so hardcoding a Linux `0x109` constant is invalid while accepting any nonzero `rdev` char device
/// would falsely admit `/dev/null` or `/dev/zero`. Cross-checking `/dev/urandom` against `/dev/random`
/// (same devfs mount, same major, minor `1` vs `0`, distinct inode, root-owned, non-symlink) and
/// explicitly excluding `/dev/null` and `/dev/zero` establishes equivalent verification on Darwin.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DarwinEntropyContext {
    /// Pre-open `lstat` snapshot of `/dev/urandom`.
    pub urandom_lstat: DeviceNodeSnapshot,
    /// Post-open `fstat` snapshot of the opened `/dev/urandom` descriptor.
    pub urandom_fstat: DeviceNodeSnapshot,
    /// Reference `lstat` snapshot of `/dev/random` on the same devfs mount.
    pub random_lstat: DeviceNodeSnapshot,
    /// Optional anti-spoofing `lstat` snapshot of `/dev/null`.
    pub null_lstat: Option<DeviceNodeSnapshot>,
    /// Optional anti-spoofing `lstat` snapshot of `/dev/zero`.
    pub zero_lstat: Option<DeviceNodeSnapshot>,
}

/// Typed fail-closed refusal reason for entropy-source verification.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EntropyVerificationError {
    /// Target `/dev/urandom` node is not a character device.
    NotCharDevice,
    /// Target `/dev/urandom` path is a symbolic link.
    SymlinkRefused,
    /// Target `/dev/urandom` path does not match its canonical path.
    NonCanonicalPath,
    /// Target `/dev/urandom` node is not owned by UID `0`.
    NonRootOwner,
    /// Target `/dev/urandom` reported a zero device ID (`rdev == 0`).
    ZeroDeviceId,
    /// Pre-open `lstat` and post-open `fstat` identities diverged.
    ToctouMismatch,
    /// Linux `/dev/urandom` `rdev` did not equal `0x109` (`makedev(1, 9)`).
    UnexpectedLinuxRdev,
    /// Reference `/dev/random` node failed integrity checks.
    InvalidReferenceRandomNode,
    /// `/dev/urandom` and `/dev/random` did not reside on the same devfs mount.
    DevfsMountMismatch,
    /// `/dev/urandom` major number was zero or differed from `/dev/random`.
    MajorMismatchWithDevRandom,
    /// Darwin `/dev/random` or `/dev/urandom` minor number did not match XNU `(0, 1)`.
    UnexpectedDarwinMinor,
    /// `/dev/urandom` shared the exact inode of `/dev/random`.
    SameInodeAsDevRandom,
    /// `/dev/urandom` matched `/dev/null` or `/dev/zero` identity/major.
    SpoofedNullOrZeroDevice,
    /// Read 128-bit entropy sample was all-zero or all-`0xff`.
    DegenerateEntropySample,
}

impl EntropyVerificationError {
    /// Stable machine error identifier.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::NotCharDevice => "ERR-DIGEST-ENTROPY-NOT-CHAR-001",
            Self::SymlinkRefused => "ERR-DIGEST-ENTROPY-SYMLINK-001",
            Self::NonCanonicalPath => "ERR-DIGEST-ENTROPY-CANONICAL-001",
            Self::NonRootOwner => "ERR-DIGEST-ENTROPY-OWNER-001",
            Self::ZeroDeviceId => "ERR-DIGEST-ENTROPY-RDEV-ZERO-001",
            Self::ToctouMismatch => "ERR-DIGEST-ENTROPY-TOCTOU-001",
            Self::UnexpectedLinuxRdev => "ERR-DIGEST-ENTROPY-LINUX-RDEV-001",
            Self::InvalidReferenceRandomNode => "ERR-DIGEST-ENTROPY-DARWIN-REF-001",
            Self::DevfsMountMismatch => "ERR-DIGEST-ENTROPY-DEVFS-MISMATCH-001",
            Self::MajorMismatchWithDevRandom => "ERR-DIGEST-ENTROPY-DARWIN-MAJOR-001",
            Self::UnexpectedDarwinMinor => "ERR-DIGEST-ENTROPY-DARWIN-MINOR-001",
            Self::SameInodeAsDevRandom => "ERR-DIGEST-ENTROPY-DARWIN-INO-001",
            Self::SpoofedNullOrZeroDevice => "ERR-DIGEST-ENTROPY-SPOOFED-DEV-001",
            Self::DegenerateEntropySample => "ERR-DIGEST-ENTROPY-DEGENERATE-001",
        }
    }
}

fn verify_common_urandom_pair(
    lstat: &DeviceNodeSnapshot,
    fstat: &DeviceNodeSnapshot,
) -> Result<(), EntropyVerificationError> {
    if lstat.is_symlink || fstat.is_symlink {
        return Err(EntropyVerificationError::SymlinkRefused);
    }
    if !lstat.canonical_matches || !fstat.canonical_matches {
        return Err(EntropyVerificationError::NonCanonicalPath);
    }
    if !lstat.is_char_device || !fstat.is_char_device {
        return Err(EntropyVerificationError::NotCharDevice);
    }
    if lstat.uid != 0 || fstat.uid != 0 {
        return Err(EntropyVerificationError::NonRootOwner);
    }
    if lstat.rdev == 0 || fstat.rdev == 0 {
        return Err(EntropyVerificationError::ZeroDeviceId);
    }
    if lstat.identity_tuple() != fstat.identity_tuple() {
        return Err(EntropyVerificationError::ToctouMismatch);
    }
    Ok(())
}

/// Strictly verify Linux `/dev/urandom` (`major 1, minor 9`, root-owned char device, no symlink or swap).
pub fn verify_linux_urandom(
    lstat: &DeviceNodeSnapshot,
    fstat: &DeviceNodeSnapshot,
) -> Result<(), EntropyVerificationError> {
    verify_common_urandom_pair(lstat, fstat)?;
    if fstat.rdev != LINUX_URANDOM_RDEV {
        return Err(EntropyVerificationError::UnexpectedLinuxRdev);
    }
    Ok(())
}

/// Strictly verify Darwin/macOS `/dev/urandom` against `/dev/random` and anti-spoofing references.
pub fn verify_darwin_urandom(ctx: &DarwinEntropyContext) -> Result<(), EntropyVerificationError> {
    verify_common_urandom_pair(&ctx.urandom_lstat, &ctx.urandom_fstat)?;

    let random = &ctx.random_lstat;
    if random.is_symlink
        || !random.canonical_matches
        || !random.is_char_device
        || random.uid != 0
        || random.rdev == 0
    {
        return Err(EntropyVerificationError::InvalidReferenceRandomNode);
    }

    let urandom = &ctx.urandom_fstat;
    if urandom.dev != random.dev {
        return Err(EntropyVerificationError::DevfsMountMismatch);
    }

    let urandom_major = darwin_major(urandom.rdev);
    let random_major = darwin_major(random.rdev);
    let urandom_minor = darwin_minor(urandom.rdev);
    let random_minor = darwin_minor(random.rdev);

    for forbidden in [ctx.null_lstat, ctx.zero_lstat].into_iter().flatten() {
        let same_inode = urandom.dev == forbidden.dev && urandom.ino == forbidden.ino;
        let same_device = forbidden.rdev != 0
            && (urandom.rdev == forbidden.rdev || urandom_major == darwin_major(forbidden.rdev));
        if same_inode || same_device {
            return Err(EntropyVerificationError::SpoofedNullOrZeroDevice);
        }
    }

    if urandom_major == 0 || urandom_major != random_major {
        return Err(EntropyVerificationError::MajorMismatchWithDevRandom);
    }
    if random_minor != DARWIN_RANDOM_MINOR || urandom_minor != DARWIN_URANDOM_MINOR {
        return Err(EntropyVerificationError::UnexpectedDarwinMinor);
    }
    if urandom.ino == random.ino {
        return Err(EntropyVerificationError::SameInodeAsDevRandom);
    }

    Ok(())
}

/// Reject degenerate all-zero or all-0xFF 128-bit cnonce samples (guards against misconfigured/stub devices).
pub fn verify_non_degenerate_entropy_sample(
    sample: &[u8; 16],
) -> Result<(), EntropyVerificationError> {
    if sample.iter().all(|&b| b == 0x00) || sample.iter().all(|&b| b == 0xff) {
        return Err(EntropyVerificationError::DegenerateEntropySample);
    }
    Ok(())
}

/// Platform-independent snapshot of a private credential regular file.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CredentialFileSnapshot {
    /// True iff file mode indicates a regular file (`S_IFREG`).
    pub is_regular_file: bool,
    /// True iff `lstat` observed a symbolic link (`S_IFLNK`).
    pub is_symlink: bool,
    /// Filesystem device ID (`st_dev`).
    pub dev: u64,
    /// Inode number (`st_ino`).
    pub ino: u64,
    /// Owner UID (`st_uid`).
    pub uid: u32,
    /// Owner GID (`st_gid`).
    pub gid: u32,
    /// Raw POSIX permission/mode bits (`st_mode`).
    pub mode: u32,
    /// Hard-link count (`st_nlink`); must be `1`.
    pub nlink: u64,
    /// File byte length (`st_size`).
    pub len: u64,
    /// Modification timestamp `(secs, nsecs)`.
    pub mtime: (i64, i64),
    /// Status-change timestamp `(secs, nsecs)`.
    pub ctime: (i64, i64),
}

/// Immutable lease fingerprint used to detect any rotation, swap, or permission drift.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CredentialFingerprint {
    /// Filesystem device ID (`st_dev`).
    pub device: u64,
    /// Inode number (`st_ino`).
    pub inode: u64,
    /// Owner UID (`st_uid`).
    pub owner: u32,
    /// Owner GID (`st_gid`).
    pub group: u32,
    /// Raw POSIX mode bits (`st_mode`).
    pub mode: u32,
    /// Hard-link count (`st_nlink`).
    pub links: u64,
    /// File byte length (`st_size`).
    pub bytes: u64,
    /// Modification timestamp `(secs, nsecs)`.
    pub modified: (i64, i64),
    /// Status-change timestamp `(secs, nsecs)`.
    pub changed: (i64, i64),
}

/// Typed fail-closed refusal reason for private credential file validation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CredentialFileError {
    /// Path resolved through or pointed to a symbolic link.
    SymlinkRefused,
    /// Target path was not a regular file.
    NotRegularFile,
    /// Group or world permission bits (`0o077`) were non-zero.
    PermissiveMode,
    /// Owner read bit (`0o400`) was unset.
    UnreadableByOwner,
    /// File had more or fewer than `1` hard link.
    MultipleHardLinks,
    /// File length was `0` bytes.
    EmptyFile,
    /// File exceeded the maximum allowed credential byte bound.
    ExceedsMaxBytes,
}

/// Validate that a credential file satisfies strict private-file constraints identically on Linux and macOS.
pub fn verify_private_credential_file(
    snap: &CredentialFileSnapshot,
    max_bytes: usize,
) -> Result<CredentialFingerprint, CredentialFileError> {
    if snap.is_symlink {
        return Err(CredentialFileError::SymlinkRefused);
    }
    if !snap.is_regular_file {
        return Err(CredentialFileError::NotRegularFile);
    }
    if snap.mode & 0o077 != 0 {
        return Err(CredentialFileError::PermissiveMode);
    }
    if snap.mode & 0o400 == 0 {
        return Err(CredentialFileError::UnreadableByOwner);
    }
    if snap.nlink != 1 {
        return Err(CredentialFileError::MultipleHardLinks);
    }
    if snap.len == 0 {
        return Err(CredentialFileError::EmptyFile);
    }
    if snap.len > max_bytes as u64 {
        return Err(CredentialFileError::ExceedsMaxBytes);
    }
    Ok(CredentialFingerprint {
        device: snap.dev,
        inode: snap.ino,
        owner: snap.uid,
        group: snap.gid,
        mode: snap.mode,
        links: snap.nlink,
        bytes: snap.len,
        modified: snap.mtime,
        changed: snap.ctime,
    })
}

/// Secret-free platform audit summary for Digest authentication boundaries (`VIT-007`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DigestPlatformEvidence {
    /// Target OS platform classification (`Linux`, `MacOs`, or `Unsupported`).
    pub platform: AuthTargetPlatform,
    /// Invariant lock: HTTP/RTSP Basic authentication fallback is forbidden (`false`).
    pub basic_fallback_allowed: bool,
    /// True iff `/dev/urandom` entropy verification rules passed for this platform.
    pub entropy_verified: bool,
    /// True iff private credential-file identity/revocation lease rules are enforced.
    pub credential_lease_enforced: bool,
    /// Total verified refusal rules covered by this audit summary.
    pub verified_rules_count: u32,
}

impl DigestPlatformEvidence {
    /// Compute canonical domain-separated digest (`SCHEMA-DOMAIN-DIGEST-PLATFORM-EVIDENCE-001`).
    #[must_use]
    pub fn canonical_digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text(DIGEST_PLATFORM_EVIDENCE_DOMAIN);
        enc.text(self.platform.as_str());
        enc.text(self.platform.credential_backend_label());
        enc.text(self.platform.entropy_backend_label());
        enc.u64(
            self.platform
                .open_flags()
                .and_then(|f| u32::try_from(f).ok())
                .map_or(0, u64::from),
        );
        enc.bool(self.basic_fallback_allowed);
        enc.bool(self.entropy_verified);
        enc.bool(self.credential_lease_enforced);
        enc.u64(u64::from(self.verified_rules_count));
        ContentDigest::sha256(&enc.finish())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn darwin_valid_context() -> DarwinEntropyContext {
        let random_major = 14;
        let mem_major = 3;
        let urandom = DeviceNodeSnapshot {
            is_char_device: true,
            is_symlink: false,
            dev: 0x0100_0004,
            ino: 312,
            rdev: darwin_makedev(random_major, DARWIN_URANDOM_MINOR),
            uid: 0,
            mode: 0o020_666,
            canonical_matches: true,
        };
        let random = DeviceNodeSnapshot {
            is_char_device: true,
            is_symlink: false,
            dev: 0x0100_0004,
            ino: 311,
            rdev: darwin_makedev(random_major, DARWIN_RANDOM_MINOR),
            uid: 0,
            mode: 0o020_666,
            canonical_matches: true,
        };
        let null = DeviceNodeSnapshot {
            is_char_device: true,
            is_symlink: false,
            dev: 0x0100_0004,
            ino: 300,
            rdev: darwin_makedev(mem_major, 2),
            uid: 0,
            mode: 0o020_666,
            canonical_matches: true,
        };
        let zero = DeviceNodeSnapshot {
            is_char_device: true,
            is_symlink: false,
            dev: 0x0100_0004,
            ino: 301,
            rdev: darwin_makedev(mem_major, 3),
            uid: 0,
            mode: 0o020_666,
            canonical_matches: true,
        };
        DarwinEntropyContext {
            urandom_lstat: urandom,
            urandom_fstat: urandom,
            random_lstat: random,
            null_lstat: Some(null),
            zero_lstat: Some(zero),
        }
    }

    #[test]
    fn platform_open_flags_and_labels_are_exact_and_distinct() {
        #[cfg(target_os = "linux")]
        {
            assert_eq!(
                AuthTargetPlatform::Linux.open_flags(),
                Some(nix::libc::O_NONBLOCK | nix::libc::O_NOFOLLOW)
            );
            assert_eq!(
                LINUX_OPEN_FLAGS & nix::libc::O_NOFOLLOW,
                nix::libc::O_NOFOLLOW
            );
            assert_eq!(
                LINUX_OPEN_FLAGS & nix::libc::O_NONBLOCK,
                nix::libc::O_NONBLOCK
            );
        }
        #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
        assert_eq!(LINUX_OPEN_FLAGS, 0o4000 | 0o100000);
        #[cfg(not(target_os = "linux"))]
        assert_eq!(
            AuthTargetPlatform::Linux.open_flags(),
            Some(LINUX_OPEN_FLAGS)
        );
        assert_ne!(
            AuthTargetPlatform::Linux.open_flags(),
            AuthTargetPlatform::MacOs.open_flags()
        );
        assert_eq!(
            AuthTargetPlatform::MacOs.open_flags(),
            Some(0x0004 | 0x0100)
        );
        // Darwin O_NONBLOCK|O_NOFOLLOW must never equal Linux O_NONBLOCK (0o4000 = Darwin O_EXCL).
        assert_ne!(AuthTargetPlatform::MacOs.open_flags(), Some(0o4000));
        assert_eq!(AuthTargetPlatform::Unsupported.open_flags(), None);
        assert_eq!(
            AuthTargetPlatform::Linux.credential_backend_label(),
            "linux_private_regular_file"
        );
        assert_eq!(
            AuthTargetPlatform::MacOs.credential_backend_label(),
            "darwin_private_regular_file"
        );
        assert_eq!(
            AuthTargetPlatform::Linux.entropy_backend_label(),
            "linux_urandom"
        );
        assert_eq!(
            AuthTargetPlatform::MacOs.entropy_backend_label(),
            "darwin_urandom"
        );
        assert_eq!(
            AuthTargetPlatform::Unsupported.entropy_backend_label(),
            "unsupported_target"
        );
    }

    #[test]
    fn darwin_urandom_verification_accepts_xnu_devfs_and_refuses_spoofs() -> Result<(), &'static str>
    {
        let valid = darwin_valid_context();
        assert_eq!(verify_darwin_urandom(&valid), Ok(()));

        // Spoofed /dev/null at /dev/urandom must be refused even though it is a char device with rdev != 0.
        let null_snap = valid.null_lstat.ok_or("missing null fixture snapshot")?;
        let mut null_spoof = valid;
        null_spoof.urandom_lstat = null_snap;
        null_spoof.urandom_fstat = null_snap;
        assert_eq!(
            verify_darwin_urandom(&null_spoof),
            Err(EntropyVerificationError::SpoofedNullOrZeroDevice)
        );

        // Spoofed /dev/zero at /dev/urandom must be refused.
        let zero_snap = valid.zero_lstat.ok_or("missing zero fixture snapshot")?;
        let mut zero_spoof = valid;
        zero_spoof.urandom_lstat = zero_snap;
        zero_spoof.urandom_fstat = zero_snap;
        assert_eq!(
            verify_darwin_urandom(&zero_spoof),
            Err(EntropyVerificationError::SpoofedNullOrZeroDevice)
        );

        // Even if a forbidden snapshot has rdev == 0, matching (dev, ino) must still fail closed.
        let mut zero_rdev_inode_spoof = valid;
        let mut forged_null = null_snap;
        forged_null.rdev = 0;
        forged_null.dev = valid.urandom_fstat.dev;
        forged_null.ino = valid.urandom_fstat.ino;
        zero_rdev_inode_spoof.null_lstat = Some(forged_null);
        assert_eq!(
            verify_darwin_urandom(&zero_rdev_inode_spoof),
            Err(EntropyVerificationError::SpoofedNullOrZeroDevice)
        );

        // Wrong minor (e.g. minor 0 instead of 1) must be refused.
        let mut wrong_minor = valid;
        wrong_minor.urandom_lstat.rdev = darwin_makedev(14, 0);
        wrong_minor.urandom_fstat.rdev = darwin_makedev(14, 0);
        assert_eq!(
            verify_darwin_urandom(&wrong_minor),
            Err(EntropyVerificationError::UnexpectedDarwinMinor)
        );

        // Symlink must be refused.
        let mut symlinked = valid;
        symlinked.urandom_lstat.is_symlink = true;
        assert_eq!(
            verify_darwin_urandom(&symlinked),
            Err(EntropyVerificationError::SymlinkRefused)
        );

        // Non-root owner must be refused.
        let mut non_root = valid;
        non_root.urandom_lstat.uid = 501;
        non_root.urandom_fstat.uid = 501;
        assert_eq!(
            verify_darwin_urandom(&non_root),
            Err(EntropyVerificationError::NonRootOwner)
        );

        // Cross-devfs mount mismatch must be refused.
        let mut cross_dev = valid;
        cross_dev.urandom_lstat.dev = 99;
        cross_dev.urandom_fstat.dev = 99;
        assert_eq!(
            verify_darwin_urandom(&cross_dev),
            Err(EntropyVerificationError::DevfsMountMismatch)
        );

        // TOCTOU swap between lstat and fstat must be refused.
        let mut toctou = valid;
        toctou.urandom_fstat.ino = 999;
        assert_eq!(
            verify_darwin_urandom(&toctou),
            Err(EntropyVerificationError::ToctouMismatch)
        );
        Ok(())
    }

    #[test]
    fn linux_urandom_and_degenerate_samples_fail_closed() {
        let good = DeviceNodeSnapshot {
            is_char_device: true,
            is_symlink: false,
            dev: 6,
            ino: 10,
            rdev: LINUX_URANDOM_RDEV,
            uid: 0,
            mode: 0o020_666,
            canonical_matches: true,
        };
        assert_eq!(verify_linux_urandom(&good, &good), Ok(()));

        let mut bad_rdev = good;
        bad_rdev.rdev = 0x103; // /dev/null on Linux
        assert_eq!(
            verify_linux_urandom(&bad_rdev, &bad_rdev),
            Err(EntropyVerificationError::UnexpectedLinuxRdev)
        );

        assert_eq!(
            verify_non_degenerate_entropy_sample(&[0u8; 16]),
            Err(EntropyVerificationError::DegenerateEntropySample)
        );
        assert_eq!(
            verify_non_degenerate_entropy_sample(&[0xffu8; 16]),
            Err(EntropyVerificationError::DegenerateEntropySample)
        );
        assert_eq!(
            verify_non_degenerate_entropy_sample(&[
                0x3a, 0x91, 0x00, 0xf2, 0x11, 0x84, 0xc7, 0x55, 0xbe, 0x09, 0x42, 0xd1, 0x77, 0x6e,
                0xa8, 0x1c,
            ]),
            Ok(())
        );
    }
}
