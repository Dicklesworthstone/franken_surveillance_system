#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unreachable))]
//! Multicall `argv[0]` dispatch registry and deterministic symlink shim helpers for the
//! consolidated `fss` executable (`RC-10`).
//!
//! Semantic plane: `"support"` (transport/process dispatch metadata only; grants zero authority).

use std::ffi::OsStr;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// Complete sorted list of the 46 legacy companion executable basenames dispatched in-process
/// through the single consolidated `fss` multicall binary when invoked via symlink or `argv[0]`.
pub const LEGACY_MULTICALL_BINS: &[&str] = &[
    "fss-alert",
    "fss-archive",
    "fss-backup",
    "fss-capture",
    "fss-capture-onvif",
    "fss-capture-reconnect",
    "fss-capture-rtsp",
    "fss-capture-tutk",
    "fss-capture-tuya",
    "fss-clock-align",
    "fss-cover",
    "fss-custody",
    "fss-dashboard",
    "fss-decode-rtp",
    "fss-discover",
    "fss-evaluate",
    "fss-event",
    "fss-evidence",
    "fss-export",
    "fss-export-package",
    "fss-file",
    "fss-fuse",
    "fss-fusion-profile",
    "fss-hold",
    "fss-hydration-rehearsal",
    "fss-import-http",
    "fss-import-rtsp",
    "fss-import-s3",
    "fss-infer",
    "fss-lab",
    "fss-onvif",
    "fss-onvif-metadata",
    "fss-probe",
    "fss-provision",
    "fss-recover-http",
    "fss-replay",
    "fss-replay-dwell",
    "fss-review",
    "fss-scene-fuse",
    "fss-sentinel-http-history",
    "fss-sentinel-rtsp-campaign",
    "fss-unifi-discover",
    "fss-video",
    "fss-watch-http-history",
    "fss-watch-rtsp-campaign",
    "fss-watch-rtsp-selected",
];

static SHIM_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

/// Returns `true` if `name` is one of the 46 legacy companion binary basenames handled by
/// `fss` multicall `argv[0]` dispatch.
#[must_use]
pub fn is_legacy_multicall_bin(name: &str) -> bool {
    LEGACY_MULTICALL_BINS.binary_search(&name).is_ok()
}

/// Extracts the normalized executable basename (without `.exe` suffix) from `argv[0]`.
#[must_use]
pub fn normalize_argv0_name(argv0: &OsStr) -> Option<String> {
    let file_name = Path::new(argv0).file_name()?.to_str()?;
    let stripped = file_name.strip_suffix(".exe").unwrap_or(file_name);
    if stripped.is_empty() {
        None
    } else {
        Some(stripped.to_owned())
    }
}

/// Ensures a deterministic symlink shim `<fss_exe_parent>/fss-shims/<bin_name>` pointing to
/// `fss_exe` exists on disk and returns its path.
///
/// Uses an atomic PID-and-sequence-scoped temporary symlink followed by `rename` so concurrent
/// test processes never race or observe a partial link.
pub fn ensure_shim_path(fss_exe: &Path, bin_name: &str) -> io::Result<PathBuf> {
    if !is_legacy_multicall_bin(bin_name) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("unknown legacy multicall binary `{bin_name}`"),
        ));
    }
    let abs_fss = fs::canonicalize(fss_exe).unwrap_or_else(|_| fss_exe.to_path_buf());
    let parent = abs_fss.parent().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "fss executable path has no parent directory",
        )
    })?;
    let shim_dir = parent.join("fss-shims");
    fs::create_dir_all(&shim_dir)?;
    let shim_name = format!("{bin_name}{}", std::env::consts::EXE_SUFFIX);
    let shim_path = shim_dir.join(shim_name);

    if let Ok(existing_target) = fs::read_link(&shim_path)
        && existing_target == abs_fss
    {
        return Ok(shim_path);
    }

    let seq = SHIM_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = shim_dir.join(format!(
        ".{bin_name}.tmp.{}.{seq}",
        std::process::id()
    ));
    let _ = fs::remove_file(&tmp_path);

    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&abs_fss, &tmp_path)?;
    }
    #[cfg(not(unix))]
    {
        fs::hard_link(&abs_fss, &tmp_path).or_else(|_| fs::copy(&abs_fss, &tmp_path).map(|_| ()))?;
    }

    if let Err(err) = fs::rename(&tmp_path, &shim_path) {
        let _ = fs::remove_file(&tmp_path);
        // Only a concurrent installation of this exact link can satisfy the request.
        if fs::read_link(&shim_path).is_ok_and(|target| target == abs_fss) {
            return Ok(shim_path);
        }
        return Err(err);
    }
    Ok(shim_path)
}

/// Convenience helper for integration tests replacing legacy `env!("CARGO_BIN_EXE_fss-*")`:
/// ensures the real multicall symlink shim exists beside `fss_exe` and returns its `PathBuf`.
#[must_use]
pub fn test_shim_path(fss_exe: &str, bin_name: &str) -> PathBuf {
    let fss_path = Path::new(fss_exe);
    ensure_shim_path(fss_path, bin_name).unwrap_or_else(|_| fss_path.to_path_buf())
}

/// Installs symlinks for all 46 legacy companion binary names inside `dest_dir`, pointing to
/// `fss_exe`, returning the created paths in sorted order.
pub fn install_shims(fss_exe: &Path, dest_dir: &Path) -> io::Result<Vec<PathBuf>> {
    let abs_fss = fs::canonicalize(fss_exe).unwrap_or_else(|_| fss_exe.to_path_buf());
    fs::create_dir_all(dest_dir)?;
    let mut created = Vec::with_capacity(LEGACY_MULTICALL_BINS.len());
    for &bin_name in LEGACY_MULTICALL_BINS {
        let link_path = dest_dir.join(format!("{bin_name}{}", std::env::consts::EXE_SUFFIX));
        let seq = SHIM_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_path = dest_dir.join(format!(
            ".{bin_name}.install.{}.{seq}",
            std::process::id()
        ));
        let _ = fs::remove_file(&tmp_path);
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&abs_fss, &tmp_path)?;
        }
        #[cfg(not(unix))]
        {
            fs::hard_link(&abs_fss, &tmp_path)
                .or_else(|_| fs::copy(&abs_fss, &tmp_path).map(|_| ()))?;
        }
        fs::rename(&tmp_path, &link_path)?;
        created.push(link_path);
    }
    Ok(created)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_multicall_list_is_strictly_sorted_and_complete() {
        assert_eq!(LEGACY_MULTICALL_BINS.len(), 46);
        for pair in LEGACY_MULTICALL_BINS.windows(2) {
            assert!(
                pair[0] < pair[1],
                "LEGACY_MULTICALL_BINS must stay sorted: {} >= {}",
                pair[0],
                pair[1]
            );
        }
        assert!(is_legacy_multicall_bin("fss-archive"));
        assert!(is_legacy_multicall_bin("fss-probe"));
        assert!(is_legacy_multicall_bin("fss-dashboard"));
        assert!(is_legacy_multicall_bin("fss-lab"));
        assert!(!is_legacy_multicall_bin("fss"));
        assert!(!is_legacy_multicall_bin("fss-mcp"));
        assert!(!is_legacy_multicall_bin("fss-daemon"));
    }

    #[test]
    fn normalize_argv0_strips_directory_and_exe_suffix() {
        assert_eq!(
            normalize_argv0_name(OsStr::new("/usr/local/bin/fss-archive")),
            Some("fss-archive".to_owned())
        );
        assert_eq!(
            normalize_argv0_name(OsStr::new("fss-probe.exe")),
            Some("fss-probe".to_owned())
        );
    }
}
