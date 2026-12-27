#![forbid(unsafe_code)]
//! Stage and verify a private native replica before publishing its object directory.

use std::fs;
use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use fss_core::ContentDigest;
use fss_pack::{
    DurabilityMode, PackConfig, PackError, PackReplicaReceipt, PackStore, format::sync_dir,
};

use super::{Options, Response, Result, err_json, malformed, storage_failure};
use crate::ExitIdentity;

fn failure(message: &str) -> Response {
    err_json(
        "ERR-PACK-ARCHIVE-001",
        message,
        ExitIdentity::RUNTIME_FAILURE,
    )
}

fn create_private(path: &Path) -> io::Result<()> {
    let mut directory = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        directory.mode(0o700);
    }
    directory.create(path)
}

struct Staging {
    path: PathBuf,
    moved: bool,
}

impl Staging {
    fn reserve(parent: &Path, destination: &Path) -> Result<Self> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        for _ in 0..64 {
            let serial = NEXT.fetch_add(1, Ordering::Relaxed);
            let path = parent.join(format!(".fss-replica-{}-{serial}", std::process::id()));
            if path == destination {
                continue;
            }
            match create_private(&path) {
                Ok(()) => return Ok(Self { path, moved: false }),
                Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
                Err(_) => {
                    return Err(failure(
                        "private replica staging directory could not be created",
                    ));
                }
            }
        }
        Err(failure("private replica staging directory unavailable"))
    }
}

impl Drop for Staging {
    fn drop(&mut self) {
        if !self.moved {
            let _ = fs::remove_dir_all(&self.path);
        }
    }
}

pub(super) fn execute(
    opts: &Options<'_>,
    destination: &Path,
    pin: ContentDigest,
    mut check: impl FnMut() -> std::result::Result<(), PackError>,
) -> Result<PackReplicaReceipt> {
    let leaf = destination
        .file_name()
        .ok_or_else(|| malformed("expected a new destination directory name"))?;
    let parent = destination
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let parent = parent
        .canonicalize()
        .map_err(|_| failure("destination parent must already exist"))?;
    let target = parent.join(leaf);
    let source = opts
        .root
        .canonicalize()
        .map_err(|_| failure("offline source is unavailable"))?;
    if target.starts_with(&source) || source.starts_with(&target) {
        return Err(malformed("source and destination stores must be disjoint"));
    }
    match fs::symlink_metadata(&target) {
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        _ => return Err(failure("destination must be a new directory")),
    }

    check().map_err(storage_failure)?;
    let mut staged = Staging::reserve(&parent, &target)?;
    let store = PackStore::open(&staged.path, PackConfig::default()).map_err(storage_failure)?;
    let receipt = store
        .copy_root_from_offline(
            opts.root,
            opts.root_id,
            pin,
            opts.max_objects,
            opts.max_bytes,
            &mut check,
        )
        .map_err(storage_failure)?;
    let objects = staged.path.join("objects");
    for dir in [
        objects.join("packs"),
        objects.join("index"),
        objects.join("roots"),
        objects.clone(),
    ] {
        sync_dir(&dir, DurabilityMode::Fsync).map_err(storage_failure)?;
    }
    sync_dir(&staged.path, DurabilityMode::Fsync).map_err(storage_failure)?;
    check().map_err(storage_failure)?;
    // Reserve the name without overwriting even an empty pre-existing destination.
    create_private(&target).map_err(|_| failure("destination reservation failed"))?;
    #[cfg(unix)]
    {
        // POSIX rename replaces our empty reservation in one step. The native lock,
        // catalog, deletion log and packs appear together while the writer holds the lock.
        if fs::rename(&staged.path, &target).is_err() {
            let _ = fs::remove_dir(&target);
            return Err(failure("could not publish the verified replica"));
        }
        staged.moved = true;
    }
    #[cfg(not(unix))]
    {
        // Platforms that cannot rename over an empty directory publish objects last.
        fs::hard_link(staged.path.join("LOCK"), target.join("LOCK"))
            .map_err(|_| failure("could not publish the replica lock"))?;
        fs::rename(&objects, target.join("objects"))
            .map_err(|_| failure("could not publish the verified replica"))?;
        sync_dir(&target, DurabilityMode::Fsync).map_err(storage_failure)?;
    }
    sync_dir(&parent, DurabilityMode::Fsync).map_err(storage_failure)?;
    Ok(receipt)
}
