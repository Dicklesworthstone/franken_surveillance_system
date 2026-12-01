#![forbid(unsafe_code)]
//! Fixed existing journal admission. Missing history is never initialized here.

use std::fs;
use std::path::{Path, PathBuf};

use fss_core::{ContentDigest, RegionTree, RuntimeGrant};
use fss_reference::DurableEffectJournal;
use fss_runtime::authority::AuthorityCx;

use super::{
    MAX_NATIVE_NOTIFICATION_JOURNAL_BYTES, NATIVE_NOTIFICATION_JOURNAL, NativeNotificationError,
};
use crate::error::DaemonError;

pub(super) fn require_active(
    cx: &AuthorityCx,
    tree: &RegionTree,
) -> Result<(), NativeNotificationError> {
    if cx.is_cancel_requested(tree).map_err(DaemonError::from)? {
        return Err(NativeNotificationError::Invalid(
            "native notification owner is cancelled or draining",
        ));
    }
    Ok(())
}

pub(super) fn require_observation_authority(
    cx: &AuthorityCx,
    tree: &RegionTree,
    root_digest: ContentDigest,
) -> Result<(), NativeNotificationError> {
    require_active(cx, tree)?;
    cx.require_grant_for(RuntimeGrant::ObserveStatus, &root_digest.to_text())
        .map_err(|_| {
            NativeNotificationError::Invalid("missing native notification status authority")
        })
}

pub(super) fn preflight(
    root: &Path,
    cx: &AuthorityCx,
    tree: &RegionTree,
) -> Result<PathBuf, NativeNotificationError> {
    require_active(cx, tree)?;
    cx.require_grant(RuntimeGrant::ObserveStatus).map_err(|_| {
        NativeNotificationError::Invalid("missing native notification status authority")
    })?;
    let root = fs::canonicalize(root).map_err(|_| {
        NativeNotificationError::Custody("native notification deployment root must already exist")
    })?;
    require_observation_authority(cx, tree, fss_ipc::deployment_root_digest(&root))?;
    let effects = root.join("effects");
    let parent = fs::symlink_metadata(&effects).map_err(|_| {
        NativeNotificationError::Custody("native notification effects directory is missing")
    })?;
    if !parent.file_type().is_dir() || parent.file_type().is_symlink() {
        return Err(NativeNotificationError::Custody(
            "native notification effects directory is not a regular directory",
        ));
    }
    let path = root.join(NATIVE_NOTIFICATION_JOURNAL);
    let metadata = fs::symlink_metadata(&path).map_err(|_| {
        NativeNotificationError::Custody(
            "existing native effect journal is required; missing history must not be initialized",
        )
    })?;
    if !metadata.file_type().is_file()
        || metadata.file_type().is_symlink()
        || metadata.len() > MAX_NATIVE_NOTIFICATION_JOURNAL_BYTES as u64
    {
        return Err(NativeNotificationError::Custody(
            "native effect journal is not a bounded regular file",
        ));
    }
    let inspected = DurableEffectJournal::inspect(path, MAX_NATIVE_NOTIFICATION_JOURNAL_BYTES)?;
    if !inspected.is_clean() {
        return Err(NativeNotificationError::Custody(
            "native effect journal has unresolved or missing history",
        ));
    }
    require_observation_authority(cx, tree, fss_ipc::deployment_root_digest(&root))?;
    Ok(root)
}
