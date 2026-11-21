#![forbid(unsafe_code)]
//! Bounded authority reads for native RTSP JPEG picture validation.

use std::fs::{self, File};
use std::io;
use std::path::{Component, Path};

use fss_core::{ContentDigest, SensorId};

use super::{
    MAX_MASK_POLICY_BYTES, MaskBinding, PrivacyMaskError, decode_retained_policy,
    retained_generations_from_batches,
};
use crate::agent_orient::{DeploymentHistory, MetadataReadBudget, OrientLimits};
use crate::deletion::{DeletionError, DeletionIndex, MAX_DELETION_RECORD_BYTES};
use crate::deployment_backup::RESTORE_INCOMPLETE_FILENAME;
use crate::reference_deployment::RELATIVE_PATH_OBJECTS;

/// Cumulative native authority payload bytes per capture or replay.
pub const MAX_JPEG_PRIVACY_BYTES: usize = 256 * 1024 * 1024;
/// Cumulative native authority payload reads per capture or replay.
pub const MAX_JPEG_PRIVACY_READS: usize = 65_536;

/// One approved selection with a shared allowance for preflight and all picture reads.
pub struct JpegMaskReader<'a> {
    root: &'a Path,
    site: &'a str,
    sensor: SensorId,
    expected: ContentDigest,
    budget: MetadataReadBudget,
}

/// The current verified mask and its exact authority root. Keeping this guard alive keeps
/// the deployment writer excluded through reporting a derivative. No source read is granted.
pub struct HeldJpegMask {
    binding: MaskBinding,
    ledger_root: ContentDigest,
    _lock: File,
}

impl HeldJpegMask {
    /// Exact current policy binding, including the explicit no-policy marker.
    pub fn binding(&self) -> &MaskBinding {
        &self.binding
    }

    /// Committed ledger record root observed under the lock.
    pub fn ledger_root(&self) -> ContentDigest {
        self.ledger_root
    }
}

impl<'a> JpegMaskReader<'a> {
    /// Names the inputs already admitted by the calling task, without touching storage.
    pub fn new(root: &'a Path, site: &'a str, sensor: SensorId, expected: ContentDigest) -> Self {
        Self {
            root,
            site,
            sensor,
            expected,
            budget: MetadataReadBudget::new(MAX_JPEG_PRIVACY_BYTES, MAX_JPEG_PRIVACY_READS),
        }
    }

    /// Resolve the current retained mask under the existing publisher lock, with no writer
    /// recovery. The caller supplies live authority for this exact privacy deployment.
    pub fn hold(&self, admitted: &dyn Fn() -> bool) -> Result<HeldJpegMask, PrivacyMaskError> {
        let invalid = |_| PrivacyMaskError::InvalidRecord;
        let admit = || admitted().then_some(()).ok_or(PrivacyMaskError::Cancelled);
        if !self.root.is_absolute()
            || self.root.components().any(|part| {
                !matches!(
                    part,
                    Component::Prefix(_) | Component::RootDir | Component::Normal(_)
                )
            })
        {
            return Err(PrivacyMaskError::InvalidRecord);
        }
        let dir = self.root.join(RELATIVE_PATH_OBJECTS);
        for parent in dir.ancestors() {
            admit()?;
            if !fs::symlink_metadata(parent)
                .map_err(invalid)?
                .file_type()
                .is_dir()
            {
                return Err(PrivacyMaskError::InvalidRecord);
            }
        }
        let path = dir.join("LOCK");
        admit()?;
        if !fs::symlink_metadata(&path)
            .map_err(invalid)?
            .file_type()
            .is_file()
        {
            return Err(PrivacyMaskError::InvalidRecord);
        }
        admit()?;
        let lock = File::open(path).map_err(invalid)?;
        admit()?;
        lock.try_lock_shared()
            .map_err(|_| PrivacyMaskError::InvalidRecord)?;
        admit()?;
        if !matches!(
            fs::symlink_metadata(self.root.join(RESTORE_INCOMPLETE_FILENAME)),
            Err(error) if error.kind() == io::ErrorKind::NotFound
        ) {
            return Err(PrivacyMaskError::InvalidRecord);
        }
        let limits = OrientLimits {
            max_object_bytes: MAX_DELETION_RECORD_BYTES,
            ..OrientLimits::default()
        };
        let history =
            DeploymentHistory::read_metadata_cancellable(self.root, &limits, &self.budget, &|| {
                !admitted()
            })
            .map_err(|_| PrivacyMaskError::InvalidRecord)?;
        if history.has_uncommitted_tail()
            || history.site_lineage() != self.site
            || history.replay_objects_root() != dir
        {
            return Err(PrivacyMaskError::InvalidRecord);
        }
        let batches = history.batches_through_head();
        let generations = retained_generations_from_batches(batches, &self.sensor)?;
        let binding = if let Some(&(generation, digest, _)) = generations.last() {
            let read = |digest: ContentDigest, max: usize| -> Result<Vec<u8>, PrivacyMaskError> {
                admit()?;
                history
                    .wait_check_tombstone(digest)
                    .map_err(|_| PrivacyMaskError::InvalidRecord)?;
                admit()?;
                let cap = self.budget.allowance(max).map_err(invalid)?;
                let bytes = history
                    .wait_read_object(digest, cap)
                    .map_err(|_| PrivacyMaskError::InvalidRecord)?;
                self.budget.charge(bytes.len()).map_err(invalid)?;
                Ok(bytes)
            };
            let deletions = DeletionIndex::from_batches(batches, |digest| {
                read(digest, MAX_DELETION_RECORD_BYTES).map_err(|_| DeletionError::RecordMismatch)
            })
            .map_err(|_| PrivacyMaskError::InvalidRecord)?;
            if deletions.object(digest).is_some() {
                return Err(PrivacyMaskError::InvalidRecord);
            }
            let bytes = read(digest, MAX_MASK_POLICY_BYTES)?;
            MaskBinding::Policy(Box::new(decode_retained_policy(
                &bytes,
                &self.sensor,
                generation,
                digest,
            )?))
        } else {
            MaskBinding::NoPolicy
        };
        if binding.digest() != self.expected {
            return Err(PrivacyMaskError::UnmaskedAccessRefused);
        }
        let (_, ledger_root, _) = history
            .roots_at(history.head())
            .ok_or(PrivacyMaskError::InvalidRecord)?;
        admit()?;
        Ok(HeldJpegMask {
            binding,
            ledger_root,
            _lock: lock,
        })
    }
}
