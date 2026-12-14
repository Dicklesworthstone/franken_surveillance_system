#![forbid(unsafe_code)]
//! Process-local invalidation for consumers of previously verified pack custody.

use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

/// A deletion/supersession generation, not a custody proof or a retention hold.
/// Capture before verifying a source and recheck afterward and at consumption.
/// An interrupted mutation, exhausted generation or owner drop requires a new
/// verified storage owner before any new snapshot can become current.
#[derive(Clone)]
pub struct PackDeletionSnapshot {
    epoch: Arc<AtomicU64>,
    observed: u64,
}

impl PackDeletionSnapshot {
    /// Whether no destructive mutation has begun since this stable observation.
    #[must_use]
    pub fn is_current(&self) -> bool {
        self.observed != 0
            && self.observed % 2 == 0
            && self.epoch.load(Ordering::Acquire) == self.observed
    }
}

impl fmt::Debug for PackDeletionSnapshot {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("PackDeletionSnapshot")
            .field("generation", &self.observed)
            .field("current", &self.is_current()).finish()
    }
}

impl PartialEq for PackDeletionSnapshot {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.epoch, &other.epoch) && self.observed == other.observed
    }
}
impl Eq for PackDeletionSnapshot {}

/// Zero is terminal, even generations are stable, odd generations are mutating.
pub(super) struct PackDeletionEpoch(Arc<AtomicU64>);

impl Default for PackDeletionEpoch {
    fn default() -> Self { Self(Arc::new(AtomicU64::new(2))) }
}

impl PackDeletionEpoch {
    pub(super) fn snapshot(&self) -> PackDeletionSnapshot {
        PackDeletionSnapshot {
            epoch: Arc::clone(&self.0),
            observed: self.0.load(Ordering::Acquire),
        }
    }

    /// Caller owns the existing catalog mutation fence. No additional lock is taken.
    pub(super) fn begin(&self) -> PackDeletionMutation<'_> {
        self.advance();
        PackDeletionMutation { epoch: self, completed: false }
    }

    fn advance(&self) {
        let _ = self.0.fetch_update(Ordering::AcqRel, Ordering::Acquire, |value| {
            Some(if value == 0 { 0 } else { value.checked_add(1).unwrap_or(0) })
        });
    }
}

impl Drop for PackDeletionEpoch {
    fn drop(&mut self) { self.0.store(0, Ordering::Release); }
}

pub(super) struct PackDeletionMutation<'a> {
    epoch: &'a PackDeletionEpoch,
    completed: bool,
}

impl PackDeletionMutation<'_> {
    pub(super) fn complete(mut self) {
        self.epoch.advance();
        self.completed = true;
    }
}

impl Drop for PackDeletionMutation<'_> {
    fn drop(&mut self) {
        if !self.completed { self.epoch.0.store(0, Ordering::Release); }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn incomplete_deletion_never_admits_a_new_snapshot() {
        let epoch = PackDeletionEpoch::default();
        let before = epoch.snapshot();
        let mutation = epoch.begin();
        assert!(!before.is_current());
        assert!(!epoch.snapshot().is_current());
        drop(mutation);
        assert!(!epoch.snapshot().is_current());
        epoch.begin().complete();
        assert!(!epoch.snapshot().is_current());
    }

    #[test]
    fn deletion_generation_exhaustion_cannot_reuse_an_old_observation() {
        let epoch = PackDeletionEpoch(Arc::new(AtomicU64::new(u64::MAX - 1)));
        let before = epoch.snapshot();
        assert!(before.is_current());
        epoch.begin().complete();
        assert!(!before.is_current());
        assert!(!epoch.snapshot().is_current());
        epoch.begin().complete();
        assert!(!epoch.snapshot().is_current());
    }
}
