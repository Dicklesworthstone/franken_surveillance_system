#![forbid(unsafe_code)]
//! Process-local revocation of previously verified source and privacy custody.
//!
//! Semantic plane: `"authority"`.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use fss_core::{ContentDigest, SensorId, StreamId};
use fss_pack::PackDeletionSnapshot;
use fss_reference::ingest::privacy_mask::MaskBinding;

use crate::perception::PerceptionPrivacyReceipt;
use crate::sensor::CameraFrame;

#[cfg(test)]
mod tests;
#[cfg(test)]
pub(crate) use tests::{SourceCustodyTestOwner, source_custody_test_token};

const POISONED: u64 = u64::MAX;

/// A revocable observation of one storage owner's exact source proof.
/// It grants no source hold, publication, deletion or effect authority.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct SourceCustodyToken {
    observation: SourceCustodyObservation,
    source: SourceCustodyBinding,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct SourceCustodyBinding {
    sensor_id: SensorId,
    stream_id: StreamId,
    stream_generation: u64,
    sequence: u64,
    source_digest: ContentDigest,
    dimensions: [u32; 2],
    channels: u8,
    host_receive_ns: i128,
    media_pts_ns: i128,
    policy_digest: ContentDigest,
    policy_generation: u64,
    receipt_digest: ContentDigest,
}

impl SourceCustodyToken {
    /// The canonical authority and native pack owners must both remain unchanged.
    pub(crate) fn is_current(&self) -> bool {
        self.observation.is_current()
    }

    /// A proof for one frame or privacy generation cannot be transplanted to another.
    pub(crate) fn matches_source(&self, frame: &CameraFrame, binding: &MaskBinding) -> bool {
        let MaskBinding::Policy(policy) = binding else { return false; };
        self.source.sensor_id == frame.sensor_id
            && self.source.stream_id == frame.stream_id
            && self.source.stream_generation == frame.stream_generation
            && self.source.sequence == frame.sequence
            && self.source.source_digest == frame.source_digest
            && self.source.dimensions == frame.dimensions
            && self.source.channels == frame.pixels.channels() as u8
            && self.source.host_receive_ns == frame.host_receive_ns
            && self.source.media_pts_ns == frame.media_pts_ns
            && self.source.policy_digest == policy.digest
            && self.source.policy_generation == policy.generation
            && policy.policy.sensor_id() == &frame.sensor_id
            && policy.policy.resolution() == frame.dimensions
    }
}

/// Unpublished observation: only the exact proof path can bind it into a consumer token.
#[derive(Clone, Debug)]
pub(super) struct SourceCustodyObservation {
    epoch: Arc<AtomicU64>,
    observed: u64,
    pack: PackDeletionSnapshot,
}

impl SourceCustodyObservation {
    pub(super) fn is_current(&self) -> bool {
        self.observed % 2 == 0
            && self.epoch.load(Ordering::Acquire) == self.observed
            && self.pack.is_current()
    }

    pub(super) fn bind(
        self, frame: &CameraFrame, receipt: &PerceptionPrivacyReceipt,
    ) -> SourceCustodyToken {
        SourceCustodyToken {
            observation: self,
            source: SourceCustodyBinding {
                sensor_id: frame.sensor_id.clone(),
                stream_id: frame.stream_id.clone(),
                stream_generation: frame.stream_generation,
                sequence: frame.sequence,
                source_digest: frame.source_digest,
                dimensions: frame.dimensions,
                channels: receipt.channels,
                host_receive_ns: frame.host_receive_ns,
                media_pts_ns: frame.media_pts_ns,
                policy_digest: receipt.policy_digest,
                policy_generation: receipt.policy_generation,
                receipt_digest: receipt.receipt_digest,
            },
        }
    }
}

impl PartialEq for SourceCustodyObservation {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.epoch, &other.epoch)
            && self.observed == other.observed
            && self.pack == other.pack
    }
}

impl Eq for SourceCustodyObservation {}

/// Exactly one StorageEngine owns this fence. Forwarders share only its handle.
pub(super) struct SourceCustodyFence {
    handle: SourceCustodyHandle,
}

impl SourceCustodyFence {
    pub(super) fn new() -> Self {
        Self {
            handle: SourceCustodyHandle(Arc::new(AtomicU64::new(0))),
        }
    }

    pub(super) fn handle(&self) -> SourceCustodyHandle {
        self.handle.clone()
    }

    pub(super) fn sample(&self, pack: PackDeletionSnapshot) -> Option<SourceCustodyObservation> {
        let token = SourceCustodyObservation {
            epoch: Arc::clone(&self.handle.0),
            observed: self.handle.0.load(Ordering::Acquire),
            pack,
        };
        token.is_current().then_some(token)
    }

    pub(super) fn begin(&self) -> SourceCustodyMutation {
        self.handle.begin()
    }

    pub(super) fn poison(&self) {
        self.handle.0.store(POISONED, Ordering::Release);
    }
}

impl Drop for SourceCustodyFence {
    fn drop(&mut self) {
        // A surviving forwarder or worker cannot keep the old owner current after reopen.
        self.poison();
    }
}

/// Shareable invalidation capability for the existing serialized forwarding owner.
#[derive(Clone)]
pub(crate) struct SourceCustodyHandle(Arc<AtomicU64>);

impl SourceCustodyHandle {
    /// Caller holds retention_gate (or storage has not yet been published at open).
    /// The transition precedes submission; no new lock or retention hold is acquired.
    pub(crate) fn begin(&self) -> SourceCustodyMutation {
        let before = self.0.load(Ordering::Acquire);
        let transition = before.checked_add(2).filter(|_| before % 2 == 0);
        let expected = match transition {
            Some(after)
                if self.0.compare_exchange(
                    before, before + 1, Ordering::AcqRel, Ordering::Acquire,
                ).is_ok() => Some((before + 1, after)),
            _ => {
                // Ambiguity, overlap, overflow and owner drop cannot manufacture a new cut.
                self.0.store(POISONED, Ordering::Release);
                None
            }
        };
        SourceCustodyMutation {
            epoch: Arc::clone(&self.0),
            expected,
            settled: false,
        }
    }
}

/// Dropping an unfinished mutation permanently refuses new observations until reopen.
#[must_use]
pub(crate) struct SourceCustodyMutation {
    epoch: Arc<AtomicU64>,
    expected: Option<(u64, u64)>,
    settled: bool,
}

impl SourceCustodyMutation {
    /// Only a known success or a phase-certified pre-append refusal may settle.
    pub(crate) fn settle(mut self) {
        if let Some((during, after)) = self.expected {
            let _ = self.epoch.compare_exchange(
                during, after, Ordering::AcqRel, Ordering::Acquire,
            );
        }
        self.settled = true;
    }
}

impl Drop for SourceCustodyMutation {
    fn drop(&mut self) {
        if !self.settled {
            self.epoch.store(POISONED, Ordering::Release);
        }
    }
}
