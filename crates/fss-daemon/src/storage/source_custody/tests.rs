#![forbid(unsafe_code)]
//! Revocation and poisoning use the same fence and PackStore as production.
//!
//! Semantic plane: `"support"`.

use std::path::PathBuf;

use fss_pack::{PackConfig, PackStore};

use super::*;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

/// Owns a real pack store and the canonical invalidation fence for worker tests.
pub(crate) struct SourceCustodyTestOwner {
    fence: SourceCustodyFence,
    packs: Option<PackStore>,
    directory: PathBuf,
}

impl SourceCustodyTestOwner {
    /// Models a completed canonical deletion using the real invalidation transition.
    pub(crate) fn invalidate(&self) {
        self.fence.begin().settle();
    }

    fn token(&self) -> Option<SourceCustodyObservation> {
        self.fence.sample(self.packs.as_ref()?.deletion_snapshot())
    }
}

impl Drop for SourceCustodyTestOwner {
    fn drop(&mut self) {
        self.fence.poison();
        drop(self.packs.take());
        let _ = std::fs::remove_dir_all(&self.directory);
    }
}

/// Test-only construction requires an actual pack owner; production token fields stay private.
pub(crate) fn source_custody_test_token()
-> TestResult<(SourceCustodyToken, SourceCustodyTestOwner)> {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let directory = std::env::temp_dir().join(format!(
        "fss-source-custody-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed),
    ));
    std::fs::create_dir(&directory)?;
    let owner = SourceCustodyTestOwner {
        fence: SourceCustodyFence::new(),
        packs: Some(PackStore::open(&directory, PackConfig::default())?),
        directory,
    };
    let token = SourceCustodyToken {
        observation: owner.token().ok_or("new custody owner was not current")?,
        source: SourceCustodyBinding {
            sensor_id: SensorId::parse("sensor:custody-test")?,
            stream_id: StreamId::parse("stream:custody-test:g1")?,
            stream_generation: 1,
            sequence: 1,
            source_digest: ContentDigest::sha256(b"custody-test-source"),
            dimensions: [1, 1],
            channels: 1,
            host_receive_ns: 1,
            media_pts_ns: 1,
            policy_digest: ContentDigest::sha256(b"custody-test-policy"),
            policy_generation: 1,
            receipt_digest: ContentDigest::sha256(b"custody-test-receipt"),
        },
    };
    Ok((token, owner))
}

#[test]
fn settled_mutation_revokes_old_tokens_before_completion_and_requires_new_proof() -> TestResult {
    let (before, owner) = source_custody_test_token()?;
    assert_eq!(before, before.clone());
    let mutation = owner.fence.begin();
    assert!(!before.is_current());
    assert!(owner.token().is_none());
    mutation.settle();
    let after = owner.token().ok_or("settled owner has no new cut")?;
    assert!(after.is_current());
    assert_ne!(before.observation, after);
    assert!(!before.is_current());
    let (different_owner, _other) = source_custody_test_token()?;
    assert_ne!(after, different_owner.observation);
    Ok(())
}

#[test]
fn uncertain_mutation_and_later_success_cannot_unpoison_the_owner() -> TestResult {
    let (before, owner) = source_custody_test_token()?;
    drop(owner.fence.begin());
    assert!(!before.is_current());
    assert!(owner.token().is_none());
    owner.invalidate();
    assert!(owner.token().is_none());
    Ok(())
}

#[test]
fn dropped_owner_cannot_be_revived_by_a_surviving_forwarder() -> TestResult {
    let (before, owner) = source_custody_test_token()?;
    let forwarder = owner.fence.handle();
    let mutation = forwarder.begin();
    drop(owner);
    mutation.settle();
    assert!(!before.is_current());
    assert_eq!(forwarder.0.load(Ordering::Acquire), POISONED);
    forwarder.begin().settle();
    assert_eq!(forwarder.0.load(Ordering::Acquire), POISONED);
    Ok(())
}

#[test]
fn generation_exhaustion_and_overlapping_mutations_never_reuse_a_cut() -> TestResult {
    let (before, owner) = source_custody_test_token()?;
    owner.fence.handle.0.store(u64::MAX - 1, Ordering::Release);
    owner.invalidate();
    assert!(!before.is_current());
    assert!(owner.token().is_none());

    let (before, owner) = source_custody_test_token()?;
    let first = owner.fence.begin();
    let second = owner.fence.begin();
    first.settle();
    second.settle();
    assert!(!before.is_current());
    assert!(owner.token().is_none());
    Ok(())
}
