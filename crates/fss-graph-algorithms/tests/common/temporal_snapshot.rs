#![forbid(unsafe_code)]
//! Private durable journals. Each test owns its own directory and ledger.

use fss_core::{
    BatchId, CaptureInterval, ContentDigest, EvidenceDelta, EvidenceDeltaBatch, ObjectId, Plane,
    TimestampNs,
};
use fss_ledger::{DurableReferenceLedger, IncompleteTailPolicy};
use std::{fs, path::PathBuf};

type Test<T> = Result<T, Box<dyn std::error::Error>>;

/// An isolated fixture directory removed when the last test owner drops it.
pub struct Journal(PathBuf);

impl Journal {
    /// Create a fresh journal directory for this test case and process.
    pub fn new(case: &str) -> Test<Self> {
        let path = std::env::temp_dir().join(format!("graph-anchor-{case}-{}", std::process::id()));
        fs::create_dir(&path)?;
        Ok(Self(path))
    }
    /// Open or replay the journal, rejecting an incomplete tail.
    pub fn open(&self) -> Test<DurableReferenceLedger> {
        Ok(DurableReferenceLedger::open(
            self.0.join("head"),
            "site:graph-time",
            IncompleteTailPolicy::Reject,
        )?)
    }
}

impl Drop for Journal {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Commit a temporal schedule under the fixture's stable object identity.
pub fn record(
    ledger: &mut DurableReferenceLedger,
    digest: ContentDigest,
    label: &str,
) -> Test<EvidenceDeltaBatch> {
    commit_revision(
        ledger,
        digest,
        label,
        "object:temporal",
        "temporal_projection",
    )
}

/// Append the next cognition revision and verify the on-disk head before returning.
pub fn commit_revision(
    ledger: &mut DurableReferenceLedger,
    digest: ContentDigest,
    label: &str,
    object: &str,
    family: &str,
) -> Test<EvidenceDeltaBatch> {
    let id = ObjectId::parse(object)?;
    let prior = ledger.current().objects.get(&id).map(|r| r.generation);
    let batch = ledger.prepare_batch(
        BatchId::parse(format!("batch:{label}"))?,
        vec![EvidenceDelta {
            delta_id: format!("delta:{label}"),
            family: family.into(),
            object_id: id,
            prior_generation: prior,
            new_generation: prior.unwrap_or(0) + 1,
            validity: CaptureInterval::new(TimestampNs(10), TimestampNs(20))?,
            plane: Plane::Cognition,
            payload_digest: digest,
            witness_digest: None,
            operation_id: None,
        }],
        [digest],
    )?;
    ledger.append(batch.clone())?;
    ledger.verify_durable_head()?;
    Ok(batch)
}
