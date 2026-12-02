#![forbid(unsafe_code)]
//! A verified manifest bridge must preserve original canonical custody and queue semantics.

use fss_core::CanonicalEncode;
use fss_object::ObjectManifest;
use fss_pack::DEFAULT_MAX_READ_BYTES;
use fss_projection_store::{
    DeletionTarget, DeletionTombstonePayload, EvidenceHoldPayload, FAMILY_DELETION_TOMBSTONE,
    FAMILY_EVIDENCE_HOLD, PackStorePayloadResolver, PayloadResolver, ProjectionError,
    ProjectionRecordPayload,
};

use super::*;

/// Read a real retained ObjectManifest and its exact FSPP metadata child. No alternate
/// canonical delta or fabricated payload bytes are submitted to the ledger.
struct ManifestResolver<'a> {
    packs: &'a PackStore,
    calls: &'a AtomicU64,
}

impl PayloadResolver for ManifestResolver<'_> {
    fn resolve(&self, digest: &ContentDigest) -> Result<Option<Vec<u8>>, ProjectionError> {
        PackStorePayloadResolver::new(self.packs).resolve(digest)
    }

    fn resolve_record_for_delta(
        &self,
        delta: &EvidenceDelta,
    ) -> Result<Option<(ProjectionRecordPayload, u64)>, ProjectionError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let invalid = |detail: String| ProjectionError::InvalidPayload {
            family: delta.family.clone(),
            detail,
        };
        let root = self.resolve(&delta.payload_digest)?.ok_or_else(|| {
            ProjectionError::MissingPayload {
                digest: delta.payload_digest,
                family: delta.family.clone(),
            }
        })?;
        let manifest = ObjectManifest::from_canonical_bytes(&root)
            .map_err(|error| invalid(error.to_string()))?;
        if manifest.kind() != "projection:deletion" {
            return Err(invalid("unexpected manifest kind".to_owned()));
        }
        let metadata = manifest
            .metadata_digest()
            .ok_or_else(|| invalid("manifest has no metadata child".to_owned()))?;
        let bytes = self
            .resolve(&metadata)?
            .ok_or_else(|| ProjectionError::MissingPayload {
                digest: metadata,
                family: delta.family.clone(),
            })?;
        let payload = ProjectionRecordPayload::decode_bytes(&bytes)
            .map_err(|error| invalid(error.to_string()))?;
        if payload
            != ProjectionRecordPayload::DeletionTombstone(DeletionTombstonePayload {
                target: DeletionTarget::Object(delta.object_id.clone()),
            })
        {
            return Err(invalid(
                "manifest metadata names another deletion target".to_owned(),
            ));
        }
        Ok(Some((payload, (root.len() + bytes.len()) as u64)))
    }
}

fn hold(
    sink: &mut LedgerPackProjectionSink,
) -> Result<EvidenceDeltaBatch, Box<dyn std::error::Error>> {
    let bytes = ProjectionRecordPayload::EvidenceHold(EvidenceHoldPayload {
        hold_id: "hold:manifest-bridge".to_owned(),
        scope: "source:retained".to_owned(),
        target_digest: ContentDigest::sha256(b"retained evidence"),
        active: true,
    })
    .encode_bytes()?;
    let digest = ContentDigest::sha256(&bytes);
    sink.pack_store()
        .append_batch(&[PackObjectInput::new(PACK_KIND_METADATA, 0, &bytes)])?;
    let batch = sink.ledger().prepare_batch(
        BatchId::parse("batch:manifest-hold")?,
        vec![EvidenceDelta {
            delta_id: "delta:manifest-hold".to_owned(),
            family: FAMILY_EVIDENCE_HOLD.to_owned(),
            object_id: ObjectId::parse("obj:manifest-hold")?,
            prior_generation: None,
            new_generation: 1,
            validity: CaptureInterval::point(TimestampNs(1)),
            plane: Plane::Authority,
            payload_digest: digest,
            witness_digest: None,
            operation_id: None,
        }],
        [digest],
    )?;
    sink.commit_exact_batch(batch.clone())?;
    assert!(
        sink.projection()
            .snapshot_latest()
            .get_hold("hold:manifest-bridge")
            .is_some()
    );
    Ok(batch)
}

fn wrapped_delete(
    sink: &LedgerPackProjectionSink,
) -> Result<EvidenceDeltaBatch, Box<dyn std::error::Error>> {
    let object_id = ObjectId::parse("obj:manifest-hold")?;
    let bytes = ProjectionRecordPayload::DeletionTombstone(DeletionTombstonePayload {
        target: DeletionTarget::Object(object_id.clone()),
    })
    .encode_bytes()?;
    let digest = ContentDigest::sha256(&bytes);
    let manifest = ObjectManifest::new("projection:deletion", [], Some(digest))?;
    let root = manifest.canonical_bytes();
    sink.pack_store().append_batch(&[
        PackObjectInput::new(PACK_KIND_METADATA, 0, &bytes),
        PackObjectInput::with_digest(PACK_KIND_METADATA, 0, &root, manifest.root()),
    ])?;
    Ok(sink.ledger().prepare_batch(
        BatchId::parse("batch:manifest-deletion")?,
        vec![EvidenceDelta {
            delta_id: "delta:manifest-deletion".to_owned(),
            family: FAMILY_DELETION_TOMBSTONE.to_owned(),
            object_id,
            prior_generation: Some(1),
            new_generation: 2,
            validity: CaptureInterval::point(TimestampNs(1)),
            plane: Plane::Authority,
            payload_digest: manifest.root(),
            witness_digest: None,
            operation_id: None,
        }],
        [manifest.root(), digest],
    )?)
}

#[test]
fn scoped_projection_commits_original_manifest_identity_without_resolver_carryover() -> TestResult {
    let dir = TempDir::new()?;
    let mut sink = open_sink(&dir)?;
    let initial = hold(&mut sink)?;
    let offered = wrapped_delete(&sink)?;
    let packs = Arc::clone(sink.pack_store());
    let projection = Arc::clone(sink.projection());
    let calls = AtomicU64::new(0);
    let resolver = ManifestResolver {
        packs: &packs,
        calls: &calls,
    };
    let combiner = CommitCombiner::new(sink, CommitCombinerConfig::default())?;
    assert!(combiner.submit_exact_batch(offered.clone()).is_err());
    assert_eq!(projection.head_anchor().commit_sequence, 1);
    let receipt = combiner.submit_exact_batch_with_resolver(offered.clone(), &resolver)?;
    assert_eq!(receipt.batch_digest, offered.batch_digest);
    assert_eq!(receipt.batch_id, offered.batch_id);
    assert_eq!(receipt.authority_root, offered.new_anchor.state_root);
    assert!(
        projection
            .snapshot_latest()
            .get_hold("hold:manifest-bridge")
            .is_none()
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert!(
        combiner
            .submit_exact_batch_with_resolver(offered.clone(), &resolver)
            .is_err()
    );
    assert_eq!(projection.head_anchor().commit_sequence, 2);

    let oracle_dir = TempDir::new()?;
    let mut oracle = MerkleEpochLedger::open(
        oracle_dir.0.join("ledger"),
        "site:exact-batch",
        EpochLedgerConfig::default(),
        IncompleteTailPolicy::Reject,
    )?;
    oracle.append_batch(initial.clone())?;
    oracle.append_batch(offered.clone())?;
    let mut next_delta = offered.deltas[0].clone();
    next_delta.delta_id = "delta:manifest-successor".to_owned();
    next_delta.prior_generation = Some(2);
    next_delta.new_generation = 3;
    let next = oracle.prepare_batch(
        BatchId::parse("batch:manifest-successor")?,
        vec![next_delta],
        offered.children.clone(),
    )?;
    assert!(
        combiner.submit_exact_batch(next).is_err(),
        "a later ordinary call cannot reuse the bridge"
    );
    let sink = combiner.into_sink()?;
    assert_eq!(
        sink.ledger().read_batches_range(1, 2)?,
        vec![initial, offered.clone()]
    );
    assert_eq!(
        sink.ledger()
            .get_object(&offered.deltas[0].object_id)
            .ok_or("canonical object missing")?
            .payload_digest,
        offered.deltas[0].payload_digest
    );
    Ok(())
}

#[test]
fn scoped_projection_keeps_original_child_witness_and_anchor_checks() -> TestResult {
    let dir = TempDir::new()?;
    let mut sink = open_sink(&dir)?;
    hold(&mut sink)?;
    let offered = wrapped_delete(&sink)?;
    let packs = Arc::clone(sink.pack_store());
    let projection = Arc::clone(sink.projection());
    let before = projection.head_anchor();
    let calls = AtomicU64::new(0);
    let resolver = ManifestResolver {
        packs: &packs,
        calls: &calls,
    };
    let combiner = CommitCombiner::new(sink, CommitCombinerConfig::default())?;
    for mode in ["child", "witness", "basis", "successor"] {
        let mut invalid = offered.clone();
        let missing = ContentDigest::sha256(b"unretained dependency");
        match mode {
            "child" => {
                invalid.children.push(missing);
                invalid.children.sort_unstable();
            }
            "witness" => invalid.deltas[0].witness_digest = Some(missing),
            "basis" => invalid.basis_anchor.state_root = missing,
            _ => invalid.new_anchor.state_root = missing,
        }
        invalid.batch_digest = invalid.computed_digest();
        let error = combiner
            .submit_exact_batch_with_resolver(invalid, &resolver)
            .err()
            .ok_or_else(|| format!("invalid exact projection was accepted: {mode}"))?;
        if mode != "successor" {
            assert!(error.is_definitely_not_appended(), "{mode}: {error}");
        } else {
            // Successor state validation belongs to append_batch. Its errors intentionally
            // carry no inferred pre-append guarantee, even when this fixture made no write.
            assert!(!error.is_definitely_not_appended());
        }
        assert_eq!(projection.head_anchor(), before);
    }
    combiner.submit_exact_batch_with_resolver(offered.clone(), &resolver)?;
    assert_eq!(
        combiner.into_sink()?.ledger().read_batches_range(2, 2)?,
        vec![offered]
    );
    Ok(())
}

struct UnavailableOrOversized<'a> {
    inner: &'a dyn PayloadResolver,
    missing: bool,
}

impl PayloadResolver for UnavailableOrOversized<'_> {
    fn resolve(&self, digest: &ContentDigest) -> Result<Option<Vec<u8>>, ProjectionError> {
        self.inner.resolve(digest)
    }

    fn resolve_record_for_delta(
        &self,
        delta: &EvidenceDelta,
    ) -> Result<Option<(ProjectionRecordPayload, u64)>, ProjectionError> {
        if self.missing {
            return Ok(None);
        }
        Ok(self
            .inner
            .resolve_record_for_delta(delta)?
            .map(|(payload, _)| (payload, DEFAULT_MAX_READ_BYTES + 1)))
    }
}

#[test]
fn scoped_projection_refuses_absent_and_over_budget_interpretations_before_queueing() -> TestResult
{
    let dir = TempDir::new()?;
    let mut sink = open_sink(&dir)?;
    hold(&mut sink)?;
    let offered = wrapped_delete(&sink)?;
    let packs = Arc::clone(sink.pack_store());
    let projection = Arc::clone(sink.projection());
    let calls = AtomicU64::new(0);
    let native = ManifestResolver {
        packs: &packs,
        calls: &calls,
    };
    let combiner = CommitCombiner::new(sink, CommitCombinerConfig::default())?;
    for missing in [true, false] {
        let resolver = UnavailableOrOversized {
            inner: &native,
            missing,
        };
        let error = combiner
            .submit_exact_batch_with_resolver(offered.clone(), &resolver)
            .err()
            .ok_or("unavailable or oversized projection was accepted")?;
        assert!(error.is_definitely_not_appended());
        assert_eq!(projection.head_anchor().commit_sequence, 1);
        assert_eq!(combiner.pending_len()?, 0);
        assert_eq!(combiner.stats()?.rounds_executed, 0);
    }
    assert!(
        projection
            .snapshot_latest()
            .get_hold("hold:manifest-bridge")
            .is_some()
    );
    Ok(())
}

#[test]
fn queued_scoped_projection_rechecks_basis_under_the_existing_commit_lock() -> TestResult {
    let dir = TempDir::new()?;
    let mut sink = open_sink(&dir)?;
    hold(&mut sink)?;
    let ordinary = prepare(&sink, "before-scoped-bridge")?;
    let stale = wrapped_delete(&sink)?;
    let packs = Arc::clone(sink.pack_store());
    let calls = Arc::new(AtomicU64::new(0));
    let (entered_tx, entered_rx) = mpsc::sync_channel(1);
    let (release_tx, release_rx) = mpsc::sync_channel(1);
    let combiner = Arc::new(CommitCombiner::new(
        GatedSink {
            inner: sink,
            entered: entered_tx,
            release: release_rx,
            gate_next: true,
        },
        CommitCombinerConfig::default(),
    )?);
    let ordinary_combiner = Arc::clone(&combiner);
    let ordinary_writer = thread::spawn(move || {
        ordinary_combiner
            .submit(proposal(&ordinary))
            .map_err(|error| error.to_string())
    });
    entered_rx.recv_timeout(Duration::from_secs(10))?;
    let exact_combiner = Arc::clone(&combiner);
    let exact_calls = Arc::clone(&calls);
    let exact_writer = thread::spawn(move || {
        let resolver = ManifestResolver {
            packs: &packs,
            calls: &exact_calls,
        };
        exact_combiner
            .submit_exact_batch_with_resolver(stale, &resolver)
            .map_err(|error| error.to_string())
    });
    let deadline = Instant::now() + Duration::from_secs(10);
    while combiner.pending_len()? == 0 {
        if Instant::now() >= deadline {
            return Err("scoped exact submission did not reach bounded queue".into());
        }
        thread::yield_now();
    }
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    release_tx.send(())?;
    assert_eq!(
        ordinary_writer
            .join()
            .map_err(|_| "ordinary writer panicked")??
            .commit_sequence,
        2
    );
    assert!(
        exact_writer
            .join()
            .map_err(|_| "exact writer panicked")?
            .is_err()
    );
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "the elected caller must use the immutable snapshot"
    );
    let combiner = Arc::try_unwrap(combiner).map_err(|_| "combiner still shared")?;
    let sink = combiner.into_sink()?.inner;
    assert_eq!(sink.ledger().commit_sequence(), 2);
    assert!(
        sink.projection()
            .snapshot_latest()
            .get_hold("hold:manifest-bridge")
            .is_some()
    );
    Ok(())
}
