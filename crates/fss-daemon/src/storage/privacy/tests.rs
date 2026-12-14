#![forbid(unsafe_code)]
//! Canonical privacy reads, bounded custody verification, and publication revalidation.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use fss_core::{
    CaptureInterval, ContentDigest, EvidenceDelta, ObjectId, Plane, SensorId, TimestampNs,
};
use fss_pack::{
    PACK_KIND_METADATA, PACK_KIND_RAW_PAYLOAD, PACK_RECORD_HEADER_LEN, PACK_RECORD_OVERHEAD_LEN,
    PackObjectInput, PackReadBudget, RetentionCandidate, RetentionPlanOutcome, RetentionRingConfig,
    VirtualRootRecord, plan_retention,
};
use fss_projection_store::{
    CombinerError, CommitProposal, CoverageStatus, CoverageWitnessPayload, FAMILY_COVERAGE_WITNESS,
    FAMILY_PRIVACY_MASK_POLICY, OwnedPackObject, PrivacyMaskPayload, ProjectionRecordPayload,
    ProjectionStore, SensorLivenessStatus,
};
use fss_reference::ingest::privacy_mask::{MAX_MASK_POLICY_BYTES, MaskBinding, PrivacyMaskPolicy};

use super::MAX_PRIVACY_READ_BYTES;
use crate::{DaemonError, DaemonRegionTree, SiteManifest, StorageEngine};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

struct TestDirectory(PathBuf);

impl TestDirectory {
    fn new(label: &str) -> TestResult<Self> {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let path = std::env::temp_dir().join(format!(
            "fss-storage-privacy-{label}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed),
        ));
        fs::create_dir(&path)?;
        Ok(Self(path))
    }
}

impl Drop for TestDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn fixture(
    label: &str,
) -> TestResult<(TestDirectory, SiteManifest, DaemonRegionTree, StorageEngine)> {
    let directory = TestDirectory::new(label)?;
    let manifest = SiteManifest::parse_json(
        r#"{
            "schema": "fss.site_manifest.v1",
            "site_id": "site-privacy-tests",
            "ring_cap_bytes": 1048576,
            "retain_hot_ns": 1000,
            "soft_watermark_pct": 75,
            "hard_watermark_pct": 95,
            "pack_target_bytes": 65536,
            "scrub_budget_bytes_per_tick": 1048576,
            "cameras": [
                {
                    "sensor_id": "sensor:privacy",
                    "adapter": "synthetic",
                    "endpoint": "synthetic://privacy",
                    "zone_id": "entry",
                    "dimensions": [32, 32],
                    "failure_domains": ["power:privacy"]
                },
                {
                    "sensor_id": "sensor:other",
                    "adapter": "synthetic",
                    "endpoint": "synthetic://other",
                    "zone_id": "entry",
                    "dimensions": [32, 32],
                    "failure_domains": ["power:other"]
                }
            ]
        }"#,
    )?;
    let regions =
        DaemonRegionTree::initialize(&manifest, "principal:privacy-test", TimestampNs(0))?;
    let storage = StorageEngine::open(&manifest, Some(&directory.0))?;
    Ok((directory, manifest, regions, storage))
}

fn policy(sensor: &SensorId) -> TestResult<PrivacyMaskPolicy> {
    Ok(PrivacyMaskPolicy::new(
        sensor.clone(),
        [32, 32],
        &[[0, 0, 8, 16], [24, 24, 8, 8]],
    )?)
}

fn retain_policy(storage: &StorageEngine, policy: &PrivacyMaskPolicy) -> TestResult<u64> {
    let bytes = policy.to_bytes();
    let locations = storage
        .pack_store()
        .append_batch(&[PackObjectInput::with_digest(
            PACK_KIND_METADATA,
            0,
            &bytes,
            policy.digest(),
        )])?;
    let location = locations.first().ok_or("missing policy pack location")?;
    assert_eq!(
        location.record_len()?,
        (bytes.len() + PACK_RECORD_OVERHEAD_LEN) as u64
    );
    Ok(location.record_len()?)
}

impl StorageEngine {
    /// Test-only canonical declaration, shared with supervisor integration fixtures.
    /// The caller independently retains or withholds the referenced policy bytes.
    pub(crate) fn declare_privacy_policy_for_test(
        &self,
        regions: &DaemonRegionTree,
        sensor: &SensorId,
        policy_digest: ContentDigest,
    ) -> Result<u64, Box<dyn std::error::Error>> {
        publish_authority_payload(
            self,
            regions,
            sensor,
            FAMILY_PRIVACY_MASK_POLICY,
            ObjectId::parse(format!("object:privacy-test:{}", sensor.as_str()))?,
            ProjectionRecordPayload::PrivacyMask(PrivacyMaskPayload {
                sensor_id: sensor.clone(),
                policy_digest,
            }),
        )
    }
}

/// Uses the production canonical combiner with its existing publication and generation contracts.
fn publish_authority_payload(
    storage: &StorageEngine,
    regions: &DaemonRegionTree,
    sensor: &SensorId,
    family: &str,
    object_id: ObjectId,
    payload: ProjectionRecordPayload,
) -> TestResult<u64> {
    let gate = Arc::clone(&storage.retention_gate);
    let _guard = gate.lock().map_err(|_| "retention gate poisoned")?;
    let (prior_generation, generation) = storage.next_object_generation(&object_id)?;
    let payload = payload.encode_bytes()?;
    let payload_digest = ContentDigest::sha256(&payload);
    let request = format!(
        "privacy-test:{family}:{}:{generation}:{}",
        sensor.as_str(),
        payload_digest.to_text()
    );
    let custody_mutation = (family == FAMILY_PRIVACY_MASK_POLICY)
        .then(|| storage.source_custody.begin());
    storage.combiner.submit_with_authority(
        regions.storage_ledger_cx(),
        regions.region_tree(),
        CommitProposal {
            request_digest: ContentDigest::sha256(request.as_bytes()),
            sensor_scope: sensor.as_str().to_owned(),
            objects: vec![OwnedPackObject::with_digest(
                PACK_KIND_METADATA,
                0,
                payload,
                payload_digest,
            )],
            deltas: vec![EvidenceDelta {
                delta_id: format!("privacy-test:{family}:{}:{generation}", sensor.as_str()),
                family: family.to_owned(),
                object_id: object_id.clone(),
                prior_generation,
                new_generation: generation,
                validity: CaptureInterval::new(TimestampNs(0), TimestampNs(1))?,
                plane: Plane::Authority,
                payload_digest,
                witness_digest: None,
                operation_id: None,
            }],
            batch_id_prefix: "privacy-test".to_owned(),
        },
    )?;
    if let Some(mutation) = custody_mutation {
        mutation.settle();
    }
    storage.record_object_generation(object_id, generation)?;
    Ok(generation)
}

fn resolve(
    storage: &StorageEngine,
    regions: &DaemonRegionTree,
    sensors: &[SensorId],
    budget: &PackReadBudget,
) -> Result<BTreeMap<SensorId, MaskBinding>, DaemonError> {
    storage.resolve_privacy_bindings(
        sensors,
        budget,
        regions.storage_pack_cx(),
        regions.region_tree(),
    )
}

fn require_current_under_gate(
    storage: &StorageEngine,
    bindings: &BTreeMap<SensorId, MaskBinding>,
) -> Result<(), DaemonError> {
    let gate = Arc::clone(&storage.retention_gate);
    let _guard = gate.lock().map_err(|_| DaemonError::LockPoisoned {
        component: "retention_gate",
    })?;
    storage.require_current_privacy_bindings(bindings)
}

fn assert_privacy_refusal<T>(result: Result<T, DaemonError>) {
    assert!(matches!(result, Err(DaemonError::PrivacyMask(_))));
}

#[test]
fn canonical_policy_and_explicit_absence_survive_storage_reopen() -> TestResult {
    let (directory, manifest, regions, storage) = fixture("reopen")?;
    let sensor = SensorId::parse("sensor:privacy")?;
    let other = SensorId::parse("sensor:other")?;
    let sensors = [sensor.clone(), other.clone()];
    let absent = resolve(&storage, &regions, &sensors, &PackReadBudget::new(0))?;
    assert_eq!(absent.get(&sensor), Some(&MaskBinding::NoPolicy));
    assert_eq!(absent.get(&other), Some(&MaskBinding::NoPolicy));

    let policy = policy(&sensor)?;
    let record_bytes = retain_policy(&storage, &policy)?;
    assert_eq!(
        storage.declare_privacy_policy_for_test(&regions, &sensor, policy.digest())?,
        1
    );
    let head = storage.projection().head_anchor();
    let budget = PackReadBudget::new(record_bytes);
    let expected = resolve(&storage, &regions, &sensors, &budget)?;
    assert_eq!(budget.used_bytes(), record_bytes);
    let Some(MaskBinding::Policy(retained)) = expected.get(&sensor) else {
        return Err("canonical policy resolved as absence".into());
    };
    assert_eq!(retained.policy, policy);
    assert_eq!(retained.digest, policy.digest());
    assert_eq!(retained.generation, 1);
    assert_eq!(expected.get(&other), Some(&MaskBinding::NoPolicy));
    assert_eq!(storage.projection().head_anchor(), head);

    storage.shutdown_and_flush()?;
    let reopened = StorageEngine::open(&manifest, Some(&directory.0))?;
    assert_eq!(reopened.projection().head_anchor(), head);
    assert_eq!(
        resolve(
            &reopened,
            &regions,
            &sensors,
            &PackReadBudget::new(record_bytes)
        )?,
        expected
    );
    Ok(())
}

#[test]
fn shared_allowance_counts_record_framing_and_cannot_be_refilled_between_checks() -> TestResult {
    let (_directory, _manifest, regions, storage) = fixture("budget")?;
    let sensor = SensorId::parse("sensor:privacy")?;
    let policy = policy(&sensor)?;
    let record_bytes = retain_policy(&storage, &policy)?;
    storage.declare_privacy_policy_for_test(&regions, &sensor, policy.digest())?;
    let sensors = [sensor];
    let too_small = PackReadBudget::new(record_bytes - 1);
    assert_privacy_refusal(resolve(&storage, &regions, &sensors, &too_small));
    assert_eq!(too_small.used_bytes(), 0);

    let budget = PackReadBudget::new(record_bytes * 2);
    let expected = resolve(&storage, &regions, &sensors, &budget)?;
    assert_eq!(budget.used_bytes(), record_bytes);
    storage.revalidate_privacy_bindings(
        &expected,
        &budget,
        regions.storage_pack_cx(),
        regions.region_tree(),
    )?;
    assert_eq!(budget.used_bytes(), record_bytes * 2);
    assert_eq!(budget.remaining_bytes(), 0);
    assert_privacy_refusal(storage.revalidate_privacy_bindings(
        &expected,
        &budget,
        regions.storage_pack_cx(),
        regions.region_tree(),
    ));
    assert_eq!(budget.used_bytes(), record_bytes * 2);
    require_current_under_gate(&storage, &expected)?;
    assert_eq!(budget.used_bytes(), record_bytes * 2);
    Ok(())
}

#[test]
fn declared_masks_never_fall_back_to_absence_when_policy_custody_is_unusable() -> TestResult {
    for case in [
        "missing",
        "cross-sensor",
        "invalid-record",
        "oversized",
        "wrong-kind",
    ] {
        let (_directory, _manifest, regions, storage) = fixture(case)?;
        let sensor = SensorId::parse("sensor:privacy")?;
        let bytes = match case {
            "cross-sensor" => policy(&SensorId::parse("sensor:other")?)?.to_bytes(),
            "invalid-record" => b"not a canonical privacy policy".to_vec(),
            "oversized" => vec![0; MAX_MASK_POLICY_BYTES + 1],
            _ => policy(&sensor)?.to_bytes(),
        };
        let digest = ContentDigest::sha256(&bytes);
        if case != "missing" {
            let kind = if case == "wrong-kind" {
                PACK_KIND_RAW_PAYLOAD
            } else {
                PACK_KIND_METADATA
            };
            storage
                .pack_store()
                .append_batch(&[PackObjectInput::new(kind, 0, &bytes)])?;
        }
        storage.declare_privacy_policy_for_test(&regions, &sensor, digest)?;
        let head = storage.projection().head_anchor();
        let budget = PackReadBudget::new(MAX_PRIVACY_READ_BYTES);
        assert_privacy_refusal(resolve(&storage, &regions, &[sensor.clone()], &budget));
        assert_eq!(storage.projection().head_anchor(), head);
        let snapshot = storage.projection().try_snapshot_latest()?;
        let retained = snapshot
            .get_privacy_mask(&sensor)
            .ok_or("lost declared policy")?;
        assert_eq!(retained.policy_digest, digest);
        assert_eq!(retained.generation, 1);
        if matches!(case, "missing" | "oversized" | "wrong-kind") {
            assert_eq!(
                budget.used_bytes(),
                0,
                "metadata refusal must precede the read"
            );
        } else {
            assert_eq!(
                budget.used_bytes(),
                (bytes.len() + PACK_RECORD_OVERHEAD_LEN) as u64
            );
        }
    }
    Ok(())
}

#[test]
fn corruption_after_admission_is_refused_by_the_final_custody_read() -> TestResult {
    let (_directory, _manifest, regions, storage) = fixture("corruption")?;
    let sensor = SensorId::parse("sensor:privacy")?;
    let policy = policy(&sensor)?;
    let record_bytes = retain_policy(&storage, &policy)?;
    storage.declare_privacy_policy_for_test(&regions, &sensor, policy.digest())?;
    let budget = PackReadBudget::new(record_bytes * 2);
    let expected = resolve(&storage, &regions, &[sensor.clone()], &budget)?;
    let location = storage
        .pack_store()
        .lookup(&policy.digest())?
        .ok_or("missing policy location")?;
    assert!(storage.pack_store().seal_active_pack()?.is_some());
    let path = storage
        .pack_store()
        .packs_dir()
        .join(location.pack_id.file_name());
    let original = fs::read(&path)?;
    let mut damaged = original.clone();
    let offset = usize::try_from(location.offset)? + PACK_RECORD_HEADER_LEN + 1;
    *damaged
        .get_mut(offset)
        .ok_or("policy record outside pack")? ^= 1;
    fs::write(&path, &damaged)?;
    assert!(
        storage
            .pack_store()
            .read_verified(&policy.digest())
            .is_err()
    );
    let head = storage.projection().head_anchor();
    assert_privacy_refusal(storage.revalidate_privacy_bindings(
        &expected,
        &budget,
        regions.storage_pack_cx(),
        regions.region_tree(),
    ));
    assert_eq!(budget.used_bytes(), record_bytes * 2);
    assert_eq!(storage.projection().head_anchor(), head);
    assert!(
        storage
            .projection()
            .try_snapshot_latest()?
            .get_privacy_mask(&sensor)
            .is_some()
    );
    fs::write(path, original)?;
    Ok(())
}

#[test]
fn deletion_after_the_final_read_is_refused_inside_the_publication_gate() -> TestResult {
    let (_directory, _manifest, regions, storage) = fixture("tombstone")?;
    let sensor = SensorId::parse("sensor:privacy")?;
    let policy = policy(&sensor)?;
    let record_bytes = retain_policy(&storage, &policy)?;
    storage.declare_privacy_policy_for_test(&regions, &sensor, policy.digest())?;
    let budget = PackReadBudget::new(record_bytes * 2);
    let expected = resolve(&storage, &regions, &[sensor.clone()], &budget)?;
    storage.revalidate_privacy_bindings(
        &expected,
        &budget,
        regions.storage_pack_cx(),
        regions.region_tree(),
    )?;
    let head = storage.projection().head_anchor();

    let root_id = "privacy-policy-custody";
    storage.pack_store().publish_root(VirtualRootRecord::new(
        root_id,
        policy.digest(),
        "privacy-policy",
        0,
        policy.to_bytes().len() as u64,
        1,
        TimestampNs(0),
        None,
    )?)?;
    let candidate = RetentionCandidate {
        import_id: root_id.to_owned(),
        sensor_id: sensor.as_str().to_owned(),
        capture_end_ns: TimestampNs(0),
        byte_size: policy.to_bytes().len() as u64,
        object_digests: vec![policy.digest()],
        is_derived_proxy: false,
        held_by: Vec::new(),
        active_obligation_ids: Vec::new(),
        active_event_ids: Vec::new(),
    };
    let config = RetentionRingConfig::new(1, 1048576, 1048576, 75, 95)?;
    let RetentionPlanOutcome::Evict(batch) =
        plan_retention(&config, &[candidate], TimestampNs(10))?
    else {
        return Err("policy custody was not selected for the deletion fixture".into());
    };
    {
        let gate = Arc::clone(&storage.retention_gate);
        let _guard = gate.lock().map_err(|_| "retention gate poisoned")?;
        let proof = storage
            .pack_store()
            .commit_eviction_tombstones(&batch, None)?;
        assert!(proof.covers_digest(&policy.digest()));
    }
    assert!(
        storage
            .pack_store()
            .object_tombstone(&policy.digest())?
            .is_some()
    );
    assert_eq!(storage.projection().head_anchor(), head);
    assert_privacy_refusal(require_current_under_gate(&storage, &expected));
    assert_eq!(budget.used_bytes(), record_bytes * 2);
    assert_privacy_refusal(resolve(
        &storage,
        &regions,
        &[sensor],
        &PackReadBudget::new(MAX_PRIVACY_READ_BYTES),
    ));

    let proof_bytes = b"privacy proof must not outlive deleted policy authority".to_vec();
    let proof_digest = ContentDigest::sha256(&proof_bytes);
    assert_privacy_refusal(storage.retain_perception_privacy_objects(
        &[(proof_digest, proof_bytes)],
        &expected,
        regions.storage_pack_cx(),
        regions.region_tree(),
    ));
    assert!(storage.pack_store().lookup(&proof_digest)?.is_none());
    Ok(())
}

#[test]
fn revalidation_tracks_policy_generation_and_absence_without_rejecting_unrelated_commits()
-> TestResult {
    let (_directory, _manifest, regions, mut storage) = fixture("generation")?;
    let sensor = SensorId::parse("sensor:privacy")?;
    let sensors = [sensor.clone()];
    let budget = PackReadBudget::new(MAX_PRIVACY_READ_BYTES);
    let absent = resolve(&storage, &regions, &sensors, &budget)?;
    let policy = policy(&sensor)?;
    retain_policy(&storage, &policy)?;
    storage.declare_privacy_policy_for_test(&regions, &sensor, policy.digest())?;
    assert_privacy_refusal(storage.revalidate_privacy_bindings(
        &absent,
        &budget,
        regions.storage_pack_cx(),
        regions.region_tree(),
    ));
    assert_privacy_refusal(require_current_under_gate(&storage, &absent));

    let first = resolve(&storage, &regions, &sensors, &budget)?;
    assert_eq!(
        storage.declare_privacy_policy_for_test(&regions, &sensor, policy.digest())?,
        2
    );
    assert_privacy_refusal(storage.revalidate_privacy_bindings(
        &first,
        &budget,
        regions.storage_pack_cx(),
        regions.region_tree(),
    ));
    assert_privacy_refusal(require_current_under_gate(&storage, &first));
    let current = resolve(&storage, &regions, &sensors, &budget)?;
    assert_ne!(current, first);
    let Some(MaskBinding::Policy(retained)) = current.get(&sensor) else {
        return Err("generation replacement lost the policy".into());
    };
    assert_eq!(retained.digest, policy.digest());
    assert_eq!(retained.generation, 2);

    let before = storage.projection().head_anchor();
    storage.commit_coverage_and_liveness(
        &sensor,
        "entry",
        CoverageStatus::Stale,
        SensorLivenessStatus::Online,
        0,
        TimestampNs(1),
        TimestampNs(2),
        regions.storage_ledger_cx(),
        regions.region_tree(),
    )?;
    assert!(storage.projection().head_anchor().commit_sequence > before.commit_sequence);
    storage.revalidate_privacy_bindings(
        &current,
        &budget,
        regions.storage_pack_cx(),
        regions.region_tree(),
    )?;
    require_current_under_gate(&storage, &current)?;
    Ok(())
}

#[test]
fn request_limits_duplicate_sensors_and_cancellation_fail_closed() -> TestResult {
    let (_directory, _manifest, mut regions, storage) = fixture("admission")?;
    let sensor = SensorId::parse("sensor:privacy")?;
    let policy = policy(&sensor)?;
    retain_policy(&storage, &policy)?;
    storage.declare_privacy_policy_for_test(&regions, &sensor, policy.digest())?;
    let duplicate_budget = PackReadBudget::new(MAX_PRIVACY_READ_BYTES);
    assert_privacy_refusal(resolve(
        &storage,
        &regions,
        &[sensor.clone(), sensor.clone()],
        &duplicate_budget,
    ));
    // Duplicate detection occurs during the bounded walk, after the first distinct read.
    assert_eq!(
        duplicate_budget.used_bytes(),
        (policy.to_bytes().len() + PACK_RECORD_OVERHEAD_LEN) as u64
    );
    let count_budget = PackReadBudget::new(MAX_PRIVACY_READ_BYTES);
    assert_privacy_refusal(resolve(
        &storage,
        &regions,
        &vec![sensor.clone(); fss_core::MAX_SENSOR_REGIONS + 1],
        &count_budget,
    ));
    assert_eq!(count_budget.used_bytes(), 0);

    regions.request_shutdown(TimestampNs(2))?;
    let cancel_budget = PackReadBudget::new(MAX_PRIVACY_READ_BYTES);
    assert!(matches!(
        resolve(&storage, &regions, &[sensor], &cancel_budget),
        Err(DaemonError::Combiner(CombinerError::Cancelled))
    ));
    assert_eq!(cancel_budget.used_bytes(), 0);
    Ok(())
}

#[test]
fn active_privacy_clamps_whole_zone_coverage_without_inventing_source_failure() -> TestResult {
    let (_directory, _manifest, regions, mut storage) = fixture("coverage")?;
    let sensor = SensorId::parse("sensor:privacy")?;
    storage.commit_coverage_and_liveness(
        &sensor,
        "entry",
        CoverageStatus::Covered,
        SensorLivenessStatus::Online,
        0,
        TimestampNs(1),
        TimestampNs(1),
        regions.storage_ledger_cx(),
        regions.region_tree(),
    )?;
    assert_eq!(
        storage
            .projection()
            .try_snapshot_latest()?
            .get_coverage(&sensor, "entry")
            .ok_or("initial coverage missing")?
            .status,
        CoverageStatus::Covered
    );
    let policy = policy(&sensor)?;
    retain_policy(&storage, &policy)?;
    storage.declare_privacy_policy_for_test(&regions, &sensor, policy.digest())?;
    storage.commit_health_coverage_and_liveness(
        &sensor,
        "entry",
        CoverageStatus::Covered,
        SensorLivenessStatus::Online,
        2,
        3,
        TimestampNs(5),
        TimestampNs(9),
        b"bounded health transition evidence",
        regions.storage_ledger_cx(),
        regions.region_tree(),
    )?;
    storage.record_perception_privacy_refusal(
        &[(sensor.clone(), "entry".to_owned())],
        "ERR-PRIVACY-MASK-001",
        TimestampNs(10),
        regions.storage_ledger_cx(),
        regions.region_tree(),
    )?;
    let snapshot = storage.projection().try_snapshot_latest()?;
    let coverage = snapshot
        .get_coverage(&sensor, "entry")
        .ok_or("coverage missing")?;
    let live = snapshot
        .get_sensor_liveness(&sensor)
        .ok_or("liveness missing")?;
    assert_eq!(coverage.status, CoverageStatus::NotObservable);
    assert_eq!(coverage.active_gaps, 2);
    assert_eq!(coverage.health_conflicts, 3);
    assert_eq!(live.state, SensorLivenessStatus::Online);
    assert_eq!(live.last_seen_ns, TimestampNs(5));

    // A later healthy acquisition cannot restore a whole-zone analytic absence claim.
    storage.commit_coverage_and_liveness(
        &sensor,
        "entry",
        CoverageStatus::Covered,
        SensorLivenessStatus::Online,
        0,
        TimestampNs(12),
        TimestampNs(12),
        regions.storage_ledger_cx(),
        regions.region_tree(),
    )?;
    let snapshot = storage.projection().try_snapshot_latest()?;
    assert_eq!(
        snapshot
            .get_coverage(&sensor, "entry")
            .ok_or("coverage missing")?
            .status,
        CoverageStatus::NotObservable
    );
    assert_eq!(
        snapshot
            .get_sensor_liveness(&sensor)
            .ok_or("liveness missing")?
            .state,
        SensorLivenessStatus::Online
    );
    Ok(())
}

#[test]
fn privacy_refusal_retracts_unpaired_coverage_using_unknown_liveness() -> TestResult {
    let (_directory, _manifest, regions, mut storage) = fixture("unpaired-coverage")?;
    let sensor = SensorId::parse("sensor:privacy")?;
    let object = ObjectId::parse(format!(
        "obj:coverage:{}:entry",
        crate::storage_types::sanitize_object_part(sensor.as_str())
    ))?;
    publish_authority_payload(
        &storage,
        &regions,
        &sensor,
        FAMILY_COVERAGE_WITNESS,
        object,
        ProjectionRecordPayload::CoverageWitness(CoverageWitnessPayload {
            sensor_id: sensor.clone(),
            zone_id: "entry".to_owned(),
            window: CaptureInterval::new(TimestampNs(0), TimestampNs(1))?,
            status: CoverageStatus::Covered,
            active_gaps: 0,
            health_conflicts: 0,
        }),
    )?;
    let before = storage.projection().try_snapshot_latest()?;
    assert!(before.get_sensor_liveness(&sensor).is_none());
    assert_eq!(
        before
            .get_coverage(&sensor, "entry")
            .ok_or("unpaired coverage missing")?
            .status,
        CoverageStatus::Covered
    );
    storage.record_perception_privacy_refusal(
        &[(sensor.clone(), "entry".to_owned())],
        "ERR-PRIVACY-MASK-001",
        TimestampNs(3),
        regions.storage_ledger_cx(),
        regions.region_tree(),
    )?;
    let after = storage.projection().try_snapshot_latest()?;
    assert_eq!(
        after
            .get_coverage(&sensor, "entry")
            .ok_or("coverage missing")?
            .status,
        CoverageStatus::NotObservable
    );
    let live = after
        .get_sensor_liveness(&sensor)
        .ok_or("unknown liveness missing")?;
    assert_eq!(live.state, SensorLivenessStatus::Unknown);
    assert_eq!(live.last_seen_ns, TimestampNs(0));
    Ok(())
}

#[test]
fn pinned_quota_refuses_new_proof_objects_but_allows_empty_no_policy_proofs() -> TestResult {
    let (_directory, manifest, regions, storage) = fixture("proof-quota")?;
    let sensors: Vec<_> = manifest
        .cameras
        .iter()
        .map(|camera| camera.sensor_id.clone())
        .collect();
    let bindings = resolve(&storage, &regions, &sensors, &PackReadBudget::new(0))?;
    assert!(
        bindings
            .values()
            .all(|binding| matches!(binding, MaskBinding::NoPolicy))
    );
    let bytes = b"bounded synthetic privacy proof metadata".to_vec();
    let digest = ContentDigest::sha256(&bytes);
    storage.quota_pinned.store(true, Ordering::Release);
    storage.pinned_bytes.store(123, Ordering::Release);
    let head = storage.projection().head_anchor();
    assert!(matches!(
        storage.retain_perception_privacy_objects(
            &[(digest, bytes)],
            &bindings,
            regions.storage_pack_cx(),
            regions.region_tree(),
        ),
        Err(DaemonError::StorageQuotaPinned { .. })
    ));
    assert!(storage.pack_store().lookup(&digest)?.is_none());
    storage.retain_perception_privacy_objects(
        &[],
        &bindings,
        regions.storage_pack_cx(),
        regions.region_tree(),
    )?;
    assert_eq!(storage.projection().head_anchor(), head);
    Ok(())
}
