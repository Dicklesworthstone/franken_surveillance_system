#![forbid(unsafe_code)]
//! RC-T169. Verify both custody links independently, without a writable projection.

use super::*;
use fss_core::SensorId;
use fss_pack::{DurabilityMode, ObjectTombstoneLog};
use fss_projection_store::{
    FAMILY_PRIVACY_MASK_POLICY, PrivacyMaskPayload, ProjectionRecordPayload,
};
use fss_reference::agent_orient::OrientLimits;
use fss_reference::ingest::privacy_mask::{
    PrivacyMaskError, PrivacyMaskPolicy, current_mask, current_mask_policies, mask_object_id,
    refuse_unmasked_source,
};
use fss_reference::retained_source::{ImmutableRetainedReadLimits, ImmutableRetainedSource};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Case {
    Valid,
    RawPolicy,
    WrongDescriptorKind,
    WrongPolicyKind,
    OtherDescriptorSensor,
    OtherPolicySensor,
    MissingPolicy,
    CorruptPolicy,
    RemovedDescriptor,
    RemovedPolicy,
}

fn limits() -> ImmutableRetainedReadLimits {
    ImmutableRetainedReadLimits {
        snapshot: OrientLimits::default(),
        max_read_bytes: 64 * 1024 * 1024,
        max_read_objects: 16_384,
    }
}

fn declare(root: &Path, case: Case) -> TestResult<(SensorId, PrivacyMaskPolicy)> {
    create_v2_site(root, false)?;
    let sensor = SensorId::parse("sensor:driveway")?;
    let other = SensorId::parse("sensor:other")?;
    let policy_sensor = if case == Case::OtherPolicySensor {
        &other
    } else {
        &sensor
    };
    let descriptor_sensor = if case == Case::OtherDescriptorSensor {
        &other
    } else {
        &sensor
    };
    let policy = PrivacyMaskPolicy::new(policy_sensor.clone(), [96, 64], &[[8, 8, 32, 24]])?;
    let mut child = policy.to_bytes();
    if case == Case::CorruptPolicy {
        child.push(0);
    }
    let policy_digest = ContentDigest::sha256(&child);
    let descriptor = ProjectionRecordPayload::PrivacyMask(PrivacyMaskPayload {
        sensor_id: descriptor_sensor.clone(),
        policy_digest,
    })
    .encode_bytes()?;
    let wrapper = ContentDigest::sha256(&descriptor);
    let payload_digest = if case == Case::RawPolicy {
        policy_digest
    } else {
        wrapper
    };
    let pack = PackStore::open(root, PackConfig::default())?;
    let mut inputs = Vec::new();
    if case != Case::RawPolicy {
        inputs.push(PackObjectInput {
            expected_digest: Some(wrapper),
            object_kind: if case == Case::WrongDescriptorKind {
                PACK_KIND_RAW_PAYLOAD
            } else {
                PACK_KIND_METADATA
            },
            flags: 0,
            payload: &descriptor,
        });
    }
    if case != Case::MissingPolicy {
        inputs.push(PackObjectInput {
            expected_digest: Some(policy_digest),
            object_kind: if case == Case::WrongPolicyKind {
                PACK_KIND_RAW_PAYLOAD
            } else {
                PACK_KIND_METADATA
            },
            flags: 0,
            payload: &child,
        });
    }
    pack.append_batch(&inputs)?;
    drop(pack);
    let mut ledger = MerkleEpochLedger::open(
        root.join("ledger"),
        SITE,
        EpochLedgerConfig::default(),
        IncompleteTailPolicy::Reject,
    )?;
    let delta = EvidenceDelta {
        delta_id: "delta:mask:1".to_owned(),
        object_id: mask_object_id(&sensor)?,
        family: FAMILY_PRIVACY_MASK_POLICY.to_owned(),
        plane: Plane::Authority,
        prior_generation: None,
        new_generation: 1,
        validity: CaptureInterval::point(TimestampNs(100)),
        payload_digest,
        witness_digest: None,
        operation_id: None,
    };
    let batch = ledger.prepare_batch(
        BatchId::parse("batch:mask:1")?,
        vec![delta],
        [payload_digest],
    )?;
    ledger.append_batch(batch)?;
    drop(ledger);
    if matches!(case, Case::RemovedDescriptor | Case::RemovedPolicy) {
        let mut log = ObjectTombstoneLog::open(
            &root.join("objects/roots/object-tombstones.fssr"),
            DurabilityMode::Fsync,
        )?;
        let gone = if case == Case::RemovedDescriptor {
            wrapper
        } else {
            policy_digest
        };
        assert_eq!(
            log.append_batch(&[(gone, ContentDigest::sha256(b"withdrawn"))])?,
            1
        );
    }
    Ok((sensor, policy))
}

#[test]
fn mask_inventory_requires_both_native_records_of_the_right_sensor_and_kind() -> TestResult {
    for case in [
        Case::RawPolicy,
        Case::WrongDescriptorKind,
        Case::WrongPolicyKind,
        Case::OtherDescriptorSensor,
        Case::OtherPolicySensor,
        Case::MissingPolicy,
        Case::CorruptPolicy,
        Case::RemovedDescriptor,
        Case::RemovedPolicy,
    ] {
        let temp = TempRoot::new("mask-case")?;
        let root = temp.path();
        let (sensor, _) = declare(root, case)?;
        let cx = make_cx(root)?;
        let owner = || -> TestResult<_> { Ok(ImmutableRetainedSource::open(root, limits(), &cx)?) };
        assert!(current_mask(&owner()?, &sensor).is_err(), "{case:?}");
        assert!(
            refuse_unmasked_source(&owner()?, &sensor).is_err(),
            "{case:?}"
        );
        let read = owner()?;
        let mut inventory = current_mask_policies(&read, None, &|| false)?;
        assert_eq!(inventory.len(), 1, "{case:?}");
        assert!(matches!(inventory.next(), Some(Err(_))), "{case:?}");
        cx.drain_and_finalize();
    }
    Ok(())
}

#[test]
fn mask_inventory_rechecks_native_deletions_cancellation_and_the_complete_read_grant() -> TestResult
{
    let temp = TempRoot::new("mask-budget")?;
    let root = temp.path();
    let (sensor, policy) = declare(root, Case::Valid)?;
    let cx = make_cx(root)?;
    let pinned = ImmutableRetainedSource::open(root, limits(), &cx)?;
    let before = pinned.usage();
    assert_eq!(current_mask(&pinned, &sensor)?.policy(), Some(&policy));
    let after = pinned.usage();
    assert!(after.read_bytes > before.read_bytes);
    let short = ImmutableRetainedReadLimits {
        max_read_bytes: usize::try_from(after.read_bytes)?
            .checked_sub(1)
            .ok_or("read cost")?,
        ..limits()
    };
    let short_read = ImmutableRetainedSource::open(root, short, &cx)?;
    assert!(current_mask(&short_read, &sensor).is_err());
    assert!(short_read.revalidate().is_err());
    let stopped = AtomicBool::new(false);
    let cancelled = || stopped.load(Ordering::SeqCst);
    let interrupted = ImmutableRetainedSource::open_cancellable(root, limits(), &cx, &cancelled)?;
    stopped.store(true, Ordering::SeqCst);
    assert!(matches!(
        current_mask(&interrupted, &sensor),
        Err(PrivacyMaskError::Cancelled)
    ));
    stopped.store(false, Ordering::SeqCst);
    assert!(interrupted.revalidate().is_err());
    pinned.revalidate()?;
    let mut log = ObjectTombstoneLog::open(
        &root.join("objects/roots/object-tombstones.fssr"),
        DurabilityMode::Fsync,
    )?;
    assert_eq!(
        log.append_batch(&[(policy.digest(), ContentDigest::sha256(b"retired"))])?,
        1
    );
    drop(log);
    assert!(pinned.revalidate().is_err());
    cx.drain_and_finalize();
    Ok(())
}
