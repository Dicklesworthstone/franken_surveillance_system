#![forbid(unsafe_code)]
//! Snapshot success requires an exact bounded source identity at a valid historical cut.

use fss_core::{
    CanonicalDecode, CanonicalEncode, ContentDigest, DigestAlgorithm, OperationId, SensorId,
    StreamId,
};
use fss_ipc::{
    BoundedControlOp, ControlOutcomeReceipt, ControlPostcondition, IpcResponse,
    RetainedControlProgress, SnapshotSourceReceipt, SnapshotUnavailableReason,
};

type Test = Result<(), Box<dyn std::error::Error>>;

fn source() -> Result<SnapshotSourceReceipt, fss_core::ContractError> {
    Ok(SnapshotSourceReceipt {
        root_id: "gop:sensor_front:2:9".to_owned(),
        media_chunk_digest: ContentDigest::sha256(b"verified complete FSMC bytes"),
        import_metadata_digest: ContentDigest::sha256(b"verified canonical import metadata"),
        frame_index: 3,
        sensor_id: SensorId::parse("sensor:front")?,
        stream_id: StreamId::parse("stream:front:2")?,
        stream_generation: 2,
        sequence: 41,
        host_receive_ns: -123_456_789,
        source_digest: ContentDigest::sha256(b"original access unit"),
        source_bytes: 20,
        import_commit_sequence: 8,
    })
}

fn receipt() -> Result<ControlOutcomeReceipt, fss_core::ContractError> {
    Ok(ControlOutcomeReceipt {
        operation_id: OperationId::parse("op:ctrl:original-snapshot")?,
        approval_digest: ContentDigest::sha256(b"original snapshot approval"),
        target_camera_id: Some("sensor:front".to_owned()),
        observed_commit_sequence: 11,
        observed_history_root: ContentDigest::sha256(b"history at readback"),
        observed_state_root: ContentDigest::sha256(b"state at readback"),
        postcondition: ControlPostcondition::SnapshotRetained { source: source()? },
    })
}

#[test]
fn exact_source_receipt_round_trips_as_historical_success_even_after_owner_restart() -> Test {
    let original = receipt()?;
    original.validate_for(
        &original.operation_id,
        BoundedControlOp::SnapshotCamera,
        Some("sensor:front"),
        original.approval_digest,
    )?;
    assert!(original.is_verified_success());
    assert_eq!(original.as_str(), "snapshot_retained");
    assert_eq!(
        ControlOutcomeReceipt::from_canonical_bytes(&original.try_canonical_bytes()?)?,
        original
    );
    for progress in [
        RetainedControlProgress::DispatchStarted,
        RetainedControlProgress::SubsystemReturned,
    ] {
        for recovered in [false, true] {
            let response = IpcResponse::ControlReplayedWithOutcome {
                request_id: 91,
                operation_id: original.operation_id.clone(),
                progress,
                recovered,
                outcome: original.clone(),
            };
            assert_eq!(
                IpcResponse::from_canonical_bytes(&response.try_canonical_bytes()?)?,
                response
            );
        }
    }
    assert!(
        original
            .to_json()
            .contains("\"kind\":\"snapshot_retained\"")
    );
    assert!(
        original
            .to_json()
            .contains("\"host_receive_ns\":\"-123456789\"")
    );
    Ok(())
}

#[test]
fn snapshot_source_from_another_camera_or_a_future_import_cannot_claim_success() -> Test {
    let good = receipt()?;
    for change in 0..4 {
        let mut bad = good.clone();
        let ControlPostcondition::SnapshotRetained { source } = &mut bad.postcondition else {
            return Err("snapshot fixture".into());
        };
        match change {
            0 => source.sensor_id = SensorId::parse("sensor:other")?,
            1 => source.import_commit_sequence = bad.observed_commit_sequence + 1,
            2 => bad.target_camera_id = None,
            _ => bad.target_camera_id = Some("sensor:other".to_owned()),
        }
        assert!(bad.try_canonical_bytes().is_err(), "mutation {change}");
        assert!(ControlOutcomeReceipt::from_canonical_bytes(&bad.canonical_bytes()).is_err());
    }
    assert!(
        good.validate_for(
            &good.operation_id,
            BoundedControlOp::ReloadManifest,
            None,
            good.approval_digest,
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn malformed_snapshot_sources_are_refused_before_wire_publication() -> Test {
    let good = receipt()?;
    for change in 0..12 {
        let mut bad = good.clone();
        let ControlPostcondition::SnapshotRetained { source } = &mut bad.postcondition else {
            return Err("snapshot fixture".into());
        };
        match change {
            0 => source.root_id.clear(),
            1 => source.root_id = format!("gop:{}", "x".repeat(125)),
            2 => source.root_id = "gop:../foreign/path".to_owned(),
            3 => source.root_id = "other:source".to_owned(),
            4 => source.stream_generation = 0,
            5 => source.sequence = 0,
            6 => source.source_bytes = 0,
            7 => source.import_commit_sequence = 0,
            8 => source.media_chunk_digest = ContentDigest::new(DigestAlgorithm::Sha256, [0; 32]),
            9 => {
                source.import_metadata_digest = ContentDigest::new(DigestAlgorithm::Blake3, [1; 32])
            }
            10 => source.source_digest = ContentDigest::new(DigestAlgorithm::Sha256, [0; 32]),
            _ => source.root_id = "gop:".to_owned(),
        }
        assert!(bad.try_canonical_bytes().is_err(), "mutation {change}");
        assert!(ControlOutcomeReceipt::from_canonical_bytes(&bad.canonical_bytes()).is_err());
    }
    Ok(())
}

#[test]
fn source_timestamps_preserve_full_precision_and_unavailability_stays_unverified() -> Test {
    for timestamp in [i128::MIN, -1, 0, i128::MAX] {
        let mut observed = receipt()?;
        let ControlPostcondition::SnapshotRetained { source } = &mut observed.postcondition else {
            return Err("snapshot fixture".into());
        };
        source.host_receive_ns = timestamp;
        assert_eq!(
            ControlOutcomeReceipt::from_canonical_bytes(&observed.try_canonical_bytes()?)?,
            observed
        );
        assert!(
            observed
                .to_json()
                .contains(&format!("\"host_receive_ns\":\"{timestamp}\""))
        );
    }
    let mut unavailable = receipt()?;
    unavailable.postcondition = ControlPostcondition::SnapshotUnavailable {
        reason: SnapshotUnavailableReason::RetentionBlocked,
    };
    assert!(!unavailable.is_verified_success());
    let bytes = unavailable.try_canonical_bytes()?;
    assert_eq!(
        ControlOutcomeReceipt::from_canonical_bytes(&bytes)?,
        unavailable
    );
    assert!(unavailable.to_json().contains("snapshot_unavailable"));
    assert!(!unavailable.to_json().contains("media_chunk_digest"));
    Ok(())
}
