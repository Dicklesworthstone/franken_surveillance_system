#![forbid(unsafe_code)]
//! Stop readback is scoped, historical, and distinct from dispatch acceptance.

use fss_core::{CanonicalDecode, CanonicalEncode, ContentDigest, OperationId};
use fss_ipc::{
    BoundedControlOp, ControlOutcomeReceipt, ControlPostcondition, IpcResponse,
    RetainedControlProgress,
};

type Test = Result<(), Box<dyn std::error::Error>>;

fn stopped(already_stopped: bool) -> Result<ControlOutcomeReceipt, fss_core::ContractError> {
    Ok(ControlOutcomeReceipt {
        operation_id: OperationId::parse("op:stop:original")?,
        approval_digest: ContentDigest::sha256(b"exact stop approval"),
        target_camera_id: Some("sensor:front".to_owned()),
        observed_commit_sequence: 7,
        observed_history_root: ContentDigest::sha256(b"historical history root"),
        observed_state_root: ContentDigest::sha256(b"historical state root"),
        postcondition: ControlPostcondition::CameraStopped {
            stream_generation: 3,
            already_stopped,
            liveness_digest: ContentDigest::sha256(b"offline canonical payload"),
            liveness_commit_sequence: 6,
        },
    })
}

#[test]
fn stop_receipts_round_trip_and_recovered_replays_keep_the_original_observation() -> Test {
    for already_stopped in [false, true] {
        let receipt = stopped(already_stopped)?;
        assert!(receipt.is_verified_success());
        receipt.validate_for(
            &receipt.operation_id,
            BoundedControlOp::StopCamera,
            Some("sensor:front"),
            receipt.approval_digest,
        )?;
        assert_eq!(
            ControlOutcomeReceipt::from_canonical_bytes(&receipt.try_canonical_bytes()?)?,
            receipt
        );
        assert!(receipt.to_json().contains("\"kind\":\"camera_stopped\""));
        for recovered in [false, true] {
            for progress in [
                RetainedControlProgress::DispatchStarted,
                RetainedControlProgress::SubsystemReturned,
            ] {
                let wire = IpcResponse::ControlReplayedWithOutcome {
                    request_id: 91,
                    operation_id: receipt.operation_id.clone(),
                    progress,
                    recovered,
                    outcome: receipt.clone(),
                };
                assert_eq!(
                    IpcResponse::from_canonical_bytes(&wire.try_canonical_bytes()?)?,
                    wire
                );
            }
        }
    }
    let mut unavailable = stopped(false)?;
    unavailable.postcondition = ControlPostcondition::CameraStopUnavailable;
    assert!(!unavailable.is_verified_success());
    assert_eq!(
        ControlOutcomeReceipt::from_canonical_bytes(&unavailable.try_canonical_bytes()?)?,
        unavailable
    );
    assert!(unavailable.to_json().contains("camera_unavailable"));
    Ok(())
}

#[test]
fn stop_proof_cannot_name_future_or_missing_liveness_or_transfer_authority() -> Test {
    let original = stopped(false)?;
    for postcondition in [
        ControlPostcondition::CameraStopped {
            stream_generation: 0,
            already_stopped: false,
            liveness_digest: ContentDigest::sha256(b"offline"),
            liveness_commit_sequence: 6,
        },
        ControlPostcondition::CameraStopped {
            stream_generation: 1,
            already_stopped: false,
            liveness_digest: ContentDigest::sha256(b"offline"),
            liveness_commit_sequence: 0,
        },
        ControlPostcondition::CameraStopped {
            stream_generation: 1,
            already_stopped: false,
            liveness_digest: ContentDigest::sha256(b"offline"),
            liveness_commit_sequence: 8,
        },
        ControlPostcondition::CameraStopped {
            stream_generation: 1,
            already_stopped: false,
            liveness_digest: ContentDigest::new(fss_core::DigestAlgorithm::Sha256, [0; 32]),
            liveness_commit_sequence: 6,
        },
    ] {
        let mut bad = original.clone();
        bad.postcondition = postcondition;
        assert!(bad.try_canonical_bytes().is_err());
        assert!(ControlOutcomeReceipt::from_canonical_bytes(&bad.canonical_bytes()).is_err());
    }
    for target in [
        None,
        Some(fss_ipc::DAEMON_STOP_TARGET.to_owned()),
        Some("x".repeat(129)),
        Some("sensor:\nprivate".to_owned()),
    ] {
        let mut bad = original.clone();
        bad.target_camera_id = target;
        assert!(bad.try_canonical_bytes().is_err());
    }
    assert!(
        original
            .validate_for(
                &original.operation_id,
                BoundedControlOp::StartCamera,
                Some("sensor:front"),
                original.approval_digest
            )
            .is_err()
    );
    assert!(
        original
            .validate_for(
                &original.operation_id,
                BoundedControlOp::StopCamera,
                Some("sensor:other"),
                original.approval_digest
            )
            .is_err()
    );
    let mut changed = original.clone();
    changed.postcondition = ControlPostcondition::CameraStopped {
        stream_generation: 4,
        already_stopped: false,
        liveness_digest: ContentDigest::sha256(b"offline"),
        liveness_commit_sequence: 6,
    };
    assert_ne!(changed.digest(), original.digest());
    let bytes = original.try_canonical_bytes()?;
    for end in 0..bytes.len() {
        assert!(ControlOutcomeReceipt::from_canonical_bytes(&bytes[..end]).is_err());
    }
    Ok(())
}
