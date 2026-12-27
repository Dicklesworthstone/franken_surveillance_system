#![forbid(unsafe_code)]
//! Historical semantic observations remain distinct from control dispatch progress.

use fss_core::{
    CanonicalDecode, CanonicalEncode, CanonicalEncoder, ContentDigest, DigestAlgorithm, OperationId,
};
use fss_ipc::{
    BoundedControlOp, ControlOutcomeReceipt, ControlPostcondition, IpcResponse,
    ManifestReloadRefusal, ProbeUnavailableReason, RetainedControlProgress,
    ScrubObservationVerdict, SnapshotUnavailableReason,
};

type Test = Result<(), Box<dyn std::error::Error>>;

fn receipt(
    postcondition: ControlPostcondition,
) -> Result<ControlOutcomeReceipt, fss_core::ContractError> {
    Ok(ControlOutcomeReceipt {
        operation_id: OperationId::parse("op:ctrl:historical-outcome")?,
        approval_digest: ContentDigest::sha256(b"original exact approval"),
        target_camera_id: postcondition
            .operation()
            .requires_camera_id()
            .then(|| "sensor:front".to_owned()),
        observed_commit_sequence: 7,
        observed_history_root: ContentDigest::sha256(b"observed history"),
        observed_state_root: ContentDigest::sha256(b"observed state"),
        postcondition,
    })
}

fn applied() -> Result<ControlOutcomeReceipt, fss_core::ContractError> {
    receipt(ControlPostcondition::ManifestApplied {
        previous: ContentDigest::sha256(b"previous generation"),
        active: ContentDigest::sha256(b"applied generation"),
    })
}

#[test]
fn outcomes_round_trip_and_only_verified_manifest_postconditions_prove_success() -> Test {
    let active = ContentDigest::sha256(b"active");
    let candidate = ContentDigest::sha256(b"candidate");
    let mut outcomes = vec![
        ControlPostcondition::ManifestApplied {
            previous: active,
            active: candidate,
        },
        ControlPostcondition::ManifestUnchanged { active },
    ];
    for reason in [
        ManifestReloadRefusal::OwnerUnavailable,
        ManifestReloadRefusal::SourceUnavailable,
        ManifestReloadRefusal::InvalidSource,
        ManifestReloadRefusal::GenerationChanged,
        ManifestReloadRefusal::RestartRequired,
        ManifestReloadRefusal::PerceptionFailed,
    ] {
        outcomes.push(ControlPostcondition::ManifestRefused {
            active,
            candidate: matches!(
                reason,
                ManifestReloadRefusal::GenerationChanged
                    | ManifestReloadRefusal::RestartRequired
                    | ManifestReloadRefusal::PerceptionFailed
            )
            .then_some(candidate),
            reason,
        });
    }
    for reason in [
        SnapshotUnavailableReason::CameraUnavailable,
        SnapshotUnavailableReason::NoBufferedFrame,
        SnapshotUnavailableReason::RetentionBlocked,
    ] {
        outcomes.push(ControlPostcondition::SnapshotUnavailable { reason });
    }
    outcomes.push(ControlPostcondition::CameraStartConnected {
        stream_generation: 9,
        already_active: false,
        liveness_digest: ContentDigest::sha256(b"connecting camera liveness"),
        liveness_commit_sequence: 6,
    });
    outcomes.push(ControlPostcondition::CameraStartPending);
    outcomes.push(ControlPostcondition::CameraStartUnavailable);
    outcomes.push(ControlPostcondition::ScrubPassObserved {
        report_digest: ContentDigest::sha256(b"completed native scrub"),
        cycle_number: 1,
        cycle_completed: true,
        verified_fraction_ppm: 1_000_000,
        verdict: ScrubObservationVerdict::Clean,
        verified_objects: 12,
        findings: 0,
    });
    outcomes.push(ControlPostcondition::ScrubPassObserved {
        report_digest: ContentDigest::sha256(b"incomplete scrub"),
        cycle_number: 2,
        cycle_completed: false,
        verified_fraction_ppm: 400_000,
        verdict: ScrubObservationVerdict::Degraded,
        verified_objects: 5,
        findings: 0,
    });
    outcomes.push(ControlPostcondition::ScrubPassObserved {
        report_digest: ContentDigest::sha256(b"failed scrub"),
        cycle_number: 3,
        cycle_completed: false,
        verified_fraction_ppm: 200_000,
        verdict: ScrubObservationVerdict::Failed,
        verified_objects: 2,
        findings: 2,
    });
    outcomes.push(ControlPostcondition::ProbeEvaluated {
        batch_digest: ContentDigest::sha256(b"exact model batch receipt"),
        frames: 2,
        inferred_frames: 1,
        detections: 3,
        decisions: 1,
    });
    for reason in [
        ProbeUnavailableReason::CameraUnavailable,
        ProbeUnavailableReason::NoAdmissibleFrames,
        ProbeUnavailableReason::EngineUnavailable,
    ] {
        outcomes.push(ControlPostcondition::ProbeUnavailable { reason });
    }
    for (index, postcondition) in outcomes.into_iter().enumerate() {
        let observed = receipt(postcondition)?;
        assert_eq!(
            observed.is_verified_success(),
            index < 2 || index == 11 || index == 14 || index == 17
        );
        let canonical = observed.try_canonical_bytes()?;
        assert_eq!(
            ControlOutcomeReceipt::from_canonical_bytes(&canonical)?,
            observed
        );
        for progress in [
            RetainedControlProgress::DispatchStarted,
            RetainedControlProgress::SubsystemReturned,
        ] {
            for recovered in [false, true] {
                let response = IpcResponse::ControlReplayedWithOutcome {
                    request_id: 99,
                    operation_id: observed.operation_id.clone(),
                    progress,
                    recovered,
                    outcome: observed.clone(),
                };
                let canonical = response.try_canonical_bytes()?;
                assert_eq!(canonical[0], 11);
                assert_eq!(IpcResponse::from_canonical_bytes(&canonical)?, response);
                assert_eq!(response.request_id(), 99);
            }
        }
        assert!(observed.to_json().contains(observed.as_str()));
    }
    Ok(())
}

#[test]
fn outcome_replay_keeps_legacy_boundary_wire_identity_and_refuses_impossible_dispatch() -> Test {
    let observed = applied()?;
    let legacy = IpcResponse::ControlReplayed {
        request_id: 99,
        operation_id: observed.operation_id.clone(),
        progress: RetainedControlProgress::SubsystemReturned,
        recovered: true,
    };
    let mut expected = CanonicalEncoder::new();
    expected.tag(9);
    expected.u64(99);
    observed.operation_id.encode_canonical(&mut expected);
    expected.tag(3);
    expected.bool(true);
    assert_eq!(legacy.try_canonical_bytes()?, expected.finish());

    for progress in [
        RetainedControlProgress::NeverStarted,
        RetainedControlProgress::CancelledBeforeExecution,
    ] {
        let response = IpcResponse::ControlReplayedWithOutcome {
            request_id: 99,
            operation_id: observed.operation_id.clone(),
            progress,
            recovered: true,
            outcome: observed.clone(),
        };
        assert!(response.try_canonical_bytes().is_err());
        assert!(IpcResponse::from_canonical_bytes(&response.canonical_bytes()).is_err());
    }
    let response = IpcResponse::ControlReplayedWithOutcome {
        request_id: 99,
        operation_id: OperationId::parse("op:different-original")?,
        progress: RetainedControlProgress::DispatchStarted,
        recovered: false,
        outcome: observed,
    };
    assert!(response.try_canonical_bytes().is_err());
    assert!(IpcResponse::from_canonical_bytes(&response.canonical_bytes()).is_err());
    Ok(())
}

#[test]
fn receipt_identity_cannot_transfer_to_another_operation_target_or_approval() -> Test {
    let observed = applied()?;
    observed.validate_for(
        &observed.operation_id,
        BoundedControlOp::ReloadManifest,
        None,
        observed.approval_digest,
    )?;
    for (op_id, operation, target, approval) in [
        (
            OperationId::parse("op:another")?,
            BoundedControlOp::ReloadManifest,
            None,
            observed.approval_digest,
        ),
        (
            observed.operation_id.clone(),
            BoundedControlOp::StartCamera,
            None,
            observed.approval_digest,
        ),
        (
            observed.operation_id.clone(),
            BoundedControlOp::ReloadManifest,
            Some("sensor:front"),
            observed.approval_digest,
        ),
        (
            observed.operation_id.clone(),
            BoundedControlOp::ReloadManifest,
            None,
            ContentDigest::sha256(b"other approval"),
        ),
    ] {
        assert!(
            observed
                .validate_for(&op_id, operation, target, approval)
                .is_err()
        );
    }
    let original_digest = observed.digest();
    let mut changed = observed.clone();
    changed.observed_commit_sequence += 1;
    assert_ne!(changed.digest(), original_digest);
    changed = observed.clone();
    changed.observed_history_root = ContentDigest::sha256(b"different historical observation");
    assert_ne!(changed.digest(), original_digest);
    changed = observed;
    changed.postcondition = ControlPostcondition::ManifestRefused {
        active: ContentDigest::sha256(b"active"),
        candidate: None,
        reason: ManifestReloadRefusal::InvalidSource,
    };
    assert_ne!(changed.digest(), original_digest);
    assert!(!changed.is_verified_success());
    Ok(())
}

#[test]
fn malformed_receipts_cannot_cross_the_wire_or_claim_snapshot_custody() -> Test {
    let good = applied()?;
    let mut malformed = Vec::new();
    for digest in [
        ContentDigest::new(DigestAlgorithm::Sha256, [0; 32]),
        ContentDigest::new(DigestAlgorithm::Blake3, [1; 32]),
    ] {
        let mut candidate = good.clone();
        candidate.observed_state_root = digest;
        malformed.push(candidate);
    }
    let mut wrong_target = good.clone();
    wrong_target.target_camera_id = Some("sensor:front".to_owned());
    malformed.push(wrong_target);
    let active = ContentDigest::sha256(b"same generation");
    malformed.push(receipt(ControlPostcondition::ManifestApplied {
        previous: active,
        active,
    })?);
    malformed.push(receipt(ControlPostcondition::ManifestRefused {
        active,
        candidate: None,
        reason: ManifestReloadRefusal::GenerationChanged,
    })?);
    malformed.push(receipt(ControlPostcondition::ManifestRefused {
        active,
        candidate: Some(active),
        reason: ManifestReloadRefusal::InvalidSource,
    })?);
    let snapshot = receipt(ControlPostcondition::SnapshotUnavailable {
        reason: SnapshotUnavailableReason::NoBufferedFrame,
    })?;
    assert!(!snapshot.is_verified_success());
    for target in [
        None,
        Some(String::new()),
        Some("sensor:\nsecret".to_owned()),
        Some("x".repeat(257)),
    ] {
        let mut candidate = snapshot.clone();
        candidate.target_camera_id = target;
        malformed.push(candidate);
    }
    for candidate in malformed {
        assert!(candidate.try_canonical_bytes().is_err());
        assert!(ControlOutcomeReceipt::from_canonical_bytes(&candidate.canonical_bytes()).is_err());
    }
    let mut laboratory = good.clone();
    laboratory.approval_digest = ContentDigest::new_laboratory(DigestAlgorithm::Sha256, [1; 32]);
    assert!(laboratory.try_canonical_bytes().is_err());

    let canonical = good.try_canonical_bytes()?;
    for length in 0..canonical.len() {
        assert!(ControlOutcomeReceipt::from_canonical_bytes(&canonical[..length]).is_err());
    }
    let mut trailing = canonical;
    trailing.push(0);
    assert!(ControlOutcomeReceipt::from_canonical_bytes(&trailing).is_err());
    let mut unknown_reason = snapshot.try_canonical_bytes()?;
    *unknown_reason.last_mut().ok_or("empty snapshot receipt")? = 255;
    assert!(ControlOutcomeReceipt::from_canonical_bytes(&unknown_reason).is_err());
    Ok(())
}

#[test]
fn start_receipt_rejects_false_connection_and_future_liveness_proof() -> Test {
    let mut candidate = receipt(ControlPostcondition::CameraStartConnected {
        stream_generation: 1,
        already_active: false,
        liveness_digest: ContentDigest::sha256(b"local connecting record"),
        liveness_commit_sequence: 7,
    })?;
    assert!(candidate.try_canonical_bytes().is_ok());
    candidate.postcondition = ControlPostcondition::CameraStartConnected {
        stream_generation: 0,
        already_active: false,
        liveness_digest: ContentDigest::sha256(b"local connecting record"),
        liveness_commit_sequence: 7,
    };
    assert!(candidate.try_canonical_bytes().is_err());
    candidate.postcondition = ControlPostcondition::CameraStartConnected {
        stream_generation: 1,
        already_active: false,
        liveness_digest: ContentDigest::sha256(b"local connecting record"),
        liveness_commit_sequence: 8,
    };
    assert!(candidate.try_canonical_bytes().is_err());
    Ok(())
}

#[test]
fn scrub_receipts_reject_false_clean_and_unattributed_failure() -> Test {
    let mut outcome = receipt(ControlPostcondition::ScrubPassObserved {
        report_digest: ContentDigest::sha256(b"native scrub report"),
        cycle_number: 1,
        cycle_completed: false,
        verified_fraction_ppm: 100_000,
        verdict: ScrubObservationVerdict::Clean,
        verified_objects: 3,
        findings: 0,
    })?;
    assert!(outcome.try_canonical_bytes().is_err());
    outcome.postcondition = ControlPostcondition::ScrubPassObserved {
        report_digest: ContentDigest::sha256(b"failure without finding"),
        cycle_number: 2,
        cycle_completed: true,
        verified_fraction_ppm: 500_000,
        verdict: ScrubObservationVerdict::Failed,
        verified_objects: 3,
        findings: 0,
    };
    assert!(outcome.try_canonical_bytes().is_err());
    Ok(())
}

#[test]
fn probe_receipts_reject_unbound_or_impossible_model_observations() -> Test {
    let mut candidate = receipt(ControlPostcondition::ProbeEvaluated {
        batch_digest: ContentDigest::sha256(b"real batch"),
        frames: 0,
        inferred_frames: 0,
        detections: 0,
        decisions: 0,
    })?;
    assert!(candidate.try_canonical_bytes().is_err());
    candidate.postcondition = ControlPostcondition::ProbeEvaluated {
        batch_digest: ContentDigest::sha256(b"real batch"),
        frames: 1,
        inferred_frames: 2,
        detections: 0,
        decisions: 0,
    };
    assert!(candidate.try_canonical_bytes().is_err());
    candidate.postcondition = ControlPostcondition::ProbeUnavailable {
        reason: ProbeUnavailableReason::NoAdmissibleFrames,
    };
    candidate.target_camera_id = Some("sensor:front".to_owned());
    assert!(candidate.try_canonical_bytes().is_ok());
    assert_eq!(
        ControlOutcomeReceipt::from_canonical_bytes(&candidate.try_canonical_bytes()?)?,
        candidate
    );
    Ok(())
}
