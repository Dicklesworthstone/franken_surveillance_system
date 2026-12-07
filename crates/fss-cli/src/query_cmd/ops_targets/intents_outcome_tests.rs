#![forbid(unsafe_code)]
//! A retained command outcome is historical evidence, not a new effect or current-state claim.

use super::*;
use fss_core::json_input::{Value, parse_mcp_reply};
use fss_ipc::{ControlOutcomeReceipt, ManifestReloadRefusal, SnapshotUnavailableReason};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const SITE: &str = "site-control-outcomes";
const ROOT: &str = "control-outcome-projection-contract";

fn receipt(
    postcondition: ControlPostcondition,
) -> Result<ControlOutcomeReceipt, fss_core::ContractError> {
    let approval_digest = match &postcondition {
        ControlPostcondition::ManifestApplied { previous, active } => {
            manifest_reload_approval_digest(
                SITE,
                deployment_root_digest(Path::new(ROOT)),
                *previous,
                *active,
            )
        }
        ControlPostcondition::ManifestUnchanged { active } => manifest_reload_approval_digest(
            SITE,
            deployment_root_digest(Path::new(ROOT)),
            *active,
            *active,
        ),
        _ => ContentDigest::sha256(b"original approved intent"),
    };
    Ok(ControlOutcomeReceipt {
        operation_id: OperationId::parse("op:ctrl:original")?,
        approval_digest,
        target_camera_id: if postcondition.operation().requires_camera_id() {
            Some("sensor:front".to_owned())
        } else {
            None
        },
        observed_commit_sequence: 77,
        observed_history_root: ContentDigest::sha256(b"original owner history"),
        observed_state_root: ContentDigest::sha256(b"original owner state"),
        postcondition,
    })
}

fn context<'a>(
    anchor: &'a LedgerAnchor,
    principal: &'a PrincipalId,
    approval: ContentDigest,
) -> IntentCtx<'a> {
    IntentCtx {
        root: Path::new(ROOT),
        site_lineage: SITE,
        anchor,
        principal,
        approval: Some(approval),
    }
}

fn project(
    ctx: &IntentCtx<'_>,
    receipt: ControlOutcomeReceipt,
    recovered: bool,
) -> Result<IntentOutcome, OpsError> {
    camera_control_response(
        ctx,
        receipt.postcondition.operation(),
        receipt.target_camera_id.as_deref(),
        SITE,
        ContentDigest::sha256(b"present daemon descriptor"),
        receipt.approval_digest,
        ContentDigest::sha256(b"unchanged request key"),
        42,
        IpcResponse::ControlReplayedWithOutcome {
            request_id: 42,
            operation_id: receipt.operation_id.clone(),
            progress: RetainedControlProgress::SubsystemReturned,
            recovered,
            outcome: receipt.clone(),
        },
    )
}

#[test]
fn exact_reload_outcomes_are_historical_verified_results_across_restart() -> TestResult {
    let anchor = LedgerAnchor::genesis(SITE);
    let principal = PrincipalId::parse("principal:owner")?;
    let active = ContentDigest::sha256(b"approved active configuration");
    for postcondition in [
        ControlPostcondition::ManifestApplied {
            previous: ContentDigest::sha256(b"previous configuration"),
            active,
        },
        ControlPostcondition::ManifestUnchanged { active },
    ] {
        let receipt = receipt(postcondition)?;
        let ctx = context(&anchor, &principal, receipt.approval_digest);
        for recovered in [false, true] {
            let result = project(&ctx, receipt.clone(), recovered)?;
            let json = parse_mcp_reply(&result.payload_json)?;
            let fields = json.object().ok_or("outcome payload is not an object")?;
            assert_eq!(
                fields.get("semanticOutcomeKnown").and_then(Value::boolean),
                Some(true)
            );
            assert_eq!(
                fields
                    .get("semanticCompletionProved")
                    .and_then(Value::boolean),
                Some(true)
            );
            assert_eq!(
                fields.get("authorityChanged").and_then(Value::boolean),
                Some(false)
            );
            assert_eq!(
                fields.get("outcomeReceiptDigest").and_then(Value::text),
                Some(receipt.digest().to_text().as_str())
            );
            assert_eq!(
                fields.get("outcomeReceipt"),
                Some(&parse_mcp_reply(&receipt.to_json())?)
            );
            assert_eq!(
                result.anchor, anchor,
                "historical receipt must not masquerade as the current anchor"
            );
            assert_eq!(
                result.idempotency_key,
                ContentDigest::sha256(b"unchanged request key").to_text()
            );
            assert!(result.possibly_occurred.is_empty());
            assert!(result.proof_pointers.contains(&receipt.digest().to_text()));
            assert!(
                result
                    .proof_pointers
                    .contains(&receipt.observed_history_root.to_text())
            );
            assert!(
                result
                    .proof_pointers
                    .contains(&receipt.observed_state_root.to_text())
            );
            assert!(result.warnings.iter().any(|warning| {
                warning.contains("does not certify that the same state still holds now")
            }));
            assert_eq!(
                result.fingerprint,
                project(&ctx, receipt.clone(), recovered)?.fingerprint
            );
            if recovered {
                assert!(
                    result
                        .warnings
                        .iter()
                        .any(|warning| warning.contains("remains inert"))
                );
            }
        }
    }
    Ok(())
}

#[test]
fn known_refusal_and_unavailable_snapshot_do_not_claim_success() -> TestResult {
    let anchor = LedgerAnchor::genesis(SITE);
    let principal = PrincipalId::parse("principal:owner")?;
    for postcondition in [
        ControlPostcondition::ManifestRefused {
            active: ContentDigest::sha256(b"unchanged manifest"),
            candidate: Some(ContentDigest::sha256(b"changed candidate")),
            reason: ManifestReloadRefusal::GenerationChanged,
        },
        ControlPostcondition::SnapshotUnavailable {
            reason: SnapshotUnavailableReason::NoBufferedFrame,
        },
        ControlPostcondition::SnapshotUnavailable {
            reason: SnapshotUnavailableReason::RetentionBlocked,
        },
    ] {
        let receipt = receipt(postcondition)?;
        let ctx = context(&anchor, &principal, receipt.approval_digest);
        let result = project(&ctx, receipt.clone(), true)?;
        let json = parse_mcp_reply(&result.payload_json)?;
        let fields = json.object().ok_or("outcome payload is not an object")?;
        assert_eq!(
            fields.get("semanticOutcomeKnown").and_then(Value::boolean),
            Some(true)
        );
        assert_eq!(
            fields
                .get("semanticCompletionProved")
                .and_then(Value::boolean),
            Some(false)
        );
        assert_eq!(
            fields.get("outcomeReceipt"),
            Some(&parse_mcp_reply(&receipt.to_json())?)
        );
        assert!(
            result.possibly_occurred.is_empty(),
            "an explicit original refusal is a known outcome"
        );
        assert!(result.completed_note.contains(receipt.as_str()));
    }
    Ok(())
}

#[test]
fn foreign_or_malformed_outcome_preserves_original_retry_uncertainty() -> TestResult {
    let anchor = LedgerAnchor::genesis(SITE);
    let principal = PrincipalId::parse("principal:owner")?;
    let original = receipt(ControlPostcondition::ManifestApplied {
        previous: ContentDigest::sha256(b"before"),
        active: ContentDigest::sha256(b"approved after"),
    })?;
    let ctx = context(&anchor, &principal, original.approval_digest);
    let key = ContentDigest::sha256(b"original request key");
    for mutation in 0..9 {
        let mut foreign = original.clone();
        let mut progress = RetainedControlProgress::SubsystemReturned;
        match mutation {
            0 => foreign.operation_id = OperationId::parse("op:ctrl:unrelated")?,
            1 => foreign.approval_digest = ContentDigest::sha256(b"different approval"),
            2 => foreign.target_camera_id = Some("sensor:unapproved".into()),
            3 => {
                foreign.observed_history_root =
                    ContentDigest::parse(&format!("sha256:{}", "0".repeat(64)))?
            }
            4 => {
                foreign.postcondition = ControlPostcondition::ManifestApplied {
                    previous: ContentDigest::sha256(b"before"),
                    active: ContentDigest::sha256(b"unapproved after"),
                }
            }
            5 => {
                foreign.postcondition = ControlPostcondition::SnapshotUnavailable {
                    reason: SnapshotUnavailableReason::NoBufferedFrame,
                };
                foreign.target_camera_id = Some("sensor:front".into());
            }
            6 => {
                foreign.postcondition = ControlPostcondition::ManifestUnchanged {
                    active: ContentDigest::sha256(b"current but unapproved"),
                }
            }
            7 => progress = RetainedControlProgress::NeverStarted,
            _ => progress = RetainedControlProgress::CancelledBeforeExecution,
        }
        let result = camera_control_response(
            &ctx,
            BoundedControlOp::ReloadManifest,
            None,
            SITE,
            ContentDigest::sha256(b"descriptor"),
            original.approval_digest,
            key,
            42,
            IpcResponse::ControlReplayedWithOutcome {
                request_id: 42,
                operation_id: original.operation_id.clone(),
                progress,
                recovered: true,
                outcome: foreign,
            },
        );
        let Err(OpsError::ControlOutcomeUncertain {
            idempotency_key,
            approval_digest,
            input_anchor,
            ..
        }) = result
        else {
            return Err(
                format!("mutation {mutation} incorrectly certified a foreign outcome").into(),
            );
        };
        assert_eq!(idempotency_key, key);
        assert_eq!(approval_digest, original.approval_digest);
        assert_eq!(*input_anchor, anchor);
    }
    Ok(())
}

#[test]
fn new_outcome_changes_observation_fingerprint_without_changing_intent() -> TestResult {
    let anchor = LedgerAnchor::genesis(SITE);
    let principal = PrincipalId::parse("principal:owner")?;
    let receipt = receipt(ControlPostcondition::ManifestUnchanged {
        active: ContentDigest::sha256(b"manifest"),
    })?;
    let ctx = context(&anchor, &principal, receipt.approval_digest);
    let key = ContentDigest::sha256(b"unchanged request key");
    let prior = camera_control_response(
        &ctx,
        BoundedControlOp::ReloadManifest,
        None,
        SITE,
        ContentDigest::sha256(b"present daemon descriptor"),
        receipt.approval_digest,
        key,
        42,
        IpcResponse::ControlReplayed {
            request_id: 42,
            operation_id: receipt.operation_id.clone(),
            progress: RetainedControlProgress::SubsystemReturned,
            recovered: true,
        },
    )?;
    let verified = project(&ctx, receipt, true)?;
    assert_ne!(prior.fingerprint, verified.fingerprint);
    assert_eq!(prior.idempotency_key, verified.idempotency_key);
    assert!(!prior.possibly_occurred.is_empty());
    assert!(verified.possibly_occurred.is_empty());
    let prior_json = parse_mcp_reply(&prior.payload_json)?;
    let fields = prior_json
        .object()
        .ok_or("prior payload is not an object")?;
    assert_eq!(
        fields.get("semanticOutcomeKnown").and_then(Value::boolean),
        Some(false)
    );
    assert_eq!(
        fields
            .get("semanticCompletionProved")
            .and_then(Value::boolean),
        Some(false)
    );
    assert_eq!(fields.get("outcomeReceipt"), Some(&Value::Null));
    Ok(())
}

fn retained_snapshot() -> Result<ControlOutcomeReceipt, fss_core::ContractError> {
    receipt(ControlPostcondition::SnapshotRetained {
        source: fss_ipc::SnapshotSourceReceipt {
            root_id: "gop:sensor_front:2:9".to_owned(),
            media_chunk_digest: ContentDigest::sha256(b"source media chunk"),
            import_metadata_digest: ContentDigest::sha256(b"source canonical import"),
            frame_index: 3,
            sensor_id: fss_core::SensorId::parse("sensor:front")?,
            stream_id: fss_core::StreamId::parse("stream:front:2")?,
            stream_generation: 2,
            sequence: 41,
            host_receive_ns: i128::MAX,
            source_digest: ContentDigest::sha256(b"exact original encoded source"),
            source_bytes: 29,
            import_commit_sequence: 12,
        },
    })
}

#[test]
fn retained_snapshot_projects_exact_source_evidence_and_historical_success() -> TestResult {
    let anchor = LedgerAnchor::genesis(SITE);
    let principal = PrincipalId::parse("principal:owner")?;
    let original = retained_snapshot()?;
    let ctx = context(&anchor, &principal, original.approval_digest);
    let ControlPostcondition::SnapshotRetained { source } = &original.postcondition else {
        return Err("missing source fixture".into());
    };
    for recovered in [false, true] {
        let projected = project(&ctx, original.clone(), recovered)?;
        let json = parse_mcp_reply(&projected.payload_json)?;
        let fields = json.object().ok_or("snapshot result is not an object")?;
        assert_eq!(
            fields
                .get("semanticCompletionProved")
                .and_then(Value::boolean),
            Some(true)
        );
        assert_eq!(
            fields.get("semanticOutcomeKnown").and_then(Value::boolean),
            Some(true)
        );
        assert_eq!(
            fields.get("authorityChanged").and_then(Value::boolean),
            Some(false)
        );
        assert_eq!(
            fields.get("outcomeReceipt"),
            Some(&parse_mcp_reply(&original.to_json())?)
        );
        assert_eq!(projected.anchor, anchor);
        assert!(projected.possibly_occurred.is_empty());
        for digest in [
            source.source_digest,
            source.media_chunk_digest,
            source.import_metadata_digest,
        ] {
            assert!(projected.proof_pointers.contains(&digest.to_text()));
        }
        assert!(projected.warnings.iter().any(|warning| {
            warning.contains("does not certify that the same state still holds now")
        }));
    }
    Ok(())
}

#[test]
fn source_identity_changes_observation_fingerprint_without_changing_the_original_key() -> TestResult
{
    let anchor = LedgerAnchor::genesis(SITE);
    let principal = PrincipalId::parse("principal:owner")?;
    let original = retained_snapshot()?;
    let ctx = context(&anchor, &principal, original.approval_digest);
    let mut other = original.clone();
    let ControlPostcondition::SnapshotRetained { source } = &mut other.postcondition else {
        return Err("missing source fixture".into());
    };
    source.sequence += 1;
    source.source_digest = ContentDigest::sha256(b"different source under same intent");
    let original_result = project(&ctx, original.clone(), false)?;
    let other_result = project(&ctx, other, false)?;
    assert_ne!(original_result.fingerprint, other_result.fingerprint);
    assert_eq!(
        original_result.idempotency_key,
        other_result.idempotency_key
    );
    assert_eq!(
        original_result.fingerprint,
        project(&ctx, original, false)?.fingerprint
    );
    Ok(())
}

#[test]
fn snapshot_wrong_camera_or_future_import_keeps_original_submission_uncertain() -> TestResult {
    let anchor = LedgerAnchor::genesis(SITE);
    let principal = PrincipalId::parse("principal:owner")?;
    let original = retained_snapshot()?;
    let ctx = context(&anchor, &principal, original.approval_digest);
    let key = ContentDigest::sha256(b"unchanged request key");
    for mutation in 0..2 {
        let mut foreign = original.clone();
        let ControlPostcondition::SnapshotRetained { source } = &mut foreign.postcondition else {
            return Err("missing source fixture".into());
        };
        if mutation == 0 {
            source.sensor_id = fss_core::SensorId::parse("sensor:foreign")?;
        } else {
            source.import_commit_sequence = foreign.observed_commit_sequence + 1;
        }
        let result = project(&ctx, foreign, true);
        let Err(OpsError::ControlOutcomeUncertain {
            idempotency_key, ..
        }) = result
        else {
            return Err("foreign snapshot evidence was accepted".into());
        };
        assert_eq!(idempotency_key, key);
    }
    Ok(())
}
