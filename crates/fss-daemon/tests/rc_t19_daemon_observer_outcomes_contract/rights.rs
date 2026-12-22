#![forbid(unsafe_code)]
//! Retained evidence stays at its original position. Permission to disclose it can change.

use super::*;
use fss_reference::agent_orient::{
    HistoryPosition, OrientError, orient_deployment_with_advisories,
};
use fss_reference::ingest::privacy_mask::binding_digest;

const EXPIRY: i128 = BASE_UNIX_NS + 10 * NS_PER_SEC;
const OTHER: &str = "SEPARATE_SOURCE_STILL_VISIBLE";

fn open_watch(
    root: &Path,
    sensor: &SensorId,
    now: i128,
    enabled: bool,
) -> TestResult<DaemonSupervisor> {
    let mut manifest = build_manifest(root, sensor)?;
    if enabled {
        manifest
            .semantic_observer
            .as_mut()
            .ok_or("no observer")?
            .watch_contracts[0]
            .rights_lease_expires_at_ns = Some(u64::try_from(EXPIRY)?);
    } else {
        manifest.semantic_observer = None;
    }
    Ok(start_with_manifest(root, sensor, now, manifest)?.0)
}

fn beat(sensor: &SensorId, seq: u64) -> TestResult<ObserverSupervisorEvent> {
    let label = if seq == 1 {
        WITHHELD_BEAT_CANARY
    } else {
        OTHER
    };
    build_beat_event(
        sensor,
        "obs:offline-session",
        1,
        seq,
        FrameInput::Unattached(
            ContentDigest::sha256(label.as_bytes()),
            binding_digest(None),
        ),
        ProvenanceClass::Derived,
        None,
        label,
        None,
        BASE_UNIX_NS + NS_PER_SEC,
    )
}

fn head(root: &Path) -> TestResult<HistoryPosition> {
    Ok(DeploymentHistory::read_metadata_bounded(root, &OrientLimits::default())?.head())
}

fn assert_visibility(root: &Path, at: HistoryPosition, expected: &[bool]) -> TestResult {
    let limits = OrientLimits::default();
    let log = root.join("state").join(OBSERVER_OUTCOMES_FILENAME);
    let before = fs::read(&log)?;
    let mut anchor = None;
    for hist in [
        DeploymentHistory::read_metadata_bounded(root, &limits)?,
        DeploymentHistory::read(root, &limits)?,
    ] {
        let snap = hist.snapshot_at(at)?;
        assert_eq!(snap.position, at);
        // Writer visibility depends on the filesystem. Exercise an attention
        // finding even on hosts that can identify the writer conclusively.
        let mut attention = snap.clone();
        attention.doctor_inspected = true;
        attention.doctor_verdict = fss_reference::doctor::DoctorVerdict::AttentionRequired;
        let request = OrientRequest {
            view: AgentView::Pulse,
            principal: PrincipalId::parse("principal:viewer-readonly")?,
            budget_tokens: None,
        };
        let pulse = orient_deployment(&attention, &request, &limits)?;
        for warnings in [None, Some([].as_slice())] {
            // Separate an unavailable advisory store from a successful empty read.
            // Neither can remove a coverage limit, a refusal, or the protected world.
            let read = |budget_tokens| {
                orient_deployment_with_advisories(
                    &attention,
                    &OrientRequest {
                        budget_tokens: Some(budget_tokens),
                        ..request.clone()
                    },
                    &limits,
                    warnings,
                )
            };
            let maximum = u64::from(AgentView::Pulse.maximum_tokens());
            let full = read(maximum)?;
            full.publication.verify()?;
            let floor = full.publication.required_context_tokens()?;
            assert!((1..=maximum).contains(&floor));
            let tight = read(floor)?;
            tight.publication.verify()?;
            assert_eq!(tight.consumed.tokens, floor);
            assert_eq!(tight.anchor_token, pulse.anchor_token);
            let pack = &tight.publication.context_pack;
            let world = pack
                .items
                .iter()
                .find(|i| i.item_id == "context:world:world:site:protected-worlds")
                .ok_or("missing protected summary")?;
            assert!(world.basis.contains("claim:coverage:site"));
            assert!(world.basis.contains("claim:deployment:events"));
            let carrier = pack
                .items
                .iter()
                .find(|i| i.item_id == "context:epistemic:claim:coverage:site")
                .ok_or("missing coverage boundary")?;
            let summary = tight
                .capsule()
                .frame
                .world_envelope
                .adversarial_residuals
                .iter()
                .find(|w| w.world_id == "world:site:protected-worlds")
                .ok_or("missing protected world")?;
            let [root] = summary.evidence.as_slice() else {
                return Err("expected a single coverage root".into());
            };
            assert_eq!(world.basis, summary.claim_ids);
            assert_eq!(carrier.basis.len(), 1);
            assert!(carrier.basis.contains(&root.to_text()));
            let handles = &tight.publication.compression_receipt.expansion_handles;
            assert!(!handles.is_empty());
            assert!(handles.iter().all(|handle| {
                let cost = &handle.estimated_cost;
                cost.tokens > 0 && cost.bytes > 0 && cost.storage_operations > 0
            }));
            for budget in [floor - 1, maximum + 1] {
                assert!(matches!(
                    read(budget),
                    Err(OrientError::ContextBudgetExceeded {
                        view: AgentView::Pulse, budget_tokens
                    }) if budget_tokens == budget
                ));
            }
        }
        pulse.publication.verify()?;
        assert!(pulse.consumed.tokens <= u64::from(AgentView::Pulse.maximum_tokens()));
        let items = &pulse.publication.context_pack.items;
        assert!(items.iter().any(|item| item.kind == "at_risk"
            && item.content.contains("attention_required")
            && item.epistemic_state == KnowledgeState::Indeterminate));
        assert!(items.iter().any(|item| item.item_id
            == "context:epistemic:claim:observer:redacted"
            && item.epistemic_state == KnowledgeState::Redacted));
        assert!(items.iter().any(|item| item.kind == "protected_world"));
        assert!(
            items
                .iter()
                .any(|item| item.kind == "frame" && item.content.contains("memory unavailable"))
        );
        let outcomes = snap.observer_outcomes.as_ref().ok_or("missing observer")?;
        assert!(
            outcomes
                .records
                .iter()
                .all(|r| r.anchor_commit_sequence <= at.commit_sequence)
        );
        let beats = outcomes
            .records
            .iter()
            .filter(|r| r.kind == ObserverOutcomeKind::BeatDerived)
            .collect::<Vec<_>>();
        assert_eq!(beats.len(), expected.len());
        for (principal, operator) in [
            ("principal:local-operator", true),
            ("principal:viewer-readonly", false),
        ] {
            for view in [AgentView::Brief, AgentView::EpistemicMap, AgentView::Pulse] {
                let orientation = orient_deployment(
                    &snap,
                    &OrientRequest {
                        view,
                        principal: PrincipalId::parse(principal)?,
                        budget_tokens: None,
                    },
                    &limits,
                )?;
                assert_eq!(
                    anchor.get_or_insert_with(|| orientation.anchor_token.clone()),
                    &orientation.anchor_token
                );
                let cells = &orientation.capsule().frame.knowledge_cells;
                let heartbeat = view == AgentView::Pulse;
                if heartbeat {
                    assert_eq!(
                        cells
                            .iter()
                            .any(|c| c.claim_id() == "claim:observer:redacted"
                                && c.knowledge_state() == KnowledgeState::Redacted),
                        !operator || expected.contains(&false),
                    );
                }
                for (i, (rec, visible)) in beats.iter().zip(expected).enumerate() {
                    let label = [WITHHELD_BEAT_CANARY, OTHER][i];
                    let allowed = operator && *visible;
                    if !allowed {
                        for digest in [rec.source_frame_digest, rec.receipt_digest]
                            .into_iter()
                            .flatten()
                        {
                            assert!(
                                !orientation.proof_roots().contains(&digest),
                                "withheld evidence in proof roots"
                            );
                            assert!(
                                cells.iter().all(|c| c
                                    .evidence()
                                    .iter()
                                    .all(|item| item.digest != digest)
                                    && !c.disclosable_statement().contains(&digest.to_text()))
                            );
                        }
                    }
                    if heartbeat {
                        assert!(
                            cells
                                .iter()
                                .all(|c| !c.disclosable_statement().contains(label))
                        );
                        continue;
                    }
                    let id = format!(
                        "claim:observer:{}:s{}",
                        rec.sensor_id.as_str(),
                        rec.record_seq
                    );
                    let cell = cells
                        .iter()
                        .find(|c| c.claim_id() == id)
                        .ok_or("beat cell missing")?;
                    assert_eq!(
                        cells
                            .iter()
                            .any(|c| c.disclosable_statement().contains(label)),
                        allowed,
                        "wrong visibility for {principal} beat {i}"
                    );
                    if !allowed {
                        assert_eq!(cell.knowledge_state(), KnowledgeState::Redacted);
                        assert!(cell.evidence().is_empty());
                        let reason = if *visible {
                            RedactionReason::CapabilityProjection
                        } else {
                            RedactionReason::PrivacyProjection
                        };
                        assert!(
                            matches!(cell.state_basis(),Some(KnowledgeStateBasis::Redaction(m)) if m.reason==reason)
                        );
                    } else {
                        assert!(
                            orientation
                                .proof_roots()
                                .contains(&rec.source_frame_digest.ok_or("no source")?)
                        );
                    }
                }
            }
        }
    }
    assert_eq!(fs::read(log)?, before);
    Ok(())
}

#[test]
fn native_pack_deletion_refuses_a_queued_beat_without_an_observer_marker() -> TestResult {
    let dir = TempDir::new("native-delete-admission")?;
    let root = dir.path();
    let sensor = SensorId::parse("sensor:front-entry")?;
    let mut sup = open_watch(root, &sensor, BASE_UNIX_NS, true)?;
    let queued = beat(&sensor, 1)?;
    let at = head(root)?;
    delete_first_source(&sup, &sensor)?;
    sup.consume_observer_events(vec![queued], EXPIRY - 1)?;
    assert_eq!(head(root)?, at);
    let record = sup
        .observer_outcomes()
        .records
        .last()
        .ok_or("missing refusal")?;
    assert_eq!(record.kind, ObserverOutcomeKind::StaleOrLateOutputRejected);
    assert_eq!(
        record.invalidator,
        Some(ObserverOutcomeInvalidator::SourceDeleted)
    );
    assert!(
        !root
            .join("state")
            .join(OBSERVER_OUTCOMES_STAGING_FILENAME)
            .exists()
    );
    assert_eq!(sup.shutdown_graceful()?.leaked_obligations, 0);
    Ok(())
}

fn delete_first_source(sup: &DaemonSupervisor, sensor: &SensorId) -> TestResult {
    use fss_core::TimestampNs;
    use fss_pack::{RetentionCandidate, RetentionPlanOutcome, RetentionRingConfig, plan_retention};
    let source = ContentDigest::sha256(WITHHELD_BEAT_CANARY.as_bytes());
    let candidate = RetentionCandidate {
        import_id: "fixture:expired-observer-frame".to_owned(),
        sensor_id: sensor.as_str().to_owned(),
        capture_end_ns: TimestampNs(0),
        byte_size: 1,
        object_digests: vec![source],
        is_derived_proxy: false,
        held_by: Vec::new(),
        active_obligation_ids: Vec::new(),
        active_event_ids: Vec::new(),
    };
    let config = RetentionRingConfig::new(1, 67_108_864, 67_108_864, 75, 95)?;
    let RetentionPlanOutcome::Evict(batch) =
        plan_retention(&config, &[candidate], TimestampNs(10))?
    else {
        return Err("expected logical deletion".into());
    };
    let proof = sup
        .storage()
        .pack_store()
        .commit_eviction_tombstones(&batch, None)?;
    assert!(proof.covers_digest(&source));
    Ok(())
}

#[test]
fn native_pack_deletion_clamps_prior_detail_and_a_torn_log_refuses_readback() -> TestResult {
    let dir = TempDir::new("native-delete-readback")?;
    let root = dir.path();
    let sensor = SensorId::parse("sensor:front-entry")?;
    let mut sup = open_watch(root, &sensor, BASE_UNIX_NS, true)?;
    sup.consume_observer_events(vec![beat(&sensor, 1)?, beat(&sensor, 2)?], EXPIRY - 1)?;
    let at = head(root)?;
    let history = DeploymentHistory::read_metadata_bounded(root, &OrientLimits::default())?;
    delete_first_source(&sup, &sensor)?;
    assert_eq!(sup.shutdown_graceful()?.leaked_obligations, 0);
    assert_visibility(root, at, &[false, true])?;
    let log = root.join("objects/roots/object-tombstones.fssr");
    let original = fs::metadata(&log)?.len();
    fs::OpenOptions::new()
        .append(true)
        .open(&log)?
        .write_all(&[1])?;
    assert!(
        history.snapshot_at(at).is_err(),
        "cached history trusted a torn log"
    );
    assert_eq!(fs::metadata(&log)?.len(), original + 1);
    Ok(())
}

#[test]
fn historical_source_withdrawal_does_not_hide_the_other_source() -> TestResult {
    let dir = TempDir::new("history-source")?;
    let root = dir.path();
    let sensor = SensorId::parse("sensor:front-entry")?;
    let mut sup = open_watch(root, &sensor, BASE_UNIX_NS, true)?;
    assert_eq!(
        sup.consume_observer_events(vec![beat(&sensor, 1)?, beat(&sensor, 2)?], EXPIRY - 2)?,
        2
    );
    let at = head(root)?;
    assert_visibility(root, at, &[true, true])?;
    sup.record_observer_source_deletion(
        &sensor,
        ContentDigest::sha256(WITHHELD_BEAT_CANARY.as_bytes()),
        EXPIRY - 1,
    )?;
    assert_visibility(root, head(root)?, &[false, true])?;
    sup.step_tick(EXPIRY - 1)?;
    assert!(
        sup.observer_outcomes()
            .records
            .iter()
            .any(|r| r.kind == ObserverOutcomeKind::CameraReset)
    );
    assert_visibility(root, head(root)?, &[false, true])?;
    assert_visibility(root, at, &[false, true])?;
    assert_eq!(sup.shutdown_graceful()?.leaked_obligations, 0);
    let mut sup = open_watch(root, &sensor, EXPIRY - 1, true)?;
    // Same reset spelling and recycled worker epoch, different authority.
    // A new revocation must not inherit the earlier deletion's narrower scope.
    let (memory_epoch, mask_epoch) = sup
        .trigger_observer_reset(
            sensor.as_str(),
            ObserverResetReason::PolicyRevokedOrDeleted,
            EXPIRY - 1,
        )
        .ok_or("missing reset barrier")?;
    sup.step_tick(EXPIRY - 1)?;
    let resets = sup
        .observer_outcomes()
        .records
        .iter()
        .filter(|r| {
            r.kind == ObserverOutcomeKind::CameraReset
                && r.memory_epoch == memory_epoch
                && r.mask_epoch == mask_epoch
        })
        .map(|r| r.invalidator)
        .collect::<Vec<_>>();
    assert_eq!(
        resets,
        [
            Some(ObserverOutcomeInvalidator::SessionReset),
            Some(ObserverOutcomeInvalidator::PrivacyRevoked)
        ]
    );
    let duplicate = ObserverSupervisorEvent::CameraReset {
        sensor_id: sensor.as_str().to_owned(),
        reason: ObserverResetReason::PolicyRevokedOrDeleted,
        memory_epoch,
        mask_epoch,
    };
    assert_eq!(sup.consume_observer_events(vec![duplicate], EXPIRY - 1)?, 0);
    assert_eq!(sup.shutdown_graceful()?.leaked_obligations, 0);
    assert_visibility(root, at, &[false, false])
}

#[test]
fn disconnected_lease_expiry_withdraws_detail_once_and_survives_restart() -> TestResult {
    let dir = TempDir::new("quiet-lease")?;
    let root = dir.path();
    let sensor = SensorId::parse("sensor:front-entry")?;
    let mut sup = open_watch(root, &sensor, BASE_UNIX_NS, true)?;
    sup.consume_observer_events(vec![beat(&sensor, 1)?], EXPIRY - 1)?;
    let at = head(root)?;
    assert_visibility(root, at, &[true])?;
    let cached = DeploymentHistory::read_metadata_bounded(root, &OrientLimits::default())?;
    cached.snapshot_at(at)?;
    sup.step_tick(EXPIRY)?;
    assert!(matches!(
        cached.snapshot_at(at),
        Err(fss_reference::agent_orient::DeploymentReadError::Unreadable { reason })
            if reason.contains("reopen")
    ));
    assert_visibility(root, at, &[false])?;
    sup.step_tick(EXPIRY + 1)?;
    assert_eq!(sup.shutdown_graceful()?.leaked_obligations, 0);
    let sup = open_watch(root, &sensor, EXPIRY + 2, true)?;
    let markers = sup
        .observer_outcomes()
        .records
        .iter()
        .filter(|r| r.invalidator == Some(ObserverOutcomeInvalidator::LeaseExpired))
        .count();
    assert_eq!(markers, 1);
    assert_eq!(sup.shutdown_graceful()?.leaked_obligations, 0);
    assert_visibility(root, at, &[false])
}

#[test]
fn delayed_adjudication_cannot_acquire_the_new_camera_epoch() -> TestResult {
    let dir = TempDir::new("delayed-adjudication")?;
    let sensor = SensorId::parse("sensor:front-entry")?;
    let mut sup = open_watch(dir.path(), &sensor, BASE_UNIX_NS, true)?;
    let original = sup.observer_memory_epoch(&sensor).ok_or("missing epoch")?;
    let (current, _) = sup
        .observer_reset_handle()
        .trigger_camera_reset(sensor.as_str(), ObserverResetReason::CoverageGap)
        .ok_or("missing reset")?;
    assert_eq!(current, original + 1);
    for epoch in [original, current + 1, current] {
        let result = ObserverAdjudicationResult {
            request_id: format!("adj:delayed-{epoch}"),
            sensor_id: sensor.as_str().to_owned(),
            memory_epoch: epoch,
            case_id: "case:delayed".to_owned(),
            case_witness_digest: ContentDigest::sha256(b"delayed-witness"),
            world_id: "world:observer:sensor:front-entry".to_owned(),
            billable_micro_usd: 10,
            billable_tokens: 20,
            reasoning_tokens_unbilled: 0,
            accepted: true,
            error_id: None,
            transcript_capsule_digest: None,
            transcript_omission_reason: Some("no_transcript".to_owned()),
            recommended_action: Some("advisory".to_owned()),
        };
        sup.consume_observer_events(
            vec![ObserverSupervisorEvent::AdjudicationCompleted(result)],
            EXPIRY - 1,
        )?;
        let row = sup
            .observer_outcomes()
            .records
            .last()
            .ok_or("missing outcome")?;
        assert_eq!(row.memory_epoch, epoch);
        if epoch == current {
            assert_eq!(row.kind, ObserverOutcomeKind::AdjudicationDerived);
        } else {
            assert_eq!(row.kind, ObserverOutcomeKind::StaleOrLateOutputRejected);
            assert_eq!(
                row.invalidator,
                Some(ObserverOutcomeInvalidator::SessionReset)
            );
            assert!(row.observer_recommended_action.is_none());
            assert!(row.case_witness_digest.is_none());
        }
    }
    assert_eq!(sup.shutdown_graceful()?.leaked_obligations, 0);
    Ok(())
}

#[test]
fn removed_watch_refuses_delayed_output_and_redacts_prior_detail_on_reopen() -> TestResult {
    let dir = TempDir::new("removed-watch")?;
    let root = dir.path();
    let sensor = SensorId::parse("sensor:front-entry")?;
    let mut sup = open_watch(root, &sensor, BASE_UNIX_NS, true)?;
    sup.consume_observer_events(vec![beat(&sensor, 1)?], EXPIRY - 3)?;
    let at = head(root)?;
    assert_eq!(sup.shutdown_graceful()?.leaked_obligations, 0);
    let mut sup = open_watch(root, &sensor, EXPIRY - 2, false)?;
    let invalidated = sup
        .observer_outcomes()
        .records
        .iter()
        .any(|r| r.invalidator == Some(ObserverOutcomeInvalidator::PrivacyRevoked));
    let adj = ObserverSupervisorEvent::AdjudicationCompleted(ObserverAdjudicationResult {
        request_id: "adj:removed-watch".to_owned(),
        memory_epoch: 1,
        sensor_id: sensor.as_str().to_owned(),
        case_id: "case:removed-watch".to_owned(),
        case_witness_digest: ContentDigest::sha256(b"witness-before-removal"),
        world_id: "world:observer:sensor:front-entry".to_owned(),
        billable_micro_usd: 0,
        billable_tokens: 0,
        reasoning_tokens_unbilled: 0,
        accepted: true,
        error_id: None,
        transcript_capsule_digest: None,
        transcript_omission_reason: Some("no_transcript".to_owned()),
        recommended_action: None,
    });
    sup.consume_observer_events(vec![beat(&sensor, 2)?, adj], EXPIRY - 1)?;
    assert!(
        sup.observer_outcomes()
            .records
            .iter()
            .any(|r| r.kind == ObserverOutcomeKind::StaleOrLateOutputRejected
                && r.invalidator == Some(ObserverOutcomeInvalidator::PrivacyRevoked)
                && r.session_id == "adj:removed-watch")
    );
    assert!(
        !sup.observer_outcomes()
            .records
            .iter()
            .any(|r| r.kind == ObserverOutcomeKind::AdjudicationDerived)
    );
    assert_eq!(
        sup.observer_outcomes()
            .records
            .iter()
            .filter(|r| r.kind == ObserverOutcomeKind::BeatDerived)
            .count(),
        1
    );
    assert!(
        invalidated,
        "missing invalidation before first post-restart output"
    );
    assert_eq!(sup.shutdown_graceful()?.leaked_obligations, 0);
    assert_visibility(root, at, &[false])
}

#[test]
fn a_clock_rollback_cannot_renew_a_lease_for_delayed_output() -> TestResult {
    let dir = TempDir::new("rollback")?;
    let sensor = SensorId::parse("sensor:front-entry")?;
    let mut sup = open_watch(dir.path(), &sensor, BASE_UNIX_NS, true)?;
    sup.step_observer_worker_only(EXPIRY);
    sup.consume_observer_events(vec![beat(&sensor, 1)?], EXPIRY - 1)?;
    assert!(
        sup.observer_outcomes()
            .records
            .iter()
            .any(|r| r.kind == ObserverOutcomeKind::StaleOrLateOutputRejected
                && r.invalidator == Some(ObserverOutcomeInvalidator::LeaseExpired))
    );
    assert_eq!(sup.shutdown_graceful()?.leaked_obligations, 0);
    Ok(())
}

#[test]
fn an_inconsistent_receipt_cannot_borrow_a_watched_sensor() -> TestResult {
    let dir = TempDir::new("misrouted")?;
    let sensor = SensorId::parse("sensor:front-entry")?;
    let mut sup = open_watch(dir.path(), &sensor, BASE_UNIX_NS, true)?;
    let mut events = Vec::new();
    for seq in 1..=6 {
        let mut event = beat(&sensor, seq)?;
        let ObserverSupervisorEvent::BeatAccepted { beat, .. } = &mut event else {
            return Err("expected beat".into());
        };
        let receipt = beat.receipt.as_mut().ok_or("expected receipt")?;
        match seq {
            1 => receipt.sensor_id = SensorId::parse("sensor:other")?,
            2 => receipt.session_id = "obs:foreign-session".to_owned(),
            3 => receipt.memory_epoch += 1,
            4 => receipt.mask_binding_digest = ContentDigest::sha256(b"foreign-mask"),
            5 => receipt.egress_extra_mask_digest = ContentDigest::sha256(b"foreign-extra"),
            _ => receipt.osd_ignore_digest = ContentDigest::sha256(b"foreign-osd"),
        }
        receipt.validate()?;
        events.push(event);
    }
    sup.consume_observer_events(events, EXPIRY - 1)?;
    assert_eq!(
        sup.observer_outcomes()
            .records
            .iter()
            .filter(|r| r.kind == ObserverOutcomeKind::StaleOrLateOutputRejected)
            .count(),
        6
    );
    assert!(
        !sup.observer_outcomes()
            .records
            .iter()
            .any(|r| r.kind == ObserverOutcomeKind::BeatDerived)
    );
    assert_eq!(sup.shutdown_graceful()?.leaked_obligations, 0);
    Ok(())
}

#[test]
fn continuity_cold_mask_refuses_a_delayed_beat_without_revoking_the_current_watch() -> TestResult {
    let dir = TempDir::new("retained-mask")?;
    let sensor = SensorId::parse("sensor:front-entry")?;
    let policy = PrivacyMaskPolicy::new(sensor.clone(), [32, 32], &[[0, 0, 8, 8]])?;
    let (mut sup, _) = start_supervisor(dir.path(), &sensor, BASE_UNIX_NS)?;
    sup.declare_privacy_mask(&policy, BASE_UNIX_NS + 1)?;
    let mut valid = beat(&sensor, 1)?;
    let ObserverSupervisorEvent::BeatAccepted { beat: inner, .. } = &mut valid else {
        return Err("expected a beat".into());
    };
    inner.mask_binding_digest = binding_digest(Some(policy.digest()));
    inner
        .receipt
        .as_mut()
        .ok_or("missing receipt")?
        .mask_binding_digest = inner.mask_binding_digest;
    sup.consume_observer_events(vec![valid], BASE_UNIX_NS + NS_PER_SEC)?;
    let at = head(dir.path())?;
    assert_visibility(dir.path(), at, &[true])?;
    assert_eq!(sup.shutdown_graceful()?.leaked_obligations, 0);

    let now = BASE_UNIX_NS + 2 * NS_PER_SEC;
    let (mut reopened, _) = start_supervisor(dir.path(), &sensor, now)?;
    let before = head(dir.path())?;
    reopened.consume_observer_events(vec![beat(&sensor, 2)?], now + 1)?;
    assert_eq!(head(dir.path())?, before);
    let rejected = reopened
        .observer_outcomes()
        .records
        .last()
        .ok_or("no record")?;
    assert_eq!(
        rejected.kind,
        ObserverOutcomeKind::StaleOrLateOutputRejected
    );
    assert!(rejected.summary_tag.contains("stale_mask_binding"));
    assert_visibility(dir.path(), at, &[true])?;
    // The owner actually rotates the policy, still before a camera tick.
    let next = PrivacyMaskPolicy::new(sensor.clone(), [32, 32], &[[0, 0, 16, 16]])?;
    reopened.declare_privacy_mask(&next, now + 2)?;
    assert_visibility(dir.path(), at, &[false])?;
    assert_eq!(reopened.shutdown_graceful()?.leaked_obligations, 0);
    Ok(())
}

#[test]
fn continuity_first_mask_after_restart_withdraws_the_unmasked_prefix_immediately() -> TestResult {
    let dir = TempDir::new("first-mask")?;
    let sensor = SensorId::parse("sensor:front-entry")?;
    let (mut sup, _) = start_supervisor(dir.path(), &sensor, BASE_UNIX_NS)?;
    sup.consume_observer_events(vec![beat(&sensor, 1)?], BASE_UNIX_NS + NS_PER_SEC)?;
    let at = head(dir.path())?;
    assert_eq!(sup.shutdown_graceful()?.leaked_obligations, 0);
    let now = BASE_UNIX_NS + 2 * NS_PER_SEC;
    let (mut reopened, _) = start_supervisor(dir.path(), &sensor, now)?;
    assert_visibility(dir.path(), at, &[true])?;
    let next = PrivacyMaskPolicy::new(sensor.clone(), [32, 32], &[[0, 0, 8, 8]])?;
    reopened.declare_privacy_mask(&next, now + 1)?;
    assert_visibility(dir.path(), at, &[false])?;
    assert_eq!(reopened.shutdown_graceful()?.leaked_obligations, 0);
    Ok(())
}

#[test]
fn continuity_restart_repairs_a_mask_commit_missing_its_observer_marker() -> TestResult {
    let dir = TempDir::new("interrupted-mask")?;
    let sensor = SensorId::parse("sensor:front-entry")?;
    let (mut sup, _) = start_supervisor(dir.path(), &sensor, BASE_UNIX_NS)?;
    sup.consume_observer_events(vec![beat(&sensor, 1)?], BASE_UNIX_NS + NS_PER_SEC)?;
    let at = head(dir.path())?;
    let path = dir.path().join("state").join(OBSERVER_OUTCOMES_FILENAME);
    let before = fs::read(&path)?;
    let limits = OrientLimits::default();
    let cached = [
        DeploymentHistory::read_metadata_bounded(dir.path(), &limits)?,
        DeploymentHistory::read(dir.path(), &limits)?,
    ];
    for history in &cached {
        history.snapshot_at(at)?;
    }
    let policy = PrivacyMaskPolicy::new(sensor.clone(), [32, 32], &[[0, 0, 8, 8]])?;
    sup.declare_privacy_mask(&policy, BASE_UNIX_NS + 2 * NS_PER_SEC)?;
    let original = sup
        .observer_outcomes()
        .records
        .last()
        .ok_or("no marker")?
        .clone();
    let original_id = original.linked_event_id.as_ref().ok_or("no event")?;
    let event = sup
        .storage()
        .projection()
        .try_snapshot_latest()?
        .get_event(original_id)
        .ok_or("missing original event")?
        .clone();
    assert_eq!(sup.shutdown_graceful()?.leaked_obligations, 0);
    // Recreate a power loss after publishing the new policy but before the
    // observer sidecar replacement. Leave the canonical ledger intact.
    fs::write(&path, before)?;
    // A read-only operator must be protected before recovery gets any
    // opportunity to append the missing withdrawal.
    for history in &cached {
        assert!(
            matches!(
                history.snapshot_at(at),
                Err(fss_reference::agent_orient::DeploymentReadError::Unreadable { reason })
                    if reason.contains("reopen")
            ),
            "cached reader trusted a stale observer file after a canonical mask change"
        );
    }
    assert_visibility(dir.path(), at, &[false])?;
    let mut repaired = None;
    for step in [3, 4] {
        let (reopened, _) =
            start_supervisor(dir.path(), &sensor, BASE_UNIX_NS + step * NS_PER_SEC)?;
        assert_eq!(
            reopened
                .observer_outcomes()
                .records
                .iter()
                .filter(|r| r.kind == ObserverOutcomeKind::InvalidationMarker
                    && r.invalidator == Some(ObserverOutcomeInvalidator::PrivacyMaskRotated))
                .count(),
            1
        );
        let marker = reopened
            .observer_outcomes()
            .records
            .last()
            .ok_or("no repair")?;
        assert_eq!(marker.record_seq, original.record_seq + 1);
        assert_ne!(marker.linked_event_id, original.linked_event_id);
        let latest = reopened.storage().projection().try_snapshot_latest()?;
        assert_eq!(latest.get_event(original_id), Some(&event));
        assert!(
            latest
                .get_event(marker.linked_event_id.as_ref().ok_or("no repair event")?)
                .is_some()
        );
        let ledger = fs::read(&path)?;
        assert_eq!(repaired.get_or_insert_with(|| ledger.clone()), &ledger);
        assert_visibility(dir.path(), at, &[false])?;
        assert_eq!(reopened.shutdown_graceful()?.leaked_obligations, 0);
    }
    Ok(())
}

#[test]
fn continuity_redeclaring_the_same_mask_preserves_current_detail() -> TestResult {
    let dir = TempDir::new("same-mask")?;
    let sensor = SensorId::parse("sensor:front-entry")?;
    let policy = PrivacyMaskPolicy::new(sensor.clone(), [32, 32], &[[0, 0, 8, 8]])?;
    let (mut sup, _) = start_supervisor(dir.path(), &sensor, BASE_UNIX_NS)?;
    let now = BASE_UNIX_NS + NS_PER_SEC;
    sup.declare_privacy_mask(&policy, now)?;
    let event = build_beat_event(
        &sensor,
        "obs:same-mask",
        1,
        1,
        FrameInput::Unattached(
            ContentDigest::sha256(b"same-policy-frame"),
            binding_digest(Some(policy.digest())),
        ),
        ProvenanceClass::Derived,
        None,
        WITHHELD_BEAT_CANARY,
        None,
        now + 1,
    )?;
    sup.consume_observer_events(vec![event], now + 1)?;
    let at = head(dir.path())?;
    sup.declare_privacy_mask(&policy, now + 2)?;
    assert_visibility(dir.path(), at, &[true])?;
    assert_eq!(sup.shutdown_graceful()?.leaked_obligations, 0);
    Ok(())
}

#[test]
fn continuity_provider_restart_reserves_memory_beyond_retained_resets() -> TestResult {
    let dir = TempDir::new("provider-memory")?;
    let sensor = SensorId::parse("sensor:front-entry")?;
    let (mut sup, _) = start_supervisor(dir.path(), &sensor, BASE_UNIX_NS)?;
    let now = BASE_UNIX_NS + NS_PER_SEC;
    let (closed, _) = sup
        .trigger_observer_reset(sensor.as_str(), ObserverResetReason::CoverageGap, now)
        .ok_or("missing reset")?;
    sup.step_tick(now)?;
    assert_eq!(sup.shutdown_graceful()?.leaked_obligations, 0);

    let mut manifest = build_manifest(dir.path(), &sensor)?;
    manifest
        .semantic_observer
        .as_mut()
        .ok_or("no observer")?
        .watch_contracts[0]
        .mode = ObserverOperatingMode::InvestigationOnDemand;
    let (mut resumed, _) = start_with_manifest(dir.path(), &sensor, now + 1, manifest.clone())?;
    // No investigation or camera tick. The worker must have its new epoch
    // before it can open any transport, even for a reused sensor identifier.
    let fresh = resumed.observer_memory_epoch(&sensor).ok_or("no epoch")?;
    assert!(fresh > closed);
    assert_eq!(
        resumed.observer_status_snapshot(0, false, None).cameras[0].memory_epoch,
        fresh
    );
    let at = head(dir.path())?;
    let future = build_beat_event(
        &sensor,
        "obs:future-session",
        u64::MAX,
        1,
        FrameInput::Unattached(ContentDigest::sha256(b"future-frame"), binding_digest(None)),
        ProvenanceClass::Derived,
        None,
        OTHER,
        None,
        now + 2,
    )?;
    resumed.consume_observer_events(vec![future], now + 2)?;
    assert_eq!(head(dir.path())?, at);
    assert_eq!(
        resumed
            .observer_outcomes()
            .records
            .last()
            .ok_or("no future rejection")?
            .kind,
        ObserverOutcomeKind::StaleOrLateOutputRejected
    );
    resumed.consume_observer_events(vec![beat(&sensor, 1)?], now + 2)?;
    assert_eq!(
        resumed
            .observer_outcomes()
            .records
            .last()
            .ok_or("no rejection")?
            .kind,
        ObserverOutcomeKind::StaleOrLateOutputRejected
    );
    let fresh_beat = build_beat_event(
        &sensor,
        "obs:fresh-session",
        fresh,
        1,
        FrameInput::Unattached(ContentDigest::sha256(b"new-frame"), binding_digest(None)),
        ProvenanceClass::Derived,
        None,
        OTHER,
        None,
        now + 3,
    )?;
    resumed.consume_observer_events(vec![fresh_beat], now + 3)?;
    let accepted = resumed
        .observer_outcomes()
        .records
        .last()
        .ok_or("no fresh beat")?;
    assert_eq!(accepted.kind, ObserverOutcomeKind::BeatDerived);
    assert_eq!(accepted.memory_epoch, fresh);
    assert_eq!(
        accepted.stream_generation,
        Some(resumed.camera_views()[&sensor].stream_generation)
    );
    assert_eq!(
        resumed
            .observer_status_snapshot(0, false, None)
            .total_bytes_sent,
        0
    );
    assert_eq!(resumed.shutdown_graceful()?.leaked_obligations, 0);
    let (again, _) = start_with_manifest(dir.path(), &sensor, now + 4, manifest)?;
    assert_eq!(again.observer_memory_epoch(&sensor), Some(fresh + 1));
    assert_eq!(again.shutdown_graceful()?.leaked_obligations, 0);
    Ok(())
}

#[test]
fn continuity_disconnect_preserves_custody_without_repopulating_reset_memory() -> TestResult {
    use fss_daemon::{SensorDisconnectReason, SensorState};
    let dir = TempDir::new("observer-reconnect")?;
    let sensor = SensorId::parse("sensor:front-entry")?;
    let (mut sup, control) = start_supervisor(dir.path(), &sensor, BASE_UNIX_NS)?;
    let frame = SyntheticFrameSpec::Quiescent { is_keyframe: true };
    control.push_spec(frame.clone());
    control.push_spec(frame.clone());
    sup.step_tick(BASE_UNIX_NS + NS_PER_SEC)?;
    let before = sup.camera_views()[&sensor].clone();
    assert_eq!(before.state, SensorState::Streaming);
    assert!(!sup.observer_local_observations(&sensor).is_empty());
    let epoch = sup
        .observer_memory_epoch(&sensor)
        .ok_or("no memory epoch")?;
    // More than a single perception batch. Old samples must stay out on the next tick too.
    for _ in 0..10 {
        control.push_spec(frame.clone());
    }
    control.push_spec(SyntheticFrameSpec::Disconnect(
        SensorDisconnectReason::NetworkDrop,
    ));
    let gap = BASE_UNIX_NS + 2 * NS_PER_SEC;
    assert_eq!(sup.step_tick(gap)?.coverage_gaps_emitted, 1);
    assert_eq!(sup.camera_views()[&sensor].state, SensorState::GapBackoff);
    assert!(
        sup.observer_memory_epoch(&sensor)
            .is_some_and(|v| v > epoch)
    );
    assert!(sup.observer_local_observations(&sensor).is_empty());
    sup.step_tick(gap + 1)?;
    let offline = sup.camera_views()[&sensor].clone();
    assert_eq!(offline.frames_ingested, before.frames_ingested + 10);
    assert_eq!(offline.frames_decoded, before.frames_decoded);
    assert!(sup.observer_local_observations(&sensor).is_empty());

    control.push_spec(frame.clone());
    control.push_spec(frame);
    assert_eq!(sup.step_tick(gap + 3 * NS_PER_SEC)?.reconnects_completed, 1);
    let after = sup.camera_views()[&sensor].clone();
    assert_eq!(after.state, SensorState::Streaming);
    assert_eq!(after.stream_generation, before.stream_generation + 1);
    assert_eq!(after.frames_decoded, before.frames_decoded + 2);
    let live = sup.observer_local_observations(&sensor);
    assert_eq!(live.len(), 2);
    assert!(
        live.iter()
            .all(|o| o.stream_generation == after.stream_generation)
    );
    assert_eq!(sup.shutdown_graceful()?.leaked_obligations, 0);

    let restart = gap + 4 * NS_PER_SEC;
    let (mut reopened, control) = start_supervisor(dir.path(), &sensor, restart)?;
    control.push_spec(SyntheticFrameSpec::Quiescent { is_keyframe: true });
    reopened.step_tick(restart + NS_PER_SEC)?;
    let reserved = reopened.camera_views()[&sensor].stream_generation;
    assert!(reserved > after.stream_generation);
    let fresh = reopened.observer_local_observations(&sensor);
    assert_eq!(fresh.len(), 1);
    assert_eq!(fresh[0].stream_generation, reserved);
    assert_eq!(reopened.shutdown_graceful()?.leaked_obligations, 0);
    Ok(())
}

#[test]
fn continuity_reconnect_does_not_renew_an_expired_watch() -> TestResult {
    use fss_daemon::observer_supervisor::ObserverAdmissionDisposition;
    use fss_daemon::{SensorDisconnectReason, SensorState};
    let dir = TempDir::new("reconnect-expired")?;
    let sensor = SensorId::parse("sensor:front-entry")?;
    let mut manifest = build_manifest(dir.path(), &sensor)?;
    manifest
        .semantic_observer
        .as_mut()
        .ok_or("missing watch")?
        .watch_contracts[0]
        .rights_lease_expires_at_ns = Some(u64::try_from(EXPIRY)?);
    let (mut sup, control) = start_with_manifest(dir.path(), &sensor, BASE_UNIX_NS, manifest)?;
    let frame = SyntheticFrameSpec::Quiescent { is_keyframe: true };
    control.push_spec(frame.clone());
    control.push_spec(frame.clone());
    sup.step_tick(EXPIRY - 2 * NS_PER_SEC)?;
    let first = sup.camera_views()[&sensor].clone();
    assert_eq!(sup.observer_local_observations(&sensor).len(), 2);
    control.kill_camera(SensorDisconnectReason::NetworkDrop);
    sup.step_tick(EXPIRY - NS_PER_SEC)?;
    sup.step_tick(EXPIRY)?;
    assert_eq!(sup.camera_views()[&sensor].state, SensorState::GapBackoff);
    assert!(sup.observer_local_observations(&sensor).is_empty());
    control.restore_camera();
    control.push_spec(frame.clone());
    control.push_spec(frame);
    assert_eq!(
        sup.step_tick(EXPIRY + 3 * NS_PER_SEC)?.reconnects_completed,
        1
    );
    let recovered = sup.camera_views()[&sensor].clone();
    assert_eq!(recovered.stream_generation, first.stream_generation + 1);
    assert_eq!(recovered.state, SensorState::Streaming);
    assert_eq!(recovered.frames_ingested, first.frames_ingested + 2);
    let metrics = sup.observer_routing_metrics(&sensor).ok_or("no metrics")?;
    assert_eq!(
        metrics.last_disposition,
        Some(ObserverAdmissionDisposition::ExpiredLease)
    );
    assert_eq!(metrics.frames_submitted_local, 2);
    assert_eq!(metrics.frames_submitted_remote, 0);
    assert!(sup.observer_local_observations(&sensor).is_empty());
    assert_eq!(sup.shutdown_graceful()?.leaked_obligations, 0);
    Ok(())
}

#[test]
fn quiet_expiry_discards_local_frames_and_rollback_cannot_repopulate_them() -> TestResult {
    use fss_daemon::observer_supervisor::ObserverAdmissionDisposition;
    let dir = TempDir::new("expired-local")?;
    let sensor = SensorId::parse("sensor:front-entry")?;
    let mut manifest = build_manifest(dir.path(), &sensor)?;
    manifest
        .semantic_observer
        .as_mut()
        .ok_or("no observer")?
        .watch_contracts[0]
        .rights_lease_expires_at_ns = Some(u64::try_from(EXPIRY)?);
    let (mut sup, control) = start_with_manifest(dir.path(), &sensor, BASE_UNIX_NS, manifest)?;
    let frame = SyntheticFrameSpec::Quiescent { is_keyframe: true };
    control.push_spec(frame.clone());
    assert_eq!(sup.step_tick(EXPIRY - NS_PER_SEC)?.frames_received, 1);
    assert_eq!(sup.observer_local_observations(&sensor).len(), 1);
    sup.step_observer_worker_only(EXPIRY);
    assert!(sup.observer_local_observations(&sensor).is_empty());
    assert_eq!(
        sup.observer_routing_metrics(&sensor)
            .ok_or("no metrics")?
            .local_session_observations,
        0
    );
    for ts in [EXPIRY - 1, EXPIRY, EXPIRY + 1] {
        control.push_spec(frame.clone());
        assert_eq!(sup.step_tick(ts)?.frames_received, 1);
        let metrics = sup.observer_routing_metrics(&sensor).ok_or("no metrics")?;
        assert_eq!(
            metrics.last_disposition,
            Some(ObserverAdmissionDisposition::ExpiredLease)
        );
        assert_eq!(metrics.frames_submitted_local, 1);
        assert_eq!(metrics.frames_submitted_remote, 0);
        assert!(sup.observer_local_observations(&sensor).is_empty());
    }
    assert_eq!(
        sup.observer_outcomes()
            .records
            .iter()
            .filter(|r| r.invalidator == Some(ObserverOutcomeInvalidator::LeaseExpired))
            .count(),
        1
    );
    assert_eq!(sup.shutdown_graceful()?.leaked_obligations, 0);
    Ok(())
}

#[test]
fn reboot_after_expiry_withdraws_before_the_first_tick() -> TestResult {
    let dir = TempDir::new("expired-reboot")?;
    let root = dir.path();
    let sensor = SensorId::parse("sensor:front-entry")?;
    let mut sup = open_watch(root, &sensor, BASE_UNIX_NS, true)?;
    sup.consume_observer_events(vec![beat(&sensor, 1)?], EXPIRY - 1)?;
    let at = head(root)?;
    assert_eq!(sup.shutdown_graceful()?.leaked_obligations, 0);
    let sup = open_watch(root, &sensor, EXPIRY, true)?;
    assert_visibility(root, at, &[false])?;
    assert_eq!(sup.shutdown_graceful()?.leaked_obligations, 0);
    let mut sup = open_watch(root, &sensor, EXPIRY - 2, true)?;
    let mut late = beat(&sensor, 2)?;
    if let ObserverSupervisorEvent::BeatAccepted { beat, .. } = &mut late {
        beat.memory_epoch = 2;
        beat.receipt.as_mut().ok_or("missing receipt")?.memory_epoch = 2;
    }
    sup.consume_observer_events(vec![late], EXPIRY - 1)?;
    assert_eq!(
        sup.observer_outcomes()
            .records
            .iter()
            .filter(|r| r.kind == ObserverOutcomeKind::BeatDerived)
            .count(),
        1
    );
    assert_eq!(sup.shutdown_graceful()?.leaked_obligations, 0);
    Ok(())
}
