#![forbid(unsafe_code)]
//! A healthy transport does not certify what its images could have shown.

use super::*;
use fss_core::{AgentView, CanonicalDecode, MeaningfulDeltaClass, PrincipalId};
use fss_daemon::DaemonRuntimeDescriptor;
use fss_ipc::{DeltaEventSummary, DeltaSubscriptionItem, IpcClient, IpcClientConfig};
use fss_reference::agent_follow::replay::{
    ReplayBinding, ReplayBoundary, ReplayControl, ReplayDenial, follow_replay_step,
};
use fss_reference::agent_follow::{FollowRequest, follow_deployment, history_anchor_token};
use fss_reference::agent_orient::{DeploymentHistory, OrientLimits};

fn timed(n: u32, jitter: u64, uncertainty: u64) -> Input {
    let mut input: Input = textured(n).into();
    input.timing = Some((jitter, uncertainty));
    input
}

struct Reader<'a>(&'a FollowRequest);

impl ReplayControl for Reader<'_> {
    fn admit(&mut self, binding: &ReplayBinding, _: ReplayBoundary) -> Result<(), ReplayDenial> {
        if binding.request() != self.0 {
            return Err(ReplayDenial::Unauthorized);
        }
        Ok(())
    }
}

#[test]
fn live_bus_preserves_both_exclusions_before_point_recovery() -> TestResult {
    let mut fixture = Fixture::new_with_ipc(true, true)?;
    fixture.acquire()?;
    let before = fixture
        .supervisor
        .storage()
        .head_snapshot()?
        .commit_sequence;
    fixture.step((0..8).map(|_| timed(20, 0, 0)))?;
    let held = fixture.coverage()?;
    fixture.step((30..38).map(|n| timed(n, 0, 0)))?;
    let recovery = fixture.coverage()?;
    let descriptor = DaemonRuntimeDescriptor::read_from_root(&fixture._dir.0)?;
    let mut client = IpcClient::connect(IpcClientConfig {
        deployment_root: fixture._dir.0.clone(),
        deployment_id: descriptor.site_id,
        contract_basis_digest: descriptor.contract_basis_digest,
        principal: PrincipalId::parse("principal:local-agent")?,
        capabilities: vec!["CAP-OBSERVE-STATUS-001".to_owned()],
        io_timeout: std::time::Duration::from_secs(3),
    })?;
    let id = client.next_request_id();
    let mut seen = Vec::new();
    for item in client.subscribe_deltas(id, before, 32)? {
        let DeltaSubscriptionItem::Event {
            commit_sequence,
            summary_canonical,
            ..
        } = item?
        else {
            break;
        };
        let event = DeltaEventSummary::from_canonical_bytes(&summary_canonical)?;
        if event.summary.starts_with("sensor_visual_screen ") {
            let projection = fixture
                .supervisor
                .storage()
                .projection()
                .snapshot_at(commit_sequence)?;
            let loss = projection
                .get_coverage(&fixture.sensor_id, "yard")
                .ok_or("coverage")?;
            let span = format!(
                "excluded_ns=[{}..{}]",
                loss.window.earliest.0, loss.window.latest.0
            );
            assert!(event.summary.contains(&span));
            assert!(event.delta_class.is_non_coalescible(), "{event:?}");
            seen.push((commit_sequence, event.delta_class));
        }
        if event.delta_class == MeaningfulDeltaClass::CoverageRecovery {
            seen.push((commit_sequence, event.delta_class));
            break;
        }
    }
    assert_eq!(
        seen,
        [
            (held.committed_sequence, MeaningfulDeltaClass::CoverageLoss),
            (
                recovery.committed_sequence - 1,
                MeaningfulDeltaClass::CoverageLoss
            ),
            (
                recovery.committed_sequence,
                MeaningfulDeltaClass::CoverageRecovery
            ),
        ]
    );
    drop(client);
    fixture.finish()
}

#[test]
fn uncertain_reordered_sender_time_is_retained_until_fresh_progress() -> TestResult {
    let mut fixture = Fixture::with_source(false, false, true)?;
    let start = fixture.now;
    for (n, pts) in [10, 20, 15, 20, 20, 21, 22].into_iter().enumerate() {
        let jitter = if n == 2 { 400_000_000 } else { 0 };
        let mut frame = timed(n as u32, jitter, 0);
        frame.sender_pts = Some(pts);
        fixture.step([frame])?;
        if n == 3 {
            // A bounded reorder alone is not clock loss.
            assert_eq!(fixture.coverage()?.status, CoverageStatus::Covered);
        }
        if n == 4 {
            let stalled = fixture.coverage()?;
            assert_eq!(stalled.status, CoverageStatus::NotObservable);
            assert_eq!(stalled.window.earliest, TimestampNs(start - 100_000_000));
            assert_eq!(stalled.window.latest, TimestampNs(fixture.now));
        }
    }
    let recovery = fixture.coverage()?;
    assert_eq!(
        recovery.window,
        CaptureInterval::point(TimestampNs(fixture.now))
    );
    let prior = fixture
        .supervisor
        .storage()
        .projection()
        .snapshot_at(recovery.committed_sequence - 1)?;
    let excluded = prior
        .get_coverage(&fixture.sensor_id, "yard")
        .ok_or("missing clock hold")?;
    assert_eq!(excluded.health_conflicts, 1);
    assert_eq!(excluded.window.earliest, TimestampNs(start - 100_000_000));
    assert_eq!(excluded.window.latest, TimestampNs(fixture.now));
    fixture.finish()
}

#[test]
fn graceful_stop_seals_late_uncertainty_without_an_extra_transition() -> TestResult {
    let mut fixture = Fixture::new(true)?;
    fixture.acquire()?;
    for _ in 0..8 {
        fixture.step([timed(20, 0, 0)])?;
    }
    let held = fixture.coverage()?;
    fixture.step([timed(21, 1_000_000_000, 250_000_000)])?;
    assert_eq!(
        fixture.coverage()?.committed_sequence,
        held.committed_sequence
    );
    let report = fixture.supervisor.shutdown_graceful()?;
    assert_eq!(report.active_tasks, 0);
    assert_eq!(report.leaked_obligations, 0);
    let history = DeploymentHistory::read(&fixture._dir.0, &OrientLimits::default())?;
    let latest = history.snapshot_at(history.head())?;
    let sample = latest
        .native_coverage
        .first()
        .ok_or("missing native stop")?;
    assert_eq!(sample.record.status, CoverageStatus::NotObservable);
    assert_eq!(sample.record.health_conflicts, 1);
    assert_eq!(
        sample.record.window.earliest,
        TimestampNs(fixture.now - 1_250_000_000)
    );
    assert_eq!(
        sample.record.window.latest,
        TimestampNs(fixture.now + 250_000_000)
    );
    Ok(())
}

#[test]
fn repetition_includes_the_interior_clock_envelope_without_moving_liveness() -> TestResult {
    let mut fixture = Fixture::new(true)?;
    fixture.acquire()?;
    let start = fixture.now;
    for i in 1..=8 {
        // The second capture has both the earliest and latest possible times.
        let uncertainty = if i == 2 { 800_000_000 } else { 0 };
        fixture.step([timed(20, 10, uncertainty)])?;
    }
    let held = fixture.coverage()?;
    assert_eq!(held.status, CoverageStatus::NotObservable);
    assert_eq!(
        held.window,
        CaptureInterval::new(
            TimestampNs(start - 600_000_010),
            TimestampNs(start + 1_000_000_000)
        )?
    );
    let projection = fixture.supervisor.storage().projection().snapshot_latest();
    let liveness = projection
        .get_sensor_liveness(&fixture.sensor_id)
        .ok_or("liveness")?;
    assert_eq!(liveness.last_seen_ns, TimestampNs(fixture.now));
    assert_eq!(liveness.observed_at_ns, TimestampNs(fixture.now));
    fixture.step([SyntheticFrameSpec::Disconnect(SensorDisconnectReason::NetworkDrop).into()])?;
    let stopped = fixture.coverage()?;
    assert!(stopped.window.contains(held.window));
    let projection = fixture.supervisor.storage().projection().snapshot_latest();
    let liveness = projection
        .get_sensor_liveness(&fixture.sensor_id)
        .ok_or("offline")?;
    assert_eq!(liveness.observed_at_ns, TimestampNs(fixture.now));
    assert_eq!(
        liveness.last_seen_ns,
        TimestampNs(fixture.now - 100_000_000)
    );
    fixture.finish()
}

#[test]
fn recovery_does_not_erase_a_conflict_during_the_clear_streak() -> TestResult {
    let mut fixture = Fixture::new(true)?;
    fixture.acquire()?;
    for _ in 0..8 {
        fixture.step([timed(20, 0, 0)])?;
    }
    let held = fixture.coverage()?;
    for n in 30..38 {
        fixture.step([timed(n, 0, 0)])?;
    }
    let recovered = fixture.coverage()?;
    assert_eq!(recovered.status, CoverageStatus::Covered);
    assert_eq!(recovered.health_conflicts, 0);
    assert_eq!(
        recovered.window,
        CaptureInterval::point(TimestampNs(fixture.now))
    );
    let projection = fixture.supervisor.storage().projection();
    let prior = projection.snapshot_at(recovered.committed_sequence - 1)?;
    let blind = prior
        .get_coverage(&fixture.sensor_id, "yard")
        .ok_or("blind interval")?;
    assert_eq!(blind.status, CoverageStatus::NotObservable);
    assert_eq!(blind.window.earliest, held.window.earliest);
    assert_eq!(blind.window.latest, TimestampNs(fixture.now));
    assert_eq!(
        blind.health_conflicts, 1,
        "the interval must still invalidate older support"
    );
    fixture.finish()
}

#[test]
fn cold_follow_retains_the_blind_interval_after_recovery_and_stop() -> TestResult {
    let mut fixture = Fixture::new(true)?;
    fixture.acquire()?;
    let before = fixture.coverage()?.committed_sequence;
    for _ in 0..8 {
        fixture.step([timed(20, 0, 0)])?;
    }
    let held = fixture.coverage()?;
    for n in 30..38 {
        fixture.step([timed(n, 0, 0)])?;
    }
    let recovered = fixture.coverage()?;
    assert_eq!(recovered.status, CoverageStatus::Covered);
    let bounds = format!("[{}..{} ns]", held.window.earliest.0, fixture.now);
    fixture.assert_all_sources_retained()?;
    let report = fixture.supervisor.shutdown_graceful()?;
    assert_eq!(report.active_tasks, 0);
    assert_eq!(report.leaked_obligations, 0);
    let limits = OrientLimits::default();
    let history = DeploymentHistory::read(&fixture._dir.0, &limits)?;
    let mut position = history.head();
    position.commit_sequence = before;
    let since = history_anchor_token(&history, position).ok_or("before hold")?;
    let mut cursor = since.clone();
    let horizon = history_anchor_token(&history, history.head()).ok_or("stop")?;
    let request = FollowRequest {
        view: AgentView::Brief,
        principal: PrincipalId::parse("principal:local-operator")?,
        max_entries: 64,
        continuation: None,
    };
    let mut seen = Vec::new();
    for seq in before + 1..=history.head().commit_sequence {
        let step =
            follow_replay_step(&history, &cursor, &horizon, &request, &mut Reader(&request))?;
        assert_eq!(step.result_anchor.position().commit_sequence, seq);
        assert!(step.follow.page.next_cursor.is_none());
        assert!(step.follow.delta.silence_certificate.is_none());
        let assessment = step.follow.result.coverage.ok_or("replay coverage")?;
        let zone = assessment
            .zones
            .iter()
            .find(|zone| zone.native_sample.is_some())
            .ok_or("native")?;
        assert!(zone.witnesses.is_empty());
        if let Some(loss) = zone.native_exclusion
            && loss.committed_sequence == seq
        {
            seen.push((seq, loss.window, loss.record_count));
        }
        cursor = step.result_anchor;
    }
    assert_eq!(cursor, horizon);
    assert_eq!(
        seen,
        [
            (held.committed_sequence, held.window, 1),
            (
                recovered.committed_sequence - 1,
                CaptureInterval::new(held.window.earliest, TimestampNs(fixture.now))?,
                2,
            ),
        ]
    );
    for view in [AgentView::Brief, AgentView::Pulse] {
        let follow = follow_deployment(
            &history,
            &since,
            &FollowRequest {
                view,
                principal: PrincipalId::parse("principal:local-operator")?,
                max_entries: 1,
                continuation: None,
            },
        )?;
        assert!(
            follow
                .delta
                .classes
                .contains(&MeaningfulDeltaClass::CoverageLoss)
        );
        assert!(follow.delta.silence_certificate.is_none());
        let mut delivered = follow.page_items.clone();
        let mut next = follow.page.next_cursor;
        while let Some(token) = next {
            assert!(delivered.len() < follow.items.len());
            let page = follow_deployment(
                &history,
                &since,
                &FollowRequest {
                    view,
                    max_entries: 1,
                    continuation: Some(token.token().to_owned()),
                    ..request.clone()
                },
            )?;
            assert_eq!(page.page_start(), delivered.len() as u64);
            page.page.verify()?;
            assert_eq!(page.page_items.len(), 1);
            delivered.extend(page.page_items);
            next = page.page.next_cursor;
        }
        assert_eq!(delivered, follow.items);
        let prior = follow.basis.coverage.ok_or("basis coverage")?;
        assert!(!prior.gaps().iter().any(|gap| gap.contains(&bounds)));
        let coverage = follow.result.coverage.ok_or("result coverage")?;
        assert!(!coverage.complete());
        assert!(
            coverage.gaps().iter().any(|gap| gap.contains(&bounds)),
            "{:?}",
            coverage.gaps()
        );
    }
    Ok(())
}
