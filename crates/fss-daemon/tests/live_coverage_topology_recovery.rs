#![forbid(unsafe_code)]
//! Interrupted live topology publications must recover to the independent batch graph.

use fss_daemon::error::{DaemonError, ERR_DAEMON_MANIFEST_INVALID_001};
use fss_daemon::perception::{
    CoverageTopologyFault, LiveCoverageTopologySnapshot, LiveCoverageTopologyStatus,
    LiveCoverageTopologyTracker,
};

type Observation = (String, String, bool);
type TestResult = Result<(), Box<dyn std::error::Error>>;

fn observation(sensor: &str, zone: &str, active: bool) -> Observation {
    (sensor.to_owned(), zone.to_owned(), active)
}

fn current(
    tracker: &mut LiveCoverageTopologyTracker,
    observations: &[Observation],
) -> Result<LiveCoverageTopologySnapshot, Box<dyn std::error::Error>> {
    Ok(tracker
        .reconcile_live_sensors(observations)?
        .ok_or("expected a current topology")?
        .clone())
}

fn assert_stale(tracker: &LiveCoverageTopologyTracker, generation: u64) {
    assert!(tracker.latest().is_none());
    assert_eq!(
        tracker.status(),
        &LiveCoverageTopologyStatus::Stale {
            last_committed_generation: generation,
            error_id: ERR_DAEMON_MANIFEST_INVALID_001.to_owned(),
        }
    );
}

fn assert_matches_batch(
    snapshot: &LiveCoverageTopologySnapshot,
    observations: &[Observation],
) -> Result<(), Box<DaemonError>> {
    let oracle = LiveCoverageTopologyTracker::recompute_batch_oracle(
        &snapshot.site_id,
        snapshot.generation,
        observations,
    )?;
    assert_eq!(snapshot.projection_digest, oracle.projection_digest);
    assert_eq!(snapshot.output_digest, oracle.output_digest);
    assert_eq!(snapshot.decision_path_digest, oracle.decision_path_digest);
    assert_eq!(snapshot.not_observable_zones, oracle.not_observable_zones);
    assert_eq!(snapshot.single_observer_zones, oracle.single_observer_zones);
    assert_eq!(snapshot.redundant_zones, oracle.redundant_zones);
    assert_eq!(snapshot.single_point_sensors, oracle.single_point_sensors);
    assert_eq!(snapshot.bridge_uplink_sensors, oracle.bridge_uplink_sensors);
    Ok(())
}

#[test]
fn rc192_all_eight_link_states_match_the_observer_sets() -> TestResult {
    // Independent of the graph builder and batch solver. With unit uplinks
    // each active observer contributes one edge-disjoint path to a zone.
    // Removing every final edge supplies the matching upper bound.
    let zones = [
        "zone:entry",
        "zone:driveway",
        "zone:backyard",
        "zone:garage",
    ];
    let links = [
        (1, 0),
        (2, 0),
        (2, 1),
        (3, 1),
        (3, 2),
        (4, 3),
        (5, 3),
        (5, 2),
    ];
    let mut tracker = LiveCoverageTopologyTracker::new("site-rc17-dbsp");
    for mask in 0_u16..256 {
        let mut observers: [Vec<String>; 4] = std::array::from_fn(|_| Vec::new());
        let mut rows = Vec::with_capacity(links.len());
        for (bit, &(cam, zone)) in links.iter().enumerate() {
            let sensor = format!("sensor:cam-{cam}");
            let active = mask & (1 << bit) != 0;
            rows.push(observation(&sensor, zones[zone], active));
            if active {
                observers[zone].push(sensor);
            }
        }
        rows.sort_unstable();
        let snap = current(&mut tracker, &rows)?;
        assert_eq!(snap.generation, u64::from(mask) + 1);
        assert_eq!(current(&mut tracker, &rows)?, snap);
        assert_eq!(snap.zone_min_cuts.len(), zones.len());
        for (zone, cameras) in zones.iter().zip(observers) {
            let cut = snap
                .zone_min_cuts
                .iter()
                .find(|(z, _)| z == zone)
                .ok_or("missing zone cut")?
                .1;
            assert_eq!(cut, cameras.len() as u64, "mask={mask} zone={zone}");
            let idom = snap
                .zone_immediate_dominators
                .iter()
                .find(|(z, _)| z == zone)
                .map(|(_, parent)| parent.as_str());
            match cameras.as_slice() {
                [] => {
                    assert!(snap.not_observable_zones.iter().any(|z| z == zone));
                    assert_eq!(idom, None);
                }
                [only] => {
                    assert!(
                        snap.single_observer_zones
                            .iter()
                            .any(|(z, s)| z == zone && s == only)
                    );
                    assert_eq!(idom, Some(format!("sensor/{only}").as_str()));
                }
                _ => {
                    assert!(snap.redundant_zones.iter().any(|z| z == zone));
                    assert_eq!(idom, Some("plane/site-rc17-dbsp"));
                }
            }
            assert_eq!(tracker.allows_negative_read(zone), !cameras.is_empty());
        }
        assert!(!tracker.allows_negative_read("zone:undeclared"));
    }
    Ok(())
}

#[test]
fn rc192_unit_weight_drift_cannot_hide_a_lost_or_restored_observer() -> TestResult {
    for active in [true, false] {
        let mut tracker = LiveCoverageTopologyTracker::new("site:unit-drift");
        let before = [observation("sensor:a", "zone:entry", active)];
        let after = [observation("sensor:a", "zone:entry", !active)];
        let first = current(&mut tracker, &before)?;
        tracker.inject_zset_drift("sensor:a", "zone:entry", 0)?;
        assert_eq!(current(&mut tracker, &before)?, first);

        // A retraction to zero removes the row. An insertion of one adds a
        // normal-looking row. Neither leaves a non-unit weight to discover.
        tracker.inject_zset_drift("sensor:a", "zone:entry", if active { -1 } else { 1 })?;
        assert!(!tracker.allows_negative_read("zone:entry"));
        assert_stale(&tracker, 1);
        assert!(tracker.reconcile_live_sensors(&after).is_err());
        tracker.inject_next_fault(CoverageTopologyFault::FailAfterCandidateConstruction);
        assert!(tracker.reconcile_with_drift_guard(&after).is_err());
        assert_stale(&tracker, 1);
        assert_eq!(tracker.drift_fallbacks(), 0);

        let (drifted, snapshot) = tracker.reconcile_with_drift_guard(&after)?;
        let snapshot = snapshot.ok_or("missing rebuilt topology")?;
        assert!(drifted);
        assert_eq!(snapshot.generation, 2);
        assert_matches_batch(snapshot, &after)?;
        assert_eq!(tracker.drift_fallbacks(), 1);
        assert_eq!(tracker.allows_negative_read("zone:entry"), !active);
        assert_eq!(current(&mut tracker, &after)?.generation, 2);
    }
    Ok(())
}

#[test]
fn rc192_sorted_refresh_checks_every_declaration_and_obeys_cancellation() -> TestResult {
    let mut tracker = LiveCoverageTopologyTracker::new("site:sorted");
    let mut obs = [
        observation("sensor:a", "zone:entry", true),
        observation("sensor:b", "zone:yard", false),
    ];
    let first = current(&mut tracker, &obs)?;
    assert_eq!(current(&mut tracker, &obs)?, first);
    obs[1].1 = "zone:garage".to_owned();
    let changed = current(&mut tracker, &obs)?;
    assert_eq!(changed.generation, 2);
    assert_eq!(changed.last_delta_tuples, 0);
    assert_eq!(changed.not_observable_zones, ["zone:garage"]);
    obs[0].2 = false;
    obs[1].2 = true;
    let exchanged = current(&mut tracker, &obs)?;
    assert_eq!(exchanged.generation, 3);
    assert_eq!(exchanged.last_delta_tuples, 2);
    assert!(!tracker.allows_negative_read("zone:entry"));
    assert!(tracker.allows_negative_read("zone:garage"));
    assert!(
        tracker
            .reconcile_with_drift_guard_and_cancel(&obs, Some(3), &|| true)
            .is_err()
    );
    assert_stale(&tracker, 3);
    assert!(!tracker.allows_negative_read("zone:garage"));
    let restored = current(&mut tracker, &obs)?;
    assert_eq!(restored.generation, 4);
    assert_eq!(restored.last_delta_tuples, 0);
    assert_matches_batch(&restored, &obs)?;
    Ok(())
}

#[test]
fn rc27_failed_candidate_never_publishes_or_becomes_a_false_noop() -> TestResult {
    let mut tracker = LiveCoverageTopologyTracker::new("site:atomic");
    let initial = [
        observation("sensor:a", "zone:entry", true),
        observation("sensor:b", "zone:entry", true),
    ];
    let first = current(&mut tracker, &initial)?;
    let committed = tracker.active_zset().clone();
    let invalid = [
        observation("sensor:a", "zone:entry", false),
        observation("sensor:b", "zone:entry", true),
        observation("sensor:c", "", true),
    ];

    // Graph construction fails after a nonempty candidate delta. An identical retry must
    // refuse again, not mistake half-installed inputs for a completed publication.
    for _ in 0..2 {
        assert!(tracker.reconcile_live_sensors(&invalid).is_err());
        assert_eq!(tracker.active_zset(), &committed);
        assert_stale(&tracker, first.generation);
        assert_stale(&tracker.clone(), first.generation);
    }

    let corrected = [
        observation("sensor:a", "zone:entry", false),
        observation("sensor:b", "zone:entry", true),
        observation("sensor:c", "zone:yard", true),
    ];
    let recovered = current(&mut tracker, &corrected)?;
    assert_eq!(recovered.generation, first.generation + 1);
    assert_eq!(recovered.last_delta_tuples, 2);
    assert_eq!(
        tracker.status(),
        &LiveCoverageTopologyStatus::Current {
            generation: recovered.generation,
        }
    );
    assert_matches_batch(&recovered, &corrected)?;
    assert_eq!(current(&mut tracker, &corrected)?, recovered);
    Ok(())
}

#[test]
fn rc27_recovery_to_committed_inputs_rebuilds_after_refusal() -> TestResult {
    let mut tracker = LiveCoverageTopologyTracker::new("site:retry");
    let initial = [observation("sensor:a", "zone:entry", true)];
    let first = current(&mut tracker, &initial)?;
    let invalid = [observation("sensor:a", "zone:\nprivate-source-label", true)];
    assert!(tracker.reconcile_live_sensors(&invalid).is_err());
    assert_stale(&tracker, first.generation);

    // The old inputs have no DBSP delta, but stale state must still be rebuilt before use.
    let recovered = current(&mut tracker, &initial)?;
    assert_eq!(recovered.generation, first.generation + 1);
    assert_eq!(recovered.last_delta_tuples, 0);
    assert_eq!(recovered.projection_digest, first.projection_digest);
    assert_eq!(recovered.output_digest, first.output_digest);
    assert_eq!(recovered.decision_path_digest, first.decision_path_digest);
    assert_matches_batch(&recovered, &initial)?;
    Ok(())
}

#[test]
fn rc27_declaration_only_changes_and_empty_publications_are_versioned() -> TestResult {
    let mut tracker = LiveCoverageTopologyTracker::new("site:declarations");
    let initial = [observation("sensor:a", "zone:entry", true)];
    current(&mut tracker, &initial)?;
    let committed = tracker.active_zset().clone();
    let invalid = [
        observation("sensor:a", "zone:entry", true),
        observation("sensor:b", "", false),
    ];
    assert!(tracker.reconcile_live_sensors(&invalid).is_err());
    assert_eq!(tracker.active_zset(), &committed);
    assert_stale(&tracker, 1);

    let with_inactive = [
        observation("sensor:a", "zone:entry", true),
        observation("sensor:b", "zone:yard", false),
    ];
    let declared = current(&mut tracker, &with_inactive)?;
    assert_eq!(declared.generation, 2);
    assert_eq!(declared.last_delta_tuples, 0);
    assert_eq!(declared.not_observable_zones, vec!["zone:yard".to_owned()]);
    assert_matches_batch(&declared, &with_inactive)?;
    let removed = current(&mut tracker, &initial)?;
    assert_eq!(removed.generation, 3);
    assert_eq!(removed.last_delta_tuples, 0);
    assert!(removed.not_observable_zones.is_empty());

    assert!(tracker.reconcile_live_sensors(&[])?.is_none());
    assert!(tracker.latest().is_none());
    assert!(tracker.active_zset().is_empty());
    assert_eq!(
        tracker.status(),
        &LiveCoverageTopologyStatus::Empty { generation: 4 }
    );
    assert!(tracker.reconcile_live_sensors(&[])?.is_none());
    assert_eq!(
        tracker.status(),
        &LiveCoverageTopologyStatus::Empty { generation: 4 }
    );

    assert!(tracker.reconcile_live_sensors(&invalid).is_err());
    assert_stale(&tracker, 4);
    assert!(tracker.active_zset().is_empty());
    assert!(tracker.reconcile_live_sensors(&[])?.is_none());
    assert_eq!(
        tracker.status(),
        &LiveCoverageTopologyStatus::Empty { generation: 5 }
    );
    Ok(())
}

#[test]
fn rc27_uninitialized_empty_and_duplicate_observations_keep_explicit_state() -> TestResult {
    let mut tracker = LiveCoverageTopologyTracker::new("site:initial");
    assert_eq!(tracker.status(), &LiveCoverageTopologyStatus::Uninitialized);
    assert!(tracker.latest().is_none());
    let invalid = [observation("", "zone:entry", false)];
    assert!(tracker.reconcile_live_sensors(&invalid).is_err());
    assert_stale(&tracker, 0);
    assert!(tracker.active_zset().is_empty());

    assert!(tracker.reconcile_live_sensors(&[])?.is_none());
    assert_eq!(
        tracker.status(),
        &LiveCoverageTopologyStatus::Empty { generation: 1 }
    );
    assert!(tracker.reconcile_live_sensors(&[])?.is_none());
    assert_eq!(
        tracker.status(),
        &LiveCoverageTopologyStatus::Empty { generation: 1 }
    );

    // Repeated reports retain the existing active-union semantics regardless of ordering.
    let duplicates = [
        observation("sensor:a", "zone:entry", false),
        observation("sensor:a", "zone:entry", true),
        observation("sensor:a", "zone:entry", true),
    ];
    let first = current(&mut tracker, &duplicates)?;
    assert_eq!(first.generation, 2);
    assert_eq!(first.last_delta_tuples, 1);
    assert_matches_batch(&first, &duplicates)?;
    let mut reordered = duplicates.clone();
    reordered.reverse();
    assert_eq!(current(&mut tracker, &reordered)?, first);
    assert!(tracker.reconcile_live_sensors(&invalid).is_err());
    assert_stale(&tracker, 2);
    let recovered = current(&mut tracker, &duplicates)?;
    assert_eq!(recovered.generation, 3);
    assert_eq!(recovered.last_delta_tuples, 0);
    assert_matches_batch(&recovered, &duplicates)?;
    Ok(())
}

#[test]
fn rc27_interrupted_trace_matches_clean_graph_rebuilds() -> TestResult {
    let mut tracker = LiveCoverageTopologyTracker::new("site:trace");
    let initial = [
        observation("sensor:a", "zone:entry", true),
        observation("sensor:b", "zone:entry", true),
        observation("sensor:c", "zone:yard", true),
    ];
    let mut prior = current(&mut tracker, &initial)?;
    let mut seed = 0x27_u64;
    for step in 0..64 {
        seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
        let observations = [
            observation("sensor:a", "zone:entry", seed & 1 != 0),
            observation("sensor:b", "zone:entry", seed & 2 != 0),
            observation("sensor:c", "zone:yard", seed & 4 != 0),
        ];
        let committed = tracker.active_zset().clone();
        let mut interrupted = observations.to_vec();
        interrupted.push(observation("sensor:invalid", "zone:\u{7}", step % 2 == 0));
        for _ in 0..2 {
            assert!(tracker.reconcile_live_sensors(&interrupted).is_err());
            assert_eq!(tracker.active_zset(), &committed);
            assert_stale(&tracker, prior.generation);
        }
        let recovered = current(&mut tracker, &observations)?;
        assert_eq!(recovered.generation, prior.generation + 1);
        assert_matches_batch(&recovered, &observations)?;
        assert_eq!(current(&mut tracker, &observations)?, recovered);
        prior = recovered;
    }
    Ok(())
}
