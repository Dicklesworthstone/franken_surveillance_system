#![forbid(unsafe_code)]
//! Exact-stream source lookup must charge index work before source predicates.

use std::sync::Arc;

use fss_core::{CaptureInterval, StreamId, TimestampNs};

use super::*;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn snapshot() -> ProjectionSnapshot {
    let root = ContentDigest::sha256(b"recent footage fixture");
    ProjectionSnapshot::empty(
        ProjectionAnchor {
            commit_sequence: 1,
            authority_root: root,
            history_root: root,
            high_water_digest: root,
        },
        HistoryChainMode::V2MerkleEpoch,
    )
}

fn insert(
    snapshot: &mut ProjectionSnapshot,
    sensor: &SensorId,
    stream: &StreamId,
    start: i128,
    end: i128,
    completed: bool,
) -> TestResult {
    let import_id =
        ContentDigest::sha256(format!("{sensor:?}:{stream:?}:{start}:{end}").as_bytes());
    let import = ProjectedFootageImport {
        import_id,
        adapter_kind: FootageAdapterKind::Rtsp,
        sensor_id: sensor.clone(),
        stream_id: stream.clone(),
        capture_interval: CaptureInterval::new(TimestampNs(start), TimestampNs(end))?,
        manifest_digest: import_id,
        capsule_count: 1,
        total_bytes: 1,
        adapter_id: "adapter:rtsp".to_owned(),
        adapter_generation: "gen:1".to_owned(),
        completed,
        committed_sequence: 1,
    };
    snapshot.tables.insert_footage_secondary_indexes(&import);
    let primary = Arc::make_mut(&mut snapshot.tables.footage_imports);
    let bucket = primary
        .entry(import_id.bytes()[0])
        .or_insert_with(|| Arc::new(BTreeMap::new()));
    Arc::make_mut(bucket).insert(import_id, import);
    Ok(())
}

#[test]
fn recent_candidates_are_newest_first_scoped_and_cut_at_requested_time() -> TestResult {
    let mut snapshot = snapshot();
    let sensor = SensorId::parse("sensor:recent")?;
    let stream = StreamId::parse("stream:recent:g1")?;
    for (start, end) in [(1, 100), (2, 3), (4, 4), (6, 8)] {
        insert(&mut snapshot, &sensor, &stream, start, end, true)?;
    }
    insert(
        &mut snapshot,
        &SensorId::parse("sensor:other")?,
        &stream,
        5,
        5,
        true,
    )?;
    insert(
        &mut snapshot,
        &sensor,
        &StreamId::parse("stream:other:g1")?,
        5,
        5,
        true,
    )?;
    let (recent, truncated) = snapshot.recent_footage_candidates(&sensor, &stream, 5, 2)?;
    assert!(truncated);
    assert_eq!(
        recent
            .iter()
            .map(|row| row.capture_interval.earliest.0)
            .collect::<Vec<_>>(),
        vec![4, 2]
    );
    let (all, truncated) = snapshot.recent_footage_candidates(&sensor, &stream, 5, 4)?;
    assert!(!truncated);
    assert_eq!(
        all.iter()
            .map(|row| row.capture_interval.earliest.0)
            .collect::<Vec<_>>(),
        vec![4, 2, 1]
    );
    assert_eq!(
        all.last()
            .ok_or("missing long overlap")?
            .capture_interval
            .latest
            .0,
        100
    );
    Ok(())
}

#[test]
fn index_budget_counts_nonmatching_rows_and_never_walks_older_dangling_rows() -> TestResult {
    let mut snapshot = snapshot();
    let sensor = SensorId::parse("sensor:recent")?;
    let stream = StreamId::parse("stream:recent:g1")?;
    for start in 1..=128 {
        insert(&mut snapshot, &sensor, &stream, start, start, false)?;
    }
    // An older corrupt row must not be touched past the explicit examined-entry cap.
    let streams = Arc::make_mut(&mut snapshot.tables.footage_by_range)
        .get_mut(&sensor)
        .ok_or("missing sensor index")?;
    let tuples = Arc::make_mut(streams)
        .get_mut(&stream)
        .ok_or("missing stream index")?;
    Arc::make_mut(tuples).insert((0, 999, ContentDigest::sha256(b"absent primary row")));
    let (recent, truncated) = snapshot.recent_footage_candidates(&sensor, &stream, 999, 3)?;
    assert!(truncated);
    assert_eq!(recent.len(), 3);
    assert!(
        recent
            .iter()
            .all(|row| !row.completed && row.capture_interval.latest.0 < 999)
    );
    assert_eq!(recent[0].capture_interval.earliest.0, 128);
    assert!(
        snapshot
            .recent_footage_candidates(&sensor, &stream, 999, 129)
            .is_err()
    );
    Ok(())
}

#[test]
fn empty_lookup_is_complete_and_zero_scan_budget_is_refused() -> TestResult {
    let snapshot = snapshot();
    let sensor = SensorId::parse("sensor:recent")?;
    let stream = StreamId::parse("stream:recent:g1")?;
    assert_eq!(
        snapshot.recent_footage_candidates(&sensor, &stream, 100, 1)?,
        (Vec::new(), false)
    );
    assert!(
        snapshot
            .recent_footage_candidates(&sensor, &stream, 100, 0)
            .is_err()
    );
    Ok(())
}

#[test]
fn mismatched_index_identity_refuses_instead_of_misattributing_source() -> TestResult {
    for field in 0..5 {
        let mut snapshot = snapshot();
        let sensor = SensorId::parse("sensor:recent")?;
        let stream = StreamId::parse("stream:recent:g1")?;
        insert(&mut snapshot, &sensor, &stream, 1, 5, true)?;
        let bucket = Arc::make_mut(&mut snapshot.tables.footage_imports)
            .values_mut()
            .next()
            .ok_or("missing primary shard")?;
        let import = Arc::make_mut(bucket)
            .values_mut()
            .next()
            .ok_or("missing primary row")?;
        match field {
            0 => import.sensor_id = SensorId::parse("sensor:other")?,
            1 => import.stream_id = StreamId::parse("stream:other:g1")?,
            2 => import.import_id = ContentDigest::sha256(b"mismatched content identity"),
            3 => import.capture_interval.earliest = TimestampNs(2),
            _ => import.capture_interval.latest = TimestampNs(6),
        }
        assert!(
            snapshot
                .recent_footage_candidates(&sensor, &stream, 5, 1)
                .is_err()
        );
    }
    Ok(())
}
