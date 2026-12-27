#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unreachable))]
//! Anchor-pinned Leapfrog Triejoin & Roaring Bitmap views over materialized MVCC projections (`RC-100`).
//!
//! Projects the canonical 5-variable multi-camera surveillance schema:
//! `(0: sensor_id, 1: time_bucket, 2: tracklet_id, 3: spatial_zone, 4: failure_domain)`
//! from one immutable [`ProjectionSnapshot`] (plus optional explicit tracklet / failure-domain
//! observations) into canonical [`TrieRelation`]s with per-column [`RoaringMask`]s and explicit
//! [`CoverageGapRecord`] anti-laundering witnesses.

use std::collections::{BTreeMap, BTreeSet};

use fss_core::{CanonicalEncoder, ContentDigest};
use fss_graph_algorithms::graph::GraphError;
use fss_graph_algorithms::leapfrog_join::{
    CoverageGapRecord, LeapfrogBudget, LeapfrogJoinProblem, LeapfrogJoinResult,
    LeapfrogJoinWitness, RoaringMask, TrieRelation, execute_leapfrog_join, execute_oracle_join,
};

use crate::schema::{CoverageStatus, ProjectionAnchor};
use crate::snapshot::ProjectionSnapshot;

/// Global variable index for `sensor_id` in the 5-way multi-camera join schema.
pub const VAR_SENSOR_ID: u16 = 0;
/// Global variable index for `time_bucket` in the 5-way multi-camera join schema.
pub const VAR_TIME_BUCKET: u16 = 1;
/// Global variable index for `tracklet_id` in the 5-way multi-camera join schema.
pub const VAR_TRACKLET_ID: u16 = 2;
/// Global variable index for `spatial_zone` in the 5-way multi-camera join schema.
pub const VAR_SPATIAL_ZONE: u16 = 3;
/// Global variable index for `failure_domain` in the 5-way multi-camera join schema.
pub const VAR_FAILURE_DOMAIN: u16 = 4;
/// Total variables in the canonical 5-way multi-camera join schema.
pub const MULTI_CAMERA_NUM_VARS: u16 = 5;

/// Default time bucket width in nanoseconds (1 second).
pub const DEFAULT_TIME_BUCKET_NS: i128 = 1_000_000_000;
/// Digest domain for [`CanonicalSymbolTable`].
pub const SYMBOL_TABLE_DOMAIN: &str = "fss.projection.leapfrog_symbol_table.v1";
/// Digest domain for [`MultiCameraJoinView`].
pub const MULTI_CAMERA_VIEW_DOMAIN: &str = "fss.projection.multi_camera_join_view.v1";

/// Deterministic lexicographically sorted bijection `String <-> u32`.
///
/// Because IDs are assigned in strictly ascending UTF-8 byte order of symbol strings, numeric
/// `u32` ordering inside [`TrieRelation`] matches exact CGSE lexicographic ordering!
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct CanonicalSymbolTable {
    id_to_str: Vec<String>,
    str_to_id: BTreeMap<String, u32>,
}

impl CanonicalSymbolTable {
    /// Builds a canonical symbol table from an arbitrary iterator of strings.
    ///
    /// # Errors
    ///
    /// Returns [`GraphError::TooLarge`] if distinct symbols exceed `u32::MAX`.
    pub fn from_symbols<I, S>(symbols: I) -> Result<Self, GraphError>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let mut unique: BTreeSet<String> = BTreeSet::new();
        for sym in symbols {
            unique.insert(sym.into());
        }
        if unique.len() > (u32::MAX as usize) {
            return Err(GraphError::TooLarge);
        }
        let mut id_to_str = Vec::with_capacity(unique.len());
        let mut str_to_id = BTreeMap::new();
        for (idx, sym) in unique.into_iter().enumerate() {
            let id = idx as u32;
            str_to_id.insert(sym.clone(), id);
            id_to_str.push(sym);
        }
        Ok(Self {
            id_to_str,
            str_to_id,
        })
    }

    /// Number of interned symbols.
    #[must_use]
    pub fn len(&self) -> usize {
        self.id_to_str.len()
    }

    /// Whether the symbol table is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.id_to_str.is_empty()
    }

    /// Resolves a string symbol to its canonical `u32` ID.
    #[must_use]
    pub fn id_of(&self, symbol: &str) -> Option<u32> {
        self.str_to_id.get(symbol).copied()
    }

    /// Resolves a canonical `u32` ID back to its string symbol.
    #[must_use]
    pub fn symbol_of(&self, id: u32) -> Option<&str> {
        self.id_to_str.get(id as usize).map(String::as_str)
    }

    /// Domain-separated canonical digest of this symbol table.
    #[must_use]
    pub fn digest(&self) -> ContentDigest {
        let mut encoder = CanonicalEncoder::new();
        encoder.text(SYMBOL_TABLE_DOMAIN);
        encoder.u64(self.id_to_str.len() as u64);
        for sym in &self.id_to_str {
            encoder.text(sym);
        }
        ContentDigest::sha256(&encoder.finish())
    }
}

/// One typed multi-camera tracklet/event observation projected into the trie index.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MultiCameraObservation {
    /// Camera / sensor identity.
    pub sensor_id: String,
    /// Discrete time bucket index.
    pub time_bucket: u32,
    /// Tracklet or event lineage identity.
    pub tracklet_id: String,
    /// Observed spatial zone identity.
    pub spatial_zone: String,
    /// Shared infrastructure failure domain (power/network/host).
    pub failure_domain: String,
    /// Signed Abelian `Z-set` provenance weight (`+1` add, `-1` retract).
    pub weight: i64,
}

/// Decoded canonical tuple emitted by a 5-way multi-camera Leapfrog Triejoin.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DecodedMultiCameraTuple {
    /// Camera / sensor identity.
    pub sensor_id: String,
    /// Discrete time bucket.
    pub time_bucket: u32,
    /// Tracklet / event identity.
    pub tracklet_id: String,
    /// Spatial zone identity.
    pub spatial_zone: String,
    /// Shared failure domain identity.
    pub failure_domain: String,
    /// Consolidated signed `i64` Z-set multiplicity.
    pub weight: i64,
}

/// Execution mode selector for [`MultiCameraJoinView::execute_join`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum MultiCameraJoinMode {
    /// Worst-case optimal Leapfrog Triejoin with Roaring pre-intersection (default).
    #[default]
    LeapfrogWcoj,
    /// Independent canonical sort-merge reference oracle (for differential cross-checks).
    CanonicalSortMergeOracle,
}

/// Complete decoded result of executing a conjunctive multi-camera join over [`MultiCameraJoinView`].
#[derive(Clone, Debug, PartialEq)]
pub struct MultiCameraJoinOutcome {
    /// Exact pinned projection anchor.
    pub anchor: ProjectionAnchor,
    /// Canonical decoded tuples in CGSE lexicographic order.
    pub tuples: Vec<DecodedMultiCameraTuple>,
    /// Certified Leapfrog/AGM/Coverage witness.
    pub witness: LeapfrogJoinWitness,
}

/// Anchor-pinned 5-relation trie index view over `(sensor_id, time_bucket, tracklet_id, spatial_zone, failure_domain)`.
#[derive(Clone, Debug, PartialEq)]
pub struct MultiCameraJoinView {
    /// Pinned MVCC projection anchor.
    pub anchor: ProjectionAnchor,
    /// Bucket width in nanoseconds used when quantizing timestamps.
    pub bucket_ns: i128,
    /// Canonical symbol table for `sensor_id`.
    pub sensors: CanonicalSymbolTable,
    /// Canonical symbol table for `tracklet_id`.
    pub tracklets: CanonicalSymbolTable,
    /// Canonical symbol table for `spatial_zone`.
    pub zones: CanonicalSymbolTable,
    /// Canonical symbol table for `failure_domain`.
    pub failure_domains: CanonicalSymbolTable,
    /// Relation 0: `(sensor_id, time_bucket, tracklet_id)`
    pub sensor_time_tracklet: TrieRelation,
    /// Relation 1: `(sensor_id, spatial_zone, failure_domain)`
    pub sensor_zone_domain: TrieRelation,
    /// Relation 2: `(time_bucket, tracklet_id, spatial_zone)`
    pub time_tracklet_zone: TrieRelation,
    /// Relation 3: `(spatial_zone, failure_domain)`
    pub zone_failure_domain: TrieRelation,
    /// Relation 4: `(sensor_id, time_bucket, spatial_zone)`
    pub sensor_time_zone: TrieRelation,
    /// Whether coverage was explicitly verified in the underlying snapshot.
    pub coverage_verified: bool,
    /// Active coverage gaps extracted from the snapshot (never laundered).
    pub coverage_gaps: Vec<CoverageGapRecord>,
    /// Canonical digest of this pinned view.
    pub view_digest: ContentDigest,
}

impl MultiCameraJoinView {
    /// Quantizes a timestamp in nanoseconds to a non-negative `u32` bucket index.
    #[must_use]
    pub fn quantize_time_bucket(timestamp_ns: i128, bucket_ns: i128) -> u32 {
        let width = bucket_ns.max(1);
        let bucket = timestamp_ns.div_euclid(width);
        bucket.clamp(0, i128::from(u32::MAX)) as u32
    }

    /// Builds an anchor-pinned [`MultiCameraJoinView`] directly from a [`ProjectionSnapshot`],
    /// optional additional tracklet observations, and optional sensor->failure-domain assignments.
    ///
    /// Automatically extracts every `NotObservable` / `Stale` / gapped coverage record from
    /// `snapshot.tables.coverage_index` into `coverage_gaps` so negative joins cannot launder gaps.
    pub fn from_snapshot(
        snapshot: &ProjectionSnapshot,
        extra_observations: &[MultiCameraObservation],
        sensor_failure_domains: &BTreeMap<String, String>,
        bucket_ns: i128,
    ) -> Result<Self, GraphError> {
        let mut observations: Vec<MultiCameraObservation> = extra_observations.to_vec();
        let mut coverage_gaps = Vec::new();
        let mut any_coverage_record = false;

        // Project latest committed events into observations across their declared sensors & zones.
        for event in snapshot.tables.latest_events.values() {
            let bucket = Self::quantize_time_bucket(event.interval.earliest.0, bucket_ns);
            for sensor in &event.sensor_ids {
                let sensor_str = sensor.as_str().to_owned();
                let domain = sensor_failure_domains
                    .get(&sensor_str)
                    .cloned()
                    .unwrap_or_else(|| "domain:unassigned".to_owned());
                for zone in &event.zones {
                    observations.push(MultiCameraObservation {
                        sensor_id: sensor_str.clone(),
                        time_bucket: bucket,
                        tracklet_id: event.event_id.as_str().to_owned(),
                        spatial_zone: zone.clone(),
                        failure_domain: domain.clone(),
                        weight: 1,
                    });
                }
            }
        }

        // Extract coverage records and preserve any non-covered or gapped state verbatim.
        for (sensor, zones) in snapshot.tables.coverage_index.iter() {
            for (zone_id, state) in zones.iter() {
                any_coverage_record = true;
                if state.status != CoverageStatus::Covered
                    || state.active_gaps > 0
                    || state.health_conflicts > 0
                {
                    let start_b = Self::quantize_time_bucket(state.window.earliest.0, bucket_ns);
                    let end_b = Self::quantize_time_bucket(state.window.latest.0, bucket_ns);
                    let reason = if state.active_gaps > 0 {
                        format!(
                            "{}:active_gaps={}",
                            state.status.as_str(),
                            state.active_gaps
                        )
                    } else if state.health_conflicts > 0 {
                        format!(
                            "{}:health_conflicts={}",
                            state.status.as_str(),
                            state.health_conflicts
                        )
                    } else {
                        state.status.as_str().to_owned()
                    };
                    coverage_gaps.push(CoverageGapRecord {
                        sensor_id: sensor.as_str().to_owned(),
                        zone_id: zone_id.clone(),
                        time_bucket_start: start_b,
                        time_bucket_end: end_b.max(start_b),
                        witness_digest: state.latest_witness_digest,
                        reason,
                    });
                }
            }
        }

        Self::from_observations(
            snapshot.anchor,
            &observations,
            any_coverage_record,
            coverage_gaps,
            bucket_ns,
        )
    }

    /// Builds an anchor-pinned [`MultiCameraJoinView`] from explicit observations and coverage gaps.
    pub fn from_observations(
        anchor: ProjectionAnchor,
        observations: &[MultiCameraObservation],
        coverage_verified: bool,
        coverage_gaps: Vec<CoverageGapRecord>,
        bucket_ns: i128,
    ) -> Result<Self, GraphError> {
        let sensors =
            CanonicalSymbolTable::from_symbols(observations.iter().map(|o| o.sensor_id.as_str()))?;
        let tracklets = CanonicalSymbolTable::from_symbols(
            observations.iter().map(|o| o.tracklet_id.as_str()),
        )?;
        let zones = CanonicalSymbolTable::from_symbols(
            observations.iter().map(|o| o.spatial_zone.as_str()),
        )?;
        let failure_domains = CanonicalSymbolTable::from_symbols(
            observations.iter().map(|o| o.failure_domain.as_str()),
        )?;

        let mut r_stt = Vec::with_capacity(observations.len());
        let mut r_szd = Vec::with_capacity(observations.len());
        let mut r_ttz = Vec::with_capacity(observations.len());
        let mut r_zd = Vec::with_capacity(observations.len());
        let mut r_stz = Vec::with_capacity(observations.len());

        for obs in observations {
            let Some(s_id) = sensors.id_of(&obs.sensor_id) else {
                continue;
            };
            let Some(t_id) = tracklets.id_of(&obs.tracklet_id) else {
                continue;
            };
            let Some(z_id) = zones.id_of(&obs.spatial_zone) else {
                continue;
            };
            let Some(d_id) = failure_domains.id_of(&obs.failure_domain) else {
                continue;
            };
            // Primary provenance weight rides on sensor_time_tracklet; structural relations carry +1
            // so the product of relation weights preserves exact signed Z-set observation weights.
            r_stt.push((vec![s_id, obs.time_bucket, t_id], obs.weight));
            r_szd.push((vec![s_id, z_id, d_id], 1_i64));
            r_ttz.push((vec![obs.time_bucket, t_id, z_id], 1_i64));
            r_zd.push((vec![z_id, d_id], 1_i64));
            r_stz.push((vec![s_id, obs.time_bucket, z_id], 1_i64));
        }

        // Deduplicate structural membership tuples to unit weight (+1) so structural relations
        // act as exact indicator sets while r_stt preserves exact Z-set multiplicities.
        let dedup_unit = |rows: Vec<(Vec<u32>, i64)>| -> Vec<(Vec<u32>, i64)> {
            let uniq: BTreeSet<Vec<u32>> = rows.into_iter().map(|(k, _)| k).collect();
            uniq.into_iter().map(|k| (k, 1_i64)).collect()
        };

        let sensor_time_tracklet = TrieRelation::from_weighted_tuples(
            "rel:sensor_time_tracklet",
            &[VAR_SENSOR_ID, VAR_TIME_BUCKET, VAR_TRACKLET_ID],
            r_stt,
        )?;
        let sensor_zone_domain = TrieRelation::from_weighted_tuples(
            "rel:sensor_zone_domain",
            &[VAR_SENSOR_ID, VAR_SPATIAL_ZONE, VAR_FAILURE_DOMAIN],
            dedup_unit(r_szd),
        )?;
        let time_tracklet_zone = TrieRelation::from_weighted_tuples(
            "rel:time_tracklet_zone",
            &[VAR_TIME_BUCKET, VAR_TRACKLET_ID, VAR_SPATIAL_ZONE],
            dedup_unit(r_ttz),
        )?;
        let zone_failure_domain = TrieRelation::from_weighted_tuples(
            "rel:zone_failure_domain",
            &[VAR_SPATIAL_ZONE, VAR_FAILURE_DOMAIN],
            dedup_unit(r_zd),
        )?;
        let sensor_time_zone = TrieRelation::from_weighted_tuples(
            "rel:sensor_time_zone",
            &[VAR_SENSOR_ID, VAR_TIME_BUCKET, VAR_SPATIAL_ZONE],
            dedup_unit(r_stz),
        )?;

        let mut encoder = CanonicalEncoder::new();
        encoder.text(MULTI_CAMERA_VIEW_DOMAIN);
        encoder.u64(anchor.commit_sequence);
        encoder.digest(anchor.authority_root);
        encoder.digest(anchor.history_root);
        encoder.digest(anchor.high_water_digest);
        encoder.digest(sensors.digest());
        encoder.digest(tracklets.digest());
        encoder.digest(zones.digest());
        encoder.digest(failure_domains.digest());
        encoder.digest(sensor_time_tracklet.digest());
        encoder.digest(sensor_zone_domain.digest());
        encoder.digest(time_tracklet_zone.digest());
        encoder.digest(zone_failure_domain.digest());
        encoder.digest(sensor_time_zone.digest());
        let view_digest = ContentDigest::sha256(&encoder.finish());

        Ok(Self {
            anchor,
            bucket_ns,
            sensors,
            tracklets,
            zones,
            failure_domains,
            sensor_time_tracklet,
            sensor_zone_domain,
            time_tracklet_zone,
            zone_failure_domain,
            sensor_time_zone,
            coverage_verified,
            coverage_gaps,
            view_digest,
        })
    }

    /// Returns the Roaring Bitmap of active time buckets across the view.
    #[must_use]
    pub fn active_time_buckets(&self) -> RoaringMask {
        let mut ops = 0;
        let masks: Vec<&RoaringMask> = [
            self.sensor_time_tracklet.variable_mask(VAR_TIME_BUCKET),
            self.time_tracklet_zone.variable_mask(VAR_TIME_BUCKET),
            self.sensor_time_zone.variable_mask(VAR_TIME_BUCKET),
        ]
        .into_iter()
        .flatten()
        .collect();
        RoaringMask::intersect_many(&masks, &mut ops)
    }

    /// Executes the 5-way conjunctive multi-camera join, optionally restricted to a subset of
    /// sensors, zones, or inclusive time-bucket window, using either Leapfrog WCOJ or the
    /// canonical sort-merge reference oracle.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_join(
        &self,
        sensor_filter: Option<&[&str]>,
        zone_filter: Option<&[&str]>,
        time_bucket_range: Option<(u32, u32)>,
        mode: MultiCameraJoinMode,
        budget: LeapfrogBudget,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<MultiCameraJoinOutcome, GraphError> {
        let mut relations = vec![
            self.sensor_time_tracklet.clone(),
            self.sensor_zone_domain.clone(),
            self.time_tracklet_zone.clone(),
            self.zone_failure_domain.clone(),
            self.sensor_time_zone.clone(),
        ];

        // Add unary filter relations when predicates are supplied — Leapfrog intersects them via
        // Roaring masks before descending any trie level!
        if let Some(allowed_sensors) = sensor_filter {
            let tuples: Vec<Vec<u32>> = allowed_sensors
                .iter()
                .filter_map(|s| self.sensors.id_of(s).map(|id| vec![id]))
                .collect();
            relations.push(TrieRelation::from_tuples(
                "filter:sensor_id",
                &[VAR_SENSOR_ID],
                tuples,
            )?);
        }
        if let Some(allowed_zones) = zone_filter {
            let tuples: Vec<Vec<u32>> = allowed_zones
                .iter()
                .filter_map(|z| self.zones.id_of(z).map(|id| vec![id]))
                .collect();
            relations.push(TrieRelation::from_tuples(
                "filter:spatial_zone",
                &[VAR_SPATIAL_ZONE],
                tuples,
            )?);
        }
        if let Some((start_b, end_b)) = time_bucket_range {
            if start_b > end_b {
                return Err(GraphError::PreconditionFailed(
                    "inverted time_bucket_range".to_owned(),
                ));
            }
            // Intersect requested bucket window with observed time buckets so large windows never
            // allocate unrelated bucket rows.
            let active = self.active_time_buckets().to_vec();
            let tuples: Vec<Vec<u32>> = active
                .into_iter()
                .filter(|&b| b >= start_b && b <= end_b)
                .map(|b| vec![b])
                .collect();
            relations.push(TrieRelation::from_tuples(
                "filter:time_bucket",
                &[VAR_TIME_BUCKET],
                tuples,
            )?);
        }

        // Filter overlapping coverage gaps to the requested scope while never dropping an active gap
        // that touches the queried sensors/zones/time range.
        let overlapping_gaps: Vec<CoverageGapRecord> = self
            .coverage_gaps
            .iter()
            .filter(|gap| {
                let sensor_ok =
                    sensor_filter.is_none_or(|allowed| allowed.contains(&gap.sensor_id.as_str()));
                let zone_ok =
                    zone_filter.is_none_or(|allowed| allowed.contains(&gap.zone_id.as_str()));
                let time_ok = time_bucket_range.is_none_or(|(start_b, end_b)| {
                    gap.time_bucket_end >= start_b && gap.time_bucket_start <= end_b
                });
                sensor_ok && zone_ok && time_ok
            })
            .cloned()
            .collect();

        let problem = LeapfrogJoinProblem {
            num_vars: MULTI_CAMERA_NUM_VARS,
            relations,
            coverage_verified: self.coverage_verified,
            coverage_gaps: overlapping_gaps,
        };

        let raw: LeapfrogJoinResult = match mode {
            MultiCameraJoinMode::LeapfrogWcoj => {
                execute_leapfrog_join(&problem, budget, cancelled)?
            }
            MultiCameraJoinMode::CanonicalSortMergeOracle => {
                execute_oracle_join(&problem, cancelled)?
            }
        };

        let mut tuples = Vec::with_capacity(raw.rows.len());
        for (row, weight) in raw.rows {
            if row.len() != usize::from(MULTI_CAMERA_NUM_VARS) {
                return Err(GraphError::Inconsistent(
                    "decoded join row arity mismatch".to_owned(),
                ));
            }
            let sensor_id = self
                .sensors
                .symbol_of(row[usize::from(VAR_SENSOR_ID)])
                .ok_or_else(|| GraphError::Inconsistent("unknown sensor symbol id".to_owned()))?
                .to_owned();
            let time_bucket = row[usize::from(VAR_TIME_BUCKET)];
            let tracklet_id = self
                .tracklets
                .symbol_of(row[usize::from(VAR_TRACKLET_ID)])
                .ok_or_else(|| GraphError::Inconsistent("unknown tracklet symbol id".to_owned()))?
                .to_owned();
            let spatial_zone = self
                .zones
                .symbol_of(row[usize::from(VAR_SPATIAL_ZONE)])
                .ok_or_else(|| GraphError::Inconsistent("unknown zone symbol id".to_owned()))?
                .to_owned();
            let failure_domain = self
                .failure_domains
                .symbol_of(row[usize::from(VAR_FAILURE_DOMAIN)])
                .ok_or_else(|| {
                    GraphError::Inconsistent("unknown failure domain symbol id".to_owned())
                })?
                .to_owned();
            tuples.push(DecodedMultiCameraTuple {
                sensor_id,
                time_bucket,
                tracklet_id,
                spatial_zone,
                failure_domain,
                weight,
            });
        }

        Ok(MultiCameraJoinOutcome {
            anchor: self.anchor,
            tuples,
            witness: raw.witness,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn never_cancelled() -> bool {
        false
    }

    #[test]
    fn multi_camera_join_view_leapfrog_matches_oracle_and_preserves_coverage_gaps() {
        let anchor = ProjectionAnchor {
            commit_sequence: 7,
            authority_root: ContentDigest::sha256(b"auth-root-7"),
            history_root: ContentDigest::sha256(b"hist-root-7"),
            high_water_digest: ContentDigest::sha256(b"hw-7"),
        };
        let obs = vec![
            MultiCameraObservation {
                sensor_id: "cam-east".to_owned(),
                time_bucket: 100,
                tracklet_id: "trk-01".to_owned(),
                spatial_zone: "driveway".to_owned(),
                failure_domain: "poe-switch-a".to_owned(),
                weight: 2,
            },
            MultiCameraObservation {
                sensor_id: "cam-west".to_owned(),
                time_bucket: 100,
                tracklet_id: "trk-01".to_owned(),
                spatial_zone: "driveway".to_owned(),
                failure_domain: "poe-switch-b".to_owned(),
                weight: 1,
            },
        ];
        let gap = CoverageGapRecord {
            sensor_id: "cam-north".to_owned(),
            zone_id: "backyard".to_owned(),
            time_bucket_start: 90,
            time_bucket_end: 110,
            witness_digest: ContentDigest::sha256(b"gap-north"),
            reason: "not_observable".to_owned(),
        };

        let view = MultiCameraJoinView::from_observations(
            anchor,
            &obs,
            true,
            vec![gap.clone()],
            DEFAULT_TIME_BUCKET_NS,
        )
        .expect("view");

        let lf = view
            .execute_join(
                None,
                Some(&["driveway"]),
                Some((95, 105)),
                MultiCameraJoinMode::LeapfrogWcoj,
                LeapfrogBudget::default(),
                &never_cancelled,
            )
            .expect("lf");
        let oracle = view
            .execute_join(
                None,
                Some(&["driveway"]),
                Some((95, 105)),
                MultiCameraJoinMode::CanonicalSortMergeOracle,
                LeapfrogBudget::default(),
                &never_cancelled,
            )
            .expect("oracle");

        assert_eq!(lf.tuples, oracle.tuples);
        assert_eq!(lf.witness.output_digest, oracle.witness.output_digest);
        assert_eq!(lf.tuples.len(), 2);
        assert_eq!(lf.tuples[0].sensor_id, "cam-east");
        assert_eq!(lf.tuples[0].weight, 2);

        // Query over gapped sensor/zone must never certify absence.
        let gapped = view
            .execute_join(
                Some(&["cam-north"]),
                Some(&["backyard"]),
                Some((95, 105)),
                MultiCameraJoinMode::LeapfrogWcoj,
                LeapfrogBudget::default(),
                &never_cancelled,
            )
            .expect("gapped");
        assert!(gapped.tuples.is_empty());
        assert!(!gapped.witness.coverage_witness.absence_certifiable);
        assert_eq!(gapped.witness.coverage_witness.overlapping_gaps, vec![gap]);
    }
}
