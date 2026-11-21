#![forbid(unsafe_code)]
//! Owner withdrawals must reach cold coverage, graph, timeline and follow projections.
//! Canonical coverage fixtures bind real retained source capsules; this does not qualify
//! physical geometry, camera movement detection, or live source continuity.

#[path = "cascade_support/mod.rs"]
mod support;

use std::collections::BTreeMap;
use std::fs;

use fss_core::{AgentView, ContentDigest, MeaningfulDeltaClass, PrincipalId, SensorId};
use fss_geometry::CameraGeneration;
use fss_graph_algorithms::GraphBudget;
use fss_graph_algorithms::coverage_timeline::{
    MAX_TIMELINE_OPERATIONS, MAX_TIMELINE_OUTPUT_ENTRIES,
};
use fss_reference::agent_follow::{
    AnchorToken, FollowRequest, follow_deployment, snapshot_anchor_token,
};
use fss_reference::agent_orient::{
    DeploymentHistory, DeploymentSnapshot, OrientLimits, OrientRequest, ZoneCoverageState,
    orient_deployment, read_deployment,
};
use fss_reference::coverage_graph::{
    coverage_observations, coverage_observations_during, coverage_single_points_during,
};
use fss_reference::coverage_timeline::coverage_timeline;
use fss_reference::ingest::calibration_adoption::{
    CalibrationSubject, RetainedAdoption, adopt, preview_adoption, retained_adoptions,
};
use fss_reference::ingest::calibration_invalidation::{
    Invalidation, InvalidationReason, InvalidationRequest, invalidate, preview_invalidation,
};
use fss_reference::ingest::ground_visibility::{
    CameraModel, Occlusion, OcclusionUnknownReason, ZoneVisibility,
};
use fss_reference::ingest::recorded_coverage::{
    CoverageExtras, CoverageFrame, CoverageInput, CoverageRecord, CoverageSource,
    CoverageZoneInput, GenerationCurrency, PoseProvenance, approval_digest, build_coverage_with,
    retain_coverage,
};
use fss_reference::ingest::recorded_decode::{ComponentInterpretation, retained_source_capsule};
use fss_reference::ingest::recorded_watch::{
    WatchDetectorConfig, WatchLimits, WatchOptions, WatchPlan, WatchReport, WatchTrackerConfig,
    WatchZone,
};
use fss_reference::ingest::{FileFormatHint, RetainedFileImport, RetainedReadLimits};
use support::{Fixture, TestResult};

const JPEG: &[u8] = include_bytes!("../../fss-codec-mjpeg/tests/fixtures/gray.jpg");
const EAST: &str = "sensor:withdraw-east";
const WEST: &str = "sensor:withdraw-west";

fn subject(label: &str, extrinsics: u64) -> CalibrationSubject {
    CalibrationSubject {
        calibration_digest: ContentDigest::sha256(label.as_bytes()),
        twin_package: ContentDigest::sha256(b"withdraw-coverage-twin"),
        cameras: vec![
            (
                "east".to_owned(),
                CameraGeneration {
                    camera: 21,
                    intrinsics: 1,
                    extrinsics,
                },
            ),
            (
                "west".to_owned(),
                CameraGeneration {
                    camera: 22,
                    intrinsics: 1,
                    extrinsics: 1,
                },
            ),
        ],
    }
}

fn bindings() -> TestResult<Vec<(String, SensorId)>> {
    Ok(vec![
        ("east".to_owned(), SensorId::parse(EAST)?),
        ("west".to_owned(), SensorId::parse(WEST)?),
    ])
}

fn record(
    fixture: &Fixture,
    import: ContentDigest,
    adoption: &RetainedAdoption,
    owner_asserted: bool,
) -> TestResult<CoverageRecord> {
    let source = RetainedFileImport::open(
        &fixture.deployment,
        import,
        RetainedReadLimits::default(),
        &fixture.cx,
    )?;
    let mut frames = Vec::new();
    let mut gaps = Vec::new();
    for segment in 0..source.manifest().segment_spans.len() {
        let capsule = retained_source_capsule(&fixture.deployment, &source, segment)?;
        frames.push(CoverageFrame {
            segment,
            capture: capsule.capture,
        });
        gaps.push(capsule.gap_before);
    }
    let receipt = &adoption.receipt;
    let generation = ContentDigest::sha256(
        format!(
            "coverage:{}:{}:{}",
            receipt.calibration_digest,
            receipt.intrinsics_generation,
            receipt.extrinsics_generation,
        )
        .as_bytes(),
    );
    Ok(build_coverage_with(
        &CoverageInput {
            source: CoverageSource::Corroborate,
            import_identity: import,
            import_root: source.import_root(),
            sensor_id: receipt.sensor_id.as_str(),
            analysis_digest: generation,
            basis: fixture.deployment.current_anchor().clone(),
            capture_time_label: &source.manifest().capture_time_label,
            segment_gaps: &gaps,
            first_segment: 0,
            last_segment: frames.len() - 1,
            frames: &frames,
            confirmation_hits: 1,
            zones: vec![CoverageZoneInput {
                zone_id: "door".to_owned(),
                geometry: "0,0,1,1".to_owned(),
                inside_frame: true,
                pipeline_generation: generation,
                entries: Vec::new(),
            }],
        },
        &CoverageExtras {
            visibility: vec![Some(ZoneVisibility {
                camera_model: CameraModel::CalibratedPose,
                grid: 2,
                threshold_ppm: 1_000_000,
                samples: 4,
                visible: 4,
                outside_frustum: 0,
                occluded: 0,
                privacy_masked: 0,
                occlusion: Occlusion::Unknown(OcclusionUnknownReason::NoSceneMesh),
            })],
            pose_provenance: Some(PoseProvenance::SiteCalibration {
                calibration_digest: receipt.calibration_digest,
                camera_handle: receipt.camera_handle,
                intrinsics_generation: receipt.intrinsics_generation,
                extrinsics_generation: receipt.extrinsics_generation,
                currency: if owner_asserted {
                    GenerationCurrency::OwnerAsserted
                } else {
                    GenerationCurrency::AdoptedCurrent {
                        receipt: adoption.digest,
                    }
                },
            }),
            ..CoverageExtras::default()
        },
    )?)
}

fn setup(name: &str, owner_asserted: bool) -> TestResult<(Fixture, [ContentDigest; 2])> {
    setup_with_east(
        name,
        owner_asserted,
        &JPEG.repeat(20),
        FileFormatHint::JpegStream,
    )
}

fn setup_with_east(
    name: &str,
    owner_asserted: bool,
    east_bytes: &[u8],
    east_format: FileFormatHint,
) -> TestResult<(Fixture, [ContentDigest; 2])> {
    let mut fixture = Fixture::new(name)?;
    let west_bytes = JPEG.repeat(20);
    let mut imports = Vec::new();
    for (sensor, bytes, format) in [
        (EAST, east_bytes, east_format),
        (WEST, west_bytes.as_slice(), FileFormatHint::JpegStream),
    ] {
        imports.push(fixture.ingest(sensor, bytes, format, Some(1_000_000_000))?);
    }
    let calibration = subject("withdraw-coverage-v1", 1);
    let binding = bindings()?;
    let preview = preview_adoption(&fixture.deployment, &calibration, &binding)?;
    adopt(
        &mut fixture.deployment,
        &calibration,
        &binding,
        preview.approval,
        &fixture.cx,
    )?;
    let history = retained_adoptions(&fixture.deployment)?;
    let records = [
        record(&fixture, imports[0], &history[&21][0], owner_asserted)?,
        record(&fixture, imports[1], &history[&22][0], false)?,
    ];
    let refs: Vec<_> = records.iter().collect();
    retain_coverage(
        &mut fixture.deployment,
        &refs,
        approval_digest(&refs),
        &fixture.cx,
    )?;
    Ok((fixture, [imports[0], imports[1]]))
}

fn withdraw(fixture: &mut Fixture) -> TestResult<Invalidation> {
    let history = retained_adoptions(&fixture.deployment)?;
    let request = InvalidationRequest {
        camera_handle: 21,
        adoption_digest: history[&21].last().ok_or("adoption")?.digest,
        reason: InvalidationReason::CameraMoved,
        evidence: None,
    };
    let preview = preview_invalidation(&fixture.deployment, &request)?;
    Ok(invalidate(
        &mut fixture.deployment,
        &request,
        preview.approval,
        &fixture.cx,
    )?)
}

fn request() -> TestResult<OrientRequest> {
    Ok(OrientRequest {
        view: AgentView::Brief,
        principal: PrincipalId::parse("principal:cascade")?,
        budget_tokens: None,
    })
}

fn read(fixture: &Fixture) -> TestResult<DeploymentSnapshot> {
    Ok(read_deployment(
        fixture.deployment.root(),
        &OrientLimits::default(),
    )?)
}

fn complete(snapshot: &DeploymentSnapshot) -> TestResult<bool> {
    let orientation = orient_deployment(snapshot, &request()?, &OrientLimits::default())?;
    Ok(orientation.coverage.as_ref().ok_or("coverage")?.complete())
}

#[test]
fn withdrawal_reaches_cold_orientation_graph_timeline_and_follow_without_rewriting_history()
-> TestResult {
    let (mut fixture, _) = setup("calibration-coverage-cold", false)?;
    let before = read(&fixture)?;
    assert!(complete(&before)?);
    let original: BTreeMap<_, _> = before
        .coverage
        .iter()
        .map(|item| (item.payload_digest, item.record.to_bytes()))
        .collect();
    let token = AnchorToken::parse(&snapshot_anchor_token(&before)).ok_or("anchor token")?;
    let withdrawal = withdraw(&mut fixture)?;
    let digest = withdrawal.receipt.digest();
    let history = DeploymentHistory::read(fixture.deployment.root(), &OrientLimits::default())?;
    let historical = history.snapshot_at(before.position)?;
    assert!(
        historical
            .coverage
            .iter()
            .all(|item| item.calibration_invalidation.is_none())
    );
    assert!(complete(&historical)?);
    let current = history.snapshot_at(history.head())?;
    for item in &current.coverage {
        assert_eq!(item.record.to_bytes(), original[&item.payload_digest]);
        assert_eq!(
            item.calibration_invalidation,
            (item.record.sensor_id == EAST).then_some(digest)
        );
    }
    let orientation = orient_deployment(&current, &request()?, &OrientLimits::default())?;
    let coverage = orientation.coverage.as_ref().ok_or("coverage")?;
    assert!(!coverage.complete());
    let east = coverage
        .zones
        .iter()
        .find(|zone| zone.sensor_id.as_deref() == Some(EAST))
        .ok_or("east")?;
    let west = coverage
        .zones
        .iter()
        .find(|zone| zone.sensor_id.as_deref() == Some(WEST))
        .ok_or("west")?;
    assert_eq!(east.state, ZoneCoverageState::Stale);
    assert!(east.witnesses.is_empty() && east.window.is_none());
    assert_eq!(east.calibration_invalidations, vec![digest]);
    assert!(
        east.gaps
            .iter()
            .any(|gap| gap.contains("calibration invalidation"))
    );
    assert_eq!(west.state, ZoneCoverageState::Covered);
    assert!(!west.witnesses.is_empty());
    assert!(
        orientation
            .capsule()
            .frame
            .evidence_handles
            .contains(&format!("fss://proof/{digest}"))
    );
    let window = west.window.ok_or("covered window")?;
    for observations in [
        coverage_observations(&current),
        coverage_observations_during(&current, window)?,
    ] {
        assert_eq!(observations.len(), 2);
        assert_eq!(
            observations
                .iter()
                .find(|row| row.sensor_id == EAST)
                .ok_or("east fact")?
                .witnesses,
            0
        );
        assert!(
            observations
                .iter()
                .find(|row| row.sensor_id == WEST)
                .ok_or("west fact")?
                .witnesses
                > 0
        );
    }
    let graph = coverage_single_points_during(&current, window)?;
    assert_eq!(graph.answer.zones[0].observers, vec![WEST]);
    assert_eq!(graph.answer.sensors.len(), 2);
    let timeline = coverage_timeline(
        &current,
        window,
        GraphBudget {
            max_operations: MAX_TIMELINE_OPERATIONS,
            max_output_entries: MAX_TIMELINE_OUTPUT_ENTRIES,
        },
    )?;
    assert!(!timeline.segments.is_empty());
    assert!(
        timeline
            .segments
            .iter()
            .all(|segment| segment.report.answer.zones[0].observers == vec![WEST])
    );
    let follow = follow_deployment(
        &history,
        &token,
        &FollowRequest {
            view: AgentView::Brief,
            principal: PrincipalId::parse("principal:cascade")?,
            max_entries: 64,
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
    Ok(())
}

#[test]
fn replacement_generation_restores_only_fresh_coverage_and_never_old_witnesses() -> TestResult {
    let (mut fixture, imports) = setup("calibration-coverage-recovery", false)?;
    let withdrawn = withdraw(&mut fixture)?.receipt.digest();
    let calibration = subject("withdraw-coverage-v2", 2);
    let binding = vec![("east".to_owned(), SensorId::parse(EAST)?)];
    let preview = preview_adoption(&fixture.deployment, &calibration, &binding)?;
    adopt(
        &mut fixture.deployment,
        &calibration,
        &binding,
        preview.approval,
        &fixture.cx,
    )?;
    let after_adoption = read(&fixture)?;
    assert!(!complete(&after_adoption)?);
    assert!(
        after_adoption
            .coverage
            .iter()
            .filter(|item| item.record.sensor_id == EAST)
            .all(|item| item.calibration_invalidation == Some(withdrawn))
    );
    let history = retained_adoptions(&fixture.deployment)?;
    let fresh = record(
        &fixture,
        imports[0],
        history[&21].last().ok_or("new adoption")?,
        false,
    )?;
    let fresh_digest = fresh.digest();
    retain_coverage(
        &mut fixture.deployment,
        &[&fresh],
        approval_digest(&[&fresh]),
        &fixture.cx,
    )?;
    let recovered = read(&fixture)?;
    assert!(complete(&recovered)?);
    assert!(
        recovered
            .coverage
            .iter()
            .filter(|item| item.record.sensor_id == EAST)
            .all(|item| {
                if item.payload_digest == fresh_digest {
                    item.calibration_invalidation.is_none()
                } else {
                    item.calibration_invalidation == Some(withdrawn)
                }
            })
    );
    Ok(())
}

#[test]
fn owner_asserted_provenance_cannot_evade_withdrawal_of_the_same_calibration_basis() -> TestResult {
    let (mut fixture, _) = setup("calibration-coverage-owner-asserted", true)?;
    assert!(complete(&read(&fixture)?)?);
    let withdrawal = withdraw(&mut fixture)?.receipt.digest();
    let current = read(&fixture)?;
    assert!(!complete(&current)?);
    let east = current
        .coverage
        .iter()
        .find(|item| item.record.sensor_id == EAST)
        .ok_or("east record")?;
    assert_eq!(east.calibration_invalidation, Some(withdrawal));
    Ok(())
}

#[test]
fn corrupt_withdrawal_or_approval_fails_closed_but_does_not_poison_earlier_prefixes() -> TestResult
{
    for damage_approval in [false, true] {
        let (mut fixture, _) = setup(
            if damage_approval {
                "calibration-approval-damage"
            } else {
                "calibration-receipt-damage"
            },
            false,
        )?;
        let before = read(&fixture)?;
        let withdrawal = withdraw(&mut fixture)?;
        let damaged = if damage_approval {
            withdrawal.approval
        } else {
            withdrawal.receipt.digest()
        };
        let path = fixture.deployment.publisher().spool().object_path(damaged);
        let mut bytes = fs::read(&path)?;
        *bytes.last_mut().ok_or("empty authority receipt")? ^= 1;
        fs::write(path, bytes)?;
        assert!(read_deployment(fixture.deployment.root(), &OrientLimits::default()).is_err());
        let history = DeploymentHistory::read(fixture.deployment.root(), &OrientLimits::default())?;
        assert!(complete(&history.snapshot_at(before.position)?)?);
        assert!(history.snapshot_at(history.head()).is_err());
    }
    Ok(())
}

#[test]
fn historical_movie_witness_is_inspectable_but_cannot_certify_coverage() -> TestResult {
    let bytes = include_bytes!("../../fss-cli/tests/fixtures/quiet-gap.mkv");
    let (fixture, _) = setup_with_east(
        "legacy-movie-coverage",
        false,
        bytes,
        FileFormatHint::MkvAvc,
    )?;
    let current = read(&fixture)?;
    let old = current
        .coverage
        .iter()
        .find(|item| item.record.sensor_id == EAST)
        .ok_or("legacy movie")?;
    assert!(!old.record.presentation_timing_checked && old.recorded_timing_unverified);
    // The original v1–7 bytes and their unsafe witness are still available for inspection.
    let gap_start = fss_core::TimestampNs(4_000_000_000);
    let gap_end = fss_core::TimestampNs(6_000_000_000);
    assert!(
        old.record.zones[0]
            .witnesses
            .iter()
            .any(|w| w.covered.earliest <= gap_start && w.covered.latest >= gap_end)
    );
    assert_eq!(
        ContentDigest::sha256(&old.record.to_bytes()),
        old.payload_digest
    );
    let orientation = orient_deployment(&current, &request()?, &OrientLimits::default())?;
    let assessed = orientation.coverage.ok_or("assessments")?;
    let east = assessed
        .zones
        .iter()
        .find(|z| z.sensor_id.as_deref() == Some(EAST))
        .ok_or("east zone")?;
    assert_eq!(east.state, ZoneCoverageState::NotObservable);
    assert!(east.witnesses.is_empty() && east.window.is_none());
    assert!(
        east.gaps
            .iter()
            .any(|gap| gap.contains("presentation timing"))
    );
    let west = assessed
        .zones
        .iter()
        .find(|z| z.sensor_id.as_deref() == Some(WEST))
        .ok_or("west zone")?;
    assert_eq!(west.state, ZoneCoverageState::Covered);
    let window = west.window.ok_or("independent JPEG witness")?;
    let metadata = fss_reference::coverage_graph::read_coverage_head(
        fixture.deployment.root(),
        &OrientLimits::default(),
    )?;
    assert!(!metadata.doctor_inspected);
    let graph = coverage_single_points_during(&metadata, window)?;
    assert_eq!(graph.answer.zones[0].observers, vec![WEST]);
    let during_gap = fss_core::CaptureInterval::new(gap_start, gap_end)?;
    assert!(
        coverage_single_points_during(&metadata, during_gap)?
            .answer
            .zones[0]
            .observers
            .is_empty()
    );
    Ok(())
}

#[test]
fn source_gap_confirmation_cannot_borrow_post_gap_frames_and_reopens_correctly() -> TestResult {
    let mut fixture = Fixture::new("explicit-source-gap-confirmation")?;
    let mut stream = JPEG.repeat(8);
    stream.extend_from_slice(b"missing camera data");
    stream.extend_from_slice(&JPEG.repeat(8));
    let id = fixture.ingest(
        EAST,
        &stream,
        FileFormatHint::JpegStream,
        Some(1_000_000_000),
    )?;
    let plan = WatchPlan {
        import_identity: id,
        interpretation: ComponentInterpretation::Grayscale,
        first_segment: 0,
        segment_count: 16,
        zones: vec![WatchZone {
            zone_id: "door".to_owned(),
            x: 0,
            y: 0,
            width: 1,
            height: 1,
        }],
        detector: WatchDetectorConfig::default(),
        tracker: WatchTrackerConfig::default(),
    };
    let limits = WatchLimits::default();
    assert!(WatchReport::analyze(&fixture.deployment, &plan, &limits, &fixture.cx).is_err());
    let analyze = |f: &Fixture| {
        WatchReport::analyze_with_health(
            &f.deployment,
            &plan,
            &limits,
            None,
            WatchOptions {
                tolerate_decode_refusals: true,
            },
            None,
            &f.cx,
        )
    };
    let report = analyze(&fixture)?;
    assert_eq!(report.frames().len(), 16);
    let corrected = report.coverage();
    let gap = corrected
        .source_gap_confirmation
        .ok_or("missing gap receipt")?;
    assert_eq!((gap.first_unreliable_segment, gap.lookahead_frames), (8, 2));
    let [witness] = corrected.zones[0].witnesses.as_slice() else {
        return Err("expected one pre-gap witness".into());
    };
    assert_eq!((witness.first_segment, witness.last_segment), (4, 5));
    let window = witness.covered;

    // A historical version can name the gap without proving its lookahead.
    let mut historic = corrected.clone();
    historic.source_gap_confirmation = None;
    historic.analysis_digest = ContentDigest::sha256(b"historical-explicit-gap-receipt");
    let historic_bytes = historic.to_bytes();
    let old_approval = approval_digest(&[&historic]);
    retain_coverage(
        &mut fixture.deployment,
        &[&historic],
        old_approval,
        &fixture.cx,
    )?;
    let old = read(&fixture)?;
    assert_eq!(old.coverage[0].record.to_bytes(), historic_bytes);
    assert!(old.coverage[0].recorded_timing_unverified);
    assert!(
        coverage_single_points_during(&old, window)?.answer.zones[0]
            .observers
            .is_empty()
    );

    let report = analyze(&fixture)?;
    let fresh = report.coverage();
    assert!(retain_coverage(&mut fixture.deployment, &[fresh], old_approval, &fixture.cx).is_err());
    retain_coverage(
        &mut fixture.deployment,
        &[fresh],
        approval_digest(&[fresh]),
        &fixture.cx,
    )?;
    let current = read(&fixture)?;
    assert_eq!(
        coverage_single_points_during(&current, window)?
            .answer
            .zones[0]
            .observers,
        [EAST]
    );
    let later = fss_core::CaptureInterval::new(
        fss_core::TimestampNs(window.latest.0 + 1),
        fss_core::TimestampNs(window.latest.0 + 1),
    )?;
    assert!(
        coverage_single_points_during(&current, later)?.answer.zones[0]
            .observers
            .is_empty()
    );
    Ok(())
}

#[test]
fn older_gap_receipt_stays_readable_and_reanalysis_restores_only_supported_windows() -> TestResult {
    let mut fixture = Fixture::new("legacy-timed-movie-coverage")?;
    let import = fixture.ingest(
        EAST,
        include_bytes!("../../fss-cli/tests/fixtures/quiet-gap.mkv"),
        FileFormatHint::MkvAvc,
        Some(1_000_000_000),
    )?;
    let plan = WatchPlan {
        import_identity: import,
        interpretation: ComponentInterpretation::YCbCr,
        first_segment: 0,
        segment_count: 48,
        zones: vec![WatchZone {
            zone_id: "door".to_owned(),
            x: 64,
            y: 0,
            width: 32,
            height: 32,
        }],
        detector: WatchDetectorConfig::default(),
        tracker: WatchTrackerConfig::default(),
    };
    let report = WatchReport::analyze(
        &fixture.deployment,
        &plan,
        &WatchLimits::default(),
        &fixture.cx,
    )?;
    // Construct a v8 receipt with the same intervals. Even these intervals require a v9
    // reanalysis before use, because v8 cannot distinguish a confirmed run from a timed cut.
    let mut legacy = report.coverage().clone();
    legacy.presentation_confirmation_checked = false;
    legacy.analysis_digest = ContentDigest::sha256(b"historical-v8-test-identity");
    let before_gap = legacy.zones[0].witnesses[0].covered;
    let legacy_digest = legacy.digest();
    let old_approval = approval_digest(&[&legacy]);
    retain_coverage(
        &mut fixture.deployment,
        &[&legacy],
        old_approval,
        &fixture.cx,
    )?;
    let old = read(&fixture)?;
    assert_eq!(old.coverage[0].payload_digest, legacy_digest);
    assert_eq!(old.coverage[0].record.to_bytes(), legacy.to_bytes());
    assert!(old.coverage[0].recorded_timing_unverified);
    assert!(
        coverage_single_points_during(&old, before_gap)?
            .answer
            .zones[0]
            .observers
            .is_empty()
    );

    let report = WatchReport::analyze(
        &fixture.deployment,
        &plan,
        &WatchLimits::default(),
        &fixture.cx,
    )?;
    let corrected = report.coverage();
    assert!(corrected.presentation_confirmation_checked);
    assert!(
        retain_coverage(
            &mut fixture.deployment,
            &[corrected],
            old_approval,
            &fixture.cx
        )
        .is_err()
    );
    retain_coverage(
        &mut fixture.deployment,
        &[corrected],
        approval_digest(&[corrected]),
        &fixture.cx,
    )?;
    let current = read(&fixture)?;
    assert_eq!(
        coverage_single_points_during(&current, before_gap)?
            .answer
            .zones[0]
            .observers,
        [EAST]
    );
    let gap = fss_core::CaptureInterval::new(
        fss_core::TimestampNs(4_000_000_000),
        fss_core::TimestampNs(6_000_000_000),
    )?;
    assert!(
        coverage_single_points_during(&current, gap)?.answer.zones[0]
            .observers
            .is_empty()
    );
    Ok(())
}
