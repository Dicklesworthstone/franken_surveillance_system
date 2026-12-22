#![forbid(unsafe_code)]
//! The model-free pipeline runs the real retained decode, foreground, tracker and zone gate on
//! synthetic scenes. Synthetic scenes prove the wiring and authority path, not detection quality.

use super::*;
use crate::ingest::{FileIngestAdapter, FileIngestRequest};
use crate::media_fixture::jpeg::{JpegConfig, Subsampling, encode_jpeg};
use fss_core::region::{ContextAuthority, RootAuthoritySpec};
use fss_core::{BudgetVector, OperationId, SensorId, StreamId, TimestampNs};
use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};

type TestResult<T = ()> = std::result::Result<T, Box<dyn Error>>;

const WIDTH: u32 = 96;
const HEIGHT: u32 = 48;
const FRAMES: usize = 14;

struct OwnedDirectory(PathBuf);
impl OwnedDirectory {
    fn new(name: &str) -> TestResult<Self> {
        for attempt in 0..100_u32 {
            let path = std::env::temp_dir().join(format!(
                "fss-recorded-watch-{name}-{}-{attempt}",
                std::process::id()
            ));
            match fs::create_dir(&path) {
                Ok(()) => return Ok(Self(path)),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(error.into()),
            }
        }
        Err(std::io::Error::other("test directory capacity").into())
    }
}
impl Drop for OwnedDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn context(root: &Path) -> TestResult<ReplayCx> {
    let authority = ContextAuthority::new_root(RootAuthoritySpec {
        trace_id: "trace:recorded-watch".to_owned(),
        operation_id: OperationId::parse("operation:recorded-watch")?,
        principal: "principal:recorded-watch".to_owned(),
        capabilities: vec!["ADP-REPLAY-001".to_owned()],
        deadline: None,
        priority: 10,
        budgets: BudgetVector::builder()
            .bytes(64 * 1024 * 1024)
            .storage_operations(4096)
            .build()?,
        privacy_scope: "privacy:test".to_owned(),
        retention_scope: "retention:test".to_owned(),
        anchor_universe: ContentDigest::sha256(b"site:recorded-watch"),
        generation: 1,
    })?;
    authority.validate()?;
    Ok(ReplayCx::from_context_authority(
        &authority,
        root.to_path_buf(),
    )?)
}

/// Dark background; from frame 3 a bright 16x16 block-aligned square enters at the left edge
/// and moves 8 px right per frame along the top band (when `moving`); otherwise a static scene.
fn scene(moving: bool) -> TestResult<Vec<u8>> {
    let config = JpegConfig {
        quality: 90,
        subsampling: Subsampling::Grayscale,
        restart_interval: 0,
        custom_markers: Vec::new(),
    };
    let mut stream = Vec::new();
    for index in 0..FRAMES {
        let mut pixels = vec![40_u8; (WIDTH * HEIGHT) as usize];
        if moving && index >= 3 {
            let left = (index - 3) * 8;
            for y in 8..24 {
                for x in left..left + 16 {
                    pixels[y * WIDTH as usize + x] = 220;
                }
            }
        }
        stream.extend(encode_jpeg(WIDTH, HEIGHT, &pixels, &config)?);
    }
    Ok(stream)
}

struct Fixture {
    _directory: OwnedDirectory,
    cx: ReplayCx,
    deployment: ReferenceDeployment,
    identity: ContentDigest,
}

fn fixture(name: &str, bytes: &[u8]) -> TestResult<Fixture> {
    let directory = OwnedDirectory::new(name)?;
    let root = directory.0.join("deployment");
    let path = directory.0.join("camera.mjpeg");
    fs::write(&path, bytes)?;
    let cx = context(&root)?;
    let mut deployment = ReferenceDeployment::open(&root, "site:recorded-watch", &cx)?;
    let request = FileIngestRequest::new(
        path,
        SensorId::parse("sensor:recorded-watch")?,
        StreamId::parse("stream:recorded-watch")?,
    )
    .with_receive_time(TimestampNs(1_000_000_000));
    let identity = FileIngestAdapter::ingest(request, &cx, &mut deployment)?.import_identity;
    Ok(Fixture {
        _directory: directory,
        cx,
        deployment,
        identity,
    })
}

fn plan(identity: ContentDigest, zone: WatchZone) -> WatchPlan {
    WatchPlan {
        import_identity: identity,
        interpretation: ComponentInterpretation::Grayscale,
        first_segment: 0,
        segment_count: FRAMES,
        zones: vec![zone],
        detector: WatchDetectorConfig::default(),
        tracker: WatchTrackerConfig::default(),
    }
}

fn door() -> WatchZone {
    WatchZone {
        zone_id: "door".to_owned(),
        x: 64,
        y: 0,
        width: 32,
        height: 32,
    }
}

#[test]
fn object_entering_a_zone_yields_one_candidate_published_once() -> TestResult {
    let mut f = fixture("enter", &scene(true)?)?;
    let plan = plan(f.identity, door());
    let limits = WatchLimits::default();
    let before = f.deployment.current_anchor().clone();
    let mut report = WatchReport::analyze(&f.deployment, &plan, &limits, &f.cx)?;
    // Analysis is read-only.
    assert_eq!(*f.deployment.current_anchor(), before);
    assert_eq!(report.frames().len(), FRAMES);
    assert_eq!(report.candidates().len(), 1);
    let candidate = &report.candidates()[0];
    assert_eq!(candidate.zone_id, "door");
    assert_eq!(candidate.status(), WatchStatus::Prepared);
    // The measured centre reaches x = 64 at frame 10; the Kalman-filtered centre the zone gate
    // uses lags the accelerating-from-rest estimate by one frame, so entry is frame 11.
    assert_eq!(candidate.entry_segment, 11);
    assert_eq!(candidate.frame_range(), [3, FRAMES - 1]);
    assert_eq!(candidate.event().state, EventState::Indeterminate);
    assert_eq!(candidate.event().kind, EventKind::Unclassified);
    assert!(!candidate.event().analyze_corroboration().is_corroborated);
    assert!(candidate.event().evidence.iter().all(|e| !e.supports));
    let proposal = candidate.proposal_digest();

    // Deterministic: a second analysis reproduces the complete report.
    let again = WatchReport::analyze(&f.deployment, &plan, &limits, &f.cx)?;
    assert_eq!(again.to_json(0, None), report.to_json(0, None));

    let published = report.publish(&mut f.deployment, &BTreeSet::from([proposal]), &f.cx)?;
    assert_eq!(published, 1);
    assert_eq!(report.candidates()[0].status(), WatchStatus::Published);
    let after_publish = f.deployment.current_anchor().clone();
    assert!(after_publish.commit_sequence > before.commit_sequence);

    // Rerun with the same approval: recognised, never republished, no authority change.
    let mut rerun = WatchReport::analyze(&f.deployment, &plan, &limits, &f.cx)?;
    assert_eq!(
        rerun.candidates()[0].status(),
        WatchStatus::AlreadyPublished
    );
    assert_eq!(rerun.candidates()[0].proposal_digest(), proposal);
    let republished = rerun.publish(&mut f.deployment, &BTreeSet::from([proposal]), &f.cx)?;
    assert_eq!(republished, 0);
    assert_eq!(*f.deployment.current_anchor(), after_publish);
    Ok(())
}

#[test]
fn unknown_approval_is_refused_before_any_write() -> TestResult {
    let mut f = fixture("stale", &scene(true)?)?;
    let plan = plan(f.identity, door());
    let before = f.deployment.current_anchor().clone();
    let mut report = WatchReport::analyze(&f.deployment, &plan, &WatchLimits::default(), &f.cx)?;
    let bogus = ContentDigest::sha256(b"not a proposal");
    let refused = report.publish(&mut f.deployment, &BTreeSet::from([bogus]), &f.cx);
    match refused {
        Err(error @ WatchError::StaleApproval(_)) => {
            assert_eq!(error.stable_id(), "ERR-WATCH-APPROVAL-STALE-001");
        }
        other => return Err(format!("expected stale approval, got {other:?}").into()),
    }
    assert_eq!(*f.deployment.current_anchor(), before);
    Ok(())
}

#[test]
fn motion_outside_zones_and_static_scenes_yield_no_candidate() -> TestResult {
    let yard = WatchZone {
        zone_id: "yard".to_owned(),
        x: 0,
        y: 36,
        width: 96,
        height: 12,
    };
    let moving = fixture("outside", &scene(true)?)?;
    let report = WatchReport::analyze(
        &moving.deployment,
        &plan(moving.identity, yard),
        &WatchLimits::default(),
        &moving.cx,
    )?;
    assert!(report.candidates().is_empty());
    // The object was detected and tracked; it simply never entered the zone.
    assert!(report.frames().iter().any(|f| !f.boxes.is_empty()));

    let quiet = fixture("static", &scene(false)?)?;
    let report = WatchReport::analyze(
        &quiet.deployment,
        &plan(quiet.identity, door()),
        &WatchLimits::default(),
        &quiet.cx,
    )?;
    assert!(report.candidates().is_empty());
    assert!(report.frames().iter().all(|f| f.boxes.is_empty()));
    Ok(())
}

#[test]
fn cancelled_decode_empty_poll_and_final_release_never_return_watch_evidence() -> TestResult {
    let bytes = scene(true)?;
    for (stage, occurrence) in [
        ("recorded_watch:analyze", 1),
        ("recorded_watch:jpeg_decode", 2),
        ("recorded_watch:next", FRAMES + 1),
        ("recorded_watch:complete", 1),
    ] {
        let f = fixture("watch-cancel", &bytes)?;
        let before = f.deployment.current_anchor().clone();
        let mut request = plan(f.identity, door());
        let limits = WatchLimits::default();
        if stage == "recorded_watch:analyze" {
            request.segment_count = 0;
            assert!(matches!(
                WatchReport::analyze(&f.deployment, &request, &limits, &f.cx),
                Err(WatchError::InvalidPlan(_))
            ));
        }
        f.cx.set_cancel_at_checkpoint_occurrence(stage, occurrence);
        let result = WatchReport::analyze_with_health(
            &f.deployment,
            &request,
            &limits,
            None,
            WatchOptions::default(),
            Some(RecordedHealthPolicy::ConservativeOpticalV1(
                Default::default(),
            )),
            &f.cx,
        );
        let Err(WatchError::Decode(error)) = result else {
            return Err(format!("cancellation not propagated at {stage}").into());
        };
        assert_eq!(error.stable_id(), "ERR-DECODE-CANCELLED-001");
        if stage == "recorded_watch:jpeg_decode" {
            assert!(matches!(
                *error,
                RecordedDecodeError::Codec(fss_codec_mjpeg::DecodeError::Cancelled)
            ));
        } else {
            assert!(matches!(*error, RecordedDecodeError::Cancelled));
        }
        assert!(f.cx.is_cancelled());
        assert_eq!(f.deployment.current_anchor(), &before);
    }
    Ok(())
}

#[test]
fn optical_watch_policy_withholds_candidates_and_negative_coverage_before_publication() -> TestResult
{
    use crate::ingest::sensor_health::{OpticalFinding, OpticalThresholds};
    let f = fixture("optical-gate", &scene(true)?)?;
    let plan = plan(f.identity, door());
    let limits = WatchLimits::default();
    let before = f.deployment.current_anchor().clone();
    let legacy = WatchReport::analyze_with_health(
        &f.deployment,
        &plan,
        &limits,
        None,
        WatchOptions::default(),
        Some(RecordedHealthPolicy::ConservativeV1),
        &f.cx,
    )?;
    assert_eq!(legacy.candidates().len(), 1);
    assert!(
        legacy
            .sensor_health()
            .ok_or("legacy health")?
            .affected_segments()
            .is_empty()
    );

    // An explicit stricter sharpness floor must affect the actual event pipeline and bind its
    // generation, rather than changing only a side-channel diagnostic report.
    let policy = RecordedHealthPolicy::ConservativeOpticalV1(OpticalThresholds {
        min_laplacian_variance_x1000: u64::MAX,
        ..OpticalThresholds::default()
    });
    let report = WatchReport::analyze_with_health(
        &f.deployment,
        &plan,
        &limits,
        None,
        WatchOptions::default(),
        Some(policy),
        &f.cx,
    )?;
    assert_eq!(report.frames().len(), FRAMES);
    assert!(report.frames().iter().all(|frame| frame.boxes.is_empty()));
    assert!(report.candidates().is_empty());
    assert!(report.coverage().witnesses().next().is_none());
    let health = report.sensor_health().ok_or("optical health")?;
    assert_eq!(health.affected_segments().len(), FRAMES);
    assert!(
        health
            .optical_observations()
            .iter()
            .all(|frame| frame.findings.contains(&OpticalFinding::SevereBlur))
    );
    assert_ne!(
        health.source_generation(),
        legacy
            .sensor_health()
            .ok_or("legacy health")?
            .source_generation()
    );
    assert_eq!(health.policy(), policy);
    assert_eq!(
        CoverageRecord::from_bytes(&report.coverage().to_bytes(), report.coverage().digest())?,
        *report.coverage(),
    );
    assert_eq!(*f.deployment.current_anchor(), before);

    // Cancellation in the additional scalar pass leaves no partially admitted report or event.
    f.cx.set_cancel_at_checkpoint("sensor_health:optical_laplacian_row");
    assert!(matches!(
        WatchReport::analyze_with_health(
            &f.deployment,
            &plan,
            &limits,
            None,
            WatchOptions::default(),
            Some(policy),
            &f.cx,
        ),
        Err(WatchError::Health(HealthError::Cancelled)),
    ));
    assert_eq!(*f.deployment.current_anchor(), before);
    Ok(())
}

#[test]
fn optical_watch_clear_frames_retain_exact_policy_and_measurements_with_candidate() -> TestResult {
    use crate::ingest::sensor_health::OpticalThresholds;
    let mut f = fixture("optical-provenance", &scene(true)?)?;
    let plan = plan(f.identity, door());
    let limits = WatchLimits::default();
    let policy = RecordedHealthPolicy::ConservativeOpticalV1(OpticalThresholds {
        // The smooth static background in this synthetic fixture is explicitly admitted.
        min_laplacian_variance_x1000: 0,
        ..OpticalThresholds::default()
    });
    let mut report = WatchReport::analyze_with_health(
        &f.deployment,
        &plan,
        &limits,
        None,
        WatchOptions::default(),
        Some(policy),
        &f.cx,
    )?;
    assert_eq!(report.candidates().len(), 1);
    let health = report.sensor_health().ok_or("optical summary")?;
    assert!(health.affected_segments().is_empty());
    assert!(
        health
            .optical_observations()
            .iter()
            .all(|frame| frame.findings.is_empty())
    );
    let summary_digest = health.digest();
    let summary_bytes = health.to_bytes();
    assert!(
        report.candidates()[0]
            .event()
            .evidence
            .iter()
            .any(|evidence| {
                evidence.digest == summary_digest
                    && evidence.relation == EvidenceEdgeRelation::RequiredBy
                    && !evidence.supports
            })
    );
    let proposal = report.candidates()[0].proposal_digest();
    assert_eq!(
        report.publish(&mut f.deployment, &BTreeSet::from([proposal]), &f.cx)?,
        1
    );
    assert_eq!(
        f.deployment.publisher().spool().read(policy.digest())?,
        policy.to_bytes()
    );
    assert_eq!(
        f.deployment.publisher().spool().read(summary_digest)?,
        summary_bytes
    );
    let rerun = WatchReport::analyze_with_health(
        &f.deployment,
        &plan,
        &limits,
        None,
        WatchOptions::default(),
        Some(policy),
        &f.cx,
    )?;
    assert_eq!(
        rerun.candidates()[0].status(),
        WatchStatus::AlreadyPublished
    );
    assert_eq!(rerun.candidates()[0].proposal_digest(), proposal);
    Ok(())
}

#[test]
fn invalid_plans_are_typed_refusals() -> TestResult {
    let f = fixture("plan", &scene(false)?)?;
    let mut too_long = plan(f.identity, door());
    too_long.segment_count = MAX_WATCH_FRAMES + 1;
    let mut bad_zone = plan(f.identity, door());
    bad_zone.zones[0].zone_id = "no spaces".to_owned();
    let mut no_zone = plan(f.identity, door());
    no_zone.zones.clear();
    for invalid in [too_long, bad_zone, no_zone] {
        let refused = WatchReport::analyze(&f.deployment, &invalid, &WatchLimits::default(), &f.cx);
        assert!(matches!(refused, Err(WatchError::InvalidPlan(_))));
    }
    let mut beyond = plan(f.identity, door());
    beyond.first_segment = 1;
    let refused = WatchReport::analyze(&f.deployment, &beyond, &WatchLimits::default(), &f.cx);
    assert!(
        matches!(&refused, Err(WatchError::Decode(error)) if matches!(**error, RecordedDecodeError::Unavailable)),
        "{refused:?}"
    );
    Ok(())
}

/// The same moving-square scene encoded offline by libx265 (IDR then P pictures, QP 12); its
/// generation command is in `tests/fixtures/hevc_ingest/README.md`.
const HEVC_SCENE: &[u8] =
    include_bytes!("../../../tests/fixtures/hevc_ingest/watch_96x48_moving.h265");

#[test]
fn hevc_recording_with_motion_yields_one_candidate_deterministically() -> TestResult {
    let f = fixture("hevc", HEVC_SCENE)?;
    let mut hevc_plan = plan(f.identity, door());
    // Admitted H.265 is YCbCr 4:2:0; the watch reads its luma plane.
    hevc_plan.interpretation = ComponentInterpretation::YCbCr;
    let limits = WatchLimits::default();
    let before = f.deployment.current_anchor().clone();
    let report = WatchReport::analyze(&f.deployment, &hevc_plan, &limits, &f.cx)?;
    assert_eq!(*f.deployment.current_anchor(), before);
    assert_eq!(report.media_format(), "hevc");
    assert_eq!(report.frames().len(), FRAMES);
    assert_eq!(report.candidates().len(), 1);
    let candidate = &report.candidates()[0];
    assert_eq!(candidate.zone_id, "door");
    assert_eq!(candidate.status(), WatchStatus::Prepared);
    // Same scene geometry as the MJPEG test, so the same entry frame and track span.
    assert_eq!(candidate.entry_segment, 11);
    assert_eq!(candidate.frame_range(), [3, FRAMES - 1]);
    assert_eq!(candidate.event().state, EventState::Indeterminate);
    assert!(!candidate.event().analyze_corroboration().is_corroborated);
    let again = WatchReport::analyze(&f.deployment, &hevc_plan, &limits, &f.cx)?;
    assert_eq!(again.to_json(0, None), report.to_json(0, None));
    // Gray contradicts H.265 (always YCbCr 4:2:0) and is refused before any analysis.
    let gray = plan(f.identity, door());
    let refused = WatchReport::analyze(&f.deployment, &gray, &limits, &f.cx);
    assert!(
        matches!(&refused, Err(WatchError::Decode(error)) if matches!(**error, RecordedDecodeError::InterpretationMismatch)),
        "{refused:?}"
    );
    Ok(())
}

/// Static background with a simulated ticking top-right corner clock (inside `[72, 2, 20, 12]`)
/// and optional adjacent real motion moving horizontally below the clock (`y = 20..36`).
fn osd_clock_scene(include_adjacent_motion: bool) -> TestResult<Vec<u8>> {
    let config = JpegConfig {
        quality: 95,
        subsampling: Subsampling::Grayscale,
        restart_interval: 0,
        custom_markers: Vec::new(),
    };
    let mut stream = Vec::new();
    for index in 0..FRAMES {
        let mut pixels = vec![40_u8; (WIDTH * HEIGHT) as usize];
        // Ticking corner clock glyph block in top-right corner: static during initial 3-frame
        // warm-up, then cycles on (2-3 frames per tick) and off like a 1Hz clock sampled at ~3fps,
        // producing both consecutive foreground detections (>= 3 hits) and >= 5 pixel transitions.
        let clock_on = matches!(index, 3 | 4 | 5 | 7 | 8 | 10 | 11 | 13);
        let clock_luma = if clock_on { 235_u8 } else { 40_u8 };
        for y in 4..12 {
            for x in 76..88 {
                pixels[y * WIDTH as usize + x] = clock_luma;
            }
        }
        // Adjacent real moving object starting immediately below the ignore rect (`y = 18..34`).
        if include_adjacent_motion && index >= 3 {
            let left = (index - 3) * 8;
            for y in 18..34 {
                for x in left..left + 16 {
                    pixels[y * WIDTH as usize + x] = 220;
                }
            }
        }
        stream.extend(encode_jpeg(WIDTH, HEIGHT, &pixels, &config)?);
    }
    Ok(stream)
}

#[test]
fn osd_ignore_rect_suppresses_ticking_clock_while_preserving_adjacent_motion_and_source_custody()
-> TestResult {
    use crate::ingest::osd_mask::{
        OsdDetectConfig, OsdDetectLimits, OsdDetectRequest, detect_osd_candidates,
    };

    // 1. Static scene with only a ticking top-right clock inside the watched zone.
    let clock_only = fixture("osd-clock-only", &osd_clock_scene(false)?)?;
    let whole_right = WatchZone {
        zone_id: "entry".to_owned(),
        x: 64,
        y: 0,
        width: 32,
        height: 48,
    };
    let clock_plan = plan(clock_only.identity, whole_right.clone());
    let limits = WatchLimits::default();

    // Without ignore rects, the ticking corner clock triggers foreground boxes and a false candidate.
    let unmasked =
        WatchReport::analyze(&clock_only.deployment, &clock_plan, &limits, &clock_only.cx)?;
    assert!(
        !unmasked.candidates().is_empty(),
        "ticking clock should trigger a false-positive candidate without --ignore-rect"
    );
    assert!(
        unmasked
            .frames()
            .iter()
            .any(|frame| !frame.boxes.is_empty())
    );

    // Propose OSD candidates read-only and confirm the detector locates the top-right clock.
    let before_detect = clock_only.deployment.current_anchor().clone();
    let proposal = detect_osd_candidates(
        &clock_only.deployment,
        &OsdDetectRequest {
            import_identity: clock_only.identity,
            interpretation: ComponentInterpretation::Grayscale,
            first_segment: 0,
            segment_count: FRAMES,
            config: OsdDetectConfig::default(),
        },
        &OsdDetectLimits::default(),
        &clock_only.cx,
    )?;
    assert_eq!(*clock_only.deployment.current_anchor(), before_detect);
    assert_eq!(proposal.candidates.len(), 1);
    let proposed_rect = proposal.candidates[0].rect;
    assert!(
        proposed_rect.x <= 76
            && proposed_rect.y <= 4
            && proposed_rect.x + proposed_rect.width >= 88
            && proposed_rect.y + proposed_rect.height >= 12,
        "proposed rect {proposed_rect:?} should cover the ticking clock [76..88, 4..12]"
    );

    // Adopting the proposed ignore rect explicitly suppresses ALL false-positive boxes & candidates,
    // while keeping every decoded source frame's luma_digest completely untouched (distinct from
    // privacy masks!).
    let suppressed = WatchReport::analyze_with_ignore_regions(
        &clock_only.deployment,
        &clock_plan,
        &limits,
        None,
        WatchOptions::default(),
        None,
        &[proposed_rect],
        &clock_only.cx,
    )?;
    assert_eq!(suppressed.candidates().len(), 0);
    assert!(
        suppressed
            .frames()
            .iter()
            .all(|frame| frame.boxes.is_empty())
    );
    assert_eq!(suppressed.ignore_regions(), &[proposed_rect]);
    assert_ne!(suppressed.plan_digest(), unmasked.plan_digest());
    assert_ne!(suppressed.analysis_digest(), unmasked.analysis_digest());
    assert_eq!(
        suppressed
            .frames()
            .iter()
            .map(|f| f.luma_digest)
            .collect::<Vec<_>>(),
        unmasked
            .frames()
            .iter()
            .map(|f| f.luma_digest)
            .collect::<Vec<_>>(),
        "OSD ignore regions must leave source luma_digest completely untouched in custody"
    );
    let suppressed_json = suppressed.to_json(0, None);
    assert!(suppressed_json.contains("\"ignore_regions\":["));
    assert!(suppressed_json.contains("\"ignore_regions_digest\":\"sha256:"));

    // 2. Real motion immediately adjacent outside the ignore rect is STILL detected!
    let mut adjacent = fixture("osd-clock-plus-motion", &osd_clock_scene(true)?)?;
    let adjacent_plan = plan(adjacent.identity, whole_right);
    let mut with_motion = WatchReport::analyze_with_ignore_regions(
        &adjacent.deployment,
        &adjacent_plan,
        &limits,
        None,
        WatchOptions::default(),
        None,
        &[proposed_rect],
        &adjacent.cx,
    )?;
    assert_eq!(
        with_motion.candidates().len(),
        1,
        "real motion immediately below the ignore rect must still produce 1 candidate"
    );
    assert_eq!(with_motion.candidates()[0].zone_id, "entry");
    // Candidate provenance retains the ignore-region assertion as RequiredBy (non-supporting).
    let expected_ignore_digest = ignore_regions_digest(&[proposed_rect]);
    assert!(
        with_motion.candidates()[0]
            .event()
            .evidence
            .iter()
            .any(|ev| {
                ev.digest == expected_ignore_digest
                    && ev.class == EvidenceClass::Assertion
                    && ev.relation == EvidenceEdgeRelation::RequiredBy
                    && !ev.supports
            })
    );
    // Publishing succeeds cleanly and stores the ignore-region object in spool custody.
    let approval = with_motion.candidates()[0].proposal_digest();
    assert_eq!(
        with_motion.publish(
            &mut adjacent.deployment,
            &BTreeSet::from([approval]),
            &adjacent.cx
        )?,
        1
    );
    assert!(
        adjacent
            .deployment
            .publisher()
            .spool()
            .read(expected_ignore_digest)
            .is_ok()
    );

    // 3. Permuted ignore rects yield identical plan/analysis/proposal digests, and out-of-bounds
    // ignore rects are refused cleanly.
    let rect_a = ImageRect::new(0, 0, 8, 8).map_err(|e| e.to_string())?;
    let rect_b = proposed_rect;
    let ab = WatchReport::analyze_with_ignore_regions(
        &clock_only.deployment,
        &clock_plan,
        &limits,
        None,
        WatchOptions::default(),
        None,
        &[rect_a, rect_b],
        &clock_only.cx,
    )?;
    let ba = WatchReport::analyze_with_ignore_regions(
        &clock_only.deployment,
        &clock_plan,
        &limits,
        None,
        WatchOptions::default(),
        None,
        &[rect_b, rect_a],
        &clock_only.cx,
    )?;
    assert_eq!(ab.plan_digest(), ba.plan_digest());
    assert_eq!(ab.analysis_digest(), ba.analysis_digest());
    assert_eq!(ab.to_json(0, None), ba.to_json(0, None));

    let out_of_bounds = ImageRect::new(WIDTH - 4, 0, 8, 8).map_err(|e| e.to_string())?;
    assert!(matches!(
        WatchReport::analyze_with_ignore_regions(
            &clock_only.deployment,
            &clock_plan,
            &limits,
            None,
            WatchOptions::default(),
            None,
            &[out_of_bounds],
            &clock_only.cx,
        ),
        Err(WatchError::InvalidPlan(_))
    ));
    Ok(())
}
