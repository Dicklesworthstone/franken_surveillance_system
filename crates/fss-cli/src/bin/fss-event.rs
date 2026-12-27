#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unreachable))]
//! Local operator preparation, exact publication, and recovery of unresolved recorded events.

use std::collections::BTreeMap;
use std::error::Error;
use std::ffi::{OsStr, OsString};
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::str::FromStr;

use fss_cli::{ERR_CLI_MALFORMED_VALUE, ERR_CLI_RUNTIME_FAILURE, ExitIdentity};
use fss_core::region::{ContextAuthority, RootAuthoritySpec};
use fss_core::{BudgetVector, ContentDigest, DigestAlgorithm, EventId, OperationId, PrincipalId};
use fss_reference::ingest::analysis::{
    AnalysisBudget, AnalysisFrame, AnalysisLimits, MAX_ANALYSIS_REPORT_BYTES,
};
use fss_reference::ingest::detections::{BoxEncoding, CoordinateSpace, DetectionSpec};
use fss_reference::ingest::package_event::{
    PackageAnalysisReport, PackageEventProposal, PackageEventStatus, PackageTrackingConfig,
};
use fss_reference::ingest::recorded_decode::ComponentInterpretation;
use fss_reference::ingest::recorded_event::RecordedEventProposal;
use fss_reference::ingest::tracking::TrackingConfig;
use fss_reference::retained_source::ImmutableRetainedReadLimits;
use fss_reference::{ReferenceDeployment, ReplayCx};

#[path = "fss-event/alert.rs"]
mod alert;
#[path = "fss-event/calibrate.rs"]
mod calibrate;
#[path = "fss-event/calibration.rs"]
mod calibration;
#[path = "fss-event/corroborate.rs"]
mod corroborate;
#[path = "fss-event/coverage.rs"]
mod coverage;
#[path = "fss-event/delete.rs"]
mod delete;
#[path = "fss-event/detect_osd.rs"]
mod detect_osd;
#[path = "fss-event/detector.rs"]
mod detector;
#[path = "fss-event/familiarity.rs"]
mod familiarity;
#[path = "fss-event/graph.rs"]
mod graph;
#[path = "fss-event/health.rs"]
mod health;
#[path = "fss-event/optical_health.rs"]
mod optical_health;
#[path = "fss-event/package_zones.rs"]
mod package_zones;
#[path = "fss-event/privacy_mask.rs"]
mod privacy_mask;
#[path = "fss-event/qsr.rs"]
mod qsr;
#[path = "fss-event/replay.rs"]
mod replay;
#[path = "fss-event/retained.rs"]
mod retained;
#[path = "fss-infer/retained_read.rs"]
mod retained_read;
#[path = "fss-event/supervise.rs"]
mod supervise;
#[path = "fss-event/watch.rs"]
mod watch;

#[cfg(test)]
#[path = "../../../fss-reference/tests/cascade_support/mod.rs"]
mod cascade_support;

const HELP: &str = "fss-event <report|prepare|publish|read|verify|watch|detect-osd|corroborate|package-zones|qsr|health|calibrate|calibration|alert|privacy-mask|graph|delete> [options]\n\
  All: --root DIR --site SITE [--principal ID]\n\
  report: --import-id sha256:HEX --runs FILE --interpretation gray|ycbcr\n\
          --model-digest sha256:HEX --output-port NAME --labels ORDERED,CLASS,NAMES\n\
          --box-format xyxy|cxcywh --coordinates pixels|normalized --report-out FILE\n\
  Report policies: --minimum-score-ppm N --nms-iou-ppm N --minimum-iou-ppm N\n\
                   --confirmation-hits N --maximum-missed-frames N --maximum-tracks N\n\
  report (trained detector package): --package-report sha256:REPORT --label NAME\n\
          --report-out FILE [--minimum-iou-ppm N --confirmation-hits N --maximum-missed-frames N]\n\
    Consumes a fss.package_detection_report.v1 that `fss-infer package-detect --retain yes`\n\
    retained (by its report digest; no model runs here), tracks the chosen label with the\n\
    Kalman tracker and exports a canonical fss.package_analysis_report.v2. prepare/publish\n\
    accept that report exactly like a luma report and record an unclassified, indeterminate,\n\
    single-sensor event; detector scores are uncalibrated supporting evidence only.\n\
  package-zones analyze/read/occupancy: exact retained package class/track to observed image-zone\n\
    transitions and sampled dwell; approved cognition retention and cold source verification.\n\
    Uses actual assigned boxes, per-sample confirmation and complete missing-frame timelines.\n\
    See `fss-event package-zones --help`; no inference rerun, absence or alert authority.\n\
  qsr: read one retained screened package-zone report as sampled counts, presence, dwell\n\
    and ordered lane-stage endpoint observations. See `fss-event qsr --help`.\n\
  prepare/publish: --report FILE --report-digest sha256:HEX --track sha256:HEX\n\
  publish additionally requires: --proposal-digest sha256:HEX\n\
  read: --event-id ID (report and original source/model files are not required)\n\
    Optional recorded-luma/package familiarity context: --familiarity-template yes\n\
    emits exact pins with unknown guards and no signals; edit that context, then supply\n\
    --familiarity-context FILE --familiarity-digest sha256:HEX --familiarity-at-ns INTEGER.\n\
    Template and assessment options are mutually exclusive. Time is explicit logical\n\
    nanoseconds in the event clock domain; the template hint is historical event time.\n\
    Advice preserves all operator assertions, expiry, contradictions and unknowns. It\n\
    never identifies anyone, suppresses alerts, changes events or authorizes effects.\n\
    See docs/ANONYMOUS_FAMILIARITY.md and schemas/event_familiarity_context.v1.json.\n\
    Reconstructs recorded-luma and event:package: candidates from retained source custody,\n\
    exact analysis and the authoritative event/provenance graphs. Package reads do not run\n\
    the model. Missing, damaged or superseded evidence is refused; exact retries preserve\n\
    the original revision, event root and publication anchor.\n\
    event:long-watch:, event:long-dwell: and event:long-corroborated: use bounded cold inspection of the\n\
    committed event and retained recipe. Their JSON says inspected_not_replayed and provides\n\
    an exact verification command; inspection does not decode or certify perception.\n\
  verify: --event-id ID --expected-event-revision sha256:HEX\n\
          --expected-provenance-root sha256:HEX --execute-perception yes\n\
    Replays a committed whole-recording watch/dwell/corroboration event from retained sources,\n\
    current privacy and its original recipe. Every analysis and the exact event must match.\n\
    Source paths, thresholds, zones, detector packages and event approvals are not inputs.\n\
    Use fss-event verify --help for metadata, per-camera execution and report bounds.\n\
  Budgets: --detection-work-units N --association-work-units N --max-report-bytes N\n\
  Native recorded-luma/package read, report and prepare: --max-read-bytes N --max-read-objects N\n\
    Open immutable retained custody without taking the publisher lock or repairing state.\n\
    Metadata, source payloads and final revalidation share one allowance (default 1 GiB and\n\
    1,000,000 read attempts; maximum 4 GiB and 4,000,000), with a cooperative 60 s deadline.\n\
    Authority, publication, metadata and custody must still match before any output/export.\n\
  Exports: --event-out FILE (canonical event JSON); read also accepts --report-out FILE\n\
  An existing operator-authorized deployment is required. Report inputs are complete\n\
  canonical AnalysisReport bytes, not detector CLI JSON or a tracker checkpoint.\n\
  Preparation writes no event authority. Publication records only an unclassified,\n\
  indeterminate candidate after exact approval and source revalidation. No alert,\n\
  calibrated presence, identity, arrival, departure, or absence claim is authorized.\n\
  Limits: at most 64 report frames and 16 MiB of report bytes. Exports must be new\n\
  files outside the deployment; options take separate values and paths preserve OS bytes.\n\
  watch (model-free, no trained model): --import-id sha256:HEX --interpretation gray|ycbcr\n\
          --zone ID:X,Y,W,H [--zone ...] (1..16, decoded pixels, UTF-8 arguments)\n\
          [--ignore-rect X,Y,W,H [--ignore-rect ...]] (0..16, OSD foreground-exclusion rects;\n\
           keeps source pixels untouched in custody; distinct from privacy masks)\n\
          [--first-segment N] [--segment-count M (1..128; H.264 must start at an IDR,\n\
           H.265 at an IDR, CRA or BLA)]\n\
          [--pixel-threshold N --threshold-sigma N --learning-rate-num N\n\
           --learning-rate-den N --min-region-pixels N] [--confirmation-hits N\n\
           --maximum-missed-frames N --minimum-iou-ppm N] [--work-units N\n\
           --max-dimension N --max-pixels N --max-segment-bytes N]\n\
          [--approve sha256:PROPOSAL[,sha256:PROPOSAL...]] [--retain-coverage sha256:APPROVAL]\n\
          [--report-out FILE]\n\
          [--detector-package FILE --detector-digest sha256:HEX --detector-max-inferences N\n\
           (1..64) [--detector-frames-per-track K (1..8, default 1) --detector-min-iou-ppm N\n\
           (default 300000) --detector-minimum-score-ppm N]]\n\
    Detection cascade (optional): the verified package runs only on frames the cheap stage\n\
    selected (each candidate's zone-entry frame, then its confirmation and following frames,\n\
    up to K per track), full frame letterboxed per the package spec, within the explicit\n\
    inference budget; budget exhaustion and detector refusals are typed per frame. Class\n\
    evidence (label, uncalibrated score, package digest/generation, frame/capsule digests) is\n\
    attached by IoU to each candidate; the kind stays unclassified and one sensor never\n\
    corroborates. The report lists inferred, budget-skipped and cascade-skipped frames; the\n\
    coverage pipeline generation binds the detector generation. Without it, output is unchanged.\n\
    Retained decode -> running-variance foreground -> Kalman tracker -> zone gate. Prints a\n\
    JSON report of candidates (zone, track, frame range, evidence digests, proposal digest).\n\
    Unapproved watch/dwell previews (short or whole recording, without checkpoints) use\n\
    immutable retained custody while capture owns the writer. --max-read-bytes N and\n\
    --max-read-objects N bound metadata, source reads and final verification together\n\
    (default 1 GiB and 1,000,000 reads; maximum 4 GiB/4,000,000), with a cooperative 60 s deadline.\n\
    Source, privacy and authority must still match before a complete report/export is delivered.\n\
    Quiet scans and degraded-health diagnostics take the same final custody checks.\n\
    Health findings remain readable; degraded support cannot justify event candidates.\n\
    Concurrent authority commits refuse the complete preview; retry at a stable committed head.\n\
    These limits supplement whole-scan budgets and require no approval, retention or checkpoint.\n\
    Approval hints omit them. Event/retention approval and incremental checkpoints keep writer ownership.\n\
    Each prepared candidate lists the exact rerun\n\
    command that publishes it. --approve publishes only those exact proposals as\n\
    unclassified, indeterminate, single-sensor candidates (never corroborated, no alert);\n\
    reruns never republish. Thresholds are uncalibrated; synthetic scenes prove wiring,\n\
    not detection quality, and no candidate never means absence by itself.\n\
    Coverage: every report proposes one CoverageWitness per (sensor, zone, contiguous interval)\n\
    decoded without gap, past background warm-up and confirmation latency, zone inside the\n\
    frame, capture time an operator hint; every other frame is an explicit uncovered interval.\n\
    --retain-coverage APPROVAL retains exactly that proposal (authority; reruns never rewrite).\n\
    --tolerate-decode-refusals (bare flag; default off, output unchanged without a refusal):\n\
    a typed decode refusal or source gap inside the range becomes a decode_refused coverage\n\
    interval with its error id instead of refusing the run; H.264/H.265 resume at the next\n\
    IDR/IRAP and tracking restarts after the gap (no track bridging); no witness spans a gap.\n\
    --sensor-health conservative-v1 (optional; also accepted by corroborate): screens the\n\
    same privacy-masked decoded pixels for persistent dark/bright fields, exact repetition\n\
    and contrast loss. Suspect runs lose candidate support and coverage witnesses; per-frame\n\
    measurements and sensor_health_degraded intervals preserve the reason. A clear screen\n\
    does not prove health, tamper absence, or physical absence. Exact approval reruns retain\n\
    the option. Short dwell uses surviving matched samples and never bridges a suspect run.\n\
    With --stream-dwell the existing whole-scan publication gate applies instead.\n\
    --sensor-health conservative-optical-v1 additionally screens short watch/dwell/corroboration\n\
    for severe blur and localized highlight glare. Optional exact policy thresholds:\n\
    --min-laplacian-variance-x1000 N --glare-luma-min N (0..255) --max-glare-ppm N (0..1000000).\n\
    Findings remove candidate support and coverage; recovery restarts background/tracker warm-up.\n\
    Thresholds and measured optical work are bound into provenance and exact approval reruns.\n\
    This policy is opt-in; streaming/incremental use is refused, and a clear screen never certifies health.\n\
    Historical diagnostics: whole-recording screened watch/dwell previews also contain an\n\
    independent historical_health approval. --retain-health sha256:APPROVAL retains its\n\
    source-bound receipt and exact native scan recipe even when no event exists or health\n\
    findings block event publication. Event approval uses a separate invocation.\n\
    fss-event health read --diagnostic-digest sha256:RECORD checks retained metadata; health\n\
    verify adds --expected-provenance-root sha256:ROOT --execute-perception yes to rerun\n\
    the retained scan. Historical findings do not certify current health, tamper or absence.\n\
    --stream-watch (bare flag): scan one whole recording for confirmed zone entries, keeping\n\
    foreground/tracker state between frames (1..65536 segments; no silent truncation).\n\
    Accepts retained MJPEG, H.264 and H.265; inter-coded frames run in display order and need\n\
    ycbcr plus an IDR/IRAP-led range. Requires explicit operator capture-time hints.\n\
    Aggregate budgets: --stream-read-bytes N --stream-pixel-budget N\n\
    --stream-assignment-work N --stream-trace-bytes N (all positive; charged for the whole scan).\n\
    With --sensor-health conservative-v1 any suspect run blocks the whole scan's publication.\n\
    The explicit detector-package options run native RGB inference at entries and following\n\
    actual matches under one whole-recording inference budget. Approved candidates retain\n\
    the exact package for cold replay. Class evidence remains uncalibrated; budget-skipped\n\
    or refused frames stay explicit. Refuses --stream-dwell, dwell options and --retain-coverage.\n\
    Each candidate has its own exact approval; events remain unclassified, indeterminate,\n\
    single-sensor and Hold. Empty results never certify absence; no alert is prepared or sent.\n\
    Optional whole-watch class advice: --fusion-profile FILE --fusion-digest sha256:HEX\n\
    Requires detector options and a fss.event_class_fusion_profile.v2 bound to the complete\n\
    analysis_digest, analysis_root and detector_cascade.recipe_digest; coverage_digests is [].\n\
    Adds read-only calibrated_class_advice without another inference pass. No publication or\n\
    coverage/health retention in the same invocation; no class-absence or effect authority.\n\
    Whole-recording dwell uses a version-four profile with long_dwell_analysis_root, bound to its\n\
    complete dwell analysis and retained detector recipe. It preserves sampled occupancy, gaps,\n\
    omitted inferences and one-sensor dependence. Completed incremental checkpoints can supply\n\
    the same exact analysis through their read-only advice path; partial prefixes are refused.\n\
    Author with fss-fusion-profile --scope dwell. Two-camera scans use version three below.\n\
    Bounded native dwell continuation: --stream-dwell --dwell-step-frames N (1..65536).\n\
    Supply the explicit dwell duration/gap rule. Each step retains a native temporal checkpoint\n\
    and prints its exact continuation command with --dwell-checkpoint, --dwell-checkpoint-root\n\
    and --dwell-restore-max-frames. Cold resume replays the admitted prefix without refilling\n\
    original scan allowances. Partial steps defer any requested detector package; complete\n\
    steps verify it and classify qualifying episodes under the original remaining budgets.\n\
    Complete reports supply exact trained publish commands; checkpointing grants no event or\n\
    alert approval. Supports retained MJPEG, AVC and HEVC, including multipart imports.\n\
    Inter-coded continuation requires strict decoding and validated native output drain.\n\
    Multipart v4 checkpoints bind every original part without expanding publication bounds.\n\
    To request class\n\
    advice, add exact dwell fusion-profile/digest pins to a completed checkpoint continuation.\n\
    Its cold restore and classifier are explicit; no checkpoint or event is appended.\n\
    --sensor-health conservative-v1 preserves native screening across versioned\n\
    checkpoints, with separate logical/cold health counters and the same publication fence.\n\
    Existing unscreened checkpoints remain readable. Screening cannot change on resume;\n\
    independent health retention requires a completed screened checkpoint. Incremental coverage\n\
    retention and screened incremental calibrated fusion are refused.\n\
  detect-osd (read-only OSD clock/overlay candidate proposal): --root DIR --site SITE\n\
          --import-id sha256:HEX --interpretation gray|ycbcr [--first-segment N]\n\
          [--segment-count M (4..128)] [--report-out FILE]\n\
    Inspects retained MJPEG, H.264, or H.265 clips read-only and proposes corner/edge\n\
    --ignore-rect X,Y,W,H candidates with provenance digests (never auto-activated).\n\
    See `fss-event detect-osd --help`.\n\
  corroborate (two recordings, two sensors): --camera NAME:sha256:IMPORT (exactly twice)\n\
          --ground NAME:h11,h12,h13,h21,h22,h23,h31,h32,h33 (one per camera; image pixels ->\n\
          ground units; an owner assertion like a zone, NOT a calibration certificate)\n\
          --zone ID:X,Y,W,H [--zone ...] (1..16, ground units) --interpretation gray|ycbcr\n\
          --time-gate-ns N (1..60000000000) --distance-gate D (ground units)\n\
          [watch thresholds and budgets] [watch detector-cascade options] [--approve sha256:PROPOSAL[,...]]\n\
          [--retain-coverage sha256:APPROVAL] [--sensor-health conservative-v1] [--report-out FILE]\n\
          [--failure-domain KIND:ID=CAMERA[,CAMERA...]]...\n\
    Unapproved short and whole-recording previews read immutable custody during capture.\n\
    --max-read-bytes N and --max-read-objects N share one allowance across both cameras,\n\
    retained calibration metadata and final checks (default 1 GiB/1000000, max 4 GiB/4000000).\n\
    A cooperative 60 s deadline applies. Complete JSON/export waits for source, capsule,\n\
    privacy, calibration currency and snapshot validation, including quiet camera evidence.\n\
    These limits require a preview with no approval or retention; approval hints omit them.\n\
    --stream-corroborate (bare flag): scan both complete retained recordings, up to 65536\n\
    segments per camera, with native MJPEG/H.264/H.265 and persistent per-camera tracking.\n\
    Ground entries use actual confirmed matches; gaps reset tracking. The --stream-read-bytes,\n\
    --stream-pixel-budget, --stream-assignment-work and --stream-trace-bytes ceilings each\n\
    apply separately to each complete camera scan; defaults match --stream-watch. A bounded\n\
    global association follows both scans. Supports failure domains, recovery and health\n\
    screening. Explicit detector-package options classify selected actual ground entries and\n\
    following matches under one inference budget shared by both recordings. Exact approvals\n\
    retain the model archive and recipe for cold replay; class scores remain uncalibrated and\n\
    do not change the ground-entry policy. Refuses coverage retention, visibility, poses,\n\
    calibration and scene-mesh options. Exact approvals are distinct from short corroboration.\n\
    Optional whole-corroboration class advice: --fusion-profile FILE --fusion-digest sha256:HEX\n\
    Requires detector options and a fss.event_class_fusion_profile.v3 bound to analysis_digest,\n\
    detector_cascade.recipe_digest and both cameras' analysis_root values in camera order.\n\
    coverage_digests must be []. Adds complete read-only calibrated_class_advice without\n\
    extra inference. Shared models remain common causes; no class absence is certified.\n\
    Event publication and coverage/health retention require a separate invocation.\n\
    With --sensor-health conservative-v1, historical_health contains one diagnostic per\n\
    camera. --retain-health sha256:APPROVAL retains exactly one camera's approved receipt\n\
    independently of event publication, including runs with zero pairs. Event approval uses\n\
    a separate invocation. With tolerated decode refusals, a camera with no decoded frame\n\
    retains an incomplete diagnosis with a labeled requested-source-hint scope, zero screened\n\
    frames and unreliable screening time. It contributes no association or coverage evidence.\n\
    Each recording is tracked over the whole frame; each confirmed track's foot point is\n\
    projected to the ground; ground-zone entries of the two sensors are associated by global\n\
    assignment. A pair is corroborated only if the distance gate holds and the WORST CASE over\n\
    both capture intervals is within the time gate. Both imports need operator capture hints\n\
    (fss-file import --capture-start-ns ...) with overlapping spans: unknown or unaligned\n\
    time and one sensor twice are typed refusals. --approve publishes exact proposals as\n\
    unclassified events; policy may report prepare_alert, but nothing is\n\
    prepared or sent. Proves wiring, not detection quality; no event never means absence.\n\
    Shared causes: --failure-domain network:lan=east,west (also power, clock, host, model,\n\
    calibration, replay) declares dependencies between camera labels. Connected cameras count\n\
    as one supporting domain: matching entries remain Witnessed/Hold and cannot prepare an\n\
    alert. Declarations are retained and bound into exact approvals and rerun commands.\n\
    Unlisted dependencies remain unknown; distinct declared domains are not a certificate.\n\
    Coverage: one record per camera; each ground zone is sampled on the ground plane and\n\
    projected into the camera (homography, or --pose NAME:W,H,fx,fy,cx,cy,r11..r33,tx,ty,tz);\n\
    [--visibility-grid N (2..32, default 8) --visibility-threshold-ppm N (default 1000000)]:\n\
    below the threshold a zone is occluded or outside_frustum. [--scene-mesh FILE\n\
    --scene-mesh-digest sha256:HEX --scene-source-digest sha256:HEX] (fss-twin package) tests\n\
    occlusion for cameras with a pose; otherwise occlusion_unknown and the claim is frustum-only.\n\
    --retain-coverage APPROVAL retains both exactly as proposed.\n\
    [--calibration FILE --calibration-digest sha256:HEX] (from `calibrate`; verified against the\n\
    pinned digest before any source is read): each --camera the calibration names takes its\n\
    refined pinhole pose (a --pose for that camera too is refused; a distorted camera is\n\
    refused; with --scene-mesh the calibration twin must be that package). The report's\n\
    pose_provenance lists each camera's pose source and the calibration digest; each posed\n\
    camera's coverage record binds the same provenance (owner --pose, or calibration digest,\n\
    camera handle and generations) and its pose uncertainty: a --pose has no covariance\n\
    (uncertainty_not_provided); a calibrated camera's 6-DoF pose covariance is propagated by 12\n\
    sigma points and a zone observable only at the nominal pose is pose_sensitive: no witness,\n\
    never absence evidence (local linear approximation, not a guarantee).\n\
    [--camera-generation NAME:INTRINSICS:EXTRINSICS] (repeat;\n\
    needs --calibration) is the OWNER'S ASSERTION that a calibrated camera still has exactly\n\
    those generations: a mismatch is refused as stale (ERR-SITE-CALIBRATION-GENERATION-STALE-001)\n\
    before any source is read; a match is recorded owner_asserted_not_observed, and a\n\
    calibrated camera without one unasserted_unknown. A camera the deployment has an adoption\n\
    for (calibration adopt) is instead adopted_current when the calibration and generation are\n\
    exactly the adopted ones over a recording of the adopted sensor (the coverage binds the\n\
    receipt digest); any other calibration of that camera is refused as stale\n\
    (ERR-CALIBRATION-ADOPTION-STALE-001) or unadopted before anything is appended. Currency is\n\
    owner authority (assertion or retained adoption), never a physical observation.\n\
  calibrate (owner site calibration; no --root/--site, no deployment is opened):\n\
          --twin FILE --twin-digest sha256:HEX --twin-source-digest sha256:HEX\n\
          --atlas FILE --atlas-digest sha256:HEX --atlas-provenance sha256:HEX\n\
          (--camera NAME:OBSERVATIONS | --frame NAME:JPEG --frame-metadata NAME:METADATA) (2..16)\n\
          [--control-max-error E] [--work-units N] --out FILE\n\
    Takes per camera a correspondence file (fss.site_camera_observations.v1: feature pixels\n\
    with atlas descriptors and tie pixels) or a loose still JPEG frame with its metadata\n\
    (fss.site_camera_frame.v1), decoded and extracted natively; frame cameras are tied by gated\n\
    descriptor matches. Localizes each camera against the atlas, refines all jointly on atlas\n\
    control points and shared ties, and writes the canonical digest-bound calibration\n\
    (fss.site_calibration.v1, or v2 when a frame took part) create-only; any refusal (too few\n\
    control points, disconnected cameras, failed localization, undecodable frame) writes\n\
    nothing. See fss-event calibrate --help.\n\
  calibration adopt (owner adoption, per camera): --calibration FILE --calibration-digest\n\
          sha256:HEX --bind NAME:SENSOR [--bind ...] (1..16; a calibrated camera and a sensor\n\
          with retained evidence) [--approve sha256:APPROVAL] [--report-out FILE]\n\
    The calibration is verified against the pinned digest first. Without --approve: prints\n\
    each proposed twin_localization_receipt (camera handle, sensor, calibration digest, twin,\n\
    intrinsics/extrinsics generations, supersedes link) and the exact approval over each\n\
    camera's current retained adoption; nothing is written. --approve retains exactly that\n\
    adoption (authority, one batch); a stale or wrong approval is refused before any write\n\
    (ERR-CALIBRATION-ADOPTION-APPROVAL-STALE-001); reruns write nothing. Monotone per camera:\n\
    a new generation or calibration supersedes, a lower generation or a superseded calibration\n\
    is refused, the sensor binding is fixed, and history is never erased. An adoption is\n\
    owner authority, not a physical observation of the camera.\n\
  calibration invalidate: --camera-handle N --adoption-digest sha256:HEX\n\
    --reason camera_moved|optics_changed|crop_changed|firmware_changed|residual_drift|owner_revoked\n\
    [--evidence sha256:HEX] [--approve sha256:HEX] [--report-out FILE].\n\
    Without --approve: previews withdrawal of the exact current adoption and its approval.\n\
    Optional evidence must be a retained SensorCapsule for that camera's adopted sensor.\n\
    With --approve: retains the owner's withdrawal; calibrated coverage/corroboration refuse\n\
    the invalidated adoption (ERR-CALIBRATION-INVALID-001). An exact retry writes nothing.\n\
    Recovery requires a new calibration digest, no lower generation, and at least one newer\n\
    intrinsics/extrinsics generation. Replaying an old adoption approval cannot undo withdrawal.\n\
  calibration monitor: --calibration FILE --calibration-digest sha256:HEX --camera-handle N\n\
    --adoption-digest sha256:HEX --camera-input ORIGINAL_INPUT_FILE\n\
    --localization-id sha256:HEX --localization-root sha256:HEX --localization-receipt sha256:HEX\n\
    [--work-units N] [--geometry-work-units N] [--approve sha256:HEX] [--report-out FILE]\n\
    Replays exact retained native localization, then measures landmark residuals against the\n\
    frozen adopted pinhole pose. ORIGINAL_INPUT_FILE is the exact observation text or JPEG\n\
    metadata used to produce the calibration. Refuses fit/reference exposure or pixel reuse,\n\
    stale/withdrawn adoption, mismatched sensor, twin, atlas, image grid or camera model.\n\
    Prints pass_under_policy, contradicted or indeterminate for this one recorded exposure;\n\
    this is not continuous or present-day camera validity. Preview writes no deployment state.\n\
    Exact --approve retains only measured evidence and replay inputs; it never withdraws or\n\
    activates calibration. A contradiction recommends a separate owner withdrawal preview.\n\
  calibration monitor-replay: --monitor-id sha256:HEX --expected-root sha256:HEX\n\
    --expected-receipt sha256:HEX [--work-units N] [--geometry-work-units N] [--report-out FILE]\n\
    Rebuilds the approved monitor from retained bytes; needs no original calibration files.\n\
    Verifies adoption at the monitor's publication prefix; later withdrawal or replacement\n\
    remains intact. Current source/privacy custody must still admit replay. Default decode\n\
    allowance is 100000000 units and geometry allowance 2000000000; both need positive limits.\n\
  calibration show: every adopted camera's current receipt, withdrawal and full history.\n\
  alert (one webhook for a corroborated event): --event-id ID --relay IP:PORT --path /PATH\n\
          --plaintext-approval sha256:HEX --deadline-ms N (1..60000)\n\
          [--disclosure-profile references-v1|event-metadata-v1] [--metadata-approval sha256:HEX]\n\
          [--approve sha256:PLAN [--dispatch sha256:DISPATCH]] [--report-out FILE]\n\
    event-metadata-v1 discloses declared event/zone/uncertainty metadata and requires its own\n\
    nonzero metadata approval; references-v1 rejects that extra approval. Preview pins exact bytes.\n\
    Without --approve: reports the plan digest (nothing written). --approve PLAN: durably\n\
    prepares the intent (operation, idempotency key, obligation) and reports the dispatch\n\
    digest. --approve PLAN --dispatch DISPATCH: commits durably, then sends exactly one\n\
    plaintext HTTP POST to the explicitly approved relay (no DNS, redirects or retries)\n\
    within the deadline and records the observation. A 2xx proves relay acceptance only\n\
    (adapter_accepted), never human delivery; a lost ack, timeout or refusal stays\n\
    indeterminate (exit 1, ERR-EFFECT-INDETERMINATE-001). Reruns never resend.\n\
  privacy-mask declare (owner privacy mask, one sensor): --sensor ID --resolution WxH\n\
          --rect X,Y,W,H [--rect ...] (1..32, decoded pixels at the declared stream\n\
          resolution) [--approve sha256:APPROVAL] [--report-out FILE]\n\
    Without --approve: prints the policy digest and the exact approval over the sensor's\n\
    current retained policy; nothing is written. --approve retains exactly that declaration\n\
    as the sensor's next policy generation (authority); a stale or wrong approval is\n\
    refused before any write (ERR-PRIVACY-MASK-APPROVAL-STALE-001); reruns write nothing.\n\
    Every later decode (fss-file decode, watch, corroborate, package-detect, the cascade)\n\
    fills masked pixels (luma 16, chroma 128, RGB 16,16,16) before any consumer, binds the\n\
    policy digest into every receipt and lineage, and reports zones with any masked pixel\n\
    as not observable (privacy_masked). There is no unmasked-access override.\n\
  privacy-mask show: --sensor ID (the sensor's current binding, or no_policy_declared)\n\
  graph single-points (read-only): --root DIR --site SITE\n\
    ALG-BRIDGE-001 over the SensorCoverageGraph of retained coverage at the committed head\n\
    (plane--sensor, sensor--zone iff a retained witness): every zone's observers and the\n\
    sensors whose single loss leaves it without any retained witness, cut vertices, bridges,\n\
    and the fss.graph_algorithm_witness.v1 witness (counters checked against the registered\n\
    bound). Structural over retained history: not current observability, never absence.\n\
  delete retention-plan: --sensor-id ID --retain-for-ns POSITIVE_NS\n\
          --attested-now-ns EARLIEST:LATEST [--max-retained-source-bytes BYTES]\n\
    Read-only cleanup preview for completed imports from one sensor. Age is established from\n\
    the last possible capture and earliest owner-attested current time. Without a byte target,\n\
    selects every safely deletable expired import. With a target (zero permitted), selects\n\
    oldest eligible imports until distinct completed same-sensor input bytes fit. The minimum\n\
    age, unknown timing, holds and shared-evidence blockers still apply. Reports any remaining\n\
    deficit; logical source bytes are distinct from physical space freed by the deletion plan.\n\
    Follow the preview's exact retention-commit approve_command;\n\
    it binds the same sensor, age, current-time assertion and optional byte target.\n\
  delete retention-commit: same selection options plus --plan sha256:PLAN --approve sha256:APPROVAL\n\
    Revalidates one union closure, records deletion before unlinking and supports exact cold\n\
    retry after interruption. A changed request or deployment requires a fresh approval.\n\
  delete review-expiry-plan: --sensor-id ID --attested-now-ns EARLIEST:LATEST\n\
    Read-only cleanup preview for retained review derivatives of one sensor. Only grants whose\n\
    expiry is no later than the earliest owner-attested time are eligible. Uncertain expiry,\n\
    active holds and shared-evidence blockers remain explicit. Original imports are preserved.\n\
    This does not release holds, read a trusted clock, recall delivered copies or run a scheduler.\n\
  delete review-expiry-commit: same sensor and time plus --plan sha256:PLAN --approve sha256:APPROVAL\n\
    Follows the preview's exact approval, revalidates the derivative-only closure and records\n\
    deletion before unlinking. Interrupted cleanup supports exact cold retry. A changed time\n\
    assertion, sensor or uncommitted authority basis requires a fresh preview and approval.\n\
  delete policy-plan: --sensor-id ID --state enabled|disabled --retain-for-ns POSITIVE_NS\n\
          [--max-retained-source-bytes BYTES] --expected-policy none|sha256:CURRENT\n\
          --attested-now-ns EARLIEST:LATEST --reason TEXT\n\
    Read-only prospective per-sensor policy revision and current inventory impact. Use none\n\
    only for first adoption; updates pin the exact predecessor. The returned approve_command\n\
    adopts these settings against this authority head and impact, never deletes evidence.\n\
  delete policy-commit: same policy options plus --approve sha256:APPROVAL\n\
    Retains one immutable policy generation. Exact reruns return already_current. Policy\n\
    changes are refused while a durable deletion is incomplete. No automatic cleanup grant.\n\
  delete policy-show: [--sensor-id ID]\n\
    Lists current retained policies, including disabled generations, without changing them.\n\
  delete retention-plan/retention-commit may instead use --policy sha256:POLICY\n\
          --attested-now-ns EARLIEST:LATEST (plus the exact plan/approval for commit).\n\
    Sensor, minimum age and optional byte target are inherited; inline overrides are refused.\n\
    Fresh cleanup requires the current enabled generation and its own exact deletion approval.\n\
    Once deletion starts durably, its exact policy-bound plan remains resumable after restart.\n\
  delete plan (read-only, graph-complete deletion closure of one scope), exactly one of:\n\
          --import-id sha256:HEX (one retained import)\n\
          --sensor-id ID (every retained import whose capsules name the sensor)\n\
          --event-id ID (every retained import whose closure reaches the event's revisions)\n\
    A sensor or event plan is ONE sealed plan over the union closure of its member imports\n\
    (sorted); the scope kind and id are inside the plan digest (fss.deletion_plan.v2), so it is\n\
    never replayable as an import plan. Objects anything outside the scope still holds are\n\
    retained and listed; an active evidence hold (fss-hold) on any member import blocks.\n\
    Walks every retained reference of the deployment (segments/capsules, decoded frames and\n\
    receipts, analyses and reports, coverage records, package-detection records, event\n\
    provenance, attributable staging leftovers) and prints a sealed, digest-bound plan: what is\n\
    removed (count, bytes), what is retained and why (shared with retained authority, or\n\
    authority history: events keep every revision), the tombstone batch, blockers (an open or\n\
    indeterminate alert effect on the evidence, a broken root) and unknown copies (the input\n\
    file, operator exports, transmitted alerts). Nothing is written.\n\
  delete commit: --plan sha256:PLAN --approve sha256:APPROVAL\n\
    Revalidates against the current head (any change: stale plan, ERR-DELETION-PLAN-STALE-001;\n\
    blockers: ERR-DELETION-BLOCKED-001; nothing written), appends the deletion record first,\n\
    unlinks the bytes from the local filesystem, verifies absence and appends the completion\n\
    record. Not cryptographic erasure; filesystem recovery and backups are out of scope. An\n\
    interrupted commit resumes when rerun and completes exactly once. Later reads of the\n\
    import (or of every member import of a sensor/event plan) report\n\
    ERR-EVIDENCE-DELETED-001 (availability deleted). A sensor or event with no retained import\n\
    reports ERR-DELETION-SCOPE-EMPTY-001.\n";
type RunResult<T> = Result<T, Box<dyn Error>>;

// Analysis can succeed on migrated recordings whose publisher cannot run.
// Bind every hint to the same retained source that supplied the sequence.
struct ReportCommands<'a> {
    sequence: u64,
    rerun: Option<&'a str>,
    refusal: Option<&'static str>,
}

impl<'a> ReportCommands<'a> {
    fn new(source: &dyn fss_reference::RetainedSource, rerun: &'a str) -> Self {
        let refusal = source.recorded_publication_refusal();
        Self {
            sequence: source.current_anchor().commit_sequence,
            rerun: refusal.is_none().then_some(rerun),
            refusal,
        }
    }

    fn finish(&self, mut report: String) -> RunResult<String> {
        if let Some(id) = self.refusal {
            if report.pop() != Some('}') {
                return Err("invalid preview framing".into());
            }
            report.push_str(&format!(",\"publication_refusal_id\":\"{id}\"}}"));
        }
        Ok(report)
    }
}
type Values = BTreeMap<String, OsString>;
#[derive(Debug)]
enum Action {
    Report {
        import: ContentDigest,
        interpretation: ComponentInterpretation,
        detector: DetectionSpec,
        tracking: TrackingConfig,
        runs: PathBuf,
        output: PathBuf,
    },
    PackageReport {
        report: ContentDigest,
        label: String,
        tracking: PackageTrackingConfig,
        output: PathBuf,
    },
    Prepare {
        report: PathBuf,
        digest: ContentDigest,
        track: ContentDigest,
    },
    Publish {
        report: PathBuf,
        digest: ContentDigest,
        track: ContentDigest,
        approved: ContentDigest,
    },
    Read(EventId),
    Watch(Box<watch::WatchAction>),
    Corroborate(Box<corroborate::CorroborateAction>),
    Alert(Box<alert::AlertAction>),
    PrivacyMask(Box<privacy_mask::PrivacyMaskAction>),
    Calibration(Box<calibration::CalibrationAction>),
    Delete(Box<delete::DeleteAction>),
}
#[derive(Debug)]
struct Options {
    root: PathBuf,
    site: String,
    principal: String,
    limits: AnalysisLimits,
    read_limits: ImmutableRetainedReadLimits,
    detection_units: u64,
    association_units: u64,
    event_out: Option<PathBuf>,
    report_out: Option<PathBuf>,
    familiarity: Option<familiarity::Request>,
    action: Action,
}
fn value<'a>(v: &'a Values, key: &str) -> Result<&'a OsStr, String> {
    v.get(key)
        .map(OsString::as_os_str)
        .ok_or_else(|| format!("required option {key}"))
}
fn text<'a>(v: &'a Values, key: &str) -> Result<&'a str, String> {
    value(v, key)?
        .to_str()
        .ok_or_else(|| format!("{key} requires UTF-8"))
}
fn number<T: FromStr>(v: &Values, key: &str, default: T) -> Result<T, String> {
    if !v.contains_key(key) {
        return Ok(default);
    }
    text(v, key)?
        .parse()
        .map_err(|_| format!("invalid numeric value for {key}"))
}
fn digest(v: &Values, key: &str) -> Result<ContentDigest, String> {
    let d = ContentDigest::parse(text(v, key)?).map_err(|_| format!("invalid digest for {key}"))?;
    if d.algorithm() != DigestAlgorithm::Sha256 {
        return Err(format!("{key} requires SHA-256"));
    }
    Ok(d)
}
fn parse(args: &[OsString]) -> Result<Option<Options>, String> {
    if args.is_empty() {
        return Ok(None);
    }
    let action = args[0].to_str().ok_or("command requires UTF-8")?;
    if matches!(action, "help" | "--help" | "-h") {
        return if args.len() == 1 {
            Ok(None)
        } else {
            Err("help takes no additional arguments".into())
        };
    }
    let read_limits = retained_read::parse_limits(&Values::new())?;
    if action == "watch" {
        let watch = watch::parse(&args[1..])?;
        return Ok(Some(Options {
            root: watch.root.clone(),
            site: watch.site.clone(),
            principal: watch.principal.clone(),
            limits: AnalysisLimits::default(),
            read_limits,
            detection_units: 0,
            association_units: 0,
            event_out: None,
            report_out: None,
            familiarity: None,
            action: Action::Watch(Box::new(watch)),
        }));
    }
    if action == "corroborate" {
        let request = corroborate::parse(&args[1..])?;
        return Ok(Some(Options {
            root: request.root.clone(),
            site: request.site.clone(),
            principal: request.principal.clone(),
            limits: AnalysisLimits::default(),
            read_limits,
            detection_units: 0,
            association_units: 0,
            event_out: None,
            report_out: None,
            familiarity: None,
            action: Action::Corroborate(Box::new(request)),
        }));
    }
    if action == "alert" {
        let request = alert::parse(&args[1..])?;
        return Ok(Some(Options {
            root: request.root.clone(),
            site: request.site.clone(),
            principal: request.principal.clone(),
            limits: AnalysisLimits::default(),
            read_limits,
            detection_units: 0,
            association_units: 0,
            event_out: None,
            report_out: None,
            familiarity: None,
            action: Action::Alert(Box::new(request)),
        }));
    }
    if action == "delete" {
        let request = delete::parse(&args[1..])?;
        return Ok(Some(Options {
            root: request.root.clone(),
            site: request.site.clone(),
            principal: request.principal.clone(),
            limits: AnalysisLimits::default(),
            read_limits,
            detection_units: 0,
            association_units: 0,
            event_out: None,
            report_out: None,
            familiarity: None,
            action: Action::Delete(Box::new(request)),
        }));
    }
    if action == "privacy-mask" {
        let request = privacy_mask::parse(&args[1..])?;
        return Ok(Some(Options {
            root: request.root.clone(),
            site: request.site.clone(),
            principal: request.principal.clone(),
            limits: AnalysisLimits::default(),
            read_limits,
            detection_units: 0,
            association_units: 0,
            event_out: None,
            report_out: None,
            familiarity: None,
            action: Action::PrivacyMask(Box::new(request)),
        }));
    }
    if action == "calibration" {
        let request = calibration::parse(&args[1..])?;
        return Ok(Some(Options {
            root: request.root.clone(),
            site: request.site.clone(),
            principal: request.principal.clone(),
            limits: AnalysisLimits::default(),
            read_limits,
            detection_units: 0,
            association_units: 0,
            event_out: None,
            report_out: None,
            familiarity: None,
            action: Action::Calibration(Box::new(request)),
        }));
    }
    if !matches!(action, "report" | "prepare" | "publish" | "read") {
        return Err(
            "expected report, prepare, publish, read, watch, corroborate, alert, privacy-mask, calibration or delete"
                .into(),
        );
    }
    let common = [
        "--root",
        "--site",
        "--principal",
        "--detection-work-units",
        "--association-work-units",
        "--max-report-bytes",
        "--event-out",
    ];
    let report_options = [
        "--import-id",
        "--runs",
        "--interpretation",
        "--model-digest",
        "--output-port",
        "--labels",
        "--box-format",
        "--coordinates",
        "--minimum-score-ppm",
        "--nms-iou-ppm",
        "--minimum-iou-ppm",
        "--confirmation-hits",
        "--maximum-missed-frames",
        "--maximum-tracks",
        "--package-report",
        "--label",
    ];
    let mut v = Values::new();
    let mut index = 1;
    while index < args.len() {
        let key = args[index].to_str().ok_or("option names require UTF-8")?;
        let allowed = common.contains(&key)
            || (matches!(action, "prepare" | "publish")
                && matches!(key, "--report" | "--report-digest" | "--track"))
            || (action == "publish" && key == "--proposal-digest")
            || (action == "read" && key == "--event-id")
            || (action == "read"
                && matches!(
                    key,
                    "--familiarity-template"
                        | "--familiarity-context"
                        | "--familiarity-digest"
                        | "--familiarity-at-ns"
                ))
            || (matches!(action, "read" | "report") && key == "--report-out")
            || (matches!(action, "read" | "report" | "prepare")
                && matches!(key, "--max-read-bytes" | "--max-read-objects"))
            || (action == "report" && report_options.contains(&key));
        if !allowed {
            return Err("unknown or inapplicable option".into());
        }
        if v.contains_key(key) {
            return Err(format!("duplicate {key}"));
        }
        let argument = args
            .get(index + 1)
            .ok_or_else(|| format!("missing value for {key}"))?;
        if argument.is_empty() || argument.to_str().is_some_and(|s| s.starts_with("--")) {
            return Err(format!("missing value for {key}"));
        }
        v.insert(key.to_owned(), argument.clone());
        index += 2;
    }
    let site = text(&v, "--site")?.to_owned();
    fss_reference::reference_deployment::validate_site_lineage(&site)
        .map_err(|_| "invalid site lineage")?;
    let principal = if v.contains_key("--principal") {
        text(&v, "--principal")?.to_owned()
    } else {
        "principal:local-operator".to_owned()
    };
    PrincipalId::parse(&principal).map_err(|_| "invalid principal ID")?;
    let limits = AnalysisLimits {
        maximum_frames: 64,
        maximum_report_bytes: number(&v, "--max-report-bytes", MAX_ANALYSIS_REPORT_BYTES)?,
        ..AnalysisLimits::default()
    };
    if limits.maximum_report_bytes == 0 || limits.maximum_report_bytes > MAX_ANALYSIS_REPORT_BYTES {
        return Err("report ceiling must be 1..16777216 bytes".into());
    }
    if action == "report" && v.contains_key("--event-out") {
        return Err("report has no canonical event to export".into());
    }
    let action = match action {
        "report" if v.contains_key("--package-report") => {
            for luma_only in [
                "--runs",
                "--interpretation",
                "--model-digest",
                "--output-port",
                "--labels",
                "--box-format",
                "--coordinates",
                "--minimum-score-ppm",
                "--nms-iou-ppm",
                "--maximum-tracks",
            ] {
                if v.contains_key(luma_only) {
                    return Err(format!(
                        "{luma_only} does not apply to --package-report (the retained package fixes the detector)"
                    ));
                }
            }
            let label = text(&v, "--label")?.to_owned();
            if label.is_empty() || label.len() > 128 {
                return Err("label must be 1..128 bytes".into());
            }
            Action::PackageReport {
                report: digest(&v, "--package-report")?,
                label,
                tracking: PackageTrackingConfig {
                    minimum_iou_ppm: number(&v, "--minimum-iou-ppm", 100_000)?,
                    confirmation_hits: number(&v, "--confirmation-hits", 2)?,
                    maximum_missed_frames: number(&v, "--maximum-missed-frames", 1)?,
                },
                output: PathBuf::from(value(&v, "--report-out")?),
            }
        }
        "report" if v.contains_key("--label") => {
            return Err("--label applies only with --package-report".into());
        }
        "report" => {
            let interpretation = match text(&v, "--interpretation")? {
                "gray" => ComponentInterpretation::Grayscale,
                "ycbcr" => ComponentInterpretation::YCbCr,
                _ => return Err("interpretation must be gray or ycbcr".into()),
            };
            let encoding = match text(&v, "--box-format")? {
                "xyxy" => BoxEncoding::Xyxy,
                "cxcywh" => BoxEncoding::CenterSize,
                _ => return Err("box format must be xyxy or cxcywh".into()),
            };
            let coordinates = match text(&v, "--coordinates")? {
                "pixels" => CoordinateSpace::Pixels,
                "normalized" => CoordinateSpace::Normalized,
                _ => return Err("coordinates must be pixels or normalized".into()),
            };
            let detector = DetectionSpec {
                model_digest: digest(&v, "--model-digest")?,
                output_port: text(&v, "--output-port")?.to_owned(),
                labels: text(&v, "--labels")?
                    .split(',')
                    .map(str::to_owned)
                    .collect(),
                encoding,
                coordinates,
                minimum_score_ppm: number(&v, "--minimum-score-ppm", 500_000)?,
                nms_iou_ppm: number(&v, "--nms-iou-ppm", 500_000)?,
                maximum_rows: 4096,
                maximum_detections: 128,
            };
            fss_reference::ingest::detections::DetectionContract::new(detector.clone())
                .map_err(|_| "invalid detector contract")?;
            let tracking = TrackingConfig {
                minimum_iou_ppm: number(&v, "--minimum-iou-ppm", 100_000)?,
                confirmation_hits: number(&v, "--confirmation-hits", 2)?,
                maximum_missed_frames: number(&v, "--maximum-missed-frames", 1)?,
                maximum_tracks: number(&v, "--maximum-tracks", 128)?,
            };
            tracking.digest().map_err(|_| "invalid tracking contract")?;
            Action::Report {
                import: digest(&v, "--import-id")?,
                interpretation,
                detector,
                tracking,
                runs: PathBuf::from(value(&v, "--runs")?),
                output: PathBuf::from(value(&v, "--report-out")?),
            }
        }
        "read" => {
            Action::Read(EventId::parse(text(&v, "--event-id")?).map_err(|_| "invalid event ID")?)
        }
        "prepare" => Action::Prepare {
            report: PathBuf::from(value(&v, "--report")?),
            digest: digest(&v, "--report-digest")?,
            track: digest(&v, "--track")?,
        },
        _ => Action::Publish {
            report: PathBuf::from(value(&v, "--report")?),
            digest: digest(&v, "--report-digest")?,
            track: digest(&v, "--track")?,
            approved: digest(&v, "--proposal-digest")?,
        },
    };
    Ok(Some(Options {
        root: PathBuf::from(value(&v, "--root")?),
        site,
        principal,
        limits,
        read_limits: retained_read::parse_limits(&v)?,
        detection_units: number(&v, "--detection-work-units", 100_000_000)?,
        association_units: number(&v, "--association-work-units", 100_000_000)?,
        event_out: v.get("--event-out").map(PathBuf::from),
        report_out: v.get("--report-out").map(PathBuf::from),
        familiarity: familiarity::parse(&v)?,
        action,
    }))
}
fn load(path: &Path, maximum: usize, expected: ContentDigest, cx: &ReplayCx) -> RunResult<Vec<u8>> {
    cx.checkpoint("event_cli:load")?;
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.file_type().is_file() || metadata.len() > maximum as u64 {
        return Err(
            io::Error::other("report must be a bounded regular file, not a symlink").into(),
        );
    }
    let file = fs::File::open(path)?;
    if !file.metadata()?.file_type().is_file() {
        return Err(io::Error::other("report is not regular").into());
    }
    let mut bytes = Vec::new();
    file.take(maximum as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > maximum || ContentDigest::sha256(&bytes) != expected {
        return Err(io::Error::other("report bound or expected checksum mismatch").into());
    }
    cx.checkpoint("event_cli:loaded")?;
    Ok(bytes)
}
fn read_runs(path: &Path, cx: &ReplayCx) -> RunResult<Vec<AnalysisFrame>> {
    cx.checkpoint("event_cli:runs")?;
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.file_type().is_file() || metadata.len() > 65_536 {
        return Err(io::Error::other("run list must be a regular file of at most 64 KiB").into());
    }
    let file = fs::File::open(path)?;
    if !file.metadata()?.file_type().is_file() {
        return Err(io::Error::other("run list is not regular").into());
    }
    let mut bytes = Vec::new();
    file.take(65_537).read_to_end(&mut bytes)?;
    if bytes.len() > 65_536 {
        return Err(io::Error::other("run list exceeds 64 KiB").into());
    }
    let mut frames: Vec<AnalysisFrame> = Vec::new();
    for line in std::str::from_utf8(&bytes)?.lines() {
        cx.checkpoint("event_cli:runs")?;
        let mut fields = line.split_ascii_whitespace();
        let segment_index: usize = fields.next().ok_or("empty run-list row")?.parse()?;
        let run_identity = ContentDigest::parse(fields.next().ok_or("missing run identity")?)?;
        if fields.next().is_some()
            || frames.len() >= 64
            || run_identity.algorithm() != DigestAlgorithm::Sha256
            || frames
                .last()
                .is_some_and(|old| old.segment_index >= segment_index)
        {
            return Err(io::Error::other(
                "run list must contain 1..64 strictly increasing SEGMENT SHA256 pairs",
            )
            .into());
        }
        frames.push(AnalysisFrame {
            segment_index,
            run_identity,
        });
    }
    if frames.is_empty() {
        return Err(io::Error::other("empty run list").into());
    }
    Ok(frames)
}
fn export(path: &Path, bytes: &[u8], root: &Path, cx: &ReplayCx) -> RunResult<()> {
    cx.checkpoint("event_cli:export")?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    if fs::canonicalize(parent)?.starts_with(fs::canonicalize(root)?) {
        return Err(io::Error::other("exports must be outside the deployment").into());
    }
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    cx.checkpoint_post_commit("event_cli:exported");
    Ok(())
}
fn run(options: Options, out: &mut impl Write) -> RunResult<()> {
    // A missing root or LAYOUT is the same refusal as a non-deployment, not a bare NotFound.
    let is_dir = fs::symlink_metadata(&options.root).is_ok_and(|m| m.file_type().is_dir());
    let has_layout =
        fs::symlink_metadata(options.root.join("LAYOUT")).is_ok_and(|m| m.file_type().is_file());
    if !is_dir || !has_layout {
        return Err(io::Error::other("existing non-symlink deployment required").into());
    }
    if matches!(
        &options.action,
        Action::Read(_)
            | Action::Report { .. }
            | Action::PackageReport { .. }
            | Action::Prepare { .. }
    ) {
        return retained::run(options, out);
    }
    if let Action::Watch(action) = &options.action
        && action.is_immutable_preview()
    {
        return watch::run_immutable_preview(action, out);
    }
    if let Action::Corroborate(action) = &options.action
        && action.is_immutable_preview()
    {
        return corroborate::run_immutable_preview(action, out);
    }
    if let Action::Delete(request) = &options.action
        && matches!(request.operation, delete::Operation::PolicyShow(_))
    {
        return delete::inspect(request, out);
    }
    // The authenticated local process and filesystem are the boundary. The principal is an
    // audit label, not remote authentication; no model or device-control grant. Only `alert`
    // receives alert capabilities: prepare always, commit only with an explicit --dispatch.
    let mut capabilities = vec!["ADP-REPLAY-001".to_owned()];
    if let Action::Alert(request) = &options.action {
        capabilities.push(alert::CAP_ALERT_PREPARE.to_owned());
        if request.dispatch.is_some() {
            capabilities.push(alert::CAP_ALERT_COMMIT.to_owned());
        }
    }
    if let Action::Delete(request) = &options.action {
        capabilities.extend(
            request
                .operation
                .capabilities()
                .into_iter()
                .map(str::to_owned),
        );
    }
    let dispatch_deadline_ms = match &options.action {
        Action::Alert(request) if request.dispatch.is_some() => Some(request.deadline_ms),
        _ => None,
    };
    let authority = ContextAuthority::new_root(RootAuthoritySpec {
        trace_id: "trace:event-cli".into(),
        operation_id: OperationId::parse("operation:event-cli")?,
        principal: options.principal.clone(),
        capabilities,
        deadline: None,
        priority: 10,
        budgets: BudgetVector::builder()
            .bytes(options.limits.maximum_report_bytes as u64)
            .network_bytes(
                dispatch_deadline_ms
                    .map_or(0, |_| fss_cli::alert_effect::MAX_DISPATCH_NETWORK_BYTES),
            )
            .latency_ms(dispatch_deadline_ms.map_or(0, |deadline| {
                deadline + fss_cli::alert_effect::DISPATCH_CLEANUP_MS
            }))
            .storage_operations(dispatch_deadline_ms.map_or(0, |_| {
                fss_cli::alert_effect::MAX_DISPATCH_STORAGE_OPERATIONS
            }))
            .build()?,
        privacy_scope: "privacy:local-authorized-files".into(),
        retention_scope: "retention:existing-deployment-policy".into(),
        anchor_universe: ContentDigest::sha256(options.site.as_bytes()),
        generation: 1,
    })?;
    authority.validate()?;
    let cx = ReplayCx::from_context_authority(&authority, options.root.clone())?;
    let result = (|| -> RunResult<()> {
        let mut deployment = ReferenceDeployment::open(&options.root, &options.site, &cx)?;
        let mut budget = AnalysisBudget::new(options.detection_units, options.association_units);
        let (event, receipt, operation) = match &options.action {
            Action::Watch(action) => {
                watch::run(action, &mut deployment, &options.root, &cx, out)?;
                return Ok(());
            }
            Action::Corroborate(action) => {
                corroborate::run(action, &mut deployment, &options.root, &cx, out)?;
                return Ok(());
            }
            Action::Alert(action) => {
                alert::run(action, &mut deployment, &options.root, &authority, &cx, out)?;
                return Ok(());
            }
            Action::PrivacyMask(action) => {
                privacy_mask::run(action, &mut deployment, &options.root, &cx, out)?;
                return Ok(());
            }
            Action::Calibration(action) => {
                calibration::run(action, &mut deployment, &options.root, &cx, out)?;
                return Ok(());
            }
            Action::Delete(action) => {
                delete::run(action, &mut deployment, &authority, &cx, out)?;
                return Ok(());
            }
            Action::Read(_) | Action::Report { .. } | Action::PackageReport { .. } => {
                return Err(io::Error::other("read-only event inspection was not routed").into());
            }
            Action::Prepare {
                report,
                digest,
                track,
            }
            | Action::Publish {
                report,
                digest,
                track,
                ..
            } => {
                let bytes = load(report, options.limits.maximum_report_bytes, *digest, &cx)?;
                if PackageAnalysisReport::is_package_report(&bytes) {
                    return package_event(
                        &options.action,
                        &mut deployment,
                        &bytes,
                        &options.root,
                        options.event_out.as_deref(),
                        &cx,
                        out,
                    );
                }
                let proposal = RecordedEventProposal::prepare(
                    &deployment,
                    &bytes,
                    *digest,
                    *track,
                    &options.limits,
                    &mut budget,
                    &cx,
                )?;
                match &options.action {
                    Action::Publish { approved, .. } => {
                        let record = proposal.publish(
                            &mut deployment,
                            *approved,
                            &options.limits,
                            &mut budget,
                            &cx,
                        )?;
                        (record.event().clone(), Some(record), "published")
                    }
                    _ => {
                        writeln!(out, "proposal_digest={}", proposal.digest())?;
                        (proposal.event().clone(), None, "prepared")
                    }
                }
            }
        };
        if let Some(path) = &options.event_out {
            export(
                path,
                event.to_canonical_json().as_bytes(),
                &options.root,
                &cx,
            )?;
        }
        if let Some(record) = &receipt {
            if let Some(path) = &options.report_out {
                export(path, record.report().encoded(), &options.root, &cx)?;
            }
            writeln!(
                out,
                "event_root={}\nauthority_sequence={}\nreport_digest={}\ntrack={}",
                record.root(),
                record.authority_anchor().commit_sequence,
                record.report().digest(),
                record.track()
            )?;
        }
        writeln!(
            out,
            "operation={operation}\nevent_id={}\nrevision={}\nevent_revision_digest={}\nprovenance_root={}",
            event.event_id,
            event.revision,
            event.revision_digest(),
            event.decision_path.fingerprint
        )?;
        writeln!(
            out,
            "event_state={}\nevent_kind={}\nmodel_receipts={}\nevidence_items={}\ndetection_work_units={}\nassociation_work_units={}",
            event.state.as_str(),
            event.kind.as_str(),
            event.model_receipts.len(),
            event.evidence.len(),
            budget.detection.used(),
            budget.association.used()
        )?;
        writeln!(out, "absence_certifiable=false\neffects_authorized=false")?;
        Ok(())
    })();
    cx.drain_and_finalize();
    result
}

/// `prepare`/`publish` of a package analysis report (see `ingest::package_event`).
fn package_event(
    action: &Action,
    deployment: &mut ReferenceDeployment,
    bytes: &[u8],
    root: &Path,
    event_out: Option<&Path>,
    cx: &ReplayCx,
    out: &mut impl Write,
) -> RunResult<()> {
    let (Action::Prepare { digest, track, .. } | Action::Publish { digest, track, .. }) = action
    else {
        return Err(io::Error::other("package reports are consumed by prepare and publish").into());
    };
    let proposal = PackageEventProposal::prepare(deployment, bytes, *digest, *track, cx)?;
    let (event, operation) = match action {
        Action::Publish { approved, .. } => {
            let receipt = proposal.publish(deployment, *approved, cx)?;
            writeln!(
                out,
                "event_root={}\nauthority_sequence={}\nreport_digest={}\ntrack={}",
                receipt.event_root,
                receipt.authority_anchor.commit_sequence,
                receipt.report_digest,
                receipt.track
            )?;
            let operation = if proposal.status() == PackageEventStatus::AlreadyPublished {
                "already_published"
            } else {
                "published"
            };
            (receipt.event, operation)
        }
        _ => {
            writeln!(out, "proposal_digest={}", proposal.digest())?;
            let operation = if proposal.status() == PackageEventStatus::AlreadyPublished {
                "already_published"
            } else {
                "prepared"
            };
            (proposal.event().clone(), operation)
        }
    };
    if let Some(path) = event_out {
        export(path, event.to_canonical_json().as_bytes(), root, cx)?;
    }
    print_package_event(&event, operation, out)
}

fn print_package_event(
    event: &fss_core::EventHypothesis,
    operation: &str,
    out: &mut impl Write,
) -> RunResult<()> {
    let supporting = event.evidence.iter().filter(|e| e.supports).count();
    writeln!(
        out,
        "operation={operation}\nevent_id={}\nrevision={}\nevent_revision_digest={}\nprovenance_root={}",
        event.event_id,
        event.revision,
        event.revision_digest(),
        event.decision_path.fingerprint
    )?;
    writeln!(
        out,
        "event_state={}\nevent_kind={}\nmodel_receipts={}\nevidence_items={}\nsupporting_detector_evidence={}\nfailure_domains={}",
        event.state.as_str(),
        event.kind.as_str(),
        event.model_receipts.len(),
        event.evidence.len(),
        supporting,
        event.analyze_corroboration().distinct_failure_domains.len()
    )?;
    writeln!(
        out,
        "scores=uncalibrated\ncorroborated=false\nabsence_certifiable=false\neffects_authorized=false"
    )?;
    Ok(())
}

pub(crate) fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if args.first().is_some_and(|command| command == "qsr") {
        return qsr::main(&args[1..]);
    }
    if args
        .first()
        .is_some_and(|command| command == "package-zones")
    {
        return package_zones::main(&args[1..]);
    }
    if args.first().is_some_and(|command| command == "health") {
        return health::main(&args[1..]);
    }
    if replay::handles(&args) {
        return replay::main(&args);
    }
    if args.first().is_some_and(|command| command == "graph") {
        return graph::main(&args[1..]);
    }
    if args.first().is_some_and(|command| command == "calibrate") {
        return calibrate::main(&args[1..]);
    }
    if args.first().is_some_and(|command| command == "supervise") {
        return supervise::main(&args[1..]);
    }
    if args.first().is_some_and(|command| command == "detect-osd") {
        return detect_osd::main(&args[1..]);
    }
    match parse(&args) {
        Ok(None) => match io::stdout().lock().write_all(HELP.as_bytes()) {
            Ok(()) => ExitCode::from(0),
            Err(_) => ExitCode::from(1),
        },
        Ok(Some(options)) => match run(options, &mut io::stdout().lock()) {
            Ok(()) => ExitCode::from(0),
            Err(e) => {
                eprintln!("{ERR_CLI_RUNTIME_FAILURE}: {e}");
                if matches!(
                    e.downcast_ref::<fss_reference::ReferenceError>(),
                    Some(fss_reference::ReferenceError::NativeDeploymentLayout)
                ) {
                    eprintln!(
                        "refusal_id={}",
                        fss_reference::ReferenceError::ERR_INGEST_RECORDED_LAYOUT
                    );
                    return ExitCode::from(ExitIdentity::RUNTIME_FAILURE.code);
                }
                if let Some(refusal) = e.downcast_ref::<fss_reference::ingest::FileIngestError>() {
                    if let Some(id) = refusal.stable_id() {
                        eprintln!("refusal_id={id}");
                    }
                } else if let Some(refusal) = e.downcast_ref::<fss_reference::ingest::recorded_watch::WatchError>() {
                    eprintln!("refusal_id={}", refusal.stable_id());
                } else if let Some(refusal) = e.downcast_ref::<fss_reference::ingest::recorded_corroboration::CorroborationError>() {
                    eprintln!("refusal_id={}", refusal.stable_id());
                } else if let Some(refusal) = e.downcast_ref::<fss_reference::ingest::site_calibration::SiteCalibrationError>() {
                    eprintln!("refusal_id={}", refusal.stable_id());
                } else if let Some(refusal) = e.downcast_ref::<fss_reference::ingest::recorded_coverage::CoverageError>() {
                    eprintln!("refusal_id={}", refusal.stable_id());
                } else if let Some(refusal) = e.downcast_ref::<alert::AlertCliError>() {
                    eprintln!("refusal_id={}", refusal.stable_id());
                } else if let Some(refusal) = e.downcast_ref::<fss_reference::ingest::package_event::PackageEventError>() {
                    eprintln!("refusal_id={}", refusal.stable_id());
                } else if let Some(refusal) = e.downcast_ref::<fss_reference::ingest::rgb_package::RgbPackageError>() {
                    eprintln!("refusal_id={}", refusal.stable_id());
                } else if let Some(refusal) = e.downcast_ref::<fss_reference::ingest::detector_cascade::CascadeError>() {
                    eprintln!("refusal_id={}", refusal.stable_id());
                } else if let Some(refusal) = e.downcast_ref::<fss_reference::ingest::privacy_mask::PrivacyMaskError>() {
                    eprintln!("refusal_id={}", refusal.stable_id());
                } else if let Some(refusal) = e.downcast_ref::<fss_reference::ingest::calibration_adoption::AdoptionError>() {
                    eprintln!("refusal_id={}", refusal.stable_id());
                } else if let Some(refusal) = e.downcast_ref::<fss_reference::ingest::calibration_invalidation::InvalidationError>() {
                    eprintln!("refusal_id={}", refusal.stable_id());
                } else if let Some(refusal) = e.downcast_ref::<fss_reference::ingest::calibration_monitor::MonitorError>() {
                    eprintln!("refusal_id={}", refusal.stable_id());
                } else if let Some(refusal) = e.downcast_ref::<fss_reference::deletion::DeletionError>() {
                    eprintln!("refusal_id={}", refusal.stable_id());
                } else if let Some(refusal) = e.downcast_ref::<fss_reference::deletion::retention::policy::PolicyError>() {
                    eprintln!("refusal_id={}", refusal.stable_id());
                }
                eprintln!(
                    "Durable provenance/events are not rolled back by later failures; incomplete exports may remain."
                );
                ExitCode::from(ExitIdentity::RUNTIME_FAILURE.code)
            }
        },
        Err(reason) => {
            eprintln!("{ERR_CLI_MALFORMED_VALUE}: {reason}; use fss-event help");
            ExitCode::from(ExitIdentity::MALFORMED_VALUE.code)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn args(action: &str) -> Vec<OsString> {
        [
            action,
            "--root",
            "unused",
            "--site",
            "site:test",
            "--report",
            "report.bin",
            "--report-digest",
            "sha256:1111111111111111111111111111111111111111111111111111111111111111",
            "--track",
            "sha256:2222222222222222222222222222222222222222222222222222222222222222",
        ]
        .into_iter()
        .map(OsString::from)
        .collect()
    }
    #[test]
    fn publishing_requires_exact_approval() {
        assert!(parse(&args("prepare")).is_ok());
        assert!(parse(&args("publish")).is_err());
        let mut approved = args("publish");
        approved.extend(
            [
                "--proposal-digest",
                "sha256:3333333333333333333333333333333333333333333333333333333333333333",
            ]
            .into_iter()
            .map(OsString::from),
        );
        assert!(parse(&approved).is_ok());
    }
    #[test]
    fn immutable_prepare_has_read_allowances_but_publication_does_not() {
        for key in ["--max-read-bytes", "--max-read-objects"] {
            let mut preview = args("prepare");
            preview.extend([key, "1"].into_iter().map(OsString::from));
            assert!(parse(&preview).is_ok());
            let mut publish = args("publish");
            publish.extend(
                [
                    "--proposal-digest",
                    "sha256:3333333333333333333333333333333333333333333333333333333333333333",
                    key,
                    "1",
                ]
                .into_iter()
                .map(OsString::from),
            );
            assert!(parse(&publish).is_err());
        }
        let mut preview = args("prepare");
        preview.extend(
            ["--report-out", "unexpected.bin"]
                .into_iter()
                .map(OsString::from),
        );
        assert!(parse(&preview).is_err());
    }
    #[test]
    fn duplicate_unknown_inapplicable_and_unbounded_options_are_refused() {
        for extra in [
            ["--site", "other"],
            ["--approve-latest", "yes"],
            ["--proposal-digest", "bad"],
            ["--max-report-bytes", "0"],
            ["--max-report-bytes", "16777217"],
            ["--max-read-bytes", "0"],
            ["--max-read-objects", "0"],
        ] {
            let mut argv = args("prepare");
            argv.extend(extra.into_iter().map(OsString::from));
            assert!(parse(&argv).is_err());
        }
    }
    #[cfg(unix)]
    #[test]
    fn report_paths_preserve_native_os_bytes() {
        use std::os::unix::ffi::OsStringExt;
        let mut argv = args("prepare");
        argv[6] = OsString::from_vec(b"report-\xff.bin".to_vec());
        assert!(parse(&argv).is_ok());
    }
}
