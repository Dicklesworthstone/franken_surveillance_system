#![forbid(unsafe_code)]
//! Live perception pipeline (`PerceptionRegion`) uniting `C3` OSD ignore regions, `C5`
//! `ResidentModelPool` / `TwoStageCascade` / `FairShareScheduler`, and `C8`
//! `LiveCorroborationEngine` (`fss-fusion` milliban LLR).
//!
//! Semantic plane: `"cognition"`.
//!
//! # Constitutional Boundary (Cognition != Authority)
//! This module NEVER executes external alert effects or mutates policies. Corroborated
//! multi-camera detections emit verified canonical `EventHypothesis` revisions (`Corroborated`
//! with `PrepareAlert`, or `Indeterminate` with `Hold` for shared failure domains / insufficient
//! evidence), which are committed to the canonical ledger and pushed to `fss-ipc` subscribers.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use fss_core::{
    BudgetVector, CanonicalEncoder, CaptureInterval, ContentDigest, ContextAuthority, OperationId,
    RootAuthoritySpec, SensorId, TimestampNs,
};
use fss_fusion::ScoreCalibration;
use fss_graph_algorithms::bridges::GraphBudget;
use fss_graph_algorithms::certified::Budget as CertifiedBudget;
use fss_graph_algorithms::coverage::{
    CoverageObservation, CoverageSinglePoints, SensorCoverageProjection, ZONE_PREFIX, ZoneState,
};
use fss_graph_algorithms::dominators::{self, DominanceDirection};
use fss_graph_algorithms::gomory_hu;
use fss_graph_algorithms::weighted::WeightedGraphBuilder;
use fss_graph_algorithms::zset::ZSet;
use fss_reference::ingest::live_corroborate::{
    ClockEstimatorConfig, ClockObservationSample, CorroborationOutcome, LiveCorroborateError,
    LiveCorroborationConfig, LiveCorroborationDecision, LiveCorroborationEngine, LiveFusionConfig,
    LiveObservation, SlidingWindowConfig,
};
use fss_reference::ingest::model_pool::{
    BatchBenchmarkMetrics, BatchExecutionReceipt, CameraQuotaConfig, CascadeFrameReceipt,
    CascadePolicyConfig, FairShareScheduler, ModelPoolEngine, ModelPoolError, PoolBudgetConfig,
    ResidentModelKey, ResidentModelPool, ResourcePressure, StageDecision, StreamFrameInput,
    StreamRegistration, TwoStageCascade, WorkerPoolConfig, WorkerPoolExecutor,
};
use fss_reference::ingest::privacy_mask::{MaskBinding, MaskedFrameView};
use fss_reference::{KernelBackend, ReplayCx, ScalarExecCx};

use crate::calibration::{DetectorCalibrationProfile, calibrated_epoch_bytes};
use crate::error::DaemonError;
use crate::manifest::SiteManifest;
use crate::sensor::CameraFrame;

#[path = "perception/tracking.rs"]
mod tracking;
use tracking::{LiveTracking, TrackingDetection, TrackingError, TrackingFrame, TrackingModel};

const MAX_DETECTOR_PACKAGE_BYTES: u64 = 64 * 1024 * 1024;
const DEFAULT_DETECTOR_IMPORT_WORK: u64 = 64_000_000;

mod evidence;
mod privacy;
pub(crate) use evidence::{
    DecisionAccumulator, MAX_PERCEPTION_EVIDENCE_BYTES, PreparedPerceptionEvidence,
};
pub use fss_reference::ingest::model_pool::MotionSamplingPolicy;
pub use privacy::PerceptionPrivacyReceipt;

/// Continuous-v1 runs this many decoded frames after foreground motion ceases.
const CONTINUOUS_MOTION_HOLD_FRAMES: u32 = 2;

/// Canonical child receipt binding a nonlegacy sampling recipe to its source/model/privacy batch.
#[derive(Clone, Debug)]
pub struct PerceptionSamplingReceipt {
    /// Underlying C5 batch or privacy epoch identity.
    pub base_receipt_digest: ContentDigest,
    /// Immutable decoded-frame policy version.
    pub policy: MotionSamplingPolicy,
    /// Full-frame heartbeat interval in quiet decoded frames.
    pub sentinel_interval_frames: u64,
    /// Foreground pixel threshold outside explicit OSD regions.
    pub min_foreground_pixels_trigger: u64,
    /// An operator probe forces inference without advancing the live sampling state.
    pub forced_probe: bool,
    /// Canonical digest of this child receipt.
    pub receipt_digest: ContentDigest,
}

impl PerceptionSamplingReceipt {
    fn for_config(
        config: &PerceptionConfig,
        base_receipt_digest: ContentDigest,
        forced_probe: bool,
    ) -> Option<Self> {
        if config.motion_sampling_policy == MotionSamplingPolicy::KeyframeV1 {
            return None;
        }
        let mut receipt = Self {
            base_receipt_digest,
            policy: config.motion_sampling_policy,
            sentinel_interval_frames: config.sentinel_interval_frames,
            min_foreground_pixels_trigger: config.min_foreground_pixels_trigger as u64,
            forced_probe,
            receipt_digest: ContentDigest::sha256(&[]),
        };
        receipt.receipt_digest = ContentDigest::sha256(&receipt.to_bytes());
        Some(receipt)
    }

    /// Fixed-size recipe metadata; never contains pixels, endpoints, or credentials.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut encoder = CanonicalEncoder::new();
        encoder.text("fss.canonical.v1");
        encoder.text("fss.daemon.perception_sampling.v1");
        encoder.digest(self.base_receipt_digest);
        encoder.text(self.policy.as_str());
        encoder.u64(self.sentinel_interval_frames);
        encoder.u64(self.min_foreground_pixels_trigger);
        encoder.u32(CONTINUOUS_MOTION_HOLD_FRAMES);
        encoder.bool(self.forced_probe);
        encoder.finish()
    }

    fn verifies(&self, base: ContentDigest) -> bool {
        self.policy == MotionSamplingPolicy::ContinuousV1
            && self.base_receipt_digest == base
            && self.sentinel_interval_frames > 0
            && self.min_foreground_pixels_trigger > 0
            && ContentDigest::sha256(&self.to_bytes()) == self.receipt_digest
    }
}

/// Configuration for [`PerceptionEngine`].
#[derive(Clone, Debug)]
pub struct PerceptionConfig {
    /// Number of scoped worker threads for `WorkerPoolExecutor` (`1..=16`).
    pub worker_count: usize,
    /// Immutable decoded-frame sampling version; independent of camera polling/recording.
    pub motion_sampling_policy: MotionSamplingPolicy,
    /// Periodic sentinel interval in quiet keyframes, or decoded frames for continuous-v1.
    pub sentinel_interval_frames: u64,
    /// Minimum foreground pixel count outside OSD ignore regions to trigger Stage-2 ML.
    pub min_foreground_pixels_trigger: usize,
    /// Optional explicit verified `.fmpk` RGB detector package path (overrides manifest).
    pub detector_package_path: Option<PathBuf>,
    /// Required pinned SHA-256 digest of `detector_package_path` whenever configured.
    pub detector_package_digest: Option<ContentDigest>,
    /// Optional detection score threshold override in parts per million (`1..=1_000_000`).
    pub detector_min_score_ppm: Option<u32>,
    /// Optional explicit calibrated [`ScoreCalibration`] table for `"person"` / default detections.
    pub default_calibration: Option<ScoreCalibration>,
    /// Optional explicit per-class [`ScoreCalibration`] overrides.
    pub class_calibrations: BTreeMap<String, ScoreCalibration>,
    /// Optional custom [`ClockEstimatorConfig`].
    pub clock_config: ClockEstimatorConfig,
    /// Optional custom [`SlidingWindowConfig`].
    pub window_config: SlidingWindowConfig,
}

impl Default for PerceptionConfig {
    fn default() -> Self {
        Self {
            worker_count: 2,
            motion_sampling_policy: MotionSamplingPolicy::KeyframeV1,
            sentinel_interval_frames: 16,
            min_foreground_pixels_trigger: 8,
            detector_package_path: None,
            detector_package_digest: None,
            detector_min_score_ppm: None,
            default_calibration: None,
            class_calibrations: BTreeMap::new(),
            clock_config: ClockEstimatorConfig::default(),
            window_config: SlidingWindowConfig::default(),
        }
    }
}

/// Sealed post-privacy-mask frame handle admitted by the perception fanout for optional
/// scoped semantic-observer consumption (`RC-25`, `INV-017`).
///
/// Carries only the unforgeable [`Arc<MaskedFrameView>`] sealed through the authoritative
/// privacy mask — never raw unmasked camera pixels.
#[derive(Clone, Debug)]
pub struct AdmittedMaskedFrame {
    /// Camera sensor identifier.
    pub sensor_id: SensorId,
    /// Monotonic camera stream generation active when the frame was captured.
    pub stream_generation: u64,
    /// Per-stream frame sequence number.
    pub frame_sequence: u64,
    /// Host receive time in nanoseconds. The sealed view also binds the camera media clock.
    pub host_receive_ns: i128,
    /// Content digest of the retained source frame (or explicit omission digest).
    pub source_digest: ContentDigest,
    /// Source decoded frame dimensions `(width, height)`.
    pub dimensions: (u32, u32),
    /// Canonical `MaskBinding::digest()` active when this view was sealed.
    pub mask_binding_digest: ContentDigest,
    /// Authoritative `mask_epoch` bound when this view was sealed.
    pub mask_epoch: u64,
    /// Retained derivative privacy receipt when a `MaskBinding::Policy` applies;
    /// explicitly `None` only when `MaskBinding::NoPolicy` applies.
    pub privacy_receipt: Option<PerceptionPrivacyReceipt>,
    /// Sealed post-privacy-mask pixel view (zero independent raw-frame bypass).
    pub masked_view: Arc<MaskedFrameView>,
    /// True iff Stage-1 motion or wholly unmasked Stage-2 detections woke this frame.
    pub motion_or_detection_wake: bool,
}

/// Complete deterministic output of one perception epoch tick.
#[derive(Clone, Debug)]
pub struct PerceptionTickOutcome {
    /// Nonlegacy sampling recipe bound to the underlying batch/privacy receipt.
    pub sampling_receipt: Option<PerceptionSamplingReceipt>,
    /// Exact declared profile retained with this epoch, including when privacy drift disables it.
    pub detector_calibration: Option<DetectorCalibrationProfile>,
    /// Whether the declared deployment calibration matched the complete current privacy scope.
    pub detector_calibration_active: bool,
    /// Canonical `C5` batch execution receipt (including `UnsampledGapLedger`).
    pub batch_receipt: BatchExecutionReceipt,
    /// Exact policy generations and masked model inputs for frames with a declared mask.
    /// Original source custody and the underlying C5 receipts remain unchanged.
    pub privacy_receipts: Vec<PerceptionPrivacyReceipt>,
    /// Binds C5 to privacy, sampling and calibration; legacy unscoped bytes are unchanged.
    pub receipt_digest: ContentDigest,
    /// Detector proposals with wholly unmasked pixel support, before cross-camera matching.
    pub visible_detection_count: u64,
    /// Per-frame `(sensor_id, frame_sequence)` count of wholly unmasked detector proposals,
    /// preventing batch-wide multi-camera counts from leaking masked-only activity on another sensor.
    pub visible_detections_by_frame: BTreeMap<(SensorId, u64), u64>,
    /// Non-identity throughput, latency, and zero-reload metrics.
    pub metrics: BatchBenchmarkMetrics,
    /// All cross-camera corroboration decisions produced during this tick.
    pub decisions: Vec<LiveCorroborationDecision>,
    /// Peak inference-pool resource pressure observed in this tick.
    pub pressure: ResourcePressure,
    /// Count of `Corroborated` decisions emitted in this tick.
    pub corroborated_count: u64,
    /// Count of `SharedFailureDomainHeld` decisions emitted in this tick.
    pub shared_domain_held_count: u64,
    /// Count of `ClockUncertaintyAbstained` decisions emitted in this tick.
    pub abstained_count: u64,
    /// Count of `InsufficientEvidenceHeld` decisions emitted in this tick.
    pub insufficient_evidence_count: u64,
    /// Sealed post-privacy-mask frame handles emitted by this perception epoch (`RC-25`).
    pub(crate) masked_frames: Vec<AdmittedMaskedFrame>,
}

/// Cognition-plane orchestrator executing `C3` + `C5` + `C8` across all supervised cameras.
pub struct PerceptionEngine {
    calibration_manifest: SiteManifest,
    calibration_active: bool,
    config: PerceptionConfig,
    pool: ResidentModelPool,
    model_key: ResidentModelKey,
    rgb_detector_active: bool,
    model_engine: ModelPoolEngine,
    stream_registrations: Vec<StreamRegistration>,
    privacy_bindings: BTreeMap<SensorId, MaskBinding>,
    corroborator: LiveCorroborationEngine,
    tracking: LiveTracking,
    scalar_cx: ScalarExecCx,
    epoch_id: u64,
    next_track_id: u64,
}

impl PerceptionEngine {
    /// Constructs a validated [`PerceptionEngine`] bound to `manifest`, verifying and pinning
    /// the pure-Rust resident `.fmpk` model ONCE into [`ResidentModelPool`].
    ///
    /// When `config.detector_package_path` (or `manifest.detector_package_path`) is configured
    /// with its required pinned SHA-256 `detector_package_digest`, the real offline RGB detector
    /// `.fmpk` (e.g., YOLOX-Nano) is verified and pinned; otherwise the committed pure-Rust
    /// activity `.fmpk` package is pinned.
    pub fn new(manifest: &SiteManifest, config: PerceptionConfig) -> Result<Self, DaemonError> {
        manifest.validate()?;
        if config.motion_sampling_policy == MotionSamplingPolicy::ContinuousV1
            && (config.default_calibration.is_some() || !config.class_calibrations.is_empty())
        {
            return Err(DaemonError::InvalidConfig {
                detail: "continuous sampling requires recipe-bound deployment calibration, not programmatic score overrides".to_owned(),
            });
        }
        let scalar_cx = ScalarExecCx::new();
        let pool = ResidentModelPool::default_bounded();
        let (model_key, rgb_detector_active) =
            resolve_resident_model(&pool, manifest, &config, &scalar_cx)?;
        if let Some(calibration) = &manifest.detector_calibration {
            calibration.admit(manifest, &config, pool.inspect(&model_key)?.as_ref())?;
        }

        let model_engine = build_model_engine(manifest, &config)?;
        let corroborator = build_corroborator(manifest, &config, None)?;
        let tracking = LiveTracking::new(manifest.cameras.iter().map(|cam| cam.sensor_id.clone()))
            .map_err(tracking_error)?;

        Ok(Self {
            calibration_manifest: manifest.clone(),
            calibration_active: false,
            config,
            pool,
            model_key,
            rgb_detector_active,
            model_engine,
            stream_registrations: stream_registrations(manifest),
            privacy_bindings: BTreeMap::new(),
            corroborator,
            tracking,
            scalar_cx,
            epoch_id: 0,
            next_track_id: 1,
        })
    }

    /// Returns `true` when an offline verified RGB detector `.fmpk` (e.g. YOLOX-Nano) is active.
    #[must_use]
    pub const fn is_rgb_detector_active(&self) -> bool {
        self.rgb_detector_active
    }

    /// Reports the verified recipe and deployment basis needed to author measured calibration.
    /// This is inspection only: no camera is polled and no privacy binding is assumed.
    pub fn detector_calibration_basis_json(&self) -> Result<String, DaemonError> {
        let resident = self.pool.inspect(&self.model_key)?;
        let contract =
            resident
                .rgb_detection_contract()
                .ok_or_else(|| DaemonError::InvalidManifest {
                    detail: "calibration basis requires a configured verified RGB detector"
                        .to_owned(),
                })?;
        let classes = contract
            .spec()
            .labels
            .iter()
            .enumerate()
            .map(|(index, label)| {
                format!(
                    "{{\"class_index\":{index},\"label\":\"{}\"}}",
                    crate::escape_json(label)
                )
            })
            .collect::<Vec<_>>()
            .join(",");
        let cameras = self
            .calibration_manifest
            .cameras
            .iter()
            .map(|camera| format!("\"{}\"", crate::escape_json(camera.sensor_id.as_str())))
            .collect::<Vec<_>>()
            .join(",");
        Ok(format!(
            "{{\"schema\":\"fss.daemon.detector_calibration_basis.v1\",\"manifest_basis_digest\":\"{}\",\"package_digest\":\"{}\",\"execution_profile_digest\":\"{}\",\"detector_contract_digest\":\"{}\",\"sentinel_interval_frames\":{},\"min_foreground_pixels_trigger\":{},\"motion_sampling_policy\":\"{}\",\"cameras\":[{}],\"classes\":[{}],\"no_policy_binding_digest\":\"{}\"}}",
            self.calibration_manifest.calibration_basis_digest(),
            self.model_key.package_digest,
            self.model_key.execution_profile_digest,
            contract.digest(),
            self.config.sentinel_interval_frames,
            self.config.min_foreground_pixels_trigger,
            self.config.motion_sampling_policy.as_str(),
            cameras,
            classes,
            MaskBinding::NoPolicy.digest(),
        ))
    }

    /// Rebuilds the cascade, fair-share quotas, and site corroboration topology from a newly
    /// validated `SiteManifest` while retaining the already-pinned `ResidentModelPool` with
    /// zero weight reloads when the pinned detector package is unchanged (or verifying and
    /// pinning an updated manifest detector package when explicitly changed).
    pub fn reload_manifest(&mut self, manifest: &SiteManifest) -> Result<(), DaemonError> {
        manifest.validate()?;
        let (model_key, rgb_detector_active) =
            resolve_resident_model(&self.pool, manifest, &self.config, &self.scalar_cx)?;
        if let Some(calibration) = &manifest.detector_calibration {
            calibration.admit(
                manifest,
                &self.config,
                self.pool.inspect(&model_key)?.as_ref(),
            )?;
        }
        let model_engine = build_model_engine(manifest, &self.config)?;
        let corroborator = build_corroborator(manifest, &self.config, None)?;
        let tracking = self
            .tracking
            .reconfigured(manifest.cameras.iter().map(|cam| cam.sensor_id.clone()))
            .map_err(tracking_error)?;
        self.model_key = model_key;
        self.calibration_manifest = manifest.clone();
        self.calibration_active = false;
        self.rgb_detector_active = rgb_detector_active;
        self.model_engine = model_engine;
        self.stream_registrations = stream_registrations(manifest);
        self.corroborator = corroborator;
        self.tracking = tracking;
        self.privacy_bindings.clear();
        Ok(())
    }

    /// Drops a sensor's matching window and motion baseline after source or visual-health
    /// exclusion. The pinned model and observations from other cameras remain resident.
    pub(crate) fn invalidate_sensor(
        &mut self,
        entry: &crate::CameraManifestEntry,
    ) -> Result<(), DaemonError> {
        let (stream_order, priority) = self
            .model_engine
            .cascade()
            .stream_metadata(&entry.sensor_id)?;
        self.model_engine
            .cascade_mut()
            .register_stream(StreamRegistration {
                sensor_id: entry.sensor_id.clone(),
                stream_order,
                priority,
                dimensions: entry.dimensions,
                ignore_regions: entry.osd_ignore_rects.clone(),
            })?;
        self.corroborator
            .invalidate_camera(entry.sensor_id.as_str())?;
        self.tracking
            .invalidate_sensor(&entry.sensor_id)
            .map_err(tracking_error)?;
        Ok(())
    }

    /// Runs an explicit operator-triggered Stage-2 ML probe over the provided frames by forcing
    /// Stage-2 sentinel admission through the already-pinned `ResidentModelPool` (zero weight
    /// reloads) without mutating source custody bytes, live motion state, clock evidence, or the
    /// live corroboration window. A retained-frame probe is inference, not a new observation.
    pub fn probe_frames(
        &mut self,
        frames: &[Arc<CameraFrame>],
    ) -> Result<Option<PerceptionTickOutcome>, DaemonError> {
        // Epoch identity distinguishes a new inference over retained evidence. The
        // source sequence and random-access flag must still describe the real frame.
        self.process_frames_inner(frames, true, None)
    }

    /// Runs one multi-camera perception epoch: Stage-1 OSD-masked motion watch -> `FairShareScheduler`
    /// -> Stage-2 `ResidentModelPool` inference -> `LiveCorroborationEngine` (`fss-fusion`).
    pub fn process_frames(
        &mut self,
        frames: &[Arc<CameraFrame>],
    ) -> Result<Option<PerceptionTickOutcome>, DaemonError> {
        self.process_frames_inner(frames, false, None)
    }

    /// Runs one multi-camera perception epoch using authoritative per-sensor observer `mask_epoch`
    /// bindings so admitted [`AdmittedMaskedFrame`] handles carry the exact live epoch fence.
    pub(crate) fn process_frames_with_observer_epochs(
        &mut self,
        frames: &[Arc<CameraFrame>],
        observer_epochs: &BTreeMap<SensorId, u64>,
    ) -> Result<Option<PerceptionTickOutcome>, DaemonError> {
        self.process_frames_inner(frames, false, Some(observer_epochs))
    }

    fn process_frames_inner(
        &mut self,
        frames: &[Arc<CameraFrame>],
        force_stage2_probe: bool,
        observer_epochs: Option<&BTreeMap<SensorId, u64>>,
    ) -> Result<Option<PerceptionTickOutcome>, DaemonError> {
        if frames.is_empty() {
            return Ok(None);
        }
        self.preflight_privacy(frames)?;
        if !force_stage2_probe {
            let mut generations = BTreeMap::new();
            for frame in frames {
                if self
                    .tracking
                    .source_is_stale(
                        &frame.sensor_id,
                        frame.stream_id.as_str(),
                        frame.stream_generation,
                        frame.sequence,
                        frame.source_digest,
                    )
                    .map_err(tracking_error)?
                {
                    return Err(
                        ModelPoolError::InvalidInput("stale live perception source frame").into(),
                    );
                }
                let identity = (frame.stream_generation, &frame.stream_id);
                if generations
                    .insert(&frame.sensor_id, identity)
                    .is_some_and(|old| old != identity)
                {
                    return Err(ModelPoolError::InvalidInput(
                        "mixed camera generations in one perception epoch",
                    )
                    .into());
                }
            }
        }
        self.epoch_id = self
            .epoch_id
            .checked_add(1)
            .ok_or(LiveCorroborateError::ArithmeticOverflow)?;

        let mut inputs = Vec::with_capacity(frames.len());
        let mut frame_lookup: BTreeMap<(SensorId, u64), &Arc<CameraFrame>> = BTreeMap::new();
        let mut privacy_receipts = BTreeMap::new();
        let mut masked_views: BTreeMap<(SensorId, u64), Arc<MaskedFrameView>> = BTreeMap::new();
        for frame in frames {
            let epoch_override =
                observer_epochs.and_then(|epochs| epochs.get(&frame.sensor_id).copied());
            let (pixels, view, privacy_receipt) =
                self.mask_frame_with_epoch(frame, epoch_override)?;
            if let Some(receipt) = privacy_receipt {
                privacy_receipts.insert((frame.sensor_id.clone(), frame.sequence), receipt);
            }
            masked_views.insert((frame.sensor_id.clone(), frame.sequence), view);
            let earliest = TimestampNs(
                frame
                    .host_receive_ns
                    .saturating_sub(i128::from(frame.rtt_jitter_ns))
                    .saturating_sub(i128::from(frame.node_clock_uncertainty_ns)),
            );
            let latest = TimestampNs(
                frame
                    .host_receive_ns
                    .saturating_add(i128::from(frame.node_clock_uncertainty_ns)),
            );
            let capture_interval = CaptureInterval::new(earliest, latest)?;
            inputs.push(StreamFrameInput {
                sensor_id: frame.sensor_id.clone(),
                frame_sequence: frame.sequence,
                capture_interval,
                source_digest: frame.source_digest,
                dimensions: frame.dimensions,
                is_keyframe: frame.is_keyframe,
                pixels,
            });
            frame_lookup.insert((frame.sensor_id.clone(), frame.sequence), frame);
        }

        let (batch_receipt, metrics) = if force_stage2_probe {
            // A retained frame must not replace the live cascade's motion baseline or move
            // its sentinel cadence. This temporary engine shares the pinned model pool and
            // uses the same registered dimensions/masks, quotas, and worker bounds.
            let mut probe_engine = self.build_probe_engine(frames)?;
            probe_engine.process_forced_probe_epoch(
                &self.pool,
                &self.model_key,
                self.epoch_id,
                &inputs,
                None,
                &self.scalar_cx,
            )?
        } else {
            self.model_engine.process_epoch(
                &self.pool,
                &self.model_key,
                self.epoch_id,
                &inputs,
                None,
                &self.scalar_cx,
            )?
        };

        let mut decisions = DecisionAccumulator::default();
        let mut visible_detection_count = 0_u64;
        let mut visible_detections_by_frame: BTreeMap<(SensorId, u64), u64> = BTreeMap::new();
        let mut wake_by_frame: BTreeMap<(SensorId, u64), bool> = BTreeMap::new();
        for frame_receipt in &batch_receipt.frames {
            let Some(orig_frame) = frame_lookup.get(&(
                frame_receipt.sensor_id.clone(),
                frame_receipt.frame_sequence,
            )) else {
                continue;
            };
            let mut frame_visible = 0_u64;
            for detection in &frame_receipt.detections {
                if self.detection_is_visible(orig_frame, detection)? {
                    visible_detection_count += 1;
                    frame_visible += 1;
                }
            }
            let frame_key = (
                frame_receipt.sensor_id.clone(),
                frame_receipt.frame_sequence,
            );
            if frame_visible > 0 {
                visible_detections_by_frame.insert(frame_key.clone(), frame_visible);
            }
            let woke =
                frame_receipt.stage_decision == StageDecision::MotionTriggered || frame_visible > 0;
            wake_by_frame.insert(frame_key, woke);
            decisions.append(self.ingest_frame_receipt(
                frame_receipt,
                orig_frame,
                !force_stage2_probe,
                privacy_receipts.get(&(
                    frame_receipt.sensor_id.clone(),
                    frame_receipt.frame_sequence,
                )),
            )?)?;
        }
        let mut masked_frames = Vec::with_capacity(frames.len());
        for frame in frames {
            let key = (frame.sensor_id.clone(), frame.sequence);
            if let Some(masked_view) = masked_views.remove(&key) {
                masked_frames.push(AdmittedMaskedFrame {
                    sensor_id: frame.sensor_id.clone(),
                    stream_generation: frame.stream_generation,
                    frame_sequence: frame.sequence,
                    host_receive_ns: frame.host_receive_ns,
                    source_digest: frame.source_digest,
                    dimensions: (frame.dimensions[0], frame.dimensions[1]),
                    mask_binding_digest: masked_view.mask_binding_digest(),
                    mask_epoch: masked_view.mask_epoch(),
                    privacy_receipt: privacy_receipts.get(&key).cloned(),
                    masked_view,
                    motion_or_detection_wake: wake_by_frame.get(&key).copied().unwrap_or(false),
                });
            }
        }
        let decisions = decisions.into_decisions();

        let mut corroborated_count = 0_u64;
        let mut shared_domain_held_count = 0_u64;
        let mut abstained_count = 0_u64;
        let mut insufficient_evidence_count = 0_u64;
        for d in &decisions {
            match d.outcome {
                CorroborationOutcome::Corroborated { .. } => {
                    corroborated_count = corroborated_count.saturating_add(1);
                }
                CorroborationOutcome::SharedFailureDomainHeld { .. } => {
                    shared_domain_held_count = shared_domain_held_count.saturating_add(1);
                }
                CorroborationOutcome::ClockUncertaintyAbstained { .. } => {
                    abstained_count = abstained_count.saturating_add(1);
                }
                CorroborationOutcome::InsufficientEvidenceHeld { .. } => {
                    insufficient_evidence_count = insufficient_evidence_count.saturating_add(1);
                }
            }
        }

        let pressure = batch_receipt.pressure;
        let privacy_receipts: Vec<_> = privacy_receipts.into_values().collect();
        let privacy_digest = privacy::batch_digest(batch_receipt.batch_digest, &privacy_receipts)?;
        let sampling_receipt =
            PerceptionSamplingReceipt::for_config(&self.config, privacy_digest, force_stage2_probe);
        let sampling_digest = sampling_receipt
            .as_ref()
            .map_or(privacy_digest, |receipt| receipt.receipt_digest);
        let detector_calibration = self.calibration_manifest.detector_calibration.clone();
        let receipt_digest = detector_calibration
            .as_ref()
            .map_or(sampling_digest, |profile| {
                ContentDigest::sha256(&calibrated_epoch_bytes(
                    sampling_digest,
                    profile.digest(),
                    self.calibration_active,
                ))
            });
        Ok(Some(PerceptionTickOutcome {
            sampling_receipt,
            detector_calibration,
            detector_calibration_active: self.calibration_active,
            batch_receipt,
            privacy_receipts,
            receipt_digest,
            visible_detection_count,
            visible_detections_by_frame,
            metrics,
            decisions,
            pressure,
            corroborated_count,
            shared_domain_held_count,
            abstained_count,
            insufficient_evidence_count,
            masked_frames,
        }))
    }

    /// Requests cooperative cancellation of the perception executor during daemon drain.
    pub fn request_cancellation(&self) {
        self.scalar_cx.request_cancellation();
        self.scalar_cx.drain_and_finalize();
    }

    /// Returns resident model pool metrics proving zero weight reloads across all streams.
    #[must_use]
    pub fn pool_metrics(&self) -> fss_reference::ingest::model_pool::ModelLoadMetricsSnapshot {
        self.pool.metrics_snapshot()
    }

    /// Borrows the live corroboration engine for inspection of traces and topology.
    #[must_use]
    pub const fn corroborator(&self) -> &LiveCorroborationEngine {
        &self.corroborator
    }

    /// Whether the admitted deployment profile currently matches native privacy authority.
    #[must_use]
    pub const fn detector_calibration_active(&self) -> bool {
        self.calibration_active
    }

    fn refresh_detector_calibration(
        &mut self,
        bindings: &BTreeMap<SensorId, MaskBinding>,
    ) -> Result<(), DaemonError> {
        let profile = self.calibration_manifest.detector_calibration.as_ref();
        let active = profile.is_some_and(|profile| profile.matches_privacy(bindings));
        if active != self.calibration_active {
            // A fresh window and clock model cannot borrow evidence across applicability
            // changes. Privacy drift removes numeric authority while recording continues.
            let corroborator = build_corroborator(
                &self.calibration_manifest,
                &self.config,
                profile.filter(|_| active),
            )?;
            self.corroborator = corroborator;
            self.calibration_active = active;
        }
        Ok(())
    }

    fn build_probe_engine(
        &self,
        frames: &[Arc<CameraFrame>],
    ) -> Result<ModelPoolEngine, DaemonError> {
        let mut cascade = TwoStageCascade::new_with_sampling(
            self.model_engine.cascade().policy().clone(),
            self.model_engine.cascade().sampling_policy(),
        )?;
        for registration in &self.stream_registrations {
            if frames
                .iter()
                .any(|frame| frame.sensor_id == registration.sensor_id)
            {
                cascade.register_stream(registration.clone())?;
            }
        }
        let scheduler = FairShareScheduler::new(self.model_engine.scheduler().config().clone())?;
        let workers = WorkerPoolExecutor::new(WorkerPoolConfig::with_workers(
            self.config.worker_count.max(1),
        )?)?;
        Ok(ModelPoolEngine::new(cascade, scheduler, workers))
    }

    fn ingest_frame_receipt(
        &mut self,
        receipt: &CascadeFrameReceipt,
        frame: &CameraFrame,
        live_frame: bool,
        privacy_receipt: Option<&PerceptionPrivacyReceipt>,
    ) -> Result<Vec<LiveCorroborationDecision>, DaemonError> {
        self.validate_frame_privacy_receipt(frame, privacy_receipt)?;
        if receipt.sensor_id != frame.sensor_id
            || receipt.frame_sequence != frame.sequence
            || receipt.source_digest != frame.source_digest
            || receipt.is_keyframe != frame.is_keyframe
        {
            return Err(ModelPoolError::InvalidInput("cascade receipt source mismatch").into());
        }
        if !live_frame {
            // Probes retain their exact model receipt but cannot borrow or advance live tracks,
            // re-enter old evidence into the window, or supply a second source clock sample.
            return Ok(Vec::new());
        }
        if receipt.detections.len() > tracking::MAX_CAMERA_TRACKS {
            return Err(tracking_error(TrackingError::Limit));
        }
        // Refused pixel support cannot steer either association or published observations.
        // Keep references to the admitted original rows so native assignments retain their
        // exact detector witness after privacy filtering.
        let mut visible_detections = Vec::with_capacity(receipt.detections.len());
        for detection in &receipt.detections {
            if self.detection_is_visible(frame, detection)? {
                visible_detections.push(detection);
            }
        }
        let detections: Vec<_> = visible_detections
            .iter()
            .map(|detection| TrackingDetection {
                class_index: detection.class_index,
                label: &detection.label,
                score_bits: detection.score_bits,
                bounds: detection.bounds,
            })
            .collect();
        let Some(prepared) = self
            .tracking
            .prepare(
                TrackingFrame {
                    sensor_id: &frame.sensor_id,
                    stream_id: frame.stream_id.as_str(),
                    stream_generation: frame.stream_generation,
                    sequence: frame.sequence,
                    source_digest: frame.source_digest,
                    dimensions: frame.dimensions,
                    zone_id: &frame.zone_id,
                    media_pts_ns: frame.media_pts_ns,
                    host_receive_ns: frame.host_receive_ns,
                    discontinuity_before: frame.discontinuity_before,
                    clock_step_threshold_ns: self.config.clock_config.step_jump_threshold_ns,
                    inference_ran: receipt.stage_decision.ran_ml_inference(),
                    model: TrackingModel {
                        model_id: &receipt.model_id,
                        package_digest: receipt.package_digest,
                        generation: &receipt.model_generation,
                        execution_profile_digest: receipt.execution_profile_digest,
                    },
                },
                &detections,
                self.next_track_id,
            )
            .map_err(tracking_error)?
        else {
            return Ok(Vec::new());
        };
        // The corroborator and tracking candidate commit together. A failure in any class,
        // source-bound observation, exact clock arithmetic, or fusion leaves the original
        // bounded window, motion state and identity allocator unchanged.
        let mut corroborator = self.corroborator.clone();
        if prepared.reset_clock {
            corroborator.invalidate_camera(frame.sensor_id.as_str())?;
        } else if prepared.reset_observations {
            corroborator.invalidate_observations(frame.sensor_id.as_str())?;
        }
        // One clock observation belongs to one source frame, regardless of how many
        // objects the model found. Resubmitting it through ingest_cascade_receipt
        // would manufacture a nonmonotonic-clock anomaly and evict real samples.
        let clock_sample = ClockObservationSample {
            media_pts_ns: frame.media_pts_ns,
            host_receive_ns: frame.host_receive_ns,
            rtt_jitter_ns: frame.rtt_jitter_ns,
            node_clock_uncertainty_ns: frame.node_clock_uncertainty_ns,
        };
        let bounded_capture =
            corroborator.observe_clock_sample(frame.sensor_id.as_str(), clock_sample)?;
        let mut decisions = DecisionAccumulator::default();
        let mut next_track_id = prepared.next_track_id;
        if !visible_detections.is_empty() {
            let continuity_scope = live_incident_scope(receipt, frame);
            for assignment in &prepared.assignments {
                let detection = visible_detections[assignment.detection_index];
                let mut observation = LiveObservation::from_cascade_detection(
                    receipt,
                    detection,
                    frame.stream_id.as_str(),
                    &frame.zone_id,
                    assignment.track_id,
                    bounded_capture,
                )?;
                if let Some(privacy) = privacy_receipt {
                    privacy.bind_observation(&mut observation);
                }
                decisions.append(
                    corroborator.ingest_tracked_observation(observation, continuity_scope)?,
                )?;
            }
        } else if receipt.stage_decision == StageDecision::MotionTriggered
            && privacy_receipt.is_none()
        {
            // Lab activity-model hints retain their explicit camera-local identity.
            // They do not create physical identity claims in production detector input.
            // A synthetic hint has no pixel-support witness: even an unmasked foot point
            // cannot prove it did not originate inside a private region.
            let model_digest = receipt
                .inference_output_digest
                .unwrap_or(receipt.receipt_digest);
            for hint in &frame.synthetic_detections {
                let track_id = if hint.track_id > 0 {
                    hint.track_id
                } else {
                    let id = next_track_id;
                    next_track_id = next_track_id
                        .checked_add(1)
                        .ok_or(LiveCorroborateError::ArithmeticOverflow)?;
                    id
                };
                let observation = LiveObservation {
                    sensor_id: frame.sensor_id.as_str().to_owned(),
                    stream_id: frame.stream_id.as_str().to_owned(),
                    zone_id: hint.zone_id.as_deref().unwrap_or(&frame.zone_id).to_owned(),
                    track_id,
                    foot_px: hint.foot_px,
                    class_label: hint.class_label.clone(),
                    score_ppm: hint.score_ppm.min(1_000_000),
                    bounded_capture,
                    source_capsule_digest: receipt.source_digest,
                    model_receipt_digest: model_digest,
                    cascade_receipt_digest: receipt.receipt_digest,
                };
                decisions.append(corroborator.ingest_observation(observation)?)?;
            }
        }
        self.corroborator = corroborator;
        self.next_track_id = next_track_id;
        self.tracking.commit(prepared);
        Ok(decisions.into_decisions())
    }
}

#[cfg(test)]
#[path = "perception/tests.rs"]
mod tests;

/// Scope camera-local tracks to the exact source and resident detector identity.
/// Individual frame/receipt digests remain revision evidence, never continuity identity.
fn live_incident_scope(receipt: &CascadeFrameReceipt, frame: &CameraFrame) -> ContentDigest {
    let mut enc = fss_core::CanonicalEncoder::new();
    enc.text("fss.daemon.live_incident_scope.v1");
    enc.text(frame.sensor_id.as_str());
    enc.text(frame.stream_id.as_str());
    enc.u64(frame.stream_generation);
    enc.u32(frame.dimensions[0]);
    enc.u32(frame.dimensions[1]);
    enc.text(&frame.zone_id);
    enc.text(&receipt.model_id);
    enc.digest(receipt.package_digest);
    enc.text(&receipt.model_generation);
    enc.digest(receipt.execution_profile_digest);
    ContentDigest::sha256(&enc.finish())
}

fn tracking_error(error: TrackingError) -> DaemonError {
    match error {
        TrackingError::CounterExhausted => LiveCorroborateError::ArithmeticOverflow.into(),
        TrackingError::InvalidFrame => {
            ModelPoolError::InvalidInput("invalid live tracking source identity or timing").into()
        }
        TrackingError::InvalidDetection => {
            ModelPoolError::InvalidInput("invalid live tracking detection or class binding").into()
        }
        TrackingError::UnknownSensor => {
            ModelPoolError::InvalidInput("unregistered live tracking sensor").into()
        }
        TrackingError::Limit | TrackingError::Tracker(_) => {
            ModelPoolError::InvalidInput("bounded live tracking transaction refused").into()
        }
    }
}

fn stream_registrations(manifest: &SiteManifest) -> Vec<StreamRegistration> {
    manifest
        .cameras
        .iter()
        .enumerate()
        .map(|(order, cam)| StreamRegistration {
            sensor_id: cam.sensor_id.clone(),
            stream_order: order as u32,
            priority: cam.priority_tier,
            dimensions: cam.dimensions,
            ignore_regions: cam.osd_ignore_rects.clone(),
        })
        .collect()
}

fn resolve_resident_model(
    pool: &ResidentModelPool,
    manifest: &SiteManifest,
    config: &PerceptionConfig,
    scalar_cx: &ScalarExecCx,
) -> Result<(ResidentModelKey, bool), DaemonError> {
    if config.detector_package_path.is_none() && config.detector_package_digest.is_some() {
        return Err(DaemonError::InvalidConfig {
            detail: "detector_package_digest override requires detector_package_path".to_owned(),
        });
    }
    // Select (path, digest) atomically from either CLI config override or manifest so a CLI path
    // can never be silently paired with a different manifest's digest.
    let (pkg_path, pkg_digest) = if let Some(path) = config.detector_package_path.as_ref() {
        (Some(path), config.detector_package_digest)
    } else {
        (
            manifest.detector_package_path.as_ref(),
            manifest.detector_package_digest,
        )
    };
    let min_score_ppm = config
        .detector_min_score_ppm
        .or(manifest.detector_min_score_ppm);

    if let Some(path) = pkg_path {
        let expected_digest = pkg_digest.ok_or_else(|| DaemonError::InvalidManifest {
            detail: "detector_package_path requires pinned detector_package_digest".to_owned(),
        })?;
        let bytes = read_bounded_detector_package(path)?;
        let replay_cx = build_detector_replay_cx(&manifest.site_id, expected_digest)?;
        let resident = pool.load_or_get_rgb_detector(
            &bytes,
            expected_digest,
            DEFAULT_DETECTOR_IMPORT_WORK,
            KernelBackend::OptimizedCpuV1,
            min_score_ppm,
            &replay_cx,
            scalar_cx,
        )?;
        Ok((resident.key().clone(), true))
    } else {
        let resident =
            pool.load_or_get_activity_committed(KernelBackend::ScalarReference, scalar_cx)?;
        Ok((resident.key().clone(), false))
    }
}

fn read_bounded_detector_package(path: &Path) -> Result<Vec<u8>, DaemonError> {
    let meta =
        fs::symlink_metadata(path).map_err(|err| DaemonError::io("stat_detector_package", err))?;
    if !meta.file_type().is_file() || meta.file_type().is_symlink() {
        return Err(DaemonError::InvalidConfig {
            detail: "detector_package_path must be a non-symlink regular file".to_owned(),
        });
    }
    if meta.len() == 0 || meta.len() > MAX_DETECTOR_PACKAGE_BYTES {
        return Err(DaemonError::InvalidConfig {
            detail: format!(
                "detector package size {} exceeds bound 1..={MAX_DETECTOR_PACKAGE_BYTES}",
                meta.len()
            ),
        });
    }
    let file = File::open(path).map_err(|err| DaemonError::io("open_detector_package", err))?;
    let opened_meta = file
        .metadata()
        .map_err(|err| DaemonError::io("stat_detector_package", err))?;
    if !opened_meta.file_type().is_file() {
        return Err(DaemonError::InvalidConfig {
            detail: "detector_package_path must be a non-symlink regular file".to_owned(),
        });
    }
    let mut bytes = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
    file.take(MAX_DETECTOR_PACKAGE_BYTES.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|err| DaemonError::io("read_detector_package", err))?;
    if bytes.is_empty() || (bytes.len() as u64) > MAX_DETECTOR_PACKAGE_BYTES {
        return Err(DaemonError::InvalidConfig {
            detail: format!("detector package size exceeds bound 1..={MAX_DETECTOR_PACKAGE_BYTES}"),
        });
    }
    Ok(bytes)
}

fn build_model_engine(
    manifest: &SiteManifest,
    config: &PerceptionConfig,
) -> Result<ModelPoolEngine, DaemonError> {
    let default_dims = manifest
        .cameras
        .first()
        .map_or([32, 32], |cam| cam.dimensions);
    let mut cascade_policy = CascadePolicyConfig::default_for_dimensions(default_dims);
    cascade_policy.min_foreground_pixels_trigger = config.min_foreground_pixels_trigger;
    cascade_policy.sentinel_interval_frames = config.sentinel_interval_frames;
    if config.motion_sampling_policy == MotionSamplingPolicy::ContinuousV1 {
        cascade_policy.post_motion_hold_frames = CONTINUOUS_MOTION_HOLD_FRAMES;
    }
    let mut cascade =
        TwoStageCascade::new_with_sampling(cascade_policy, config.motion_sampling_policy)?;

    let mut pool_budget = PoolBudgetConfig::default();
    for (order, cam) in manifest.cameras.iter().enumerate() {
        cascade.register_stream(StreamRegistration {
            sensor_id: cam.sensor_id.clone(),
            stream_order: order as u32,
            priority: cam.priority_tier,
            dimensions: cam.dimensions,
            ignore_regions: cam.osd_ignore_rects.clone(),
        })?;
        pool_budget.camera_overrides.insert(
            cam.sensor_id.clone(),
            CameraQuotaConfig {
                priority: cam.priority_tier,
                min_guaranteed_frames_per_epoch: 1,
                max_burst_frames_per_epoch: 8,
            },
        );
    }

    let scheduler = FairShareScheduler::new(pool_budget)?;
    let workers =
        WorkerPoolExecutor::new(WorkerPoolConfig::with_workers(config.worker_count.max(1))?)?;
    Ok(ModelPoolEngine::new(cascade, scheduler, workers))
}

fn build_corroborator(
    manifest: &SiteManifest,
    config: &PerceptionConfig,
    calibration: Option<&DetectorCalibrationProfile>,
) -> Result<LiveCorroborationEngine, DaemonError> {
    let topology = manifest.to_site_topology()?;
    let mut fusion_cfg = LiveFusionConfig::default_policy()?;
    if let Some(cal) = config.default_calibration.clone() {
        fusion_cfg = fusion_cfg.with_default_calibration(cal);
    }
    for (label, cal) in &config.class_calibrations {
        fusion_cfg = fusion_cfg.with_calibration(label.clone(), cal.clone());
    }
    if let Some(calibration) = calibration {
        for (label, table) in calibration.tables()? {
            fusion_cfg = fusion_cfg.with_calibration(label, table);
        }
    }
    let live_cfg = LiveCorroborationConfig {
        clock: config.clock_config,
        window: config.window_config,
        fusion: fusion_cfg,
    };
    Ok(LiveCorroborationEngine::new(topology, live_cfg)?)
}

fn build_detector_replay_cx(
    site_id: &str,
    package_digest: ContentDigest,
) -> Result<ReplayCx, DaemonError> {
    let op_id = OperationId::parse("op:daemon:load_detector")?;
    let budgets = BudgetVector::builder()
        .bytes(MAX_DETECTOR_PACKAGE_BYTES)
        .model_calls(1_024)
        .build()
        .map_err(|err| DaemonError::InvalidConfig {
            detail: format!("detector replay budget failed: {err}"),
        })?;
    let authority = ContextAuthority::new_root(RootAuthoritySpec {
        trace_id: format!("trace:daemon:{site_id}:detector-load"),
        operation_id: op_id,
        principal: "principal:local-daemon".to_owned(),
        capabilities: vec!["ADP-REPLAY-001".to_owned()],
        deadline: None,
        priority: 1,
        budgets,
        privacy_scope: format!("privacy:{site_id}"),
        retention_scope: format!("retention:{site_id}"),
        anchor_universe: package_digest,
        generation: 1,
    })
    .map_err(|err| DaemonError::InvalidConfig {
        detail: format!("detector replay authority failed: {err}"),
    })?;
    ReplayCx::from_context_authority(&authority, std::env::temp_dir()).map_err(|err| {
        DaemonError::InvalidConfig {
            detail: format!("detector replay context failed: {err}"),
        }
    })
}

/// Witnessed live coverage topology snapshot derived from incremental DBSP `ZSet` (`ALG-ZSET-001`)
/// deltas and Tarjan articulation/bridge analysis (`ALG-BRIDGE-001`) over `SensorCoverageGraph`.
///
/// Cognition plane only: never grants authority or treats `not_observable_zones` as evidence of
/// absence (`AGENTS.md` §Prohibited shortcuts).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LiveCoverageTopologySnapshot {
    /// Site identifier pinned as `plane/<site_id>` root in `SensorCoverageGraph`.
    pub site_id: String,
    /// Monotonic publication revision. Unchanged current inputs reuse the same generation.
    pub generation: u64,
    /// Number of signed Z-set delta tuples integrated during the transition that produced this snapshot.
    pub last_delta_tuples: usize,
    /// Elapsed wall microseconds to integrate the DBSP delta and certify `ALG-BRIDGE-001`.
    pub compute_duration_us: u64,
    /// Canonical `SensorCoverageGraph` projection digest (`ALG-BRIDGE-001` input digest).
    pub projection_digest: ContentDigest,
    /// Canonical `ALG-BRIDGE-001` output digest (CGSE tie-broken).
    pub output_digest: ContentDigest,
    /// Canonical `ALG-BRIDGE-001` search decision-path digest.
    pub decision_path_digest: ContentDigest,
    /// Zones currently holding zero active sensor witnesses (`not_observable`, never evidence of absence).
    pub not_observable_zones: Vec<String>,
    /// Zones covered by exactly one active sensor `(zone_scope, sole_sensor_id)` (single points of failure).
    pub single_observer_zones: Vec<(String, String)>,
    /// Zones covered by two or more active sensors.
    pub redundant_zones: Vec<String>,
    /// Active sensors that are sole observers of at least one zone `(sensor_id, zones)`.
    pub single_point_sensors: Vec<(String, Vec<String>)>,
    /// Sensors whose uplink to `plane/<site_id>` is a graph bridge.
    pub bridge_uplink_sensors: Vec<String>,
    /// Immediate dominator (`ALG-DOM-001`) of every reachable covered zone `(zone_scope, idom_node)`.
    pub zone_immediate_dominators: Vec<(String, String)>,
    /// Canonical `ALG-DOM-001` output digest over the directed coverage projection.
    pub dominators_output_digest: ContentDigest,
    /// Minimum blind-spot edge cut (`ALG-GH-001` Gomory-Hu) from site root to each zone `(zone_scope, min_cut)`.
    pub zone_min_cuts: Vec<(String, u64)>,
    /// Canonical `ALG-GH-001` output digest over the undirected capacity projection.
    pub min_cut_output_digest: ContentDigest,
    /// Deterministic `ALG-BRIDGE-001` complexity work cost (operations charged against budget).
    pub bridge_operations: u64,
    /// Deterministic `ALG-DOM-001` complexity work cost (operations charged against budget).
    pub dominators_operations: u64,
    /// Deterministic `ALG-GH-001` complexity work cost (operations charged against budget).
    pub min_cut_operations: u64,
    /// Peak deterministic working memory bytes across `ALG-BRIDGE-001`, `ALG-DOM-001`, and `ALG-GH-001`.
    pub peak_working_bytes: u64,
    /// Canonical `ALG-DOM-001` CGSE decision-path digest.
    pub dominators_decision_path_digest: ContentDigest,
    /// Canonical `ALG-GH-001` CGSE decision-path digest.
    pub min_cut_decision_path_digest: ContentDigest,
    /// Complete witnessed `ALG-BRIDGE-001` single-point analysis over the current projection.
    pub single_points: CoverageSinglePoints,
}

/// Freshness of the derived live topology, independent of physical coverage authority.
///
/// A current graph describes declared sensor-zone links. It is not a `CoverageWitness` and
/// cannot certify physical observability or absence. Stale inputs are never returned as current.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum LiveCoverageTopologyStatus {
    /// No input observation set has been reconciled successfully or refused yet.
    Uninitialized,
    /// A complete graph has been published for the last successful observation set.
    Current {
        /// Generation of the complete published graph.
        generation: u64,
    },
    /// The last successful observation set declared no sensor-zone links.
    Empty {
        /// Generation of the successful empty publication.
        generation: u64,
    },
    /// Reconciliation failed; the last committed inputs are retained only for retry.
    Stale {
        /// Last successful publication, or zero when no input set has succeeded.
        last_committed_generation: u64,
        /// Existing stable error identity; never source labels or exception details.
        error_id: String,
    },
}

/// Default bounded capacity of sensor-zone observations admitted into [`LiveCoverageTopologyTracker`].
pub const DEFAULT_MAX_TOPOLOGY_OBSERVATIONS: usize = 4_096;
/// Consecutive failed incremental transitions before automatically forcing a clean full batch rebuild.
const MAX_DIRTY_INCREMENTAL_RETRIES: u64 = 3;

/// Deterministic one-shot fault injection boundary for verifying atomic topology commit and
/// invalidation semantics (`RC-27`, `RC-T20`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CoverageTopologyFault {
    /// Fail immediately after full candidate snapshot construction, before atomic commit.
    FailAfterCandidateConstruction,
    /// Simulate cooperative cancellation before candidate commit.
    CancelDuringReconcile,
    /// Simulate expected-generation drift rejecting commit.
    GenerationDrift,
}

/// Owned invalidation diagnostic retained by [`LiveCoverageTopologyTracker`] after a failed,
/// cancelled, drifted, or capacity-overflowed topology transition (`RC-27`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CoverageTopologyInvalidation {
    /// Last successfully committed generation prior to invalidation (`0` if never committed).
    pub last_valid_generation: u64,
    /// Stable secret-free machine reason code for invalidation.
    pub reason: &'static str,
    /// Consecutive dirty/failed attempts awaiting bounded retry or full rebuild.
    pub dirty_attempts: u64,
}

/// Explicit epistemic validity state of the live property coverage topology (`RC-27`, `GOAL-004`).
///
/// A failed computation, cancellation, capacity overflow, or generation drift NEVER licenses a
/// stale snapshot or a negative read: consumers observe explicit [`Self::Stale`] or
/// [`Self::Unknown`] until a clean candidate transition commits atomically.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CoverageTopologyReadState<'a> {
    /// Current witnessed topology snapshot computed atomically from pinned inputs.
    Valid(&'a LiveCoverageTopologySnapshot),
    /// No declared observations currently exist (never implies absence of physical activity).
    Unknown,
    /// Last transition failed, was cancelled, drifted, or overflowed capacity; old inputs remain
    /// intact and dirty work is retained for bounded retry/rebuild. Never licenses a negative read.
    Stale {
        /// Last successfully committed generation prior to invalidation (`0` if none).
        last_valid_generation: u64,
        /// Stable secret-free reason code for invalidation.
        reason: &'static str,
        /// Consecutive dirty/failed attempts awaiting bounded recovery.
        dirty_attempts: u64,
    },
}

/// Incremental DBSP (`ALG-ZSET-001`) + `ALG-BRIDGE-001` + `ALG-DOM-001` + `ALG-GH-001` live
/// property coverage topology engine owned by [`crate::supervisor::DaemonSupervisor`].
///
/// Maintains the active `(sensor_id, zone_scope) -> multiplicity` Abelian group `ZSet`. Every
/// transition computes a complete candidate `(ZSet, declared_pairs, generation, snapshot)` from
/// pinned prior state and installs all four atomically (`RC-27`). On any failure, cancellation,
/// generation drift, or capacity overflow, prior inputs remain unchanged, dirty work is retained
/// for bounded retry/rebuild, and consumers observe explicit `Stale` until recomputed cleanly.
#[derive(Clone, Debug)]
pub struct LiveCoverageTopologyTracker {
    site_id: String,
    active_zset: ZSet<(String, String)>,
    declared_pairs: BTreeSet<(String, String)>,
    generation: u64,
    drift_fallbacks: u64,
    pending_zset_drift: bool,
    max_observations: usize,
    latest: Option<LiveCoverageTopologySnapshot>,
    status: LiveCoverageTopologyStatus,
    invalidated: Option<CoverageTopologyInvalidation>,
    pending_dirty_observations: Option<Vec<(String, String, bool)>>,
    pending_fault: Option<CoverageTopologyFault>,
}

impl LiveCoverageTopologyTracker {
    /// Initializes an empty incremental coverage topology tracker for `site_id`.
    #[must_use]
    pub fn new(site_id: impl Into<String>) -> Self {
        Self {
            site_id: site_id.into(),
            active_zset: ZSet::new(),
            declared_pairs: BTreeSet::new(),
            generation: 0,
            drift_fallbacks: 0,
            pending_zset_drift: false,
            max_observations: DEFAULT_MAX_TOPOLOGY_OBSERVATIONS,
            latest: None,
            status: LiveCoverageTopologyStatus::Uninitialized,
            invalidated: None,
            pending_dirty_observations: None,
            pending_fault: None,
        }
    }

    /// Configures a bounded maximum observation count (`>= 1`) enforced fail-closed before commit.
    #[must_use]
    pub fn with_max_observations(mut self, max_observations: usize) -> Self {
        self.max_observations = max_observations.max(1);
        self
    }

    /// Arms a one-shot deterministic fault injection consumed on the next reconciliation attempt.
    pub fn inject_next_fault(&mut self, fault: CoverageTopologyFault) {
        self.pending_fault = Some(fault);
    }

    /// Explicitly marks the current topology view stale without mutating pinned prior inputs
    /// (for example when the canonical storage projection is unavailable or a region cancels).
    pub fn mark_invalidated(&mut self, reason: &'static str) {
        self.record_invalidation(reason, None);
    }

    fn record_invalidation(
        &mut self,
        reason: &'static str,
        dirty_obs: Option<&[(String, String, bool)]>,
    ) {
        let dirty_attempts = self
            .invalidated
            .as_ref()
            .map_or(0, |inv| inv.dirty_attempts)
            .saturating_add(1);
        self.status = LiveCoverageTopologyStatus::Stale {
            last_committed_generation: self.generation,
            error_id: crate::error::ERR_DAEMON_MANIFEST_INVALID_001.to_owned(),
        };
        self.invalidated = Some(CoverageTopologyInvalidation {
            last_valid_generation: self.generation,
            reason,
            dirty_attempts,
        });
        // A newer refusal must never make an older observation set eligible for retry.
        self.pending_dirty_observations = dirty_obs
            .filter(|obs| obs.len() <= self.max_observations)
            .map(<[_]>::to_vec);
    }

    /// Number of times incremental DBSP delta drift triggered an automatic full-recompute fallback.
    #[must_use]
    pub const fn drift_fallbacks(&self) -> u64 {
        self.drift_fallbacks
    }

    /// Last committed topology generation (`0` before first commit).
    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// Currently committed declared `(sensor_id, zone_scope)` pairs.
    #[must_use]
    pub const fn declared_pairs(&self) -> &BTreeSet<(String, String)> {
        &self.declared_pairs
    }

    /// Returns `true` iff dirty work from a failed transition is retained for bounded retry.
    #[must_use]
    pub const fn has_pending_dirty_work(&self) -> bool {
        self.pending_dirty_observations.is_some()
    }

    /// Returns the active invalidation diagnostic, if the tracker is currently stale.
    #[must_use]
    pub const fn invalidation(&self) -> Option<&CoverageTopologyInvalidation> {
        self.invalidated.as_ref()
    }

    /// Returns the explicit epistemic read state (`Valid`, `Unknown`, or `Stale`).
    #[must_use]
    pub fn read_state(&self) -> CoverageTopologyReadState<'_> {
        if let Some(inv) = &self.invalidated {
            return CoverageTopologyReadState::Stale {
                last_valid_generation: inv.last_valid_generation,
                reason: inv.reason,
                dirty_attempts: inv.dirty_attempts,
            };
        }
        match &self.latest {
            Some(snap) => CoverageTopologyReadState::Valid(snap),
            None => CoverageTopologyReadState::Unknown,
        }
    }

    /// Returns `true` ONLY when the topology is `Valid` (not `Stale` or `Unknown`) AND
    /// `zone_scope` has at least one active witnessed observer (`single_observer_zones` or
    /// `redundant_zones`). A failed computation, cancellation, privacy hold, or missing
    /// `CoverageWitness` NEVER licenses a negative read (`RC-27`, `GOAL-004`).
    #[must_use]
    pub fn allows_negative_read(&self, zone_scope: &str) -> bool {
        match self.read_state() {
            CoverageTopologyReadState::Valid(snap) => {
                !snap.not_observable_zones.iter().any(|z| z == zone_scope)
                    && (snap.redundant_zones.iter().any(|z| z == zone_scope)
                        || snap
                            .single_observer_zones
                            .iter()
                            .any(|(z, _)| z == zone_scope))
            }
            CoverageTopologyReadState::Unknown | CoverageTopologyReadState::Stale { .. } => false,
        }
    }

    /// Injects synthetic Z-set multiplicity drift for deterministic fallback verification (`RC-17`).
    /// Nonzero changes invalidate reads until a guarded rebuild commits.
    pub fn inject_zset_drift(
        &mut self,
        sensor_id: impl Into<String>,
        zone_scope: impl Into<String>,
        delta_weight: i64,
    ) -> Result<(), DaemonError> {
        if delta_weight == 0 {
            return Ok(());
        }
        let mut drift = ZSet::new();
        drift
            .add_weight((sensor_id.into(), zone_scope.into()), delta_weight)
            .map_err(|err| DaemonError::InvalidConfig {
                detail: format!("inject_zset_drift failed: {err}"),
            })?;
        self.active_zset =
            self.active_zset
                .add(&drift)
                .map_err(|err| DaemonError::InvalidConfig {
                    detail: format!("inject_zset_drift apply failed: {err}"),
                })?;
        // A retraction to zero disappears and an insertion of one looks ordinary.
        // Remember the invalidation even if all remaining weights are one or a
        // failed repair supersedes the visible error.
        self.pending_zset_drift = true;
        self.record_invalidation("zset_drift", None);
        Ok(())
    }

    /// Retries any retained dirty observations from an earlier failed transition, returning
    /// `(drift_detected, latest_snapshot)`.
    pub fn retry_dirty_reconcile(
        &mut self,
    ) -> Result<(bool, Option<&LiveCoverageTopologySnapshot>), DaemonError> {
        let Some(obs) = self.pending_dirty_observations.clone() else {
            return Ok((false, self.latest()));
        };
        self.reconcile_with_drift_guard(&obs)
    }

    /// Verifies incremental `active_zset` integrity against canonical `observations` before
    /// reconciling; if ANY multiplicity divergence is detected, falls back automatically to
    /// bounded full batch recomputation, builds the complete candidate atomically, and installs
    /// `(active_zset, declared_pairs, generation, snapshot)` in one transition (`RC-27`).
    ///
    /// Returns `(drift_detected, latest_snapshot)`.
    pub fn reconcile_with_drift_guard(
        &mut self,
        observations: &[(String, String, bool)],
    ) -> Result<(bool, Option<&LiveCoverageTopologySnapshot>), DaemonError> {
        self.reconcile_atomic_internal(observations, None, true, &|| false)
    }

    /// Reconciles atomically with explicit expected-generation check and cooperative cancellation
    /// probe (`RC-27`).
    pub fn reconcile_with_drift_guard_and_cancel(
        &mut self,
        observations: &[(String, String, bool)],
        expected_generation: Option<u64>,
        cancel_check: &dyn Fn() -> bool,
    ) -> Result<(bool, Option<&LiveCoverageTopologySnapshot>), DaemonError> {
        self.reconcile_atomic_internal(observations, expected_generation, true, cancel_check)
    }

    /// Returns the most recent valid witnessed coverage topology snapshot, or `None` whenever
    /// uninitialized, empty, or invalidated (`Stale`).
    #[must_use]
    pub const fn latest(&self) -> Option<&LiveCoverageTopologySnapshot> {
        if self.invalidated.is_some() {
            return None;
        }
        self.latest.as_ref()
    }

    /// Distinguishes current, empty, uninitialized and failed/stale topology.
    #[must_use]
    pub const fn status(&self) -> &LiveCoverageTopologyStatus {
        &self.status
    }

    /// Returns the current integrated DBSP `ZSet` of active `(sensor_id, zone_scope)` links.
    #[must_use]
    pub const fn active_zset(&self) -> &ZSet<(String, String)> {
        &self.active_zset
    }

    /// Reconciles the tracker against the current `(sensor_id, zone_scope, active)` sensor
    /// liveness/health/privacy observations via exact DBSP `ZSet` deltas (`+1` add / `-1` retract),
    /// installing the complete candidate atomically (`RC-27`).
    ///
    /// Steady-state ticks with zero topology changes and a clean valid state skip graph
    /// recomputation in `O(|sensors|)`; any failure invalidates reads without mutating prior inputs.
    pub fn reconcile_live_sensors(
        &mut self,
        observations: &[(String, String, bool)],
    ) -> Result<Option<&LiveCoverageTopologySnapshot>, DaemonError> {
        let (_, snap) = self.reconcile_atomic_internal(observations, None, false, &|| false)?;
        Ok(snap)
    }

    fn reconcile_atomic_internal(
        &mut self,
        observations: &[(String, String, bool)],
        expected_generation: Option<u64>,
        allow_drift_fallback: bool,
        cancel_check: &dyn Fn() -> bool,
    ) -> Result<(bool, Option<&LiveCoverageTopologySnapshot>), DaemonError> {
        let armed_fault = self.pending_fault.take();

        if cancel_check() || armed_fault == Some(CoverageTopologyFault::CancelDuringReconcile) {
            self.record_invalidation("cancelled", Some(observations));
            return Err(DaemonError::InvalidConfig {
                detail: "coverage topology reconciliation cancelled".to_owned(),
            });
        }

        if observations.len() > self.max_observations {
            self.record_invalidation("capacity_overflow", None);
            return Err(DaemonError::InvalidConfig {
                detail: format!(
                    "coverage topology observation count {} exceeds cap {}",
                    observations.len(),
                    self.max_observations
                ),
            });
        }

        if expected_generation.is_some_and(|exp| exp != self.generation)
            || armed_fault == Some(CoverageTopologyFault::GenerationDrift)
        {
            self.record_invalidation("generation_drift", Some(observations));
            return Err(DaemonError::InvalidConfig {
                detail: "coverage topology generation drift detected".to_owned(),
            });
        }

        // The supervisor supplies one row per sensor in identity order. Compare both
        // complete ordered inputs without allocating, including inactive declarations,
        // unit multiplicities and the end of each iterator. Unsorted or repeated rows
        // fall through to the usual set union. A stale publication is never reusable.
        if armed_fault.is_none()
            && matches!(
                self.status,
                LiveCoverageTopologyStatus::Current { .. }
                    | LiveCoverageTopologyStatus::Empty { .. }
            )
            && observations.len() == self.declared_pairs.len()
            && self
                .declared_pairs
                .iter()
                .map(|(s, z)| (s, z))
                .eq(observations.iter().map(|(s, z, _)| (s, z)))
            && self
                .active_zset
                .iter()
                .map(|((s, z), &weight)| (s, z, weight))
                .eq(observations
                    .iter()
                    .filter(|row| row.2)
                    .map(|(s, z, _)| (s, z, 1)))
        {
            return Ok((false, self.latest.as_ref()));
        }

        let zset_corrupted =
            self.pending_zset_drift || self.active_zset.iter().any(|(_, &w)| w != 1);
        if zset_corrupted && !allow_drift_fallback {
            self.record_invalidation("zset_drift", Some(observations));
            return Err(DaemonError::InvalidConfig {
                detail: "coverage ZSet multiplicity drift detected".to_owned(),
            });
        }

        let dirty_retry_exhausted = self
            .invalidated
            .as_ref()
            .is_some_and(|inv| inv.dirty_attempts >= MAX_DIRTY_INCREMENTAL_RETRIES);
        let force_full_rebuild = zset_corrupted || dirty_retry_exhausted;

        let start = Instant::now();
        let (candidate_zset, candidate_declared, delta_len, drift_detected, next_drift_fallbacks) =
            if force_full_rebuild {
                let mut rebuilt_zset = ZSet::new();
                let mut rebuilt_declared = BTreeSet::new();
                for (sensor_id, zone_scope, active) in observations {
                    let key = (sensor_id.clone(), zone_scope.clone());
                    rebuilt_declared.insert(key.clone());
                    if *active
                        && rebuilt_zset.weight(&key) == 0
                        && let Err(err) = rebuilt_zset.add_weight(key, 1)
                    {
                        self.record_invalidation("zset_rebuild_failed", Some(observations));
                        return Err(DaemonError::InvalidConfig {
                            detail: format!("drift fallback ZSet rebuild failed: {err}"),
                        });
                    }
                }
                let count = rebuilt_zset.len();
                let fallbacks = self
                    .drift_fallbacks
                    .saturating_add(u64::from(zset_corrupted));
                (
                    rebuilt_zset,
                    rebuilt_declared,
                    count,
                    zset_corrupted,
                    fallbacks,
                )
            } else {
                let mut target_active: BTreeSet<(String, String)> = BTreeSet::new();
                let mut next_declared: BTreeSet<(String, String)> = BTreeSet::new();
                for (sensor_id, zone_scope, active) in observations {
                    let key = (sensor_id.clone(), zone_scope.clone());
                    next_declared.insert(key.clone());
                    if *active {
                        target_active.insert(key);
                    }
                }

                // Compute exact signed Abelian group delta against pinned prior `active_zset`.
                let mut delta = ZSet::new();
                for key in &target_active {
                    if self.active_zset.weight(key) == 0
                        && let Err(err) = delta.add_weight(key.clone(), 1)
                    {
                        self.record_invalidation("zset_delta_failed", Some(observations));
                        return Err(DaemonError::InvalidConfig {
                            detail: format!("coverage ZSet delta add failed: {err}"),
                        });
                    }
                }
                let retracted = self
                    .active_zset
                    .iter()
                    .filter(|(key, _)| !target_active.contains(*key))
                    .try_for_each(|(key, &weight)| delta.add_weight(key.clone(), -weight));
                if let Err(err) = retracted {
                    self.record_invalidation("zset_delta_failed", Some(observations));
                    return Err(DaemonError::InvalidConfig {
                        detail: format!("coverage ZSet delta retract failed: {err}"),
                    });
                }

                let declared_changed = next_declared != self.declared_pairs;
                // Reuse a successful publication, including an empty one, until invalidated.
                if matches!(
                    &self.status,
                    LiveCoverageTopologyStatus::Current { .. }
                        | LiveCoverageTopologyStatus::Empty { .. }
                ) && delta.is_empty()
                    && !declared_changed
                    && armed_fault.is_none()
                {
                    return Ok((false, self.latest.as_ref()));
                }

                let dlen = delta.len();
                let integrated = match self.active_zset.add(&delta) {
                    Ok(z) => z,
                    Err(err) => {
                        self.record_invalidation("zset_integration_failed", Some(observations));
                        return Err(DaemonError::InvalidConfig {
                            detail: format!("coverage ZSet integration failed: {err}"),
                        });
                    }
                };
                (integrated, next_declared, dlen, false, self.drift_fallbacks)
            };

        let Some(next_gen) = self.generation.checked_add(1) else {
            self.record_invalidation("generation_exhausted", Some(observations));
            return Err(DaemonError::InvalidConfig {
                detail: "coverage topology generation space exhausted".to_owned(),
            });
        };
        let candidate_snapshot = if candidate_declared.is_empty() {
            None
        } else {
            match Self::compute_snapshot(
                &self.site_id,
                next_gen,
                delta_len,
                &candidate_declared,
                &candidate_zset,
                start,
            ) {
                Ok(snap) => Some(snap),
                Err(err) => {
                    self.record_invalidation("compute_failed", Some(observations));
                    return Err(err);
                }
            }
        };

        // Re-check cancellation and post-candidate fault AFTER full candidate construction and
        // BEFORE the single atomic commit! Prior inputs remain completely untouched on failure.
        if cancel_check() {
            self.record_invalidation("cancelled_post_candidate", Some(observations));
            return Err(DaemonError::InvalidConfig {
                detail: "coverage topology reconciliation cancelled before commit".to_owned(),
            });
        }
        if armed_fault == Some(CoverageTopologyFault::FailAfterCandidateConstruction) {
            self.record_invalidation("post_candidate_fault", Some(observations));
            return Err(DaemonError::InvalidConfig {
                detail: "coverage topology commit refused after candidate construction".to_owned(),
            });
        }

        // Single infallible atomic commit of ZSet, declared pairs, generation, and snapshot.
        self.active_zset = candidate_zset;
        self.declared_pairs = candidate_declared;
        self.generation = next_gen;
        self.drift_fallbacks = next_drift_fallbacks;
        self.pending_zset_drift = false;
        self.status = if candidate_snapshot.is_some() {
            LiveCoverageTopologyStatus::Current {
                generation: next_gen,
            }
        } else {
            LiveCoverageTopologyStatus::Empty {
                generation: next_gen,
            }
        };
        self.latest = candidate_snapshot;
        self.invalidated = None;
        self.pending_dirty_observations = None;
        Ok((drift_detected, self.latest.as_ref()))
    }

    /// Full batch-oracle recomputation from raw `(sensor_id, zone_scope, active)` observations
    /// (bypassing incremental Z-set state) for differential parity verification and fallback.
    pub fn recompute_batch_oracle(
        site_id: &str,
        generation: u64,
        observations: &[(String, String, bool)],
    ) -> Result<LiveCoverageTopologySnapshot, DaemonError> {
        let start = Instant::now();
        let mut declared = BTreeSet::new();
        let mut zset = ZSet::new();
        for (sensor_id, zone_scope, active) in observations {
            let key = (sensor_id.clone(), zone_scope.clone());
            declared.insert(key.clone());
            if *active && zset.weight(&key) == 0 {
                zset.add_weight(key, 1)
                    .map_err(|err| DaemonError::InvalidConfig {
                        detail: format!("coverage batch oracle ZSet failed: {err}"),
                    })?;
            }
        }
        Self::compute_snapshot(site_id, generation, zset.len(), &declared, &zset, start)
    }

    fn compute_snapshot(
        site_id: &str,
        generation: u64,
        last_delta_tuples: usize,
        declared_pairs: &BTreeSet<(String, String)>,
        active_zset: &ZSet<(String, String)>,
        started_at: Instant,
    ) -> Result<LiveCoverageTopologySnapshot, DaemonError> {
        let mut cov_obs = Vec::with_capacity(declared_pairs.len());
        for key @ (sensor_id, zone_scope) in declared_pairs {
            let weight = active_zset.weight(key);
            let witnesses = u64::try_from(weight.max(0)).unwrap_or(0);
            cov_obs.push(CoverageObservation {
                sensor_id: sensor_id.clone(),
                zone_scope: zone_scope.clone(),
                witnesses,
            });
        }
        let projection = SensorCoverageProjection::build(site_id, &cov_obs).map_err(|err| {
            DaemonError::InvalidConfig {
                detail: format!("SensorCoverageProjection build failed: {err}"),
            }
        })?;
        drop(cov_obs);
        let budget = GraphBudget::registered(&projection.graph);
        let single_points =
            projection
                .single_points(budget)
                .map_err(|err| DaemonError::InvalidConfig {
                    detail: format!("ALG-BRIDGE-001 single_points failed: {err}"),
                })?;

        let mut not_observable_zones = Vec::new();
        let mut single_observer_zones = Vec::new();
        let mut redundant_zones = Vec::new();
        for z in &single_points.zones {
            match z.state {
                ZoneState::NotObservable => not_observable_zones.push(z.scope.clone()),
                ZoneState::SingleObserver => {
                    if let Some(sole) = z.single_points_of_failure.first() {
                        single_observer_zones.push((z.scope.clone(), sole.clone()));
                    }
                }
                ZoneState::MultipleObservers => redundant_zones.push(z.scope.clone()),
            }
        }
        let single_point_sensors: Vec<(String, Vec<String>)> = single_points
            .sensors
            .iter()
            .filter(|s| !s.sole_observer_of.is_empty())
            .map(|s| (s.sensor_id.clone(), s.sole_observer_of.clone()))
            .collect();
        let bridge_uplink_sensors: Vec<String> = single_points
            .sensors
            .iter()
            .filter(|s| s.uplink_is_bridge)
            .map(|s| s.sensor_id.clone())
            .collect();

        // Certify ALG-DOM-001 (dominators from plane root) and ALG-GH-001 (Gomory-Hu minimum
        // blind-spot edge cuts) over canonical weighted coverage projections (`RC-17`).
        // single_points validated the projection against every witness. Its canonical
        // edges run from lower to higher identity (plane/ < sensor/ < zone/). Keep all
        // nodes. Only the bridge graph gives a sensor with no active zone an uplink.
        let graph = &projection.graph;
        let root_node = projection.plane.as_str();
        let mut dir_builder = WeightedGraphBuilder::directed("capacity:sensor-paths");
        let mut undir_builder = WeightedGraphBuilder::undirected("capacity:sensor-paths");
        for node in graph.ids() {
            dir_builder.add_node(node);
            undir_builder.add_node(node);
        }
        for &(from, to) in graph.edges() {
            let a = graph.id(from);
            if a == root_node && graph.neighbours(to).len() == 1 {
                continue;
            }
            let b = graph.id(to);
            dir_builder.add_arc(a, b, 1);
            undir_builder.add_arc(a, b, 1);
        }
        let dir_graph = dir_builder
            .build()
            .map_err(|err| DaemonError::InvalidConfig {
                detail: format!("ALG-DOM-001 directed coverage projection build failed: {err}"),
            })?;
        let undir_graph = undir_builder
            .build()
            .map_err(|err| DaemonError::InvalidConfig {
                detail: format!("ALG-GH-001 undirected coverage projection build failed: {err}"),
            })?;

        let dom_budget = CertifiedBudget::registered(&dominators::bound(
            dir_graph.node_count() as u64,
            dir_graph.arc_count() as u64,
        ));
        let dom_run = dominators::dominators(
            &dir_graph,
            root_node,
            DominanceDirection::Dominators,
            dom_budget,
        )
        .map_err(|err| DaemonError::InvalidConfig {
            detail: format!("ALG-DOM-001 dominators failed: {err}"),
        })?;
        // Immediate dominators are already in canonical identity order. Unreachable
        // zones have no entry, just as in the batch solver.
        let zone_immediate_dominators = dom_run
            .output
            .immediate_dominators
            .iter()
            .filter_map(|(node, parent)| {
                node.strip_prefix(ZONE_PREFIX)
                    .map(|zone| (zone.to_owned(), parent.clone()))
            })
            .collect();
        let dominators_output_digest = dom_run.output_digest;

        let gh_budget = CertifiedBudget::registered(&gomory_hu::bound(
            undir_graph.node_count() as u64,
            undir_graph.arc_count() as u64,
        ));
        let gh_run = gomory_hu::gomory_hu_tree(&undir_graph, gh_budget).map_err(|err| {
            DaemonError::InvalidConfig {
                detail: format!("ALG-GH-001 gomory_hu_tree failed: {err}"),
            }
        })?;
        let mut zone_min_cuts = Vec::with_capacity(single_points.zones.len());
        for node in graph.ids() {
            if let Some(zone) = node.strip_prefix(ZONE_PREFIX) {
                let cut = gh_run.output.min_cut(root_node, node).ok_or_else(|| {
                    DaemonError::InvalidConfig {
                        detail: "ALG-GH-001 missing root-to-zone cut".to_owned(),
                    }
                })?;
                zone_min_cuts.push((zone.to_owned(), cut));
            }
        }
        let min_cut_output_digest = gh_run.output_digest;

        let compute_duration_us =
            u64::try_from(started_at.elapsed().as_micros()).unwrap_or(u64::MAX);
        let bridge_operations = single_points.analysis.operations;
        let dominators_operations = dom_run.operations;
        let min_cut_operations = gh_run.operations;
        let peak_working_bytes = single_points
            .analysis
            .peak_working_bytes
            .max(dom_run.peak_working_bytes)
            .max(gh_run.peak_working_bytes);
        let dominators_decision_path_digest = dom_run.decision_path_digest;
        let min_cut_decision_path_digest = gh_run.decision_path_digest;
        Ok(LiveCoverageTopologySnapshot {
            site_id: site_id.to_owned(),
            generation,
            last_delta_tuples,
            compute_duration_us,
            projection_digest: single_points.analysis.input_digest,
            output_digest: single_points.analysis.output_digest,
            decision_path_digest: single_points.analysis.decision_path_digest,
            not_observable_zones,
            single_observer_zones,
            redundant_zones,
            single_point_sensors,
            bridge_uplink_sensors,
            zone_immediate_dominators,
            dominators_output_digest,
            zone_min_cuts,
            min_cut_output_digest,
            bridge_operations,
            dominators_operations,
            min_cut_operations,
            peak_working_bytes,
            dominators_decision_path_digest,
            min_cut_decision_path_digest,
            single_points,
        })
    }
}

#[cfg(test)]
mod live_coverage_topology_tests {
    use super::*;

    #[test]
    fn rc17_live_dbsp_bridge_spof_disconnect_and_not_observable_transition() {
        let mut tracker = LiveCoverageTopologyTracker::new("site-perimeter");

        // All 3 cameras active: cam-a + cam-b redundantly cover zone:entry; cam-c covers zone:yard.
        let initial = vec![
            ("sensor:cam-a".to_owned(), "zone:entry".to_owned(), true),
            ("sensor:cam-b".to_owned(), "zone:entry".to_owned(), true),
            ("sensor:cam-c".to_owned(), "zone:yard".to_owned(), true),
        ];
        let snap1 = tracker
            .reconcile_live_sensors(&initial)
            .unwrap()
            .expect("initial snapshot");
        assert_eq!(snap1.generation, 1);
        assert_eq!(snap1.last_delta_tuples, 3);
        assert!(snap1.not_observable_zones.is_empty());
        assert_eq!(snap1.redundant_zones, vec!["zone:entry".to_owned()]);
        assert_eq!(
            snap1.single_observer_zones,
            vec![("zone:yard".to_owned(), "sensor:cam-c".to_owned())]
        );
        assert_eq!(
            snap1.single_point_sensors,
            vec![("sensor:cam-c".to_owned(), vec!["zone:yard".to_owned()])]
        );
        assert!(
            snap1.compute_duration_us < 20_000,
            "expected fast bridge computation, took {}us",
            snap1.compute_duration_us
        );

        // Steady-state tick: zero deltas -> generation stays 1 without redundant recompute.
        let steady = tracker
            .reconcile_live_sensors(&initial)
            .unwrap()
            .expect("steady snapshot");
        assert_eq!(steady.generation, 1);

        // Disconnect cam-a -> zone:entry degrades to SingleObserver with sensor:cam-b as SPOF!
        let cam_a_down = vec![
            ("sensor:cam-a".to_owned(), "zone:entry".to_owned(), false),
            ("sensor:cam-b".to_owned(), "zone:entry".to_owned(), true),
            ("sensor:cam-c".to_owned(), "zone:yard".to_owned(), true),
        ];
        let snap2 = tracker
            .reconcile_live_sensors(&cam_a_down)
            .unwrap()
            .expect("cam-a down snapshot");
        assert_eq!(snap2.generation, 2);
        assert_eq!(snap2.last_delta_tuples, 1);
        assert!(snap2.redundant_zones.is_empty());
        assert!(snap2.not_observable_zones.is_empty());
        assert_eq!(
            snap2.single_observer_zones,
            vec![
                ("zone:entry".to_owned(), "sensor:cam-b".to_owned()),
                ("zone:yard".to_owned(), "sensor:cam-c".to_owned()),
            ]
        );

        // Disconnect cam-b as well -> zone:entry becomes NotObservable (never evidence of absence).
        let entry_blind = vec![
            ("sensor:cam-a".to_owned(), "zone:entry".to_owned(), false),
            ("sensor:cam-b".to_owned(), "zone:entry".to_owned(), false),
            ("sensor:cam-c".to_owned(), "zone:yard".to_owned(), true),
        ];
        let snap3 = tracker
            .reconcile_live_sensors(&entry_blind)
            .unwrap()
            .expect("entry blind snapshot");
        assert_eq!(snap3.generation, 3);
        assert_eq!(snap3.last_delta_tuples, 1);
        assert_eq!(snap3.not_observable_zones, vec!["zone:entry".to_owned()]);
        assert_eq!(
            snap3.single_observer_zones,
            vec![("zone:yard".to_owned(), "sensor:cam-c".to_owned())]
        );
    }

    #[test]
    fn rc17_live_dbsp_200_step_randomized_trace_matches_batch_oracle_bit_for_bit() {
        let pairs: Vec<(String, String)> = vec![
            ("sensor:c1".to_owned(), "zone:north".to_owned()),
            ("sensor:c2".to_owned(), "zone:north".to_owned()),
            ("sensor:c2".to_owned(), "zone:gate".to_owned()),
            ("sensor:c3".to_owned(), "zone:gate".to_owned()),
            ("sensor:c4".to_owned(), "zone:drive".to_owned()),
            ("sensor:c5".to_owned(), "zone:drive".to_owned()),
            ("sensor:c5".to_owned(), "zone:yard".to_owned()),
            ("sensor:c6".to_owned(), "zone:yard".to_owned()),
        ];
        let mut active = vec![true; pairs.len()];
        let mut tracker = LiveCoverageTopologyTracker::new("site-oracle");
        let mut lcg: u64 = 0x9e37_79b9_7f4a_7c15;

        for step in 0..200_u64 {
            lcg = lcg
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            let idx = (lcg as usize) % pairs.len();
            active[idx] = !active[idx];

            let obs: Vec<(String, String, bool)> = pairs
                .iter()
                .zip(active.iter())
                .map(|((s, z), &a)| (s.clone(), z.clone(), a))
                .collect();
            let inc = tracker
                .reconcile_live_sensors(&obs)
                .unwrap()
                .expect("incremental snapshot");
            let oracle = LiveCoverageTopologyTracker::recompute_batch_oracle(
                "site-oracle",
                inc.generation,
                &obs,
            )
            .unwrap();

            assert_eq!(
                inc.projection_digest, oracle.projection_digest,
                "step {step}: projection_digest mismatch"
            );
            assert_eq!(
                inc.output_digest, oracle.output_digest,
                "step {step}: ALG-BRIDGE-001 output_digest mismatch"
            );
            assert_eq!(
                inc.decision_path_digest, oracle.decision_path_digest,
                "step {step}: decision_path_digest mismatch"
            );
            assert_eq!(inc.not_observable_zones, oracle.not_observable_zones);
            assert_eq!(inc.single_observer_zones, oracle.single_observer_zones);
            assert_eq!(inc.redundant_zones, oracle.redundant_zones);
            assert_eq!(inc.single_point_sensors, oracle.single_point_sensors);
        }
    }

    #[test]
    fn rc27_atomic_commit_invalidation_and_empty_delta_recovery_unit() {
        let mut tracker =
            LiveCoverageTopologyTracker::new("site-rc27-unit").with_max_observations(3);
        let initial = vec![
            ("sensor:a".to_owned(), "zone:entry".to_owned(), true),
            ("sensor:b".to_owned(), "zone:entry".to_owned(), true),
        ];
        let snap1 = tracker
            .reconcile_live_sensors(&initial)
            .unwrap()
            .expect("initial snapshot")
            .clone();
        assert_eq!(snap1.generation, 1);
        assert!(tracker.allows_negative_read("zone:entry"));

        let degraded = vec![
            ("sensor:a".to_owned(), "zone:entry".to_owned(), false),
            ("sensor:b".to_owned(), "zone:entry".to_owned(), true),
        ];
        let zset_before = tracker.active_zset().clone();
        let decl_before = tracker.declared_pairs().clone();

        // Fail after candidate construction: prior inputs untouched, latest() == None, Stale!
        tracker.inject_next_fault(CoverageTopologyFault::FailAfterCandidateConstruction);
        assert!(tracker.reconcile_live_sensors(&degraded).is_err());
        assert_eq!(tracker.active_zset(), &zset_before);
        assert_eq!(tracker.declared_pairs(), &decl_before);
        assert_eq!(tracker.generation(), 1);
        assert!(tracker.latest().is_none());
        assert!(!tracker.allows_negative_read("zone:entry"));
        assert!(matches!(
            tracker.read_state(),
            CoverageTopologyReadState::Stale {
                last_valid_generation: 1,
                reason: "post_candidate_fault",
                dirty_attempts: 1,
            }
        ));

        // Identical next tick recovers atomically and matches clean oracle rebuild bit-for-bit!
        let snap2 = tracker
            .reconcile_live_sensors(&degraded)
            .unwrap()
            .expect("recovered snapshot")
            .clone();
        assert_eq!(snap2.generation, 2);
        let oracle =
            LiveCoverageTopologyTracker::recompute_batch_oracle("site-rc27-unit", 2, &degraded)
                .unwrap();
        assert_eq!(snap2.projection_digest, oracle.projection_digest);
        assert_eq!(snap2.output_digest, oracle.output_digest);
        assert_eq!(snap2.decision_path_digest, oracle.decision_path_digest);
        assert_eq!(
            snap2.dominators_output_digest,
            oracle.dominators_output_digest
        );
        assert_eq!(snap2.min_cut_output_digest, oracle.min_cut_output_digest);
        assert_eq!(snap2.bridge_operations, oracle.bridge_operations);
        assert_eq!(snap2.dominators_operations, oracle.dominators_operations);
        assert_eq!(snap2.min_cut_operations, oracle.min_cut_operations);
        assert!(tracker.allows_negative_read("zone:entry"));

        // Capacity overflow refuses cleanly without mutating inputs or retaining unbounded state.
        let too_many = vec![
            ("sensor:a".to_owned(), "zone:entry".to_owned(), true),
            ("sensor:b".to_owned(), "zone:entry".to_owned(), true),
            ("sensor:c".to_owned(), "zone:yard".to_owned(), true),
            ("sensor:d".to_owned(), "zone:gate".to_owned(), true),
        ];
        assert!(tracker.reconcile_live_sensors(&too_many).is_err());
        assert_eq!(tracker.generation(), 2);
        assert!(tracker.latest().is_none());
        assert!(!tracker.allows_negative_read("zone:entry"));
    }
}
