#![forbid(unsafe_code)]
//! Opt-in source-bound visual degradation holds. These measurements can withhold
//! coverage and cognition; a clear screen cannot establish either coverage or absence.

use std::collections::VecDeque;

use fss_core::{
    CanonicalEncode, CanonicalEncoder, CaptureInterval, ContentDigest, Generation, SensorId,
    TimestampNs,
};
use fss_reference::ingest::privacy_mask::{MaskBinding, PrivacyMaskError};
use fss_reference::ingest::sensor_health::{
    HealthError, HealthFinding, HealthFrame, HealthObservation, OpticalFinding,
    OpticalQualityMetrics, OpticalThresholds, POLICY_NAME, policy_bytes, policy_digest,
    screen_optical_quality_masked_with_checkpoint, sequential::SequentialHealthScreen,
};
use fss_runtime::bocpd_regime::{
    AdvisoryClampBounds, AdvisoryParameters, BocpdConfig, BocpdPrior, BocpdRegimeMonitor,
    ObservationCause, RegimeHypothesis, RegimeObservation,
};

use crate::{CameraFrame, DaemonError};

/// Consecutive fresh clear measurements needed to release this policy's own hold.
/// Eight includes the longest fixed-policy finding horizon (exact repetition).
pub const SENSOR_HEALTH_CLEAR_FRAMES: u8 = 8;
/// Consecutive frames for fixed `conservative-v1` clipping/contrast-collapse holds.
const BASE_DEGRADATION_RUN_FRAMES: usize = 3;
/// Consecutive frames with severe optical blur or glare before `conservative-optical-v1` holds.
pub const OPTICAL_DEGRADATION_RUN_FRAMES: u8 = 3;
/// Immutable name of the opt-in policy combining `conservative-v1` with optical blur/glare holds.
pub const OPTICAL_POLICY_NAME: &str = "conservative-optical-v1";
/// Versioned canonical digest domain for `conservative-optical-v1` transition evidence receipts.
pub const OPTICAL_HEALTH_TRANSITION_DOMAIN: &str = "fss.daemon.sensor_health_transition.optical.v1";
const OPTICAL_POLICY_BYTES: &[u8] = b"fss.daemon.sensor_health.policy.optical.v1:\
conservative-optical-v1:base=conservative-v1:dark<=20:bright>=235:\
clipped_fraction>=995000ppm:clipped_run>=3:equal_luma_run>=8:\
contrast=p95-p05:textured>=32:collapsed<=2:collapsed_run>=3:\
min_laplacian_variance_x1000=50000:glare_luma_min=250:max_glare_ppm=150000:\
optical_degraded_run>=3:insufficient_resolution=not_clear:\
no_tamper_or_coverage_authority";

/// Explicit visual-degradation policy selection. No policy is enabled by default.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SensorHealthPolicy {
    /// Fixed extreme clipping, exact repetition, and contrast-collapse screening (with additive
    /// optical sharpness/glare telemetry).
    ConservativeV1,
    /// `ConservativeV1` plus live hold enforcement after 3 consecutive frames of severe Laplacian
    /// defocus blur or localized highlight glare saturation.
    ConservativeOpticalV1,
}

impl SensorHealthPolicy {
    /// Parses only an exact, immutable supported policy name.
    pub fn parse(value: &str) -> Result<Self, DaemonError> {
        match value {
            POLICY_NAME => Ok(Self::ConservativeV1),
            OPTICAL_POLICY_NAME => Ok(Self::ConservativeOpticalV1),
            _ => Err(DaemonError::InvalidConfig {
                detail: "sensor health policy must be conservative-v1 or conservative-optical-v1"
                    .to_owned(),
            }),
        }
    }

    /// Stable policy name for diagnostics and receipts.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ConservativeV1 => POLICY_NAME,
            Self::ConservativeOpticalV1 => OPTICAL_POLICY_NAME,
        }
    }

    /// Exact fixed canonical policy bytes for this screening policy.
    ///
    /// [`Self::ConservativeV1`] returns [`fss_reference::ingest::sensor_health::policy_bytes`]
    /// bit-identically; [`Self::ConservativeOpticalV1`] binds the optical thresholds and
    /// consecutive-run hold horizon.
    #[must_use]
    pub const fn policy_bytes(self) -> &'static [u8] {
        match self {
            Self::ConservativeV1 => policy_bytes(),
            Self::ConservativeOpticalV1 => OPTICAL_POLICY_BYTES,
        }
    }

    /// SHA-256 digest of every fixed threshold and interpretation of this screening policy.
    #[must_use]
    pub fn policy_digest(self) -> ContentDigest {
        match self {
            Self::ConservativeV1 => policy_digest(),
            Self::ConservativeOpticalV1 => ContentDigest::sha256(OPTICAL_POLICY_BYTES),
        }
    }
}

/// State of this visual screen, independent of transport and source continuity.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SensorHealthState {
    /// Awaiting fresh observations after startup or a source gap.
    Warming,
    /// A finding or refused measurement excludes this source from coverage/cognition.
    Held,
    /// This screen has no current hold. Other coverage requirements still apply.
    Clear,
}

impl SensorHealthState {
    /// Stable spelling; clear never means independently certified healthy.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Warming => "warming",
            Self::Held => "held",
            Self::Clear => "clear",
        }
    }
}

/// Bounded read-only live screen inspection; contains no retained image pixels.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CameraHealthStatus {
    /// Explicitly selected immutable policy.
    pub policy: SensorHealthPolicy,
    /// Screen's current hold state.
    pub state: SensorHealthState,
    /// Fresh successive clear observations in the current continuity segment.
    pub consecutive_clear_frames: u8,
    /// Successful measurements since daemon startup, including previous generations.
    pub observations: u64,
    /// Completed luma sample work, including failed and cancelled measurement work.
    pub samples: u64,
    /// Most recent successful source-bound measurement digest.
    pub observation_digest: Option<ContentDigest>,
    /// Findings responsible for the hold, retained through recovery warmup.
    pub findings: Vec<HealthFinding>,
    /// Stable refusal reason, retained until a full fresh clear sequence is observed.
    pub refusal: Option<&'static str>,
    /// Most recent additive optical-quality measurement (Laplacian blur variance & glare ppm).
    pub optical_metrics: Option<OpticalQualityMetrics>,
    /// Optical degradation findings currently held under `conservative-optical-v1`.
    pub optical_findings: Vec<OpticalFinding>,
}

pub(crate) struct HealthTransition {
    pub(crate) evidence: Vec<u8>,
    pub(crate) policy: &'static str,
    pub(crate) held: bool,
    pub(crate) reason: &'static str,
    /// Host-clock capture envelope of this hold, including its qualifying prefix.
    pub(crate) blind_window: CaptureInterval,
    /// A release still excludes the preceding hold up to the new clear point.
    pub(crate) releases_hold: bool,
}

pub(crate) struct CameraHealth {
    status: CameraHealthStatus,
    expected_dimensions: [u32; 2],
    screen: Option<SequentialHealthScreen>,
    generation: Option<ContentDigest>,
    admitted_since: Option<(u64, u64)>,
    latest: Option<HealthObservation>,
    // An interior frame can have the widest uncertainty in the qualifying run.
    recent_captures: VecDeque<CaptureInterval>,
    blind_window: Option<CaptureInterval>,
    conflict_open: bool,
    latest_evidence: Option<Vec<u8>>,
    optical_degraded_run: u8,
    luma: Vec<u8>,
}

impl CameraHealth {
    pub(crate) fn new(policy: SensorHealthPolicy, expected_dimensions: [u32; 2]) -> Self {
        Self {
            status: CameraHealthStatus {
                policy,
                state: SensorHealthState::Warming,
                consecutive_clear_frames: 0,
                observations: 0,
                samples: 0,
                observation_digest: None,
                findings: Vec::new(),
                refusal: None,
                optical_metrics: None,
                optical_findings: Vec::new(),
            },
            expected_dimensions,
            screen: None,
            generation: None,
            admitted_since: None,
            latest: None,
            recent_captures: VecDeque::new(),
            blind_window: None,
            conflict_open: false,
            latest_evidence: None,
            optical_degraded_run: 0,
            luma: Vec::new(),
        }
    }

    pub(crate) fn status(&self) -> CameraHealthStatus {
        self.status.clone()
    }

    pub(crate) fn allows_coverage(&self) -> bool {
        self.status.state == SensorHealthState::Clear
    }

    pub(crate) fn open_hold(&self) -> Option<CaptureInterval> {
        self.blind_window.filter(|_| self.conflict_open)
    }

    pub(crate) fn admits_frame(&self, frame: &CameraFrame) -> bool {
        self.allows_coverage()
            && self.admitted_since.is_some_and(|(generation, sequence)| {
                frame.stream_generation == generation && frame.sequence >= sequence
            })
    }

    /// A buffered clear frame cannot authorize perception under a different mask.
    pub(crate) fn admits_at_binding(&self, frame: &CameraFrame, binding: &MaskBinding) -> bool {
        self.admits_frame(frame)
            && self.generation == Some(source_generation(frame, Ok(binding), self.status.policy))
    }

    /// Source loss invalidates temporal comparisons and queued cognition admission.
    pub(crate) fn reset(&mut self) {
        self.screen = None;
        self.generation = None;
        self.admitted_since = None;
        self.latest = None;
        self.recent_captures.clear();
        self.blind_window = None;
        self.conflict_open = false;
        self.latest_evidence = None;
        self.optical_degraded_run = 0;
        self.status.state = SensorHealthState::Warming;
        self.status.consecutive_clear_frames = 0;
        self.status.observation_digest = None;
        self.status.findings.clear();
        self.status.refusal = None;
        self.status.optical_metrics = None;
        self.status.optical_findings.clear();
    }

    pub(crate) fn evidence(&self) -> Option<&[u8]> {
        self.latest_evidence.as_deref()
    }

    /// Returns the most recently masked luma plane when privacy authority succeeded.
    pub(crate) fn masked_luma(&self) -> Option<&[u8]> {
        (!self.luma.is_empty() && self.status.refusal.is_none()).then_some(self.luma.as_slice())
    }

    pub(crate) fn observe(
        &mut self,
        frame: &CameraFrame,
        contiguous: bool,
        binding: Result<&MaskBinding, &'static str>,
        mut checkpoint: impl FnMut() -> Result<(), HealthError>,
    ) -> Option<HealthTransition> {
        let before = self.status.state;
        let generation = source_generation(frame, binding, self.status.policy);
        let old_refusal = self.status.refusal;
        let capture = capture_interval(frame);
        let prior_window = self.blind_window;
        let prior_conflict = self.conflict_open;
        if self.generation != Some(generation) || !contiguous || frame.discontinuity_before {
            // A new comparison baseline cannot end an already observed blind interval.
            self.reset();
            self.blind_window = prior_window.or(Some(capture));
            self.generation = Some(generation);
            self.screen = Some(SequentialHealthScreen::new(generation));
        }
        if let Some(window) = &mut self.blind_window {
            *window = window.hull(capture);
        }
        let measurement = binding.and_then(|binding| {
            self.measure(frame, generation, contiguous, binding, &mut checkpoint)
        });
        match measurement {
            Ok((observation, optical)) => {
                if self.recent_captures.len() == usize::from(SENSOR_HEALTH_CLEAR_FRAMES) {
                    self.recent_captures.pop_front();
                }
                self.recent_captures.push_back(capture);
                self.status.observations = self.status.observations.saturating_add(1);
                self.status.observation_digest = Some(observation.digest());
                let optical_policy =
                    self.status.policy == SensorHealthPolicy::ConservativeOpticalV1;
                let optical_all_findings: Vec<OpticalFinding> = optical
                    .as_ref()
                    .map(|m| m.findings.clone())
                    .unwrap_or_default();
                let actionable_optical: Vec<OpticalFinding> = optical_all_findings
                    .iter()
                    .copied()
                    .filter(|f| {
                        matches!(
                            f,
                            OpticalFinding::SevereBlur | OpticalFinding::LocalizedHighlightGlare
                        )
                    })
                    .collect();
                let optical_insufficient = optical_policy
                    && optical.as_ref().is_none_or(|m| {
                        m.findings.contains(&OpticalFinding::InsufficientResolution)
                    });
                if actionable_optical.is_empty() {
                    self.optical_degraded_run = 0;
                } else {
                    self.optical_degraded_run = self
                        .optical_degraded_run
                        .saturating_add(1)
                        .min(OPTICAL_DEGRADATION_RUN_FRAMES);
                }
                let enforce_optical_hold =
                    optical_policy && self.optical_degraded_run >= OPTICAL_DEGRADATION_RUN_FRAMES;
                self.status.optical_metrics = optical;

                if !observation.findings.is_empty() || enforce_optical_hold {
                    self.status.state = SensorHealthState::Held;
                    self.status.consecutive_clear_frames = 0;
                    // The threshold confirms a run which started before this observation.
                    let mut run = 0_usize;
                    if observation
                        .findings
                        .contains(&HealthFinding::ExactFrameRepetition)
                    {
                        run = run.max(usize::from(SENSOR_HEALTH_CLEAR_FRAMES));
                    } else if !observation.findings.is_empty() {
                        run = run.max(BASE_DEGRADATION_RUN_FRAMES);
                    }
                    if enforce_optical_hold {
                        run = run.max(usize::from(OPTICAL_DEGRADATION_RUN_FRAMES));
                    }
                    self.blind_window = Some(
                        self.recent_captures
                            .iter()
                            .rev()
                            .take(run)
                            .copied()
                            .fold(self.blind_window.unwrap_or(capture), CaptureInterval::hull),
                    );
                    self.status.findings = observation.findings.clone();
                    self.status.optical_findings = if enforce_optical_hold {
                        optical_all_findings
                    } else if optical_insufficient {
                        vec![OpticalFinding::InsufficientResolution]
                    } else {
                        Vec::new()
                    };
                    self.status.refusal = None;
                    self.admitted_since = None;
                } else if optical_insufficient {
                    // An unscreenable frame (< 3x3 or zero unmasked interior 4-neighborhoods)
                    // must never be treated as optically clear.
                    self.status.state = SensorHealthState::Held;
                    self.status.consecutive_clear_frames = 0;
                    self.blind_window.get_or_insert(capture);
                    self.status.findings.clear();
                    self.status.optical_findings = vec![OpticalFinding::InsufficientResolution];
                    self.status.refusal = None;
                    self.admitted_since = None;
                } else if optical_policy && !actionable_optical.is_empty() {
                    // Transient blur/glare below OPTICAL_DEGRADATION_RUN_FRAMES does not hold
                    // yet, but must never advance the consecutive clear streak.
                    if self.status.state != SensorHealthState::Clear {
                        self.status.consecutive_clear_frames = 0;
                    }
                } else {
                    self.status.consecutive_clear_frames = self
                        .status
                        .consecutive_clear_frames
                        .saturating_add(1)
                        .min(SENSOR_HEALTH_CLEAR_FRAMES);
                    if self.status.consecutive_clear_frames >= SENSOR_HEALTH_CLEAR_FRAMES {
                        self.status.state = SensorHealthState::Clear;
                        self.status.findings.clear();
                        self.status.optical_findings.clear();
                        self.status.refusal = None;
                        self.admitted_since
                            .get_or_insert((frame.stream_generation, frame.sequence));
                    }
                }
                self.latest = Some(observation);
            }
            Err(reason) => {
                self.status.state = SensorHealthState::Held;
                self.status.consecutive_clear_frames = 0;
                self.status.observation_digest = None;
                self.status.findings.clear();
                self.status.optical_metrics = None;
                self.status.optical_findings.clear();
                self.optical_degraded_run = 0;
                self.status.refusal = Some(reason);
                self.admitted_since = None;
                self.latest = None;
                self.blind_window.get_or_insert(capture);
                self.recent_captures.clear();
                // Never compare later measurements across refused decoded input.
                self.screen = Some(SequentialHealthScreen::new(generation));
            }
        }
        let blind_window = self.blind_window.unwrap_or(capture);
        let releases_hold = self.allows_coverage() && prior_conflict;
        if self.allows_coverage() {
            self.blind_window = None;
            self.conflict_open = false;
        } else {
            self.conflict_open = prior_conflict
                || before == SensorHealthState::Clear
                || self.status.state == SensorHealthState::Held;
        }
        let evidence = self.encode_evidence(frame, generation, binding);
        self.latest_evidence = Some(evidence.clone());
        (before != self.status.state || self.status.refusal != old_refusal).then(|| {
            HealthTransition {
                evidence,
                policy: self.status.policy.as_str(),
                held: !self.allows_coverage(),
                reason: self.reason(),
                blind_window,
                releases_hold,
            }
        })
    }

    fn measure(
        &mut self,
        frame: &CameraFrame,
        generation: ContentDigest,
        contiguous: bool,
        binding: &MaskBinding,
        checkpoint: &mut impl FnMut() -> Result<(), HealthError>,
    ) -> Result<(HealthObservation, Option<OpticalQualityMetrics>), &'static str> {
        checkpoint().map_err(health_reason)?;
        // Validate before allocating scratch or iterating pixels. A resolution change
        // requires a matching manifest/decoder generation, never silent reinterpretation.
        if frame.dimensions != self.expected_dimensions
            || frame.dimensions.iter().any(|dimension| *dimension > 4096)
            || frame.pixels.validate(frame.dimensions).is_err()
        {
            return Err(health_reason(HealthError::InvalidImage));
        }
        if let MaskBinding::Policy(retained) = binding
            && retained.policy.resolution() != frame.dimensions
        {
            return Err(PrivacyMaskError::ResolutionMismatch {
                declared: retained.policy.resolution(),
                decoded: frame.dimensions,
            }
            .stable_id());
        }
        frame.pixels.extract_luma_into(&mut self.luma);
        // RGB-to-luma conversion is pointwise. Fill the private scratch plane before
        // histogram, digest or comparison; original source custody stays byte-exact.
        if matches!(binding, MaskBinding::Policy(_)) {
            binding
                .apply_luma(&mut self.luma, frame.dimensions)
                .map_err(|error| error.stable_id())?;
        }
        let screen = self
            .screen
            .as_mut()
            .ok_or(health_reason(HealthError::ReplayedSource))?;
        let before_samples = screen.samples_used();
        let health_frame = HealthFrame {
            source_generation: generation,
            segment: frame.sequence,
            capsule_digest: frame.source_digest,
            capture: capture_interval(frame),
            dimensions: frame.dimensions,
            gap_before: !contiguous || frame.discontinuity_before,
            pixels: &self.luma,
        };
        let result = screen.observe_with_checkpoint(health_frame, &mut *checkpoint);
        self.status.samples = self
            .status
            .samples
            .saturating_add(screen.samples_used().saturating_sub(before_samples));
        let observation = result.map_err(health_reason)?;
        // Run additive Stage-1 mask-aware Laplacian blur & glare screening strictly on the
        // already-masked luma plane so denied pixels are never accessed and mask borders do not
        // inject synthetic step edges or dilute glare share.
        let mask_rects: Vec<[u32; 4]> = match binding {
            MaskBinding::Policy(retained) => retained
                .policy
                .regions()
                .iter()
                .map(|r| [r.x(), r.y(), r.width(), r.height()])
                .collect(),
            MaskBinding::NoPolicy => Vec::new(),
        };
        let optical = match screen_optical_quality_masked_with_checkpoint(
            health_frame,
            OpticalThresholds::default(),
            &mask_rects,
            checkpoint,
        ) {
            Ok(metrics) => Some(metrics),
            Err(HealthError::Cancelled) => return Err(health_reason(HealthError::Cancelled)),
            Err(_) if self.status.policy == SensorHealthPolicy::ConservativeOpticalV1 => {
                return Err(health_reason(HealthError::InvalidImage));
            }
            Err(_) => None,
        };
        Ok((observation, optical))
    }

    fn reason(&self) -> &'static str {
        self.status
            .refusal
            .or_else(|| self.status.findings.first().map(|finding| finding.as_str()))
            .or_else(|| {
                self.status
                    .optical_findings
                    .first()
                    .map(|finding| finding.as_str())
            })
            .unwrap_or(match self.status.state {
                SensorHealthState::Warming => "awaiting_fresh_screen",
                SensorHealthState::Held => "awaiting_clear_sequence",
                SensorHealthState::Clear => "screen_hold_cleared",
            })
    }

    fn encode_evidence(
        &self,
        frame: &CameraFrame,
        generation: ContentDigest,
        binding: Result<&MaskBinding, &'static str>,
    ) -> Vec<u8> {
        let mut e = CanonicalEncoder::new();
        match self.status.policy {
            SensorHealthPolicy::ConservativeV1 => {
                match binding {
                    Ok(MaskBinding::NoPolicy) => e.text("fss.daemon.sensor_health_transition.v1"),
                    _ => {
                        e.text("fss.daemon.sensor_health_transition.v2");
                        encode_privacy(&mut e, binding);
                    }
                }
                e.bytes(policy_bytes());
                e.digest(policy_digest());
            }
            SensorHealthPolicy::ConservativeOpticalV1 => {
                e.text(OPTICAL_HEALTH_TRANSITION_DOMAIN);
                encode_privacy(&mut e, binding);
                e.bytes(self.status.policy.policy_bytes());
                e.digest(self.status.policy.policy_digest());
                let thresholds = OpticalThresholds::default();
                e.u64(thresholds.min_laplacian_variance_x1000);
                e.u8(thresholds.glare_luma_min);
                e.u32(thresholds.max_glare_ppm);
                e.u8(OPTICAL_DEGRADATION_RUN_FRAMES);
            }
        }
        e.text("clear_only_releases_visual_hold_requires_independent_source_continuity");
        e.u8(SENSOR_HEALTH_CLEAR_FRAMES);
        e.text(frame.sensor_id.as_str());
        e.text(frame.stream_id.as_str());
        e.u64(frame.stream_generation);
        e.u64(frame.sequence);
        e.digest(frame.source_digest);
        e.digest(generation);
        capture_interval(frame).encode_canonical(&mut e);
        e.u32(frame.dimensions[0]);
        e.u32(frame.dimensions[1]);
        e.bool(frame.discontinuity_before);
        e.text(self.status.state.as_str());
        e.text(self.reason());
        e.u8(self.status.consecutive_clear_frames);
        e.bool(self.latest.is_some());
        if let Some(observation) = &self.latest {
            e.bytes(&observation.canonical_bytes());
        }
        if self.status.policy == SensorHealthPolicy::ConservativeOpticalV1 {
            e.bool(self.status.optical_metrics.is_some());
            if let Some(metrics) = &self.status.optical_metrics {
                e.bytes(&metrics.canonical_bytes());
            }
            e.u32(self.status.optical_findings.len() as u32);
            for finding in &self.status.optical_findings {
                e.text(finding.as_str());
            }
        }
        e.finish()
    }
}

pub(crate) fn capture_interval(frame: &CameraFrame) -> CaptureInterval {
    CaptureInterval {
        earliest: TimestampNs(
            frame
                .host_receive_ns
                .saturating_sub(i128::from(frame.rtt_jitter_ns))
                .saturating_sub(i128::from(frame.node_clock_uncertainty_ns)),
        ),
        latest: TimestampNs(
            frame
                .host_receive_ns
                .saturating_add(i128::from(frame.node_clock_uncertainty_ns)),
        ),
    }
}

fn health_reason(error: HealthError) -> &'static str {
    match error {
        HealthError::InvalidImage => "invalid_image",
        HealthError::ReplayedSource => "replayed_source",
        HealthError::Limit => "screen_limit",
        HealthError::Cancelled => "screen_cancelled",
    }
}

fn encode_privacy(e: &mut CanonicalEncoder, binding: Result<&MaskBinding, &'static str>) {
    match binding {
        Ok(MaskBinding::NoPolicy) => e.text("no_policy_declared"),
        Ok(MaskBinding::Policy(retained)) => {
            e.text("sensor_policy");
            e.digest(retained.digest);
            e.u64(retained.generation);
        }
        Err(reason) => {
            e.text("privacy_refused");
            e.text(reason);
        }
    }
}

fn source_generation(
    frame: &CameraFrame,
    binding: Result<&MaskBinding, &'static str>,
    policy: SensorHealthPolicy,
) -> ContentDigest {
    let mut e = CanonicalEncoder::new();
    match binding {
        Ok(MaskBinding::NoPolicy) => e.text("fss.daemon.sensor_health_source.v1"),
        _ => {
            e.text("fss.daemon.sensor_health_source.v2");
            encode_privacy(&mut e, binding);
        }
    }
    e.text(frame.sensor_id.as_str());
    e.text(frame.stream_id.as_str());
    e.u64(frame.stream_generation);
    e.u32(frame.dimensions[0]);
    e.u32(frame.dimensions[1]);
    e.digest(policy.policy_digest());
    ContentDigest::sha256(&e.finish())
}

/// Which privacy-minimized per-camera telemetry stream triggered a live BOCPD regime shift.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SensorRegimeKind {
    /// Inter-frame arrival cadence / clock-drift shift (e.g., sudden 10x cadence drop).
    Cadence,
    /// Privacy-minimized optical luminance shift (e.g., sudden blackout / fogging / IR-cut drop).
    Luminance,
}

impl SensorRegimeKind {
    /// Stable canonical lowercase label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Cadence => "cadence",
            Self::Luminance => "luminance",
        }
    }
}

/// Confirmed advisory regime-shift event emitted by [`SensorRegimeMonitor`] (`RC-07`).
///
/// Always preserves `hypothesis.is_event_evidence == false` (advisory cognition only).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RegimeShiftEvent {
    /// Which sensor stream shifted.
    pub kind: SensorRegimeKind,
    /// Verified canonical [`RegimeHypothesis`] emitted by `fss_runtime::bocpd_regime`.
    pub hypothesis: RegimeHypothesis,
}

/// Per-camera live BOCPD (`fss_runtime::bocpd_regime`) monitor tracking frame inter-arrival
/// cadence and privacy-minimized mean luma for rapid (`< 5 s`) regime-shift detection (`RC-07`).
#[derive(Clone, Debug)]
pub struct SensorRegimeMonitor {
    cadence: BocpdRegimeMonitor,
    luminance: BocpdRegimeMonitor,
    cadence_nominal_samples: u64,
    luminance_nominal_samples: u64,
    cadence_active_shift: bool,
    luminance_active_shift: bool,
    last_cadence_ts_ns: Option<i128>,
    last_luma_ts_ns: Option<i128>,
    last_cadence_hypothesis: Option<RegimeHypothesis>,
    last_luminance_hypothesis: Option<RegimeHypothesis>,
    shifts_detected: u64,
}

impl SensorRegimeMonitor {
    /// Initializes bounded cadence and optical-luminance BOCPD monitors for `sensor_id`.
    pub fn new(sensor_id: &SensorId) -> Result<Self, DaemonError> {
        let clamp_bounds = AdvisoryClampBounds::default();
        let baseline_params = AdvisoryParameters {
            inspection_depth: 2,
            batch_size: 4,
            candidate_count: 8,
            path_allocation_bps: 5_000,
            weakens_invariants: false,
        };
        let make_id = |suffix: &str| {
            let mut label = format!("bocpd:{}:{suffix}", sensor_id.as_str());
            if label.len() > 120 {
                label.truncate(120);
            }
            label
        };
        let cadence_cfg = BocpdConfig {
            monitor_id: make_id("cadence"),
            initial_generation: Generation(1),
            prior: BocpdPrior {
                mu0: 100.0,
                kappa0: 0.1,
                alpha0: 2.0,
                beta0: 100.0,
            },
            hazard_ppm: 100_000,
            max_run_length: 64,
            short_run_window: 6,
            trigger_threshold_bps: 4_000,
            hysteresis_min_steps: 2,
            cooldown_ns: 1_000_000_000,
            hypothesis_ttl_ns: 10_000_000_000,
            min_coverage_bps: 5_000,
            clamp_bounds,
            baseline_params,
        };
        let luminance_cfg = BocpdConfig {
            monitor_id: make_id("luminance"),
            initial_generation: Generation(1),
            prior: BocpdPrior {
                mu0: 128.0,
                kappa0: 0.1,
                alpha0: 2.0,
                beta0: 100.0,
            },
            hazard_ppm: 100_000,
            max_run_length: 64,
            short_run_window: 6,
            trigger_threshold_bps: 4_000,
            hysteresis_min_steps: 2,
            cooldown_ns: 1_000_000_000,
            hypothesis_ttl_ns: 10_000_000_000,
            min_coverage_bps: 5_000,
            clamp_bounds,
            baseline_params,
        };
        let cadence =
            BocpdRegimeMonitor::new(cadence_cfg).map_err(|err| DaemonError::InvalidConfig {
                detail: format!("failed initializing cadence BOCPD monitor: {err}"),
            })?;
        let luminance =
            BocpdRegimeMonitor::new(luminance_cfg).map_err(|err| DaemonError::InvalidConfig {
                detail: format!("failed initializing luminance BOCPD monitor: {err}"),
            })?;
        Ok(Self {
            cadence,
            luminance,
            cadence_nominal_samples: 0,
            luminance_nominal_samples: 0,
            cadence_active_shift: false,
            luminance_active_shift: false,
            last_cadence_ts_ns: None,
            last_luma_ts_ns: None,
            last_cadence_hypothesis: None,
            last_luminance_hypothesis: None,
            shifts_detected: 0,
        })
    }

    /// Cleanly resets both BOCPD monitors on a sensor reconnect boundary (`ObservationCause::SensorReconnect`)
    /// so reconnects never emit false regime-shift alarms.
    pub fn observe_reconnect(&mut self, ts_ns: i128, source_digest: ContentDigest) {
        let cad_ts = self
            .last_cadence_ts_ns
            .map_or(ts_ns, |prev| ts_ns.max(prev));
        let lum_ts = self.last_luma_ts_ns.map_or(ts_ns, |prev| ts_ns.max(prev));
        self.last_cadence_ts_ns = Some(cad_ts);
        self.last_luma_ts_ns = Some(lum_ts);
        let cad_obs = RegimeObservation {
            timestamp_ns: TimestampNs(cad_ts),
            value: 0.0,
            coverage_bps: 10_000,
            source_digest,
            privacy_minimized: true,
            cause: ObservationCause::SensorReconnect,
        };
        let lum_obs = RegimeObservation {
            timestamp_ns: TimestampNs(lum_ts),
            value: 0.0,
            coverage_bps: 10_000,
            source_digest,
            privacy_minimized: true,
            cause: ObservationCause::SensorReconnect,
        };
        if let Ok(hyp) = self.cadence.observe(&cad_obs, || false) {
            self.last_cadence_hypothesis = Some(hyp);
        }
        if let Ok(hyp) = self.luminance.observe(&lum_obs, || false) {
            self.last_luminance_hypothesis = Some(hyp);
        }
        self.cadence_nominal_samples = 0;
        self.luminance_nominal_samples = 0;
        self.cadence_active_shift = false;
        self.luminance_active_shift = false;
    }

    /// Feeds one privacy-minimized frame cadence and already-masked mean-luma sample into the
    /// live BOCPD monitors. Returns confirmed post-warmup regime-shift events (at most 2).
    ///
    /// Raw unmasked pixels are NEVER inspected (`INV-017`): when `masked_luma` is `None`
    /// (privacy authority absent or refused), luminance monitoring is skipped fail-closed.
    pub fn observe_frame(
        &mut self,
        frame: &CameraFrame,
        masked_luma: Option<&[u8]>,
        prev_received_ns: Option<i128>,
        contiguous: bool,
    ) -> Vec<RegimeShiftEvent> {
        const WARMUP_MIN_SAMPLES: u64 = 8;
        let mut events = Vec::new();
        let cause = if contiguous {
            ObservationCause::Nominal
        } else {
            ObservationCause::ClockGap
        };
        if cause != ObservationCause::Nominal {
            self.cadence.reset_to_prior();
            self.luminance.reset_to_prior();
            self.cadence_nominal_samples = 0;
            self.luminance_nominal_samples = 0;
            self.cadence_active_shift = false;
            self.luminance_active_shift = false;
        }

        // 1. Inter-frame cadence observation (milliseconds).
        if let Some(prev_ns) = prev_received_ns {
            let dt_ns = frame.host_receive_ns.saturating_sub(prev_ns).max(0);
            let dt_ms = (dt_ns as f64) / 1_000_000.0;
            let cad_ts = self
                .last_cadence_ts_ns
                .map_or(frame.host_receive_ns, |p| frame.host_receive_ns.max(p));
            self.last_cadence_ts_ns = Some(cad_ts);
            let obs = RegimeObservation {
                timestamp_ns: TimestampNs(cad_ts),
                value: dt_ms,
                coverage_bps: 10_000,
                source_digest: frame.source_digest,
                privacy_minimized: true,
                cause,
            };
            if let Ok(hyp) = self.cadence.observe(&obs, || false) {
                if cause == ObservationCause::Nominal {
                    self.cadence_nominal_samples = self.cadence_nominal_samples.saturating_add(1);
                }
                let warmed_up = self.cadence_nominal_samples >= WARMUP_MIN_SAMPLES;
                let shifted =
                    warmed_up && hyp.consecutive_triggers >= 2 && !hyp.reset_by_operational_cause;
                if shifted && !self.cadence_active_shift {
                    self.shifts_detected = self.shifts_detected.saturating_add(1);
                    events.push(RegimeShiftEvent {
                        kind: SensorRegimeKind::Cadence,
                        hypothesis: hyp.clone(),
                    });
                }
                self.cadence_active_shift = shifted;
                self.last_cadence_hypothesis = Some(hyp);
            }
        }

        // 2. Privacy-minimized scalar mean luminance observation from ALREADY-MASKED luma only.
        if let Some(luma) = masked_luma {
            let mean_luma = sample_privacy_minimized_luma(luma);
            let lum_ts = self
                .last_luma_ts_ns
                .map_or(frame.host_receive_ns, |p| frame.host_receive_ns.max(p));
            self.last_luma_ts_ns = Some(lum_ts);
            let luma_obs = RegimeObservation {
                timestamp_ns: TimestampNs(lum_ts),
                value: mean_luma,
                coverage_bps: 10_000,
                source_digest: frame.source_digest,
                privacy_minimized: true,
                cause,
            };
            if let Ok(hyp) = self.luminance.observe(&luma_obs, || false) {
                if cause == ObservationCause::Nominal {
                    self.luminance_nominal_samples =
                        self.luminance_nominal_samples.saturating_add(1);
                }
                let warmed_up = self.luminance_nominal_samples >= WARMUP_MIN_SAMPLES;
                let shifted =
                    warmed_up && hyp.consecutive_triggers >= 2 && !hyp.reset_by_operational_cause;
                if shifted && !self.luminance_active_shift {
                    self.shifts_detected = self.shifts_detected.saturating_add(1);
                    events.push(RegimeShiftEvent {
                        kind: SensorRegimeKind::Luminance,
                        hypothesis: hyp.clone(),
                    });
                }
                self.luminance_active_shift = shifted;
                self.last_luminance_hypothesis = Some(hyp);
            }
        }
        events
    }

    /// Cumulative confirmed regime shifts detected on this camera.
    #[must_use]
    pub const fn shifts_detected(&self) -> u64 {
        self.shifts_detected
    }

    /// Latest cadence BOCPD hypothesis.
    #[must_use]
    pub const fn last_cadence_hypothesis(&self) -> Option<&RegimeHypothesis> {
        self.last_cadence_hypothesis.as_ref()
    }

    /// Latest luminance BOCPD hypothesis.
    #[must_use]
    pub const fn last_luminance_hypothesis(&self) -> Option<&RegimeHypothesis> {
        self.last_luminance_hypothesis.as_ref()
    }
}

fn sample_privacy_minimized_luma(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let stride = (bytes.len() / 256).max(1);
    let mut sum = 0_u64;
    let mut count = 0_u64;
    let mut idx = 0_usize;
    while idx < bytes.len() {
        sum = sum.saturating_add(u64::from(bytes[idx]));
        count = count.saturating_add(1);
        idx = idx.saturating_add(stride);
    }
    if count == 0 {
        0.0
    } else {
        (sum as f64) / (count as f64)
    }
}

#[cfg(test)]
mod optical_wiring_tests {
    use fss_core::{SensorId, StreamId};
    use fss_pack::MediaCodec;
    use fss_reference::ingest::model_pool::FramePixelInput;

    use super::*;

    fn make_luma_frame(
        seq: u64,
        pixels: Vec<u8>,
    ) -> Result<CameraFrame, Box<dyn std::error::Error>> {
        let digest = ContentDigest::sha256(&pixels);
        Ok(CameraFrame {
            sensor_id: SensorId::parse("sensor:optical:test")?,
            stream_generation: 1,
            stream_id: StreamId::parse("stream:optical:g1")?,
            sequence: seq,
            media_pts_ns: i128::from(seq) * 33_000_000,
            host_receive_ns: i128::from(seq) * 33_000_000,
            rtt_jitter_ns: 100_000,
            node_clock_uncertainty_ns: 500_000,
            codec: MediaCodec::H264,
            is_keyframe: true,
            discontinuity_before: false,
            dimensions: [16, 16],
            encoded_payload: Vec::new(),
            pixels: FramePixelInput::Luma { pixels },
            source_digest: digest,
            zone_id: "zone:entry".to_owned(),
            synthetic_detections: Vec::new(),
        })
    }

    fn sharp_pattern(seq: u64) -> Vec<u8> {
        let offset = (seq % 7) as u8;
        let mut out = vec![0_u8; 16 * 16];
        for y in 0..16 {
            for x in 0..16 {
                out[y * 16 + x] = if (x + y) % 2 == 0 {
                    200 - offset
                } else {
                    40 + offset
                };
            }
        }
        out
    }

    fn blurred_gradient(seq: u64) -> Vec<u8> {
        // Linear ramp has high contrast (p95 - p05 > 32) and varies per frame so conservative-v1
        // does not fire clipping/repetition/contrast-collapse, yet discrete Laplacian == 0 everywhere.
        let shift = (seq % 10) as u8;
        let mut out = vec![0_u8; 16 * 16];
        for y in 0..16 {
            for x in 0..16 {
                out[y * 16 + x] = 60 + shift + (x as u8) * 6;
            }
        }
        out
    }

    #[test]
    fn conservative_v1_exposes_optical_telemetry_while_optical_policy_enforces_blur_hold()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut base = CameraHealth::new(SensorHealthPolicy::ConservativeV1, [16, 16]);
        let mut opt = CameraHealth::new(SensorHealthPolicy::ConservativeOpticalV1, [16, 16]);
        assert_eq!(
            SensorHealthPolicy::parse("conservative-optical-v1")?,
            SensorHealthPolicy::ConservativeOpticalV1
        );

        // 8 sharp frames clear both policies and populate high Laplacian variance telemetry.
        for seq in 1..=8 {
            let f = make_luma_frame(seq, sharp_pattern(seq))?;
            base.observe(&f, true, Ok(&MaskBinding::NoPolicy), || Ok(()));
            opt.observe(&f, true, Ok(&MaskBinding::NoPolicy), || Ok(()));
        }
        assert_eq!(base.status().state, SensorHealthState::Clear);
        assert_eq!(opt.status().state, SensorHealthState::Clear);
        let metrics = base
            .status()
            .optical_metrics
            .ok_or("missing optical_metrics on conservative-v1")?;
        assert!(metrics.laplacian_variance_x1000 > 1_000_000);
        assert!(metrics.findings.is_empty());

        // 3 consecutive severely blurred gradient frames:
        // - conservative-v1 stays Clear (unchanged contract) while reporting SevereBlur telemetry.
        // - conservative-optical-v1 transitions to Held with SevereBlur!
        let mut transition = None;
        for seq in 9..=11 {
            let f = make_luma_frame(seq, blurred_gradient(seq))?;
            base.observe(&f, true, Ok(&MaskBinding::NoPolicy), || Ok(()));
            transition = opt.observe(&f, true, Ok(&MaskBinding::NoPolicy), || Ok(()));
        }
        assert_eq!(base.status().state, SensorHealthState::Clear);
        assert!(
            base.status()
                .optical_metrics
                .as_ref()
                .is_some_and(|m| m.findings.contains(&OpticalFinding::SevereBlur))
        );
        assert_eq!(opt.status().state, SensorHealthState::Held);
        assert_eq!(
            opt.status().optical_findings,
            vec![OpticalFinding::SevereBlur]
        );
        assert!(transition.is_some_and(|t| t.held && t.reason == "severe_blur"));
        Ok(())
    }

    #[test]
    fn optical_policy_has_distinct_digest_and_transition_domain_while_v1_is_unchanged()
    -> Result<(), Box<dyn std::error::Error>> {
        let thresholds = OpticalThresholds::default();
        assert_eq!(thresholds.min_laplacian_variance_x1000, 50_000);
        assert_eq!(thresholds.glare_luma_min, 250);
        assert_eq!(thresholds.max_glare_ppm, 150_000);
        assert_eq!(OPTICAL_DEGRADATION_RUN_FRAMES, 3);

        assert_eq!(
            SensorHealthPolicy::ConservativeV1.policy_bytes(),
            policy_bytes()
        );
        assert_eq!(
            SensorHealthPolicy::ConservativeV1.policy_digest(),
            policy_digest()
        );
        assert_ne!(
            SensorHealthPolicy::ConservativeOpticalV1.policy_digest(),
            SensorHealthPolicy::ConservativeV1.policy_digest()
        );

        let mut base = CameraHealth::new(SensorHealthPolicy::ConservativeV1, [16, 16]);
        let mut opt = CameraHealth::new(SensorHealthPolicy::ConservativeOpticalV1, [16, 16]);
        let frame = make_luma_frame(1, blurred_gradient(1))?;
        base.observe(&frame, true, Ok(&MaskBinding::NoPolicy), || Ok(()));
        opt.observe(&frame, true, Ok(&MaskBinding::NoPolicy), || Ok(()));

        let base_ev = base.evidence().ok_or("missing base evidence")?;
        let opt_ev = opt.evidence().ok_or("missing optical evidence")?;
        assert_ne!(
            ContentDigest::sha256(base_ev),
            ContentDigest::sha256(opt_ev)
        );

        let mut base_dec = fss_core::CanonicalDecoder::new(base_ev);
        assert_eq!(base_dec.text()?, "fss.daemon.sensor_health_transition.v1");
        assert_eq!(base_dec.bytes()?, policy_bytes());
        assert_eq!(base_dec.digest()?, policy_digest());

        let mut opt_dec = fss_core::CanonicalDecoder::new(opt_ev);
        assert_eq!(opt_dec.text()?, OPTICAL_HEALTH_TRANSITION_DOMAIN);
        assert_eq!(opt_dec.text()?, "no_policy_declared");
        assert_eq!(
            opt_dec.bytes()?,
            SensorHealthPolicy::ConservativeOpticalV1.policy_bytes()
        );
        assert_eq!(
            opt_dec.digest()?,
            SensorHealthPolicy::ConservativeOpticalV1.policy_digest()
        );
        assert_eq!(opt_dec.u64()?, thresholds.min_laplacian_variance_x1000);
        assert_eq!(opt_dec.u8()?, thresholds.glare_luma_min);
        assert_eq!(opt_dec.u32()?, thresholds.max_glare_ppm);
        assert_eq!(opt_dec.u8()?, OPTICAL_DEGRADATION_RUN_FRAMES);

        // Optical metrics canonical bytes must be embedded inside optical evidence.
        let metrics = opt
            .status()
            .optical_metrics
            .ok_or("missing optical metrics")?;
        let metrics_bytes = metrics.canonical_bytes();
        assert!(
            opt_ev
                .windows(metrics_bytes.len())
                .any(|slice| slice == metrics_bytes.as_slice()),
            "optical transition evidence must embed optical_metrics canonical bytes"
        );
        Ok(())
    }

    #[test]
    fn optical_policy_handles_clear_streak_discontinuity_privacy_masks_and_insufficient_resolution()
    -> Result<(), Box<dyn std::error::Error>> {
        use fss_reference::ingest::privacy_mask::{PrivacyMaskPolicy, RetainedMaskPolicy};

        let mut opt = CameraHealth::new(SensorHealthPolicy::ConservativeOpticalV1, [16, 16]);
        // Blurred frames must NOT increment consecutive_clear_frames during warmup.
        for seq in 1..=2 {
            let f = make_luma_frame(seq, sharp_pattern(seq))?;
            opt.observe(&f, true, Ok(&MaskBinding::NoPolicy), || Ok(()));
        }
        assert_eq!(opt.status().consecutive_clear_frames, 2);
        let blur1 = make_luma_frame(3, blurred_gradient(3))?;
        opt.observe(&blur1, true, Ok(&MaskBinding::NoPolicy), || Ok(()));
        assert_eq!(opt.status().consecutive_clear_frames, 0);
        assert_eq!(opt.status().state, SensorHealthState::Warming);

        // Discontinuity resets optical_degraded_run so 2 blur + gap + 1 blur does not hold.
        let blur2 = make_luma_frame(4, blurred_gradient(4))?;
        opt.observe(&blur2, true, Ok(&MaskBinding::NoPolicy), || Ok(()));
        let mut blur_after_gap = make_luma_frame(5, blurred_gradient(5))?;
        blur_after_gap.discontinuity_before = true;
        opt.observe(&blur_after_gap, true, Ok(&MaskBinding::NoPolicy), || Ok(()));
        assert_eq!(opt.status().state, SensorHealthState::Warming);
        assert_eq!(opt.status().consecutive_clear_frames, 0);

        // Privacy-masked blurred frame must still trigger SevereBlur (no mask-border bypass).
        let sensor_id = SensorId::parse("sensor:optical:test")?;
        let policy = PrivacyMaskPolicy::new(sensor_id.clone(), [16, 16], &[[4, 4, 6, 6]])?;
        let binding = MaskBinding::Policy(Box::new(RetainedMaskPolicy {
            digest: policy.digest(),
            policy,
            generation: 1,
        }));
        let mut masked_opt = CameraHealth::new(SensorHealthPolicy::ConservativeOpticalV1, [16, 16]);
        for seq in 1..=3 {
            let f = make_luma_frame(seq, blurred_gradient(seq))?;
            masked_opt.observe(&f, true, Ok(&binding), || Ok(()));
        }
        assert_eq!(masked_opt.status().state, SensorHealthState::Held);
        assert_eq!(
            masked_opt.status().optical_findings,
            vec![OpticalFinding::SevereBlur]
        );

        // Fully masked frame leaves zero unmasked interior pixels -> InsufficientResolution hold.
        let full_policy = PrivacyMaskPolicy::new(sensor_id, [16, 16], &[[0, 0, 16, 16]])?;
        let full_binding = MaskBinding::Policy(Box::new(RetainedMaskPolicy {
            digest: full_policy.digest(),
            policy: full_policy,
            generation: 2,
        }));
        let mut unscreenable =
            CameraHealth::new(SensorHealthPolicy::ConservativeOpticalV1, [16, 16]);
        let first = make_luma_frame(1, sharp_pattern(1))?;
        let tr = unscreenable.observe(&first, true, Ok(&full_binding), || Ok(()));
        assert_eq!(unscreenable.status().state, SensorHealthState::Held);
        assert_eq!(unscreenable.status().consecutive_clear_frames, 0);
        assert_eq!(
            unscreenable.status().optical_findings,
            vec![OpticalFinding::InsufficientResolution]
        );
        assert!(tr.is_some_and(|t| t.held && t.reason == "insufficient_resolution"));
        Ok(())
    }
}
