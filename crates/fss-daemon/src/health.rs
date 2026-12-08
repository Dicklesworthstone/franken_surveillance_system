#![forbid(unsafe_code)]
//! Opt-in source-bound visual degradation holds. These measurements can withhold
//! coverage and cognition; a clear screen cannot establish either coverage or absence.

use std::collections::VecDeque;

use fss_core::{CanonicalEncode, CanonicalEncoder, CaptureInterval, ContentDigest, TimestampNs};
use fss_reference::ingest::privacy_mask::{MaskBinding, PrivacyMaskError};
use fss_reference::ingest::sensor_health::{
    HealthError, HealthFinding, HealthFrame, HealthObservation, OpticalFinding,
    OpticalQualityMetrics, OpticalThresholds, POLICY_NAME, policy_bytes, policy_digest,
    screen_optical_quality_with_checkpoint, sequential::SequentialHealthScreen,
};

use crate::{CameraFrame, DaemonError};

/// Consecutive fresh clear measurements needed to release this policy's own hold.
/// Eight includes the longest fixed-policy finding horizon (exact repetition).
pub const SENSOR_HEALTH_CLEAR_FRAMES: u8 = 8;
/// Consecutive frames with severe optical blur or glare before `conservative-optical-v1` holds.
pub const OPTICAL_DEGRADATION_RUN_FRAMES: u8 = 3;
/// Immutable name of the opt-in policy combining `conservative-v1` with optical blur/glare holds.
pub const OPTICAL_POLICY_NAME: &str = "conservative-optical-v1";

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
    /// First source receive time excluded by this hold, including its qualifying prefix.
    pub(crate) blind_since: TimestampNs,
}

pub(crate) struct CameraHealth {
    status: CameraHealthStatus,
    expected_dimensions: [u32; 2],
    screen: Option<SequentialHealthScreen>,
    generation: Option<ContentDigest>,
    admitted_since: Option<(u64, u64)>,
    latest: Option<HealthObservation>,
    // Only the longest finding horizon is needed to identify its first source arrival.
    recent_arrivals: VecDeque<TimestampNs>,
    blind_since: Option<TimestampNs>,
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
            recent_arrivals: VecDeque::new(),
            blind_since: None,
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

    pub(crate) fn admits_frame(&self, frame: &CameraFrame) -> bool {
        self.allows_coverage()
            && self.admitted_since.is_some_and(|(generation, sequence)| {
                frame.stream_generation == generation && frame.sequence >= sequence
            })
    }

    /// A buffered clear frame cannot authorize perception under a different mask.
    pub(crate) fn admits_at_binding(&self, frame: &CameraFrame, binding: &MaskBinding) -> bool {
        self.admits_frame(frame) && self.generation == Some(source_generation(frame, Ok(binding)))
    }

    /// Source loss invalidates temporal comparisons and queued cognition admission.
    pub(crate) fn reset(&mut self) {
        self.screen = None;
        self.generation = None;
        self.admitted_since = None;
        self.latest = None;
        self.recent_arrivals.clear();
        self.blind_since = None;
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

    pub(crate) fn observe(
        &mut self,
        frame: &CameraFrame,
        contiguous: bool,
        binding: Result<&MaskBinding, &'static str>,
        mut checkpoint: impl FnMut() -> Result<(), HealthError>,
    ) -> Option<HealthTransition> {
        let before = self.status.state;
        let generation = source_generation(frame, binding);
        let old_refusal = self.status.refusal;
        let received = TimestampNs(frame.host_receive_ns);
        if self.generation != Some(generation) || !contiguous {
            // A new comparison baseline cannot end an already observed blind interval.
            let blind_since = self.blind_since;
            self.reset();
            self.blind_since = blind_since.or(Some(received));
            self.generation = Some(generation);
            self.screen = Some(SequentialHealthScreen::new(generation));
        }
        let measurement = binding.and_then(|binding| {
            self.measure(frame, generation, contiguous, binding, &mut checkpoint)
        });
        match measurement {
            Ok((observation, optical)) => {
                if self.recent_arrivals.len() == usize::from(SENSOR_HEALTH_CLEAR_FRAMES) {
                    self.recent_arrivals.pop_front();
                }
                self.recent_arrivals.push_back(received);
                self.status.observations = self.status.observations.saturating_add(1);
                self.status.observation_digest = Some(observation.digest());
                let actionable_optical: Vec<OpticalFinding> = optical
                    .as_ref()
                    .map(|m| {
                        m.findings
                            .iter()
                            .copied()
                            .filter(|f| {
                                matches!(
                                    f,
                                    OpticalFinding::SevereBlur
                                        | OpticalFinding::LocalizedHighlightGlare
                                )
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                if actionable_optical.is_empty() {
                    self.optical_degraded_run = 0;
                } else {
                    self.optical_degraded_run = self
                        .optical_degraded_run
                        .saturating_add(1)
                        .min(OPTICAL_DEGRADATION_RUN_FRAMES);
                }
                let enforce_optical_hold =
                    self.status.policy == SensorHealthPolicy::ConservativeOpticalV1
                        && self.optical_degraded_run >= OPTICAL_DEGRADATION_RUN_FRAMES;
                self.status.optical_metrics = optical;

                if observation.findings.is_empty() && !enforce_optical_hold {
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
                } else {
                    self.status.state = SensorHealthState::Held;
                    self.status.consecutive_clear_frames = 0;
                    // The threshold confirms a run which started before this observation.
                    // All fixed-policy findings require three positions except exact repeats.
                    let run = if observation
                        .findings
                        .contains(&HealthFinding::ExactFrameRepetition)
                    {
                        8
                    } else {
                        3
                    };
                    let first =
                        self.recent_arrivals[self.recent_arrivals.len().saturating_sub(run)];
                    self.blind_since =
                        Some(self.blind_since.map_or(first, |since| since.min(first)));
                    self.status.findings = observation.findings.clone();
                    self.status.optical_findings = if enforce_optical_hold {
                        actionable_optical
                    } else {
                        Vec::new()
                    };
                    self.status.refusal = None;
                    self.admitted_since = None;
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
                self.blind_since.get_or_insert(received);
                self.recent_arrivals.clear();
                // Never compare later measurements across refused decoded input.
                self.screen = Some(SequentialHealthScreen::new(generation));
            }
        }
        let blind_since = self.blind_since.unwrap_or(received);
        if self.allows_coverage() {
            self.blind_since = None;
        }
        let evidence = self.encode_evidence(frame, generation, binding);
        self.latest_evidence = Some(evidence.clone());
        (before != self.status.state || self.status.refusal != old_refusal).then(|| {
            HealthTransition {
                evidence,
                policy: self.status.policy.as_str(),
                held: !self.allows_coverage(),
                reason: self.reason(),
                blind_since,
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
        // Run additive Stage-1 Laplacian blur & glare screening on the same masked luma plane.
        let optical = match screen_optical_quality_with_checkpoint(
            health_frame,
            OpticalThresholds::default(),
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
        match binding {
            Ok(MaskBinding::NoPolicy) => e.text("fss.daemon.sensor_health_transition.v1"),
            _ => {
                e.text("fss.daemon.sensor_health_transition.v2");
                encode_privacy(&mut e, binding);
            }
        }
        e.bytes(policy_bytes());
        e.digest(policy_digest());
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
        e.finish()
    }
}

fn capture_interval(frame: &CameraFrame) -> CaptureInterval {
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
    e.digest(policy_digest());
    ContentDigest::sha256(&e.finish())
}

#[cfg(test)]
mod optical_wiring_tests {
    use fss_core::{SensorId, StreamId};
    use fss_pack::MediaCodec;
    use fss_reference::ingest::model_pool::FramePixelInput;

    use super::*;

    fn make_luma_frame(seq: u64, pixels: Vec<u8>) -> Result<CameraFrame, Box<dyn std::error::Error>> {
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
        assert_eq!(opt.status().optical_findings, vec![OpticalFinding::SevereBlur]);
        assert!(transition.is_some_and(|t| t.held && t.reason == "severe_blur"));
        Ok(())
    }
}
