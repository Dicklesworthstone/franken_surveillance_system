#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unreachable))]
//! Tropical Min-Plus Network Calculus latency algebra (`A9`, `RC-95`, `SLO-DETECT-001`).
//!
//! Models each pipeline stage as a rate-latency service curve
//! $\beta_i(t) = R_i [t - T_i]_+$ and camera arrivals as a leaky-bucket arrival curve
//! $\alpha(t) = \sigma + \rho t$. Exact min-plus convolution across $k$ serial stages yields
//! $\beta_{\text{total}}(t) = (\min_i R_i)\,[t - \sum_i T_i]_+$, giving deterministic closed-form
//! worst-case delay $D_{\max} = h(\alpha, \beta_{\text{total}}) = \sum_i T_i + \sigma / \min_i R_i$
//! and backlog $B_{\max} = v(\alpha, \beta_{\text{total}}) = \sigma + \rho \sum_i T_i$
//! (for $\rho \le \min_i R_i$).
//!
//! When bursty arrival traces exceed $\alpha(t)$ or push $D_{\max}$ above `SLO-DETECT-001`
//! (`1500 ms`), [`TropicalSloGuard`] deterministically triggers conservative degradation
//! (`RoiOnly` / `SkipTwin` / `AbstainOverloaded`) rather than silently breaching the latency SLO.

use fss_core::{CanonicalEncoder, ContentDigest};

/// Canonical digest domain for [`TropicalDelayCertificate`].
pub const TROPICAL_CERTIFICATE_DOMAIN: &str = "fss.fusion.tropical_delay_certificate.v1";
/// Registered detection latency SLO ceiling in milliseconds (`SLO-DETECT-001` = 1.5 s).
pub const SLO_DETECT_001_MAX_MS: f64 = 1500.0;

/// Leaky-bucket arrival curve $\alpha(t) = \sigma + \rho t$.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ArrivalCurve {
    /// Burst tolerance $\sigma$ in frames ($\ge 0$).
    pub sigma_frames: f64,
    /// Sustained arrival rate $\rho$ in frames/second ($> 0$).
    pub rho_fps: f64,
}

impl ArrivalCurve {
    /// Evaluates $\alpha(t)$ for elapsed duration $t \ge 0$ in seconds.
    #[must_use]
    pub fn evaluate(&self, elapsed_secs: f64) -> f64 {
        let t = elapsed_secs.max(0.0);
        self.sigma_frames + self.rho_fps * t
    }
}

/// Rate-latency service curve $\beta_i(t) = R_i [t - T_i]_+$ for one pipeline stage.
#[derive(Clone, Debug, PartialEq)]
pub struct StageServiceCurve {
    /// Stable stage identifier (`ingest`, `decode`, `yolox_nano_simd`, `squeezenet11_verifier_simd`, etc.).
    pub stage_id: String,
    /// Sustained service rate $R_i$ in frames/second ($> 0$).
    pub rate_fps: f64,
    /// Fixed per-stage service latency $T_i$ in milliseconds ($\ge 0$).
    pub latency_ms: f64,
    /// Whether this stage can be bypassed under `SkipTwin` degradation.
    pub skippable_in_skip_twin: bool,
    /// Optional reduced latency (ms) when operating in `RoiOnly` cropped cascade mode.
    pub roi_only_latency_ms: Option<f64>,
    /// Optional higher service rate (fps) when operating in `RoiOnly` cropped cascade mode.
    pub roi_only_rate_fps: Option<f64>,
}

impl StageServiceCurve {
    /// Evaluates $\beta_i(t) = R_i \cdot \max(0, t - T_i / 1000)$ for $t \ge 0$ in seconds.
    #[must_use]
    pub fn evaluate(&self, elapsed_secs: f64) -> f64 {
        let t_shift = (elapsed_secs - self.latency_ms / 1000.0).max(0.0);
        self.rate_fps * t_shift
    }
}

/// Aggregate convolved rate-latency curve $\beta_{\text{total}}(t) = R_{\text{total}}[t - T_{\text{total}}]_+$.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ConvolvedServiceCurve {
    /// Bottleneck rate $R_{\text{total}} = \min_i R_i$ in frames/second.
    pub bottleneck_rate_fps: f64,
    /// Summed fixed stage latencies $T_{\text{total}} = \sum_i T_i$ in milliseconds.
    pub total_latency_ms: f64,
    /// Number of stages convolved.
    pub stage_count: usize,
}

impl ConvolvedServiceCurve {
    /// Exact min-plus convolution $(\beta_1 \otimes \dots \otimes \beta_k)$ of rate-latency curves.
    ///
    /// Returns `None` if `stages` is empty or any stage has non-positive rate or negative/non-finite parameters.
    #[must_use]
    pub fn convolve(stages: &[StageServiceCurve]) -> Option<Self> {
        if stages.is_empty() {
            return None;
        }
        let mut min_rate = f64::INFINITY;
        let mut sum_latency_ms = 0.0_f64;
        for stage in stages {
            if !stage.rate_fps.is_finite()
                || stage.rate_fps <= 0.0
                || !stage.latency_ms.is_finite()
                || stage.latency_ms < 0.0
            {
                return None;
            }
            if stage.rate_fps < min_rate {
                min_rate = stage.rate_fps;
            }
            sum_latency_ms += stage.latency_ms;
        }
        Some(Self {
            bottleneck_rate_fps: min_rate,
            total_latency_ms: sum_latency_ms,
            stage_count: stages.len(),
        })
    }

    /// Evaluates $\beta_{\text{total}}(t)$ at elapsed seconds $t \ge 0$.
    #[must_use]
    pub fn evaluate(&self, elapsed_secs: f64) -> f64 {
        let t_shift = (elapsed_secs - self.total_latency_ms / 1000.0).max(0.0);
        self.bottleneck_rate_fps * t_shift
    }
}

/// Conservative degradation mode chosen by [`TropicalSloGuard`] under burst pressure.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum TropicalDegradationMode {
    /// All stages active at full resolution; $D_{\max} \le \text{SLO}$.
    Nominal,
    /// Restrict second-stage verifier to ROI crops only to cut per-frame service latency.
    RoiOnly,
    /// Skip non-critical digital twin / handoff stage while keeping primary detection + verifier.
    SkipTwin,
    /// Burst exceeds even degraded service capacity; emit explicit overload abstention.
    AbstainOverloaded,
}

impl TropicalDegradationMode {
    /// Stable lowercase string tag for JSONL telemetry and transparency cards.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Nominal => "nominal",
            Self::RoiOnly => "roi_only",
            Self::SkipTwin => "skip_twin",
            Self::AbstainOverloaded => "abstain_overloaded",
        }
    }
}

/// Closed-form Tropical Min-Plus delay and backlog certificate for a multi-stage cascade.
#[derive(Clone, Debug, PartialEq)]
pub struct TropicalDelayCertificate {
    /// Arrival curve evaluated.
    pub arrival: ArrivalCurve,
    /// Convolved total service curve under the selected mode.
    pub service: ConvolvedServiceCurve,
    /// Stability condition $\rho \le R_{\text{total}}$.
    pub stable: bool,
    /// Worst-case horizontal deviation delay bound $D_{\max} = T_{\text{total}} + 1000 \cdot \sigma / R_{\text{total}}$ (ms).
    /// `f64::INFINITY` if unstable ($\rho > R_{\text{total}}$).
    pub delay_bound_ms: f64,
    /// Worst-case vertical backlog bound $B_{\max} = \sigma + \rho \cdot (T_{\text{total}} / 1000)$ (frames).
    pub backlog_bound_frames: f64,
    /// Target SLO ceiling in milliseconds.
    pub slo_ceiling_ms: f64,
    /// Whether `stable && delay_bound_ms <= slo_ceiling_ms`.
    pub slo_certified: bool,
    /// Deterministic degradation mode selected by [`TropicalSloGuard`].
    pub mode: TropicalDegradationMode,
    /// Human-readable substituted min-plus equation for Galaxy-Brain Transparency Cards.
    pub equation: String,
    /// Domain-separated canonical digest of this certificate.
    pub certificate_digest: ContentDigest,
}

/// Evaluates the exact closed-form horizontal/vertical deviation between `arrival` and `service`.
#[must_use]
pub fn certify_tropical_bound(
    arrival: ArrivalCurve,
    service: ConvolvedServiceCurve,
    slo_ceiling_ms: f64,
    mode: TropicalDegradationMode,
) -> TropicalDelayCertificate {
    let stable = arrival.rho_fps.is_finite()
        && arrival.sigma_frames.is_finite()
        && arrival.rho_fps >= 0.0
        && arrival.sigma_frames >= 0.0
        && arrival.rho_fps <= service.bottleneck_rate_fps;

    let delay_bound_ms = if stable {
        service.total_latency_ms + (arrival.sigma_frames / service.bottleneck_rate_fps) * 1000.0
    } else {
        f64::INFINITY
    };
    let backlog_bound_frames = if stable {
        arrival.sigma_frames + arrival.rho_fps * (service.total_latency_ms / 1000.0)
    } else {
        f64::INFINITY
    };
    let slo_certified = stable && delay_bound_ms <= slo_ceiling_ms;

    let equation = if stable {
        let cmp = if slo_certified { "<=" } else { ">" };
        format!(
            "D_max = h(alpha, beta_total) = T_total({:.1}ms) + sigma({:.2})/R_min({:.2}fps) = {:.1}ms {cmp} SLO({:.1}ms) [mode={}]",
            service.total_latency_ms,
            arrival.sigma_frames,
            service.bottleneck_rate_fps,
            delay_bound_ms,
            slo_ceiling_ms,
            mode.as_str()
        )
    } else {
        format!(
            "D_max = +inf (unstable: rho({:.2}fps) > R_min({:.2}fps)) [mode={}]",
            arrival.rho_fps,
            service.bottleneck_rate_fps,
            mode.as_str()
        )
    };

    let mut enc = CanonicalEncoder::new();
    enc.text(TROPICAL_CERTIFICATE_DOMAIN);
    enc.u64(arrival.sigma_frames.to_bits());
    enc.u64(arrival.rho_fps.to_bits());
    enc.u64(service.bottleneck_rate_fps.to_bits());
    enc.u64(service.total_latency_ms.to_bits());
    enc.u64(service.stage_count as u64);
    enc.bool(stable);
    enc.bool(slo_certified);
    enc.text(mode.as_str());
    let certificate_digest = ContentDigest::sha256(&enc.finish());

    TropicalDelayCertificate {
        arrival,
        service,
        stable,
        delay_bound_ms,
        backlog_bound_frames,
        slo_ceiling_ms,
        slo_certified,
        mode,
        equation,
        certificate_digest,
    }
}

/// Deterministic Tropical Min-Plus SLO guard selecting the minimal conservative degradation mode
/// that preserves `delay_bound_ms <= slo_ceiling_ms`.
#[derive(Clone, Debug, PartialEq)]
pub struct TropicalSloGuard {
    /// Ordered pipeline stages in serial execution order.
    pub stages: Vec<StageServiceCurve>,
    /// Target end-to-end latency ceiling (defaults to [`SLO_DETECT_001_MAX_MS`]).
    pub slo_ceiling_ms: f64,
}

impl TropicalSloGuard {
    /// Constructs a guard for the standard 6-stage FSS two-model cascade (`models/stage_envelopes.json`).
    #[must_use]
    pub fn default_cascade() -> Self {
        Self {
            stages: vec![
                StageServiceCurve {
                    stage_id: "ingest".to_owned(),
                    rate_fps: 30.0,
                    latency_ms: 15.0,
                    skippable_in_skip_twin: false,
                    roi_only_latency_ms: None,
                    roi_only_rate_fps: None,
                },
                StageServiceCurve {
                    stage_id: "decode".to_owned(),
                    rate_fps: 25.0,
                    latency_ms: 25.0,
                    skippable_in_skip_twin: false,
                    roi_only_latency_ms: None,
                    roi_only_rate_fps: None,
                },
                StageServiceCurve {
                    stage_id: "yolox_nano_simd".to_owned(),
                    rate_fps: 6.0,
                    latency_ms: 180.0,
                    skippable_in_skip_twin: false,
                    roi_only_latency_ms: Some(150.0),
                    roi_only_rate_fps: Some(7.0),
                },
                StageServiceCurve {
                    stage_id: "squeezenet11_verifier_simd".to_owned(),
                    rate_fps: 10.0,
                    latency_ms: 120.0,
                    skippable_in_skip_twin: false,
                    roi_only_latency_ms: Some(45.0),
                    roi_only_rate_fps: Some(20.0),
                },
                StageServiceCurve {
                    stage_id: "fusion_eprocess".to_owned(),
                    rate_fps: 200.0,
                    latency_ms: 5.0,
                    skippable_in_skip_twin: false,
                    roi_only_latency_ms: None,
                    roi_only_rate_fps: None,
                },
                StageServiceCurve {
                    stage_id: "twin_handoff".to_owned(),
                    rate_fps: 8.0,
                    latency_ms: 140.0,
                    skippable_in_skip_twin: true,
                    roi_only_latency_ms: Some(110.0),
                    roi_only_rate_fps: Some(10.0),
                },
            ],
            slo_ceiling_ms: SLO_DETECT_001_MAX_MS,
        }
    }

    /// Evaluates `arrival` and deterministically selects the highest-fidelity mode satisfying
    /// `SLO-DETECT-001` (`Nominal` -> `RoiOnly` -> `SkipTwin` -> `AbstainOverloaded`).
    #[must_use]
    pub fn evaluate(&self, arrival: ArrivalCurve) -> Option<TropicalDelayCertificate> {
        // 1. Nominal full cascade.
        let nominal_curve = ConvolvedServiceCurve::convolve(&self.stages)?;
        let nominal = certify_tropical_bound(
            arrival,
            nominal_curve,
            self.slo_ceiling_ms,
            TropicalDegradationMode::Nominal,
        );
        if nominal.slo_certified {
            return Some(nominal);
        }

        // 2. ROI-only crop verifier mode.
        let roi_stages: Vec<StageServiceCurve> = self
            .stages
            .iter()
            .map(|s| StageServiceCurve {
                latency_ms: s.roi_only_latency_ms.unwrap_or(s.latency_ms),
                rate_fps: s.roi_only_rate_fps.unwrap_or(s.rate_fps),
                ..s.clone()
            })
            .collect();
        let roi_curve = ConvolvedServiceCurve::convolve(&roi_stages)?;
        let roi_cert = certify_tropical_bound(
            arrival,
            roi_curve,
            self.slo_ceiling_ms,
            TropicalDegradationMode::RoiOnly,
        );
        if roi_cert.slo_certified {
            return Some(roi_cert);
        }

        // 3. ROI-only + SkipTwin mode (drop skippable stages while preserving detector + verifier + fusion).
        let skip_twin_stages: Vec<StageServiceCurve> = roi_stages
            .into_iter()
            .filter(|s| !s.skippable_in_skip_twin)
            .collect();
        if let Some(skip_curve) = ConvolvedServiceCurve::convolve(&skip_twin_stages) {
            let skip_cert = certify_tropical_bound(
                arrival,
                skip_curve,
                self.slo_ceiling_ms,
                TropicalDegradationMode::SkipTwin,
            );
            if skip_cert.slo_certified {
                return Some(skip_cert);
            }
            return Some(certify_tropical_bound(
                arrival,
                skip_curve,
                self.slo_ceiling_ms,
                TropicalDegradationMode::AbstainOverloaded,
            ));
        }

        Some(certify_tropical_bound(
            arrival,
            roi_curve,
            self.slo_ceiling_ms,
            TropicalDegradationMode::AbstainOverloaded,
        ))
    }

    /// Replays a discrete arrival trace `(time_secs, arriving_frames)` to derive the tightest
    /// empirical leaky-bucket envelope $(\sigma, \rho)$ and evaluate the guard against it.
    #[must_use]
    pub fn evaluate_arrival_trace(
        &self,
        trace_frames_per_sec: &[f64],
        sustained_rho_fps: f64,
    ) -> Option<TropicalDelayCertificate> {
        if !sustained_rho_fps.is_finite() || sustained_rho_fps < 0.0 {
            return None;
        }
        // Empirical burst excess sigma = max_{0 <= s <= t} (A(t) - A(s) - rho * (t - s)).
        let mut max_burst = 0.0_f64;
        let mut running_excess = 0.0_f64;
        for &count in trace_frames_per_sec {
            if !count.is_finite() || count < 0.0 {
                return None;
            }
            running_excess = (running_excess + count - sustained_rho_fps).max(0.0);
            if running_excess > max_burst {
                max_burst = running_excess;
            }
        }
        let arrival = ArrivalCurve {
            sigma_frames: max_burst.max(1.0),
            rho_fps: sustained_rho_fps,
        };
        self.evaluate(arrival)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tropical_guard_nominal_and_burst_degradation() {
        let guard = TropicalSloGuard::default_cascade();
        // Nominal load: 2-frame burst at 4 fps -> D_max = 485 + (2/6)*1000 = 818.3ms <= 1500ms.
        let nom = guard
            .evaluate(ArrivalCurve {
                sigma_frames: 2.0,
                rho_fps: 4.0,
            })
            .expect("nominal cert");
        assert!(nom.slo_certified);
        assert_eq!(nom.mode, TropicalDegradationMode::Nominal);
        assert!(nom.delay_bound_ms < SLO_DETECT_001_MAX_MS);

        // Heavy burst: 8-frame burst at 6.5 fps -> exceeds nominal R_min=6.0fps, triggers RoiOnly or SkipTwin!
        let burst = guard
            .evaluate(ArrivalCurve {
                sigma_frames: 8.0,
                rho_fps: 6.5,
            })
            .expect("burst cert");
        assert!(burst.slo_certified);
        assert!(matches!(
            burst.mode,
            TropicalDegradationMode::RoiOnly | TropicalDegradationMode::SkipTwin
        ));
        assert!(burst.delay_bound_ms <= SLO_DETECT_001_MAX_MS);

        // Extreme sustained overload (15 fps > all stage rates) -> AbstainOverloaded.
        let overload = guard
            .evaluate(ArrivalCurve {
                sigma_frames: 12.0,
                rho_fps: 15.0,
            })
            .expect("overload cert");
        assert!(!overload.slo_certified);
        assert_eq!(overload.mode, TropicalDegradationMode::AbstainOverloaded);
    }
}
