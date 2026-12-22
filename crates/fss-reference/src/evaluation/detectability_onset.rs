#![forbid(unsafe_code)]
//! `RC-82` / `RC-T75` — Independent Detectability Onset Witnesses, Signed Clock-Uncertainty
//! Delay Enclosures, and Stage-Specific Censoring Preservation
//! (`fss.evaluation.detectability_delay_report.v2`).
//!
//! Preserves legacy v1 truth-relative delay (`detect_ns.saturating_sub(truth_start_ns)`) side by
//! side with independently adjudicated detectability-onset windows `[a, b]` and exact signed
//! delay enclosures `[c - b, d - a]` on validated clock bases. Never imputes detectability onset
//! from `first_detection` or `gap_end`, never clamps negative/straddling intervals to zero, and
//! keeps observable misses and censored episodes in the denominator.
//!
//! Semantic plane: `"cognition"` (pure derived measurement; grants zero effect, policy, or
//! release authority).

use std::collections::BTreeSet;
use std::fmt;

use fss_core::{CanonicalEncoder, ContentDigest};

/// Canonical schema identifier for `RC-82` detectability delay reports.
pub const DETECTABILITY_DELAY_REPORT_SCHEMA: &str = "fss.evaluation.detectability_delay_report.v2";
/// Canonical digest domain for `RC-82` detectability delay reports.
pub const DETECTABILITY_DELAY_REPORT_DOMAIN: &str = "fss.evaluation.detectability_delay_report.v2";

/// Hard ceiling on episodes evaluated in one detectability report (`RC-82` work bound).
pub const MAX_DETECTABILITY_EPISODES: usize = 16_384;

/// Validated closed signed integer timestamp interval `[earliest_ns, latest_ns]` (`earliest <= latest`).
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct SignedIntervalNs {
    /// Earliest possible physical timestamp on the declared clock basis.
    pub earliest_ns: i128,
    /// Latest possible physical timestamp on the declared clock basis.
    pub latest_ns: i128,
}

impl SignedIntervalNs {
    /// Constructs a validated closed interval, refusing reversed endpoints (`latest < earliest`).
    pub const fn new(earliest_ns: i128, latest_ns: i128) -> Result<Self, DetectabilityError> {
        if latest_ns < earliest_ns {
            return Err(DetectabilityError::ReversedInterval {
                earliest_ns,
                latest_ns,
            });
        }
        Ok(Self {
            earliest_ns,
            latest_ns,
        })
    }

    /// Exact point timestamp `[t, t]`.
    #[must_use]
    pub const fn point(t: i128) -> Self {
        Self {
            earliest_ns: t,
            latest_ns: t,
        }
    }

    /// Shifts both endpoints by a constant clock offset (used to verify same-clock invariance!).
    pub fn shift_by(self, offset_ns: i128) -> Result<Self, DetectabilityError> {
        let e = self
            .earliest_ns
            .checked_add(offset_ns)
            .ok_or(DetectabilityError::ArithmeticOverflow)?;
        let l = self
            .latest_ns
            .checked_add(offset_ns)
            .ok_or(DetectabilityError::ArithmeticOverflow)?;
        Ok(Self {
            earliest_ns: e,
            latest_ns: l,
        })
    }

    /// Widens the uncertainty window symmetrically by `extra_half_ns` (`[a - w, b + w]`).
    pub fn widen_by(self, extra_half_ns: u64) -> Result<Self, DetectabilityError> {
        let w = i128::from(extra_half_ns);
        let e = self
            .earliest_ns
            .checked_sub(w)
            .ok_or(DetectabilityError::ArithmeticOverflow)?;
        let l = self
            .latest_ns
            .checked_add(w)
            .ok_or(DetectabilityError::ArithmeticOverflow)?;
        Ok(Self {
            earliest_ns: e,
            latest_ns: l,
        })
    }
}

/// Validated clock basis identity preventing uncalibrated cross-clock subtraction!
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct ClockBasis {
    /// Stable clock domain ID (e.g. `"site-1:ntp-era-3"`).
    pub clock_basis_id: String,
    /// Monotonic clock generation (incremented on clock reset/step!).
    pub clock_generation: u64,
}

/// Independently adjudicated detectability-onset witness for one truth episode (`RC-82`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DetectabilityOnsetWitness {
    /// Stable episode identifier.
    pub episode_id: String,
    /// Property identifier.
    pub property_id: String,
    /// Observation policy generation under which detectability was adjudicated.
    pub observation_policy_id: String,
    /// Immutable digest of the source evidence inspected by adjudicators.
    pub source_evidence_digest: ContentDigest,
    /// Clock basis on which `onset_interval` is expressed.
    pub clock_basis: ClockBasis,
    /// Truth event start/end interval `[truth_start, truth_end]` for legacy v1 pairing.
    pub truth_interval: SignedIntervalNs,
    /// Optional explicit gap interval `[gap_start, gap_end]` (NEVER used to impute onset!).
    pub recorded_gap: Option<SignedIntervalNs>,
    /// Independently adjudicated detectability-onset interval `[a, b]`.
    /// `None` = onset missing/unknown -> MUST remain `UnresolvedOnset`!
    pub onset_interval: Option<SignedIntervalNs>,
    /// True iff the episode was entirely unobservable under coverage witness.
    pub wholly_unobservable: bool,
    /// Explicit adjudicator disagreement notes (non-empty -> `DisputedAdjudication`).
    pub adjudication_conflicts: Vec<String>,
}

/// Separate timestamped lifecycle stage witness (candidate, alert decision, dispatch, provider
/// acceptance, delivery).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StageTimestampWitness {
    /// Clock basis on which `interval` was measured (MUST match onset clock basis!).
    pub clock_basis: ClockBasis,
    /// Closed timestamp interval `[c, d]` on `clock_basis`.
    pub interval: SignedIntervalNs,
}

/// All lifecycle stage witnesses joined separately for one sealed episode.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EpisodeLifecycleRecord {
    /// Independent detectability-onset witness.
    pub onset: DetectabilityOnsetWitness,
    /// Optional candidate detection stage witness.
    pub candidate_detection: Option<StageTimestampWitness>,
    /// Optional alert decision stage witness.
    pub alert_decision: Option<StageTimestampWitness>,
    /// Optional dispatch stage witness.
    pub dispatch: Option<StageTimestampWitness>,
    /// Optional provider acceptance stage witness.
    pub provider_acceptance: Option<StageTimestampWitness>,
    /// Optional end-user delivery stage witness.
    pub delivery: Option<StageTimestampWitness>,
    /// True iff the observation window was right-censored (dropped suffix) before detection.
    pub censored_dropped_suffix: bool,
    /// True iff dispatch occurred but delivery acknowledgement was lost (indeterminate delivery!).
    pub lost_acknowledgement: bool,
    /// Optional shared-view dependency group (two dependent views never double-count).
    pub shared_view_group: Option<String>,
}

/// Signed order classification of a conservative delay enclosure `[lower_ns, upper_ns]`.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum DelaySignOrder {
    /// Strictly negative (`upper_ns < 0`): candidate preceded detectability onset (early!).
    EarlyNegative,
    /// Straddles zero (`lower_ns < 0 && upper_ns >= 0`): clock uncertainty makes order ambiguous!
    AmbiguousStraddling,
    /// Non-negative (`lower_ns >= 0`): proven at-or-after detectability onset.
    NonNegative,
}

/// Explicit conservative signed delay enclosure `[c - b, d - a]` (NEVER clamped to zero!).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SignedDelayEnclosure {
    /// Conservative lower bound `c - b` (may be negative!).
    pub lower_ns: i128,
    /// Conservative upper bound `d - a` (may be negative!).
    pub upper_ns: i128,
    /// Exact sign/order classification.
    pub order: DelaySignOrder,
}

/// Explicit per-episode detectability & delivery outcome (preserving every miss/censor/conflict).
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum DetectabilityOutcome {
    /// Detected with validated onset and non-negative delay enclosure.
    DetectedNonNegative,
    /// Detected before adjudicated onset (`upper_ns < 0`, never clamped to 0!).
    EarlyCandidate,
    /// Clock uncertainty straddles onset (`lower_ns < 0 <= upper_ns`, never clamped to 0!).
    AmbiguousOrder,
    /// Observation stream truncated / suffix dropped before detection (right-censored!).
    CensoredDroppedSuffix,
    /// Observable episode with no matching candidate detection (missed!).
    MissedObservable,
    /// Episode was wholly unobservable under coverage witness.
    Unobservable,
    /// Onset witness missing/absent (never imputed from gap end or first detection!).
    UnresolvedOnset,
    /// Adjudicators disagreed on detectability onset.
    DisputedAdjudication,
    /// Dispatch occurred but provider/delivery acknowledgement was lost.
    LostAcknowledgement,
}

/// Per-episode paired legacy + detectability-onset delay report row.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EpisodeDelayRow {
    /// Episode identifier.
    pub episode_id: String,
    /// Property identifier.
    pub property_id: String,
    /// Validated clock basis governing onset and all stage timestamps.
    pub clock_basis: ClockBasis,
    /// Observation policy identifier bound to this onset witness.
    pub observation_policy_id: String,
    /// Immutable source evidence digest backing this onset witness.
    pub source_evidence_digest: ContentDigest,
    /// Legacy v1 truth-relative delay (`detect_earliest.saturating_sub(truth_start)`), paired unchanged!
    pub legacy_truth_relative_delay_ns: Option<u64>,
    /// Exact signed detection delay enclosure `[det_c - onset_b, det_d - onset_a]` (never clamped!).
    pub detection_delay_enclosure: Option<SignedDelayEnclosure>,
    /// Exact signed alert-decision delay enclosure relative to onset.
    pub alert_decision_delay_enclosure: Option<SignedDelayEnclosure>,
    /// Exact signed dispatch delay enclosure relative to onset.
    pub dispatch_delay_enclosure: Option<SignedDelayEnclosure>,
    /// Exact signed provider-acceptance delay enclosure relative to onset.
    pub provider_acceptance_delay_enclosure: Option<SignedDelayEnclosure>,
    /// Exact signed delivery delay enclosure relative to onset.
    pub delivery_delay_enclosure: Option<SignedDelayEnclosure>,
    /// Explicit outcome classification.
    pub outcome: DetectabilityOutcome,
    /// True iff `detection_delay_enclosure` is guaranteed `<= deadline_ns` (`upper_ns <= deadline_ns`).
    pub guaranteed_within_deadline: bool,
    /// True iff `detection_delay_enclosure` could possibly be `<= deadline_ns` (`lower_ns <= deadline_ns`).
    pub possibly_within_deadline: bool,
}

/// Quantile availability under stage-specific censoring and unresolved tails.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DelayQuantileStatus {
    /// All observable episodes resolved with finite enclosures; conservative upper-bound median defined.
    DefinedUpperMedianNs(i128),
    /// Censored misses, unresolved onsets, or disputed cases occupy the tail — NEVER fabricate
    /// successful-only quantiles!
    UnknownTailCensored {
        /// Number of observable episodes with unknown/censored/missed latency tails.
        unknown_tail_count: usize,
    },
}

/// Typed fail-closed refusal from [`evaluate_detectability_delays`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DetectabilityError {
    /// Cooperative cancellation requested via explicit `Cx`.
    Cancelled,
    /// Privacy grant denied.
    PrivacyDenied,
    /// Interval had `latest_ns < earliest_ns`.
    ReversedInterval {
        /// Supplied earliest timestamp.
        earliest_ns: i128,
        /// Supplied latest timestamp.
        latest_ns: i128,
    },
    /// Checked `i128` arithmetic overflow.
    ArithmeticOverflow,
    /// Attempted to subtract timestamps across uncalibrated clock bases or across a clock reset!
    UncalibratedCrossClockJoin {
        /// Episode ID.
        episode_id: String,
        /// Stage name (`candidate_detection`, `delivery`, etc.).
        stage: &'static str,
        /// Onset clock basis.
        onset_basis: ClockBasis,
        /// Stage clock basis.
        stage_basis: ClockBasis,
    },
    /// Duplicate episode ID in input set.
    DuplicateEpisodeId(String),
    /// Work bound exceeded.
    WorkBoundExceeded {
        /// Observed episode count.
        observed: usize,
        /// Hard limit.
        limit: usize,
    },
    /// Report digest mismatch (e.g. a slow miss was dropped or basis mutated!).
    InvalidReportDigest,
}

impl fmt::Display for DetectabilityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for DetectabilityError {}

/// Complete versioned `RC-82` detectability onset and signed delay enclosure report.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DetectabilityDelayReport {
    /// Schema identifier (`fss.evaluation.detectability_delay_report.v2`).
    pub schema: String,
    /// Deadline threshold (ns) evaluated for lower/upper support bounds.
    pub deadline_ns: i128,
    /// Always `true` (derived cognition artifact).
    pub derived_only: bool,
    /// Total episodes evaluated (including observable misses, censored, unresolved, unobservable).
    pub total_episodes: usize,
    /// Denominator of observable episodes (includes `MissedObservable` and `CensoredDroppedSuffix`!).
    pub observable_denominator: usize,
    /// Count of episodes guaranteed within `deadline_ns` (`upper_ns <= deadline_ns`, non-negative).
    pub deadline_lower_support: usize,
    /// Count of episodes possibly within `deadline_ns` (includes overlapping intervals & unresolved).
    pub deadline_upper_support: usize,
    /// Explicit per-outcome counts.
    pub detected_non_negative_count: usize,
    /// Early negative-delay candidates.
    pub early_candidate_count: usize,
    /// Clock-straddling ambiguous candidates.
    pub ambiguous_order_count: usize,
    /// Right-censored dropped-suffix episodes.
    pub censored_count: usize,
    /// Observable missed episodes (in denominator!).
    pub missed_observable_count: usize,
    /// Wholly unobservable episodes.
    pub unobservable_count: usize,
    /// Missing/unresolved onset episodes (never imputed!).
    pub unresolved_onset_count: usize,
    /// Disputed adjudication episodes.
    pub disputed_count: usize,
    /// Lost-acknowledgement delivery episodes.
    pub lost_ack_count: usize,
    /// Conservative quantile status (refuses successful-only quantiles when tails are unknown!).
    pub median_status: DelayQuantileStatus,
    /// Canonically sorted per-episode paired rows.
    pub rows: Vec<EpisodeDelayRow>,
    /// Canonical SHA-256 report identity (changes whenever ANY basis, onset, or slow miss changes!).
    pub report_digest: ContentDigest,
}

impl DetectabilityDelayReport {
    /// Recomputes the exact canonical digest over all report fields.
    #[must_use]
    pub fn compute_digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text(DETECTABILITY_DELAY_REPORT_DOMAIN);
        enc.text(&self.schema);
        enc.i128(self.deadline_ns);
        enc.bool(self.derived_only);
        enc.u64(self.total_episodes as u64);
        enc.u64(self.observable_denominator as u64);
        enc.u64(self.deadline_lower_support as u64);
        enc.u64(self.deadline_upper_support as u64);
        enc.u64(self.detected_non_negative_count as u64);
        enc.u64(self.early_candidate_count as u64);
        enc.u64(self.ambiguous_order_count as u64);
        enc.u64(self.censored_count as u64);
        enc.u64(self.missed_observable_count as u64);
        enc.u64(self.unobservable_count as u64);
        enc.u64(self.unresolved_onset_count as u64);
        enc.u64(self.disputed_count as u64);
        enc.u64(self.lost_ack_count as u64);
        match self.median_status {
            DelayQuantileStatus::DefinedUpperMedianNs(ns) => {
                enc.u8(1);
                enc.i128(ns);
            }
            DelayQuantileStatus::UnknownTailCensored { unknown_tail_count } => {
                enc.u8(2);
                enc.u64(unknown_tail_count as u64);
            }
        }
        enc.u64(self.rows.len() as u64);
        for r in &self.rows {
            enc.text(&r.episode_id);
            enc.text(&r.property_id);
            enc.text(&r.clock_basis.clock_basis_id);
            enc.u64(r.clock_basis.clock_generation);
            enc.text(&r.observation_policy_id);
            enc.bytes(&r.source_evidence_digest.bytes());
            match r.legacy_truth_relative_delay_ns {
                Some(v) => {
                    enc.u8(1);
                    enc.u64(v);
                }
                None => enc.u8(0),
            }
            for opt_enc in [
                r.detection_delay_enclosure,
                r.alert_decision_delay_enclosure,
                r.dispatch_delay_enclosure,
                r.provider_acceptance_delay_enclosure,
                r.delivery_delay_enclosure,
            ] {
                match opt_enc {
                    Some(e) => {
                        enc.u8(1);
                        enc.i128(e.lower_ns);
                        enc.i128(e.upper_ns);
                    }
                    None => enc.u8(0),
                }
            }
            enc.u8(r.outcome as u8);
            enc.bool(r.guaranteed_within_deadline);
            enc.bool(r.possibly_within_deadline);
        }
        ContentDigest::sha256(&enc.finish())
    }

    /// Verifies that `report_digest` matches an exact recomputation over all fields.
    pub fn verify_digest(&self) -> Result<(), DetectabilityError> {
        if self.compute_digest() != self.report_digest {
            return Err(DetectabilityError::InvalidReportDigest);
        }
        Ok(())
    }
}

/// Computes the exact conservative signed delay enclosure `[c - b, d - a]` between an onset
/// interval `[a, b]` and a stage interval `[c, d]` on ONE validated clock basis.
///
/// Refuses uncalibrated cross-clock joins or clock-generation resets fail-closed, and NEVER
/// clamps negative or straddling delays to zero!
pub fn compute_signed_delay_enclosure(
    episode_id: &str,
    stage: &'static str,
    onset_basis: &ClockBasis,
    onset_iv: SignedIntervalNs,
    stage_witness: &StageTimestampWitness,
) -> Result<SignedDelayEnclosure, DetectabilityError> {
    if onset_basis != &stage_witness.clock_basis {
        return Err(DetectabilityError::UncalibratedCrossClockJoin {
            episode_id: episode_id.to_owned(),
            stage,
            onset_basis: onset_basis.clone(),
            stage_basis: stage_witness.clock_basis.clone(),
        });
    }
    let lower_ns = stage_witness
        .interval
        .earliest_ns
        .checked_sub(onset_iv.latest_ns)
        .ok_or(DetectabilityError::ArithmeticOverflow)?;
    let upper_ns = stage_witness
        .interval
        .latest_ns
        .checked_sub(onset_iv.earliest_ns)
        .ok_or(DetectabilityError::ArithmeticOverflow)?;
    let order = if upper_ns < 0 {
        DelaySignOrder::EarlyNegative
    } else if lower_ns < 0 {
        DelaySignOrder::AmbiguousStraddling
    } else {
        DelaySignOrder::NonNegative
    };
    Ok(SignedDelayEnclosure {
        lower_ns,
        upper_ns,
        order,
    })
}

/// Evaluates detectability-onset signed delay enclosures paired with legacy v1 truth-relative
/// delays across a sealed set of episodes (`RC-82`).
pub fn evaluate_detectability_delays(
    episodes: &[EpisodeLifecycleRecord],
    deadline_ns: i128,
    privacy_grant_active: bool,
    cancelled: &dyn Fn() -> bool,
) -> Result<DetectabilityDelayReport, DetectabilityError> {
    if cancelled() {
        return Err(DetectabilityError::Cancelled);
    }
    if !privacy_grant_active {
        return Err(DetectabilityError::PrivacyDenied);
    }
    if episodes.len() > MAX_DETECTABILITY_EPISODES {
        return Err(DetectabilityError::WorkBoundExceeded {
            observed: episodes.len(),
            limit: MAX_DETECTABILITY_EPISODES,
        });
    }

    let mut ordered: Vec<&EpisodeLifecycleRecord> = episodes.iter().collect();
    ordered.sort_by(|a, b| a.onset.episode_id.cmp(&b.onset.episode_id));
    let mut seen_ids: BTreeSet<&str> = BTreeSet::new();

    let mut rows = Vec::with_capacity(ordered.len());
    let mut observable_denominator = 0usize;
    let mut deadline_lower_support = 0usize;
    let mut deadline_upper_support = 0usize;

    let mut detected_non_negative_count = 0usize;
    let mut early_candidate_count = 0usize;
    let mut ambiguous_order_count = 0usize;
    let mut censored_count = 0usize;
    let mut missed_observable_count = 0usize;
    let mut unobservable_count = 0usize;
    let mut unresolved_onset_count = 0usize;
    let mut disputed_count = 0usize;
    let mut lost_ack_count = 0usize;
    let mut resolved_upper_delays: Vec<i128> = Vec::new();
    let mut unknown_tail_count = 0usize;

    for ep in ordered {
        if cancelled() {
            return Err(DetectabilityError::Cancelled);
        }
        if !seen_ids.insert(ep.onset.episode_id.as_str()) {
            return Err(DetectabilityError::DuplicateEpisodeId(
                ep.onset.episode_id.clone(),
            ));
        }

        // Pair legacy v1 truth-relative delay (exact `saturating_sub` semantics preserved unchanged!).
        let legacy_truth_relative_delay_ns = ep.candidate_detection.as_ref().map(|det| {
            let diff = det
                .interval
                .earliest_ns
                .saturating_sub(ep.onset.truth_interval.earliest_ns);
            u64::try_from(diff.max(0)).unwrap_or(u64::MAX)
        });

        let compute_opt = |stage_name: &'static str,
                           w: &Option<StageTimestampWitness>|
         -> Result<Option<SignedDelayEnclosure>, DetectabilityError> {
            match (ep.onset.onset_interval, w.as_ref()) {
                (Some(onset_iv), Some(sw)) => Ok(Some(compute_signed_delay_enclosure(
                    &ep.onset.episode_id,
                    stage_name,
                    &ep.onset.clock_basis,
                    onset_iv,
                    sw,
                )?)),
                // Still validate clock basis even if onset is missing when both exist on candidate!
                (None, Some(sw)) => {
                    if sw.clock_basis != ep.onset.clock_basis {
                        return Err(DetectabilityError::UncalibratedCrossClockJoin {
                            episode_id: ep.onset.episode_id.clone(),
                            stage: stage_name,
                            onset_basis: ep.onset.clock_basis.clone(),
                            stage_basis: sw.clock_basis.clone(),
                        });
                    }
                    Ok(None)
                }
                _ => Ok(None),
            }
        };

        let det_enc = compute_opt("candidate_detection", &ep.candidate_detection)?;
        let alert_enc = compute_opt("alert_decision", &ep.alert_decision)?;
        let disp_enc = compute_opt("dispatch", &ep.dispatch)?;
        let prov_enc = compute_opt("provider_acceptance", &ep.provider_acceptance)?;
        let deliv_enc = compute_opt("delivery", &ep.delivery)?;

        let outcome = if ep.onset.wholly_unobservable {
            unobservable_count += 1;
            DetectabilityOutcome::Unobservable
        } else if !ep.onset.adjudication_conflicts.is_empty() {
            observable_denominator += 1;
            disputed_count += 1;
            unknown_tail_count += 1;
            DetectabilityOutcome::DisputedAdjudication
        } else if ep.onset.onset_interval.is_none() {
            observable_denominator += 1;
            unresolved_onset_count += 1;
            unknown_tail_count += 1;
            DetectabilityOutcome::UnresolvedOnset
        } else if ep.lost_acknowledgement {
            observable_denominator += 1;
            lost_ack_count += 1;
            unknown_tail_count += 1;
            DetectabilityOutcome::LostAcknowledgement
        } else if ep.censored_dropped_suffix && det_enc.is_none() {
            observable_denominator += 1;
            censored_count += 1;
            unknown_tail_count += 1;
            DetectabilityOutcome::CensoredDroppedSuffix
        } else if let Some(enc) = det_enc {
            observable_denominator += 1;
            match enc.order {
                DelaySignOrder::EarlyNegative => {
                    early_candidate_count += 1;
                    resolved_upper_delays.push(enc.upper_ns);
                    DetectabilityOutcome::EarlyCandidate
                }
                DelaySignOrder::AmbiguousStraddling => {
                    ambiguous_order_count += 1;
                    resolved_upper_delays.push(enc.upper_ns);
                    DetectabilityOutcome::AmbiguousOrder
                }
                DelaySignOrder::NonNegative => {
                    detected_non_negative_count += 1;
                    resolved_upper_delays.push(enc.upper_ns);
                    DetectabilityOutcome::DetectedNonNegative
                }
            }
        } else {
            observable_denominator += 1;
            missed_observable_count += 1;
            unknown_tail_count += 1;
            DetectabilityOutcome::MissedObservable
        };

        let (guaranteed_within_deadline, possibly_within_deadline) = match (outcome, det_enc) {
            (DetectabilityOutcome::Unobservable, _) => (false, false),
            (DetectabilityOutcome::DetectedNonNegative, Some(enc)) => {
                (enc.upper_ns <= deadline_ns, enc.lower_ns <= deadline_ns)
            }
            // Early candidates (`upper_ns < 0`) and clock-straddling ambiguous candidates
            // (`lower_ns < 0 <= upper_ns`) NEVER prove a guaranteed non-negative post-onset
            // detection within deadline! AmbiguousOrder may still possibly be within deadline
            // when `deadline_ns >= 0`.
            (DetectabilityOutcome::EarlyCandidate, _) => (false, false),
            (DetectabilityOutcome::AmbiguousOrder, Some(enc)) => {
                (false, deadline_ns >= 0 && enc.lower_ns <= deadline_ns)
            }
            (
                DetectabilityOutcome::UnresolvedOnset
                | DetectabilityOutcome::DisputedAdjudication
                | DetectabilityOutcome::CensoredDroppedSuffix
                | DetectabilityOutcome::LostAcknowledgement,
                _,
            ) => (false, true),
            (DetectabilityOutcome::MissedObservable, _) => (false, false),
            _ => (false, false),
        };
        if guaranteed_within_deadline {
            deadline_lower_support += 1;
        }
        if possibly_within_deadline {
            deadline_upper_support += 1;
        }

        rows.push(EpisodeDelayRow {
            episode_id: ep.onset.episode_id.clone(),
            property_id: ep.onset.property_id.clone(),
            clock_basis: ep.onset.clock_basis.clone(),
            observation_policy_id: ep.onset.observation_policy_id.clone(),
            source_evidence_digest: ep.onset.source_evidence_digest,
            legacy_truth_relative_delay_ns,
            detection_delay_enclosure: det_enc,
            alert_decision_delay_enclosure: alert_enc,
            dispatch_delay_enclosure: disp_enc,
            provider_acceptance_delay_enclosure: prov_enc,
            delivery_delay_enclosure: deliv_enc,
            outcome,
            guaranteed_within_deadline,
            possibly_within_deadline,
        });
    }

    let median_status = if unknown_tail_count > 0 || resolved_upper_delays.is_empty() {
        DelayQuantileStatus::UnknownTailCensored { unknown_tail_count }
    } else {
        resolved_upper_delays.sort_unstable();
        let mid = (resolved_upper_delays.len() - 1) / 2;
        DelayQuantileStatus::DefinedUpperMedianNs(resolved_upper_delays[mid])
    };

    let mut report = DetectabilityDelayReport {
        schema: DETECTABILITY_DELAY_REPORT_SCHEMA.to_owned(),
        deadline_ns,
        derived_only: true,
        total_episodes: rows.len(),
        observable_denominator,
        deadline_lower_support,
        deadline_upper_support,
        detected_non_negative_count,
        early_candidate_count,
        ambiguous_order_count,
        censored_count,
        missed_observable_count,
        unobservable_count,
        unresolved_onset_count,
        disputed_count,
        lost_ack_count,
        median_status,
        rows,
        report_digest: ContentDigest::sha256(b"placeholder"),
    };
    report.report_digest = report.compute_digest();
    Ok(report)
}

/// Independent tiny exhaustive assignment oracle verifying `[c - b, d - a]` over every discrete
/// `(t_onset, t_detect) in [a, b] x [c, d]` (`RC-T75`).
#[must_use]
pub fn exhaustive_clock_assignment_enclosure(
    onset: SignedIntervalNs,
    detect: SignedIntervalNs,
) -> (i128, i128) {
    let mut min_d = i128::MAX;
    let mut max_d = i128::MIN;
    for a in onset.earliest_ns..=onset.latest_ns {
        for c in detect.earliest_ns..=detect.latest_ns {
            let d = c - a;
            if d < min_d {
                min_d = d;
            }
            if d > max_d {
                max_d = d;
            }
        }
    }
    (min_d, max_d)
}
