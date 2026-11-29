//! The deterministic cancellation state machine: request → drain →
//! finalize, with four-valued terminal outcomes. Built over Asupersync's
//! cancellation substrate (`Cx::cancel_with_reason` / `is_cancelled`), this
//! is the FSS reference behavior for the import record IMP-AS-CANCEL-001:
//! non-cooperative work ends `Indeterminate`, never dropped-as-cancelled or
//! reported-as-complete.
//!
//! Sans-IO and deterministic: the driver is fed worker handles and time by
//! the caller; it never spawns, sleeps, or touches a clock of its own.

use std::collections::BTreeSet;

use fss_core::{
    CancelDrainOutcomeV1, CancelDrainTimestampV1, CancellationDrainCertificateError,
    CancellationDrainCertificateV1, DrainPotentialSampleV1, EvidenceAnchorRecordV1,
    MAX_CANCEL_DRAIN_LONG_BYTES, MAX_CANCEL_DRAIN_POTENTIAL_SAMPLES,
};

/// Terminal outcome of a cancellation lifecycle.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CancelOutcome {
    /// The work finished naturally and every registered worker ended.
    Completed,
    /// The work was cancelled and drained cooperatively.
    Cancelled,
    /// The work failed and every registered worker ended.
    Failed {
        /// Typed reason (never secret-bearing).
        reason: String,
    },
    /// The work did not cooperatively end within the drain window — the
    /// honest indeterminate state (not a silent cancel, not a fake success).
    Indeterminate {
        /// Typed reason (never secret-bearing).
        reason: String,
    },
}

impl CancelOutcome {
    /// Whether the lifecycle completed or cooperatively cancelled with every
    /// worker ended. Failed and indeterminate outcomes remain distinct.
    #[must_use]
    pub const fn is_terminal_clean(&self) -> bool {
        matches!(self, Self::Completed | Self::Cancelled)
    }
}

/// Lifecycle state of one cancellation.
#[derive(Clone, Debug, Eq, PartialEq)]
enum CancelPhase {
    /// Work is running; no request yet.
    Running,
    /// Shutdown requested; drain not yet driven.
    Requested {
        /// Caller time for an explicit request. A primary work report has no
        /// time parameter and leaves this unset until the driver begins drain.
        requested_ns: Option<u64>,
    },
    /// Drain is being driven; workers being awaited.
    Draining {
        /// When drain began.
        drain_start_ns: u64,
    },
    /// Terminal.
    Final(CancelOutcome),
}

/// One cancellation lifecycle with its worker set. Workers are identified by
/// opaque caller-chosen ids (this machine does not own their execution).
pub struct CancellationLifecycle {
    phase: CancelPhase,
    /// The primary work result, retained independently of worker quiescence.
    /// Only Completed and Failed are stored here; cancellation without a
    /// primary result resolves Cancelled once the workers have ended.
    primary_outcome: Option<CancelOutcome>,
    /// Workers still expected to report during drain (sorted for
    /// deterministic iteration).
    outstanding: BTreeSet<String>,
    /// Workers that ended cooperatively before finalization.
    completed_workers: BTreeSet<String>,
    /// Frozen snapshot of `(completed_children, abandoned_children)` captured at the exact moment
    /// `phase` became `CancelPhase::Final(_)` so late worker reports cannot rewrite a timed-out
    /// certificate.
    finalized_children: Option<(Vec<String>, Vec<String>)>,
    /// Earliest observed request timestamp (ns), if explicitly requested.
    requested_at_ns: Option<u64>,
    /// Observed drain start timestamp (ns), if drain began.
    drain_start_ns: Option<u64>,
    /// Observed finalization timestamp (ns), if driven to finality with a clock value.
    finalized_at_ns: Option<u64>,
    /// Bounded Lyapunov remaining-worker potential samples captured during drain.
    potential_samples: Vec<DrainPotentialSampleV1>,
    /// Grace window (ns) after drain start before outstanding workers become
    /// Indeterminate.
    drain_timeout_ns: u64,
}

/// The outcome of one drain step.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DrainStep {
    /// The lifecycle is not in a drainable phase.
    NotDraining,
    /// Drain continues; these workers remain outstanding (sorted).
    Pending(Vec<String>),
    /// The lifecycle finalized with this outcome.
    Finalized(CancelOutcome),
}

impl CancellationLifecycle {
    /// A lifecycle tracking the given worker ids, with a drain timeout.
    #[must_use]
    pub fn new(workers: impl IntoIterator<Item = String>, drain_timeout_ns: u64) -> Self {
        Self {
            phase: CancelPhase::Running,
            primary_outcome: None,
            outstanding: workers.into_iter().collect(),
            completed_workers: BTreeSet::new(),
            finalized_children: None,
            requested_at_ns: None,
            drain_start_ns: None,
            finalized_at_ns: None,
            potential_samples: Vec::new(),
            drain_timeout_ns,
        }
    }

    fn record_potential_sample(&mut self, time_ns: u64, regime: &str) {
        if self.potential_samples.len() < MAX_CANCEL_DRAIN_POTENTIAL_SAMPLES
            && let Ok(ts) = i64::try_from(time_ns)
        {
            self.potential_samples.push(DrainPotentialSampleV1 {
                time_ns: ts,
                value: self.outstanding.len() as f64,
                regime: regime.to_owned(),
            });
        }
    }

    fn finalize_with(&mut self, outcome: CancelOutcome, now_ns: Option<u64>) {
        if self.finalized_children.is_none() {
            let completed: Vec<String> = self.completed_workers.iter().cloned().collect();
            let abandoned: Vec<String> = self.outstanding.iter().cloned().collect();
            self.finalized_children = Some((completed, abandoned));
        }
        let sample_ts = now_ns
            .or_else(|| {
                self.potential_samples
                    .last()
                    .and_then(|s| u64::try_from(s.time_ns).ok())
            })
            .or(self.drain_start_ns)
            .or(self.requested_at_ns);
        if let Some(ts) = now_ns {
            self.finalized_at_ns = Some(ts);
        }
        if let Some(ts) = sample_ts {
            let regime = match outcome {
                CancelOutcome::Indeterminate { .. } => "deadline_exceeded",
                CancelOutcome::Failed { .. } => "failed",
                CancelOutcome::Completed | CancelOutcome::Cancelled => "quiescent",
            };
            self.record_potential_sample(ts, regime);
        }
        self.phase = CancelPhase::Final(outcome);
    }

    /// Request cancellation. Idempotent: a second request in Requested/Draining
    /// is absorbed without rewinding the window.
    pub fn request(&mut self, now_ns: u64) {
        if matches!(self.phase, CancelPhase::Running) {
            self.requested_at_ns = Some(now_ns);
            self.phase = CancelPhase::Requested {
                requested_ns: Some(now_ns),
            };
        }
    }

    /// Whether shutdown has been requested (any phase past Running). A primary
    /// completion or failure also requests drain for any remaining workers.
    #[must_use]
    pub fn is_requested(&self) -> bool {
        !matches!(self.phase, CancelPhase::Running)
    }

    /// Begin the drain (moves Requested → Draining). Completion and failure
    /// reports request this transition too. The grace window starts at caller
    /// time; repeated calls cannot restart it. Calling begin while Running is
    /// a no-op (nothing was requested).
    pub fn begin_drain(&mut self, now_ns: u64) {
        if let CancelPhase::Requested { requested_ns } = self.phase {
            let drain_start_ns = requested_ns.map_or(now_ns, |requested| now_ns.max(requested));
            self.drain_start_ns = Some(drain_start_ns);
            if self.requested_at_ns.is_none() {
                self.requested_at_ns = Some(drain_start_ns);
            }
            self.record_potential_sample(drain_start_ns, "draining");
            self.phase = CancelPhase::Draining { drain_start_ns };
        }
    }

    /// Report one worker cooperatively ended. Unknown ids are rejected (a
    /// worker ending twice, or one never registered, is an error — never a
    /// silent deduction).
    pub fn worker_done(&mut self, worker_id: &str) -> Result<(), CancelError> {
        if !self.outstanding.remove(worker_id) {
            return Err(CancelError::UnknownWorker(worker_id.to_string()));
        }
        if !matches!(self.phase, CancelPhase::Final(_)) {
            self.completed_workers.insert(worker_id.to_owned());
        }
        if self.outstanding.is_empty()
            && !matches!(self.phase, CancelPhase::Final(_))
            && (self.primary_outcome.is_some()
                || matches!(self.phase, CancelPhase::Draining { .. }))
        {
            let outcome = self.drained_outcome();
            self.finalize_with(outcome, None);
        }
        Ok(())
    }

    /// Report the underlying work completed naturally. Remaining workers must
    /// still drain before Completed is terminal; call `begin_drain` with caller
    /// time to bound that wait. A prior failure cannot be erased by completion.
    pub fn work_completed(&mut self) {
        self.record_primary(CancelOutcome::Completed);
    }

    /// Report the underlying work failed. Its first failure reason remains
    /// available while workers drain, including if the drain times out. A
    /// failure before quiescence supersedes a pending completion report.
    pub fn work_failed(&mut self, reason: impl Into<String>) {
        self.record_primary(CancelOutcome::Failed {
            reason: reason.into(),
        });
    }

    fn record_primary(&mut self, outcome: CancelOutcome) {
        if matches!(self.phase, CancelPhase::Final(_))
            || matches!(self.primary_outcome, Some(CancelOutcome::Failed { .. }))
        {
            return;
        }
        self.primary_outcome = Some(outcome);
        if self.outstanding.is_empty() {
            let terminal = self.drained_outcome();
            self.finalize_with(terminal, None);
        } else if matches!(self.phase, CancelPhase::Running) {
            self.phase = CancelPhase::Requested { requested_ns: None };
        }
    }

    fn drained_outcome(&self) -> CancelOutcome {
        self.primary_outcome
            .clone()
            .unwrap_or(CancelOutcome::Cancelled)
    }

    /// Drive the drain against the current time: outstanding workers within
    /// the window are reported as pending; at the deadline the lifecycle
    /// finalizes Indeterminate with the stranded worker names — the
    /// non-cooperative failure boundary, made explicit.
    pub fn drive(&mut self, now_ns: u64) -> DrainStep {
        match self.phase.clone() {
            CancelPhase::Draining { drain_start_ns } => {
                if self.outstanding.is_empty() {
                    let outcome = self.drained_outcome();
                    self.finalize_with(outcome.clone(), Some(now_ns));
                    return DrainStep::Finalized(outcome);
                }
                if now_ns >= drain_start_ns
                    && now_ns.saturating_sub(drain_start_ns) >= self.drain_timeout_ns
                {
                    let stranded: Vec<String> = self.outstanding.iter().cloned().collect();
                    let outcome = CancelOutcome::Indeterminate {
                        reason: format!(
                            "{} worker(s) did not drain within the window: {}",
                            stranded.len(),
                            stranded.join(",")
                        ),
                    };
                    self.finalize_with(outcome.clone(), Some(now_ns));
                    return DrainStep::Finalized(outcome);
                }
                self.record_potential_sample(now_ns, "draining");
                DrainStep::Pending(self.outstanding.iter().cloned().collect())
            }
            CancelPhase::Final(outcome) => DrainStep::Finalized(outcome),
            _ => DrainStep::NotDraining,
        }
    }

    /// The terminal outcome, if finalized.
    #[must_use]
    pub fn outcome(&self) -> Option<&CancelOutcome> {
        match &self.phase {
            CancelPhase::Final(o) => Some(o),
            _ => None,
        }
    }

    /// The primary work result, independent of whether its workers have ended.
    /// A drain timeout reports Indeterminate through `outcome` while retaining
    /// this result and its original failure reason for recovery.
    #[must_use]
    pub fn primary_outcome(&self) -> Option<&CancelOutcome> {
        self.primary_outcome.as_ref()
    }

    /// Projects a finalized cancellation lifecycle into a cryptographically sealed
    /// `SCHEMA-CANCEL-DRAIN-001` (`fss.cancellation_drain_certificate.v1`) machine contract.
    ///
    /// Refuses non-finalized lifecycles, preserves stranded/abandoned workers captured at the
    /// exact finalization instant (immune to late worker acknowledgments), preserves primary
    /// failure causes in `reason_chain`, and never reports clean quiescence when
    /// `outstanding_effects` or `abandoned_children` are non-empty.
    pub fn to_cancellation_drain_certificate(
        &self,
        region_id: impl Into<String>,
        request_id: impl Into<String>,
        clock_basis: impl Into<String>,
        mut reason_chain: Vec<String>,
        outstanding_effects: Vec<String>,
        last_authority_anchor: Option<EvidenceAnchorRecordV1>,
    ) -> Result<CancellationDrainCertificateV1, CancellationDrainCertificateError> {
        let CancelPhase::Final(outcome) = &self.phase else {
            return Err(CancellationDrainCertificateError::InconsistentOutcome(
                "cancellation lifecycle is not finalized".to_owned(),
            ));
        };

        let (completed_children, abandoned_children) =
            self.finalized_children.clone().unwrap_or_else(|| {
                (
                    self.completed_workers.iter().cloned().collect(),
                    self.outstanding.iter().cloned().collect(),
                )
            });

        if let Some(CancelOutcome::Failed { reason }) = &self.primary_outcome {
            push_bounded_reason(&mut reason_chain, reason, "unspecified_primary_failure");
        }

        let terminal_outcome = match outcome {
            CancelOutcome::Completed => {
                if abandoned_children.is_empty() && outstanding_effects.is_empty() {
                    CancelDrainOutcomeV1::Completed
                } else {
                    CancelDrainOutcomeV1::Indeterminate
                }
            }
            CancelOutcome::Cancelled => {
                if abandoned_children.is_empty() && outstanding_effects.is_empty() {
                    CancelDrainOutcomeV1::Cancelled
                } else {
                    CancelDrainOutcomeV1::Indeterminate
                }
            }
            CancelOutcome::Failed { reason } => {
                push_bounded_reason(&mut reason_chain, reason, "unspecified_failure");
                CancelDrainOutcomeV1::Failed
            }
            CancelOutcome::Indeterminate { reason } => {
                push_bounded_reason(&mut reason_chain, reason, "indeterminate_drain");
                CancelDrainOutcomeV1::Indeterminate
            }
        };

        let earliest_u64 = self
            .requested_at_ns
            .or(self.drain_start_ns)
            .or(self.finalized_at_ns)
            .unwrap_or(0);
        let latest_u64 = self
            .drain_start_ns
            .or(self.requested_at_ns)
            .or(self.finalized_at_ns)
            .unwrap_or(earliest_u64)
            .max(earliest_u64);
        let earliest_ns = i64::try_from(earliest_u64).map_err(|_| {
            CancellationDrainCertificateError::MalformedPayload(
                "requestedAt.earliestNs exceeds i64::MAX".to_owned(),
            )
        })?;
        let latest_ns = i64::try_from(latest_u64).map_err(|_| {
            CancellationDrainCertificateError::MalformedPayload(
                "requestedAt.latestNs exceeds i64::MAX".to_owned(),
            )
        })?;

        CancellationDrainCertificateV1 {
            region_id: region_id.into(),
            request_id: request_id.into(),
            requested_at: CancelDrainTimestampV1 {
                earliest_ns,
                latest_ns,
                clock_basis: clock_basis.into(),
                uncertainty_reason: (earliest_ns != latest_ns)
                    .then(|| "interval spans request-to-drain_start boundary".to_owned()),
            },
            reason_chain,
            potential_samples: self.potential_samples.clone(),
            completed_children,
            abandoned_children,
            outstanding_effects,
            last_authority_anchor,
            terminal_outcome,
            certificate_digest: String::new(),
        }
        .sealed()
    }
}

/// Typed cancellation errors.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CancelError {
    /// A worker id reported done that was never registered (or already done).
    UnknownWorker(String),
}

fn push_bounded_reason(chain: &mut Vec<String>, raw: &str, fallback: &str) {
    let cleaned: String = raw
        .chars()
        .map(|c| {
            if c.is_control()
                || matches!(
                    c,
                    '\u{200B}'..='\u{200F}'
                        | '\u{202A}'..='\u{202E}'
                        | '\u{2060}'..='\u{2069}'
                        | '\u{FEFF}'
                )
            {
                ' '
            } else {
                c
            }
        })
        .collect();
    let trimmed = cleaned.trim();
    let entry = if trimmed.is_empty() {
        fallback.to_owned()
    } else if trimmed.len() <= MAX_CANCEL_DRAIN_LONG_BYTES {
        trimmed.to_owned()
    } else {
        let mut end = MAX_CANCEL_DRAIN_LONG_BYTES.saturating_sub(3);
        while end > 0 && !trimmed.is_char_boundary(end) {
            end -= 1;
        }
        format!("{}...", &trimmed[..end])
    };
    if !chain.contains(&entry) {
        chain.push(entry);
    }
}

impl core::fmt::Display for CancelError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::UnknownWorker(w) => write!(f, "unknown or duplicate worker id: {w}"),
        }
    }
}

impl std::error::Error for CancelError {}
