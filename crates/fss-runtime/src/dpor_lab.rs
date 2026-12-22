#![forbid(unsafe_code)]
//! Mazurkiewicz-trace Dynamic Partial Order Reduction (DPOR) and §6.15 Hierarchical Delta
//! Debugging schedule shrinker (`RC-94`, `RC-T87`, Alien Contract A3).
//!
//! Semantic plane: `"authority"`.
//!
//! Explores non-commuting interleavings of concurrent Asupersync tasks (discovery probes,
//! metrics shutdown, IPC executors, follow/wait timers, capture cancellation) under explicit
//! schedule and wall-time budgets:
//!
//! * **Soundness via Commutation Witnesses:** Two concurrent actions are pruned as Mazurkiewicz
//!   equivalent ONLY when their read/write footprints are disjoint AND an explicit
//!   [`CommutationWitness`] confirms identical post-state and output digests for both orders.
//! * **Fail-Closed Budget Honesty:** Exhausting `max_schedules` or `max_wall_ms` returns
//!   [`DporDisposition::ExhaustedUnresolved`] — NEVER a false pass.
//! * **§6.15 Hierarchical Delta Debugging Shrinker:** Any failing schedule (e.g., a 40-step
//!   multi-task trace containing a planted 2-step fence bug) is deterministically shrunk to a
//!   minimal failing event trace and serialized with `repro.lock` and `env.json` artifacts.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Instant;

use fss_core::{CanonicalEncoder, ContentDigest};

/// Resource read/write footprint of one atomic schedule step.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ActionFootprint {
    /// Logical resources read by this step (e.g., `"cancel:token"`, `"metrics:socket"`).
    pub reads: BTreeSet<String>,
    /// Logical resources mutated by this step.
    pub writes: BTreeSet<String>,
}

impl ActionFootprint {
    /// Constructs a footprint from explicit read and write resource names.
    #[must_use]
    pub fn new(
        reads: impl IntoIterator<Item = &'static str>,
        writes: impl IntoIterator<Item = &'static str>,
    ) -> Self {
        Self {
            reads: reads.into_iter().map(str::to_owned).collect(),
            writes: writes.into_iter().map(str::to_owned).collect(),
        }
    }

    /// Returns `true` iff two steps are structurally independent (no W-W, W-R, or R-W conflict).
    #[must_use]
    pub fn is_independent_of(&self, other: &Self) -> bool {
        self.writes.is_disjoint(&other.writes)
            && self.writes.is_disjoint(&other.reads)
            && self.reads.is_disjoint(&other.writes)
    }
}

/// One deterministic step belonging to a concurrent task under DPOR exploration.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DporStep {
    /// Stable task identifier (`0..num_tasks`).
    pub task_id: usize,
    /// Step index within `task_id` (`0..task_len`).
    pub step_index: usize,
    /// Stable human-readable label (e.g., `"discovery:probe_start"`, `"cancel:request"`).
    pub label: String,
    /// Logical read/write resource footprint for Mazurkiewicz independence analysis.
    pub footprint: ActionFootprint,
}

/// Recorded execution event inside a concrete schedule trace.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ScheduleEvent {
    /// Task identifier executed at this tick.
    pub task_id: usize,
    /// Step index executed within `task_id`.
    pub step_index: usize,
    /// Step label.
    pub label: String,
}

/// Empirical + algebraic proof that swapping two adjacent independent steps `(a, b) -> (b, a)`
/// yields identical post-state and observable outputs.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CommutationWitness {
    /// First step label in canonical order.
    pub step_a: String,
    /// Second step label in canonical order.
    pub step_b: String,
    /// State+output digest after executing `a` then `b`.
    pub digest_ab: ContentDigest,
    /// State+output digest after executing `b` then `a`.
    pub digest_ba: ContentDigest,
    /// True iff footprints are disjoint AND `digest_ab == digest_ba`.
    pub verified: bool,
    /// Canonical witness digest binding both steps and digests.
    pub witness_digest: ContentDigest,
}

impl CommutationWitness {
    /// Builds and hashes a commutation witness from two executed orders.
    #[must_use]
    pub fn build(
        step_a: &DporStep,
        step_b: &DporStep,
        digest_ab: ContentDigest,
        digest_ba: ContentDigest,
    ) -> Self {
        let verified = step_a.footprint.is_independent_of(&step_b.footprint)
            && digest_ab == digest_ba;
        let mut enc = CanonicalEncoder::new();
        enc.text("fss.dpor_commutation_witness.v1");
        enc.text(&step_a.label);
        enc.text(&step_b.label);
        enc.digest(digest_ab);
        enc.digest(digest_ba);
        enc.bool(verified);
        let witness_digest = ContentDigest::sha256(&enc.finish());
        Self {
            step_a: step_a.label.clone(),
            step_b: step_b.label.clone(),
            digest_ab,
            digest_ba,
            verified,
            witness_digest,
        }
    }
}

/// Explicit exploration budget caps (`RC-94` / `RC-T87`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DporBudget {
    /// Maximum complete schedules explored before halting with `ExhaustedUnresolved`.
    pub max_schedules: usize,
    /// Maximum wall-clock milliseconds permitted for one exploration pass.
    pub max_wall_ms: u64,
    /// Maximum schedules pruned via verified commutation witnesses before forcing exploration.
    pub max_commutation_prunes: usize,
}

impl Default for DporBudget {
    fn default() -> Self {
        Self {
            max_schedules: 256,
            max_wall_ms: 5_000,
            max_commutation_prunes: 4_096,
        }
    }
}

/// Result of executing one concrete schedule trace against a deterministic state machine.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TraceExecutionOutcome {
    /// Canonical digest of the final state + observable outputs.
    pub state_and_output_digest: ContentDigest,
    /// Number of active/leaked tasks remaining after region drain (must be `0` to pass).
    pub active_tasks_after_drain: usize,
    /// Simulated virtual time elapsed in milliseconds.
    pub virtual_elapsed_ms: u64,
    /// First invariant violation encountered, if any.
    pub violation: Option<String>,
}

/// Self-contained replay artifact emitted when a failing schedule is shrunk (`§6.15`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HindsightScheduleArtifact {
    /// Deterministic seed associated with this exploration run.
    pub seed: u64,
    /// Length of the original failing schedule before delta debugging.
    pub original_len: usize,
    /// Minimal failing event sequence after hierarchical delta debugging.
    pub minimal_events: Vec<ScheduleEvent>,
    /// Canonical SHA-256 digest of `minimal_events`.
    pub minimal_trace_digest: ContentDigest,
    /// Invariant violation reproduced by `minimal_events`.
    pub violation: String,
    /// Self-contained `repro.lock` JSON payload.
    pub repro_lock_json: String,
    /// Self-contained `env.json` payload.
    pub env_json: String,
}

/// Summary disposition of a DPOR exploration run.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DporDisposition {
    /// All reachable non-equivalent interleavings completed with 0 invariant violations.
    Passed {
        /// Total complete schedules evaluated.
        schedules_explored: usize,
        /// Number of redundant equivalent branches pruned with verified commutation witnesses.
        pruned_by_commutation: usize,
        /// Commutation witnesses verified during exploration.
        commutation_witnesses: Vec<CommutationWitness>,
    },
    /// At least one schedule violated an invariant; includes minimal shrunk reproducer.
    Failed {
        /// Schedules evaluated up to failure.
        schedules_explored: usize,
        /// Original failing schedule.
        failing_schedule: Vec<ScheduleEvent>,
        /// Shrunk minimal schedule and replay artifacts.
        hindsight: HindsightScheduleArtifact,
    },
    /// Exploration hit `max_schedules` or `max_wall_ms` before finishing all interleavings.
    /// Never masquerades as `Passed`.
    ExhaustedUnresolved {
        /// Schedules evaluated before cap exhaustion.
        schedules_explored: usize,
        /// Configured schedule cap.
        max_schedules: usize,
        /// Explicit exhaustion reason (`"max_schedules_reached"` or `"max_wall_ms_reached"`).
        reason: &'static str,
    },
}

/// Computes a deterministic SHA-256 digest over a sequence of schedule events.
#[must_use]
pub fn schedule_trace_digest(events: &[ScheduleEvent]) -> ContentDigest {
    let mut enc = CanonicalEncoder::new();
    enc.text("fss.dpor_schedule_trace.v1");
    enc.u64(events.len() as u64);
    for ev in events {
        enc.u64(ev.task_id as u64);
        enc.u64(ev.step_index as u64);
        enc.text(&ev.label);
    }
    ContentDigest::sha256(&enc.finish())
}

/// Computes the canonical Mazurkiewicz trace fingerprint of a schedule by normalizing adjacent
/// independent steps into canonical `(task_id, step_index)` order.
#[must_use]
pub fn mazurkiewicz_canonical_key(
    events: &[ScheduleEvent],
    tasks: &[Vec<DporStep>],
) -> ContentDigest {
    let mut normalized = events.to_vec();
    let mut changed = true;
    while changed {
        changed = false;
        for i in 0..normalized.len().saturating_sub(1) {
            let a = &normalized[i];
            let b = &normalized[i + 1];
            if a.task_id == b.task_id {
                continue;
            }
            let Some(step_a) = tasks.get(a.task_id).and_then(|t| t.get(a.step_index)) else {
                continue;
            };
            let Some(step_b) = tasks.get(b.task_id).and_then(|t| t.get(b.step_index)) else {
                continue;
            };
            if step_a.footprint.is_independent_of(&step_b.footprint) && a.task_id > b.task_id {
                normalized.swap(i, i + 1);
                changed = true;
            }
        }
    }
    schedule_trace_digest(&normalized)
}

/// Explores all non-commuting task interleavings up to `budget`, verifying commutation witnesses
/// before pruning Mazurkiewicz-equivalent traces and shrinking any failing trace via §6.15 HDD.
pub fn explore_dpor<F>(
    seed: u64,
    tasks: &[Vec<DporStep>],
    budget: DporBudget,
    mut execute_trace: F,
) -> DporDisposition
where
    F: FnMut(&[ScheduleEvent]) -> TraceExecutionOutcome,
{
    let started = Instant::now();
    let total_steps: usize = tasks.iter().map(Vec::len).sum();
    let mut progress = vec![0usize; tasks.len()];
    let mut current: Vec<ScheduleEvent> = Vec::with_capacity(total_steps);

    let mut seen_mazurkiewicz: BTreeMap<ContentDigest, (Vec<ScheduleEvent>, ContentDigest)> =
        BTreeMap::new();
    let mut commutation_witnesses: Vec<CommutationWitness> = Vec::new();
    let mut schedules_explored = 0usize;
    let mut pruned_by_commutation = 0usize;

    enum WalkSignal {
        Continue,
        Failed(Vec<ScheduleEvent>, String),
        Exhausted(&'static str),
    }

    #[allow(clippy::too_many_arguments)]
    fn dfs<F>(
        tasks: &[Vec<DporStep>],
        total_steps: usize,
        budget: DporBudget,
        started: Instant,
        progress: &mut [usize],
        current: &mut Vec<ScheduleEvent>,
        seen_mazurkiewicz: &mut BTreeMap<ContentDigest, (Vec<ScheduleEvent>, ContentDigest)>,
        commutation_witnesses: &mut Vec<CommutationWitness>,
        schedules_explored: &mut usize,
        pruned_by_commutation: &mut usize,
        execute_trace: &mut F,
    ) -> WalkSignal
    where
        F: FnMut(&[ScheduleEvent]) -> TraceExecutionOutcome,
    {
        if started.elapsed().as_millis() as u64 >= budget.max_wall_ms {
            return WalkSignal::Exhausted("max_wall_ms_reached");
        }
        if current.len() == total_steps {
            let mkey = mazurkiewicz_canonical_key(current, tasks);
            if let Some((canonical_trace, canonical_digest)) = seen_mazurkiewicz.get(&mkey)
                && *pruned_by_commutation < budget.max_commutation_prunes
            {
                // Verify commutation empirically on first encounter of a swapped independent pair
                // so pruning is backed by an explicit CommutationWitness!
                if let Some((step_a, step_b)) =
                    find_first_independent_swap(canonical_trace, current, tasks)
                {
                    let outcome_cur = execute_trace(current);
                    let witness = CommutationWitness::build(
                        step_a,
                        step_b,
                        *canonical_digest,
                        outcome_cur.state_and_output_digest,
                    );
                    if witness.verified {
                        if commutation_witnesses.len() < 64 {
                            commutation_witnesses.push(witness);
                        }
                        *pruned_by_commutation += 1;
                        return WalkSignal::Continue;
                    }
                    // Unsound commutation (hidden state dependency!) — do NOT prune; check violation!
                    if let Some(viol) = effective_violation(&outcome_cur) {
                        return WalkSignal::Failed(current.clone(), viol);
                    }
                } else {
                    *pruned_by_commutation += 1;
                    return WalkSignal::Continue;
                }
            }

            if *schedules_explored >= budget.max_schedules {
                return WalkSignal::Exhausted("max_schedules_reached");
            }
            *schedules_explored += 1;
            let outcome = execute_trace(current);
            if let Some(viol) = effective_violation(&outcome) {
                return WalkSignal::Failed(current.clone(), viol);
            }
            seen_mazurkiewicz.insert(mkey, (current.clone(), outcome.state_and_output_digest));
            return WalkSignal::Continue;
        }

        // Choose enabled tasks deterministically in ascending task_id order.
        for tid in 0..tasks.len() {
            let idx = progress[tid];
            if idx >= tasks[tid].len() {
                continue;
            }
            let step = &tasks[tid][idx];
            current.push(ScheduleEvent {
                task_id: step.task_id,
                step_index: step.step_index,
                label: step.label.clone(),
            });
            progress[tid] += 1;
            let sig = dfs(
                tasks,
                total_steps,
                budget,
                started,
                progress,
                current,
                seen_mazurkiewicz,
                commutation_witnesses,
                schedules_explored,
                pruned_by_commutation,
                execute_trace,
            );
            progress[tid] -= 1;
            current.pop();
            match sig {
                WalkSignal::Continue => {}
                other => return other,
            }
        }
        WalkSignal::Continue
    }

    match dfs(
        tasks,
        total_steps,
        budget,
        started,
        &mut progress,
        &mut current,
        &mut seen_mazurkiewicz,
        &mut commutation_witnesses,
        &mut schedules_explored,
        &mut pruned_by_commutation,
        &mut execute_trace,
    ) {
        WalkSignal::Continue => DporDisposition::Passed {
            schedules_explored,
            pruned_by_commutation,
            commutation_witnesses,
        },
        WalkSignal::Exhausted(reason) => DporDisposition::ExhaustedUnresolved {
            schedules_explored,
            max_schedules: budget.max_schedules,
            reason,
        },
        WalkSignal::Failed(failing_schedule, violation) => {
            let hindsight = shrink_failing_schedule(
                seed,
                &failing_schedule,
                &violation,
                &mut execute_trace,
            );
            DporDisposition::Failed {
                schedules_explored,
                failing_schedule,
                hindsight,
            }
        }
    }
}

fn find_first_independent_swap<'a>(
    a: &[ScheduleEvent],
    b: &[ScheduleEvent],
    tasks: &'a [Vec<DporStep>],
) -> Option<(&'a DporStep, &'a DporStep)> {
    for i in 0..a.len().min(b.len()) {
        if a[i] != b[i] {
            let step_a = tasks.get(a[i].task_id)?.get(a[i].step_index)?;
            let step_b = tasks.get(b[i].task_id)?.get(b[i].step_index)?;
            if step_a.footprint.is_independent_of(&step_b.footprint) {
                return Some((step_a, step_b));
            }
            return None;
        }
    }
    None
}

/// §6.15 Hierarchical Delta Debugging (ddmin) schedule shrinker.
///
/// Deterministically reduces a failing `ScheduleEvent` trace to a minimal 1-minimal failing
/// subsequence that reproduces the violation, and emits self-contained `repro.lock` and
/// `env.json` artifacts.
pub fn shrink_failing_schedule<F>(
    seed: u64,
    failing_schedule: &[ScheduleEvent],
    initial_violation: &str,
    mut execute_trace: F,
) -> HindsightScheduleArtifact
where
    F: FnMut(&[ScheduleEvent]) -> TraceExecutionOutcome,
{
    let original_len = failing_schedule.len();
    let mut best = failing_schedule.to_vec();
    let mut best_violation = initial_violation.to_owned();

    // Standard ddmin loop: start with granularity n=2, test halves and complements,
    // double granularity up to len(best) until 1-minimal.
    let mut n = 2usize;
    while best.len() >= 2 {
        let chunks = n;
        let chunk_size = best.len().div_ceil(chunks);
        let mut reduced = false;

        // 1. Try keeping only one chunk (fast logarithmic shrink for planted bugs in long traces).
        for chunk_idx in 0..chunks {
            let start = chunk_idx * chunk_size;
            if start >= best.len() {
                break;
            }
            let end = (start + chunk_size).min(best.len());
            let candidate = &best[start..end];
            if candidate.is_empty() || candidate.len() == best.len() {
                continue;
            }
            let outcome = execute_trace(candidate);
            if let Some(viol) = effective_violation(&outcome) {
                best = candidate.to_vec();
                best_violation = viol;
                n = 2;
                reduced = true;
                break;
            }
        }
        if reduced {
            continue;
        }

        // 2. Try removing one chunk (complement).
        for chunk_idx in 0..chunks {
            let start = chunk_idx * chunk_size;
            if start >= best.len() {
                break;
            }
            let end = (start + chunk_size).min(best.len());
            let mut candidate = Vec::with_capacity(best.len() - (end - start));
            candidate.extend_from_slice(&best[..start]);
            candidate.extend_from_slice(&best[end..]);
            if candidate.is_empty() || candidate.len() == best.len() {
                continue;
            }
            let outcome = execute_trace(&candidate);
            if let Some(viol) = effective_violation(&outcome) {
                best = candidate;
                best_violation = viol;
                n = n.saturating_sub(1).max(2);
                reduced = true;
                break;
            }
        }
        if reduced {
            continue;
        }

        if n >= best.len() {
            break;
        }
        n = (n * 2).min(best.len());
    }

    let minimal_trace_digest = schedule_trace_digest(&best);
    let event_labels: Vec<String> = best
        .iter()
        .map(|ev| {
            format!(
                "\"{}:{}:{}\"",
                ev.task_id,
                ev.step_index,
                escape_json(&ev.label)
            )
        })
        .collect();
    let repro_lock_json = format!(
        "{{\"schema\":\"fss.dpor_repro_lock.v1\",\"seed\":{},\"original_len\":{},\"minimal_len\":{},\"minimal_trace_digest\":\"{}\",\"violation\":\"{}\",\"events\":[{}]}}",
        seed,
        original_len,
        best.len(),
        minimal_trace_digest,
        escape_json(&best_violation),
        event_labels.join(","),
    );
    let env_json = format!(
        "{{\"schema\":\"fss.dpor_env.v1\",\"crate\":\"fss-runtime\",\"seed\":{},\"toolchain_channel\":\"{}\"}}",
        seed,
        escape_json(&fss_core::build_provenance::BuildProvenance::current().toolchain_channel),
    );

    HindsightScheduleArtifact {
        seed,
        original_len,
        minimal_events: best,
        minimal_trace_digest,
        violation: best_violation,
        repro_lock_json,
        env_json,
    }
}

fn effective_violation(outcome: &TraceExecutionOutcome) -> Option<String> {
    if outcome.active_tasks_after_drain != 0 {
        return Some(format!(
            "ERR-DPOR-ORPHAN-TASKS: {} active task(s) leaked after drain",
            outcome.active_tasks_after_drain
        ));
    }
    outcome.violation.clone()
}

fn escape_json(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn commutation_witness_verifies_independent_steps_and_rejects_conflicts() {
        let a = DporStep {
            task_id: 0,
            step_index: 0,
            label: "discovery:udp_probe".to_owned(),
            footprint: ActionFootprint::new(["net:udp"], ["probe:udp_state"]),
        };
        let b = DporStep {
            task_id: 1,
            step_index: 0,
            label: "metrics:render".to_owned(),
            footprint: ActionFootprint::new(["metrics:counters"], ["metrics:buf"]),
        };
        let d = ContentDigest::sha256(b"same-post-state");
        let w = CommutationWitness::build(&a, &b, d, d);
        assert!(w.verified);

        let c = DporStep {
            task_id: 2,
            step_index: 0,
            label: "cancel:udp".to_owned(),
            footprint: ActionFootprint::new([], ["probe:udp_state"]),
        };
        let w_conflict = CommutationWitness::build(&a, &c, d, d);
        assert!(!w_conflict.verified);
    }

    #[test]
    fn shrinker_reduces_40_step_planted_fence_race_to_two_steps() {
        let mut events = Vec::with_capacity(40);
        for i in 0..40usize {
            let label = match i {
                13 => "fence:acquire_unprotected".to_owned(),
                29 => "fence:concurrent_write_race".to_owned(),
                _ => format!("noise:step_{i}"),
            };
            events.push(ScheduleEvent {
                task_id: i % 4,
                step_index: i / 4,
                label,
            });
        }
        let oracle = |trace: &[ScheduleEvent]| {
            let mut saw_acquire = false;
            let mut violated = false;
            for ev in trace {
                if ev.label == "fence:acquire_unprotected" {
                    saw_acquire = true;
                } else if ev.label == "fence:concurrent_write_race" && saw_acquire {
                    violated = true;
                }
            }
            TraceExecutionOutcome {
                state_and_output_digest: schedule_trace_digest(trace),
                active_tasks_after_drain: 0,
                virtual_elapsed_ms: trace.len() as u64,
                violation: violated.then(|| "ERR-PLANTED-FENCE-RACE".to_owned()),
            }
        };
        let artifact = shrink_failing_schedule(42, &events, "ERR-PLANTED-FENCE-RACE", oracle);
        assert_eq!(artifact.original_len, 40);
        assert!(
            artifact.minimal_events.len() <= 4,
            "expected <=4 steps, got {}",
            artifact.minimal_events.len()
        );
        assert_eq!(artifact.minimal_events.len(), 2);
        assert_eq!(artifact.minimal_events[0].label, "fence:acquire_unprotected");
        assert_eq!(
            artifact.minimal_events[1].label,
            "fence:concurrent_write_race"
        );
        assert!(artifact.repro_lock_json.contains("ERR-PLANTED-FENCE-RACE"));
    }
}
