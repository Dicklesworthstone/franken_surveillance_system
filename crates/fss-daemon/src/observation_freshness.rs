#![forbid(unsafe_code)]
//! Read-time validity of a completed supervisor observation (process-local, never persisted).

use std::time::{Duration, Instant};

/// Remaining observation lifetime measured at tick entry, before potentially slow I/O.
/// The host-receive clock and the monotonic process clock have independent origins.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ObservationFreshness {
    tick_start: Instant,
    progress_ns: Option<i128>,
    remaining: Option<Duration>,
}

impl ObservationFreshness {
    pub(crate) fn new(
        tick_start: Instant,
        assessed_ns: i128,
        progress_ns: Option<i128>,
        stall_timeout_ms: u64,
    ) -> Self {
        let budget = Duration::from_millis(stall_timeout_ms);
        let remaining = match progress_ns {
            Some(received_ns) => {
                source_age(received_ns, assessed_ns).and_then(|age| budget.checked_sub(age))
            }
            None => Some(budget),
        };
        Self {
            tick_start,
            progress_ns,
            remaining,
        }
    }

    /// Reassessing the same source position can shorten, but cannot renew, its lifetime.
    pub(crate) fn retain_source_deadline(&mut self, previous: Self) {
        if self.progress_ns.is_some() && self.progress_ns == previous.progress_ns {
            self.remaining = self.remaining.and_then(|current| {
                let elapsed = self
                    .tick_start
                    .checked_duration_since(previous.tick_start)?;
                Some(current.min(previous.remaining?.checked_sub(elapsed)?))
            });
        }
    }

    pub(crate) fn current_at(self, read_at: Instant) -> bool {
        self.remaining.is_some_and(|remaining| {
            read_at
                .checked_duration_since(self.tick_start)
                .is_some_and(|age| age <= remaining)
        })
    }
}

pub(crate) fn source_is_current(
    received_ns: i128,
    assessed_ns: i128,
    stall_timeout_ms: u64,
) -> bool {
    source_age(received_ns, assessed_ns)
        .is_some_and(|age| age <= Duration::from_millis(stall_timeout_ms))
}

fn source_age(received_ns: i128, assessed_ns: i128) -> Option<Duration> {
    let ns = u128::try_from(assessed_ns.checked_sub(received_ns)?).ok()?;
    Some(Duration::new(
        u64::try_from(ns / 1_000_000_000).ok()?,
        (ns % 1_000_000_000) as u32,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_cannot_renew_source_age_or_spend_tick_work_twice() {
        let start = Instant::now();
        let at = |ns| start + Duration::from_nanos(ns);
        let previous_frame = -2_000_000_000;
        let first = ObservationFreshness::new(
            start,
            previous_frame + 750_000_000,
            Some(previous_frame),
            1000,
        );
        assert!(first.current_at(at(250_000_000)));
        assert!(!first.current_at(at(250_000_001)));
        // A later idle tick starts at +200ms with the same source high-water.
        let idle = ObservationFreshness::new(
            at(200_000_000),
            previous_frame + 950_000_000,
            Some(previous_frame),
            1000,
        );
        assert!(idle.current_at(at(250_000_000)));
        assert!(!idle.current_at(at(250_000_001)));
        assert!(!idle.current_at(start));
        // A repeated host-clock reading still cannot extend the original monotonic deadline.
        let mut stalled_clock =
            ObservationFreshness::new(at(200_000_000), previous_frame, Some(previous_frame), 1000);
        stalled_clock.retain_source_deadline(first);
        assert!(stalled_clock.current_at(at(250_000_000)));
        assert!(!stalled_clock.current_at(at(250_000_001)));
        // A frame admitted during the new tick renews the source window.
        let recovered = ObservationFreshness::new(at(500_000_000), 42, Some(42), 1000);
        assert!(recovered.current_at(at(1_500_000_000)));
    }

    #[test]
    fn inactive_states_age_with_the_tick_and_invalid_source_times_refuse() {
        let start = Instant::now();
        let idle = ObservationFreshness::new(start, i128::MIN, None, 500);
        assert!(idle.current_at(start + Duration::from_millis(500)));
        assert!(!idle.current_at(start + Duration::from_millis(501)));
        for (assessed, progress) in [(0, 1), (1_000_001, 0), (i128::MAX, i128::MIN)] {
            assert!(
                !ObservationFreshness::new(start, assessed, Some(progress), 1).current_at(start)
            );
        }
        assert!(ObservationFreshness::new(start, 0, Some(0), u64::MAX).current_at(start));
        assert!(source_is_current(-1, 999_999, 1));
        assert!(!source_is_current(-1, 1_000_000, 1));
        assert!(!source_is_current(1, 0, u64::MAX));
        assert!(!source_is_current(i128::MIN, i128::MAX, u64::MAX));
    }
}
