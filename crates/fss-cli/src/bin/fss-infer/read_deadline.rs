#![forbid(unsafe_code)]
//! Remember the actual stop decision. Checking the time again after drain could
//! turn an ordinary custody failure into a spurious deadline.

use std::error::Error;
use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

/// Each immutable inspection owns one nonrenewing deadline across all its reads.
pub(crate) struct ReadDeadline {
    started: Instant,
    limit: Duration,
    observed: AtomicBool,
}

#[derive(Debug)]
struct ReadDeadlineExceeded(Option<Box<dyn Error>>);

impl fmt::Display for ReadDeadlineExceeded {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("retained read deadline reached, preserve custody and start a fresh authorized inspection\nrefusal_id=ERR-RETAINED-READ-DEADLINE-001\nsafe_retry=yes_after_refresh\ncoverage_credit=false")
    }
}

impl Error for ReadDeadlineExceeded {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        self.0.as_deref()
    }
}

impl ReadDeadline {
    pub(crate) fn start(limit: Duration) -> Self {
        Self {
            started: Instant::now(),
            limit,
            observed: AtomicBool::new(false),
        }
    }

    pub(crate) fn stopped(&self) -> bool {
        self.stop_at(self.elapsed())
    }

    /// Use the same invocation start for deadline checks and timing diagnostics.
    pub(crate) fn elapsed(&self) -> Duration {
        self.started.elapsed()
    }

    fn stop_at(&self, elapsed: Duration) -> bool {
        if elapsed >= self.limit {
            self.observed.store(true, Ordering::Release);
            true
        } else {
            self.observed.load(Ordering::Acquire)
        }
    }

    /// Check the owner's clock after the final bounded read, before the first
    /// export or output byte. Never invoke a caller callback after validation.
    pub(crate) fn admit_delivery(&self) -> Result<(), Box<dyn Error>> {
        if self.stopped() {
            return Err(Box::new(ReadDeadlineExceeded(None)));
        }
        Ok(())
    }

    /// Preserve the exact error type on every path where this probe never fired.
    pub(crate) fn finish<T>(&self, result: Result<T, Box<dyn Error>>) -> Result<T, Box<dyn Error>> {
        if !self.observed.load(Ordering::Acquire) {
            return result;
        }
        match result {
            Err(error) if error.is::<ReadDeadlineExceeded>() => Err(error),
            other => Err(Box::new(ReadDeadlineExceeded(other.err()))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io;

    #[test]
    fn stopped_reader_cannot_return_success() {
        let probe = ReadDeadline::start(Duration::ZERO);
        assert!(probe.stopped());
        let result = probe.finish(Ok("a late preview"));
        assert!(matches!(result, Err(e) if e.is::<ReadDeadlineExceeded>()));
    }

    #[test]
    fn final_read_crossing_the_deadline_releases_no_bytes() {
        let window = Duration::from_secs(1);
        let owner = ReadDeadline::start(window);
        let mut output = Vec::new();
        assert!(!owner.stop_at(window - Duration::from_nanos(1)));
        assert!(owner.stop_at(window));
        let result = owner.admit_delivery().map(|()| {
            output.extend_from_slice(b"late preview");
        });
        let error = owner.finish(result).err();
        assert!(output.is_empty());
        assert!(error.is_some_and(
            |e| e.source().is_none() && e.to_string().contains("coverage_credit=false")
        ));
    }

    #[test]
    fn only_an_observed_expiry_changes_the_failure_identity() -> Result<(), Box<dyn Error>> {
        let limit = Duration::from_secs(1);
        let probe = ReadDeadline::start(limit);
        assert!(!probe.stop_at(limit - Duration::from_nanos(1)));
        let missing = io::Error::from(io::ErrorKind::NotFound);
        let Err(unchanged) = probe.finish::<()>(Err(missing.into())) else {
            return Err("missing source accepted".into());
        };
        assert_eq!(
            unchanged.downcast_ref::<io::Error>().map(io::Error::kind),
            Some(io::ErrorKind::NotFound)
        );
        assert_eq!(probe.finish(Ok(42))?, 42);
        assert!(probe.stop_at(limit));
        assert!(probe.stop_at(Duration::ZERO));
        let Err(stopped) =
            probe.finish::<()>(Err(io::Error::from(io::ErrorKind::Interrupted).into()))
        else {
            return Err("deadline ignored".into());
        };
        assert!(stopped.is::<ReadDeadlineExceeded>());
        assert!(
            stopped
                .to_string()
                .lines()
                .any(|s| s == "refusal_id=ERR-RETAINED-READ-DEADLINE-001")
        );
        assert!(stopped.source().is_some_and(|e| e.is::<io::Error>()));
        Ok(())
    }
}
