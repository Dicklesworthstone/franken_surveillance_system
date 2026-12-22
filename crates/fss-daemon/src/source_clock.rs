#![forbid(unsafe_code)]
//! Sender clock progress for live RTSP pictures. Host arrival and presentation
//! clocks have independent origins. Only differences within each clock are used.

use fss_core::{CanonicalEncoder, CaptureInterval, ContentDigest, TimestampNs};

use crate::{CameraFrame, health::HealthTransition};

const POLICY: &str = "rtp_sender_clock_progress_v1";

#[derive(Clone, Copy)]
struct ClockPoint {
    sequence: u64,
    digest: ContentDigest,
    pts: i128,
    received: TimestampNs,
    // Host capture envelope accumulated since this high-water point. The
    // coverage payload commits it separately from the original clock receipt.
    window: CaptureInterval,
}

impl ClockPoint {
    fn encode(self, e: &mut CanonicalEncoder) {
        e.u64(self.sequence);
        e.digest(self.digest);
        e.i128(self.pts);
        e.i128(self.received.0);
    }
}

/// Keeps one high-water observation and one open blind interval per source.
#[derive(Default)]
pub(crate) struct SenderClock {
    generation: Option<u64>,
    high: Option<ClockPoint>,
    blind_from: Option<ClockPoint>,
    recovery_advances: u8,
    progressed: bool,
    admitted_since: Option<(u64, u64)>,
}

impl SenderClock {
    pub(crate) fn held(&self) -> bool {
        self.blind_from.is_some()
    }

    pub(crate) fn open_hold(&self) -> Option<CaptureInterval> {
        self.blind_from.map(|origin| origin.window)
    }

    pub(crate) fn progress_ns(&self) -> Option<i128> {
        self.high.map(|high| high.received.0)
    }

    pub(crate) fn ready(&self) -> bool {
        self.progressed && !self.held()
    }

    pub(crate) fn admits_frame(&self, frame: &CameraFrame) -> bool {
        self.ready()
            && self.admitted_since.is_none_or(|(generation, sequence)| {
                frame.stream_generation == generation && frame.sequence >= sequence
            })
    }

    /// Called only for an admitted source with sender-supplied media timestamps.
    /// Decode-order PTS inversions and duplicate timestamps inside the deadline
    /// do not establish clock loss. Reconnect starts a fresh owner.
    pub(crate) fn observe(
        &mut self,
        frame: &CameraFrame,
        contiguous: bool,
        stall_timeout_ms: u64,
    ) -> Option<HealthTransition> {
        if self.generation != Some(frame.stream_generation) {
            *self = Self {
                generation: Some(frame.stream_generation),
                ..Self::default()
            };
        }
        let point = ClockPoint {
            sequence: frame.sequence,
            digest: frame.source_digest,
            pts: frame.media_pts_ns,
            received: TimestampNs(frame.host_receive_ns),
            window: crate::health::capture_interval(frame),
        };
        if let Some(open) = &mut self.blind_from {
            open.window = open.window.hull(point.window);
        }
        let Some(mut previous) = self.high.filter(|_| contiguous) else {
            self.high = Some(point);
            self.progressed = false;
            self.recovery_advances = 0;
            return None;
        };
        previous.window = previous.window.hull(point.window);
        self.high = Some(previous);
        let timeout_ns = i128::from(stall_timeout_ms) * 1_000_000;
        let expired = point.received.0.saturating_sub(previous.received.0) > timeout_ns;
        // Evaluate expiration even on the first later forward PTS: a jump after a
        // continuously observed stall cannot retroactively certify the intervening time.
        let start = if expired && !self.held() {
            self.blind_from = Some(previous);
            Some(previous)
        } else {
            None
        };
        if expired {
            self.recovery_advances = 0;
        }
        let mut release = None;
        if point.pts > previous.pts {
            if !self.progressed {
                self.admitted_since = Some((frame.stream_generation, frame.sequence));
            }
            self.progressed = true;
            self.high = Some(point);
            if self.held() {
                self.recovery_advances += 1;
                if self.recovery_advances == 2 {
                    release = self.blind_from.take();
                    self.admitted_since = Some((frame.stream_generation, frame.sequence));
                    self.recovery_advances = 0;
                }
            }
        }
        let origin = start.or(release)?;
        let held = self.held();
        let reason = if held {
            "sender_clock_stalled"
        } else {
            "sender_clock_progress_restored"
        };
        let mut e = CanonicalEncoder::new();
        e.text("fss.daemon.sender_clock_transition.v1");
        e.text(POLICY);
        e.u64(stall_timeout_ms);
        e.text(frame.sensor_id.as_str());
        e.text(frame.stream_id.as_str());
        e.u64(frame.stream_generation);
        origin.encode(&mut e);
        previous.encode(&mut e);
        point.encode(&mut e);
        e.bool(held);
        e.text(reason);
        Some(HealthTransition {
            evidence: e.finish(),
            policy: POLICY,
            held,
            reason,
            blind_window: origin.window,
            releases_hold: !held,
        })
    }
}
