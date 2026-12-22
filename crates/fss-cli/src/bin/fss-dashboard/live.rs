#![forbid(unsafe_code)]
//! Live `fss-daemon` IPC subscription client (`query_live_daemon_status` + `SubscribeDeltas`)
//! and structured-concurrency [`LiveCockpitHub`] powering `fss-dashboard --live` and HTTP SSE.
//!
//! Semantic plane: `"projection"`.

use std::collections::VecDeque;
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use fss_core::contract_basis::reference_contract_basis;
use fss_core::{CanonicalDecode, PrincipalId};
use fss_daemon::query_live_daemon_status;
use fss_ipc::{
    DeltaEventSummary, DeltaSubscriptionItem, DeploymentChannel, DeploymentClient, IpcClient,
    IpcResponse, LiveDaemonStatus, StreamEndReason,
};

pub use super::live_model::{LiveCockpitFrame, LiveDeltaEntry};
pub use super::live_projection::assemble_live_frame;
use super::live_render::render_live_frame_json;
use super::{Lease, Options};

const MAX_RECENT_DELTAS: usize = 64;

/// A failed refresh replaces the previous frame for both HTTP and SSE readers.
pub(super) const LIVE_UNAVAILABLE: &str =
    r#"{"read_only":true,"state":"unavailable","reason":"resnapshot_required"}"#;

/// Only these fixed diagnostics can cross the CLI boundary. I/O errors may
/// include private paths, server-supplied text or other deployment details.
#[derive(Debug)]
pub(super) enum LiveReadFailure {
    IncompleteHistory,
    ProjectionUnavailable,
}

impl std::fmt::Display for LiveReadFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::IncompleteHistory => {
                "live delta history is incomplete. Resnapshot before requesting more events."
            }
            Self::ProjectionUnavailable => {
                "live events could not be matched to a readable projection. Check the retained snapshot and journal."
            }
        })
    }
}

impl std::error::Error for LiveReadFailure {}

fn live_principal() -> io::Result<PrincipalId> {
    PrincipalId::parse("principal:local-operator")
        .map_err(|err| io::Error::other(format!("invalid operator principal: {err}")))
}

fn query_status_on_client(client: &mut IpcClient) -> Option<LiveDaemonStatus> {
    let req_id = client.next_request_id();
    match client.query_live_status(req_id, true, true) {
        Ok(IpcResponse::LiveStatus(status)) => Some(status),
        _ => None,
    }
}

fn decode_delta_summary(
    commit_sequence: u64,
    summary_canonical: &[u8],
) -> (String, String, String) {
    match DeltaEventSummary::from_canonical_bytes(summary_canonical) {
        Ok(s) => (
            format!("{:?}", s.delta_class),
            format!("{:?}", s.priority),
            s.summary,
        ),
        Err(_) => (
            "MaterialState".to_owned(),
            "Normal".to_owned(),
            format!("commit_seq={commit_sequence}"),
        ),
    }
}

/// Connects to `fss-daemon` (or falls back read-only), optionally awaits `once_events` live
/// `SubscribeDeltas` notifications, and returns the assembled [`LiveCockpitFrame`].
pub fn collect_live_frame(options: &Options, lease: &Lease) -> io::Result<LiveCockpitFrame> {
    lease.check()?;
    let cancelled = || lease.check().is_err();
    let root = options
        .root
        .as_ref()
        .ok_or_else(|| io::Error::other("live mode requires --root"))?;
    let site = options
        .site
        .as_deref()
        .ok_or_else(|| io::Error::other("live mode requires --site"))?;
    let principal = live_principal()?;
    let basis = reference_contract_basis();

    let live_probe = query_live_daemon_status(root, Some(site), principal.clone());
    let channel = DeploymentClient::connect_or_direct_with_capabilities(
        root,
        site,
        &basis,
        principal,
        vec!["CAP-OBSERVE-STATUS-001".to_owned()],
    );

    let (descriptor, mut status, mut client) = match (live_probe, channel) {
        (Ok((desc, st)), Ok(DeploymentChannel::LiveDaemon(ipc))) => (desc, st, ipc),
        (Err(err), _) => {
            return assemble_live_frame(
                root,
                site,
                None,
                Some(format!("daemon offline ({err})")),
                &[],
                0,
                0,
                None,
                &cancelled,
            )
            .map_err(|_| io::Error::other(LiveReadFailure::ProjectionUnavailable));
        }
        (
            _,
            Ok(DeploymentChannel::OfflineDirect {
                fallback_reason, ..
            }),
        ) => {
            return assemble_live_frame(
                root,
                site,
                None,
                Some(fallback_reason),
                &[],
                0,
                0,
                None,
                &cancelled,
            )
            .map_err(|_| io::Error::other(LiveReadFailure::ProjectionUnavailable));
        }
        (_, Err(err)) => {
            return Err(io::Error::other(format!(
                "live IPC security/handshake error: {err}"
            )));
        }
    };

    let target_events = options.once_events.unwrap_or(0);
    let mut cursor = status.head_commit_sequence;
    let mut recent: VecDeque<LiveDeltaEntry> = VecDeque::new();
    let mut deltas_received = 0u64;
    let mut max_latency_ms = 0u64;
    let mut last_latency_ms = None;

    while deltas_received < target_events && lease.check().is_ok() {
        let remaining_target = target_events.saturating_sub(deltas_received);
        let batch_cap = u32::try_from(remaining_target.min(64)).unwrap_or(64);
        let req_id = client.next_request_id();
        let wait_started = Instant::now();
        let mut end_reason = None;
        match client.subscribe_deltas(req_id, cursor, batch_cap) {
            Ok(sub) => {
                for item in sub {
                    let received_at = Instant::now();
                    match item {
                        Ok(DeltaSubscriptionItem::Event {
                            commit_sequence,
                            delta_digest,
                            summary_canonical,
                            ..
                        }) => {
                            let elapsed_ms = u64::try_from(
                                received_at
                                    .saturating_duration_since(wait_started)
                                    .as_millis(),
                            )
                            .unwrap_or(u64::MAX);
                            let (delta_class, priority, summary) =
                                decode_delta_summary(commit_sequence, &summary_canonical);
                            cursor = cursor.max(commit_sequence);
                            deltas_received = deltas_received.saturating_add(1);
                            max_latency_ms = max_latency_ms.max(elapsed_ms);
                            last_latency_ms = Some(elapsed_ms);
                            if recent.len() >= MAX_RECENT_DELTAS {
                                recent.pop_front();
                            }
                            recent.push_back(LiveDeltaEntry {
                                commit_sequence,
                                delta_digest: delta_digest.to_text(),
                                delta_class,
                                priority,
                                summary,
                                latency_ms: Some(elapsed_ms),
                            });
                            // Consume StreamEnd even when the event target is met. It carries
                            // continuation validity and must not leak into the next RPC.
                        }
                        Ok(DeltaSubscriptionItem::End { reason, .. }) => {
                            end_reason = Some(reason);
                            break;
                        }
                        Err(_) => return Err(io::Error::other(LiveReadFailure::IncompleteHistory)),
                    }
                }
            }
            Err(_) => return Err(io::Error::other(LiveReadFailure::IncompleteHistory)),
        }
        if !matches!(
            end_reason,
            Some(StreamEndReason::Completed | StreamEndReason::BatchLimitReached)
        ) {
            return Err(io::Error::other(LiveReadFailure::IncompleteHistory));
        }
        if let Some(refreshed) = query_status_on_client(&mut client) {
            status = refreshed;
        }
    }

    if let Some(refreshed) = query_status_on_client(&mut client) {
        status = refreshed;
    }

    let recent_vec: Vec<LiveDeltaEntry> = recent.into_iter().collect();
    assemble_live_frame(
        root,
        site,
        Some((&descriptor, &status)),
        None,
        &recent_vec,
        deltas_received,
        max_latency_ms,
        last_latency_ms,
        &cancelled,
    )
    .map_err(|_| io::Error::other(LiveReadFailure::ProjectionUnavailable))
}

/// Shared lock-free broadcast hub feeding `/api/live` and `/api/live/stream` (SSE) inside a
/// structured `std::thread::scope` without detached threads or polling storms.
pub struct LiveCockpitHub {
    state: Mutex<LiveHubState>,
    notify: Condvar,
    shutdown: AtomicBool,
}

struct LiveHubState {
    generation: u64,
    latest_json: String,
}

impl LiveCockpitHub {
    /// Creates a new [`LiveCockpitHub`] initialized with `initial_json`.
    #[must_use]
    pub fn new(initial_json: String) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(LiveHubState {
                generation: 1,
                latest_json: initial_json,
            }),
            notify: Condvar::new(),
            shutdown: AtomicBool::new(false),
        })
    }

    fn refresh(&self, result: io::Result<LiveCockpitFrame>) {
        self.publish(match result {
            Ok(frame) => render_live_frame_json(&frame),
            Err(_) => LIVE_UNAVAILABLE.to_owned(),
        });
    }

    /// Publishes a replacement or explicit unavailability to every reader.
    fn publish(&self, next_json: String) {
        let Ok(mut guard) = self.state.lock() else {
            self.signal_shutdown();
            return;
        };
        if guard.latest_json != next_json {
            guard.generation = guard.generation.saturating_add(1);
            guard.latest_json = next_json;
            self.notify.notify_all();
        }
    }

    /// Returns `(generation, latest_json)` for immediate `/api/live` or initial SSE delivery.
    #[must_use]
    pub fn snapshot(&self) -> (u64, String) {
        match self.state.lock() {
            Ok(guard) => (guard.generation, guard.latest_json.clone()),
            Err(_) => self.invalid_snapshot(),
        }
    }

    fn invalid_snapshot(&self) -> (u64, String) {
        self.signal_shutdown();
        (0, LIVE_UNAVAILABLE.to_owned())
    }

    /// Blocks cooperatively up to `timeout` until `generation > last_seen` or shutdown triggers.
    #[must_use]
    pub fn wait_next(&self, last_seen: u64, timeout: Duration) -> Option<(u64, String)> {
        let Ok(mut guard) = self.state.lock() else {
            return Some(self.invalid_snapshot());
        };
        if guard.generation > last_seen {
            return Some((guard.generation, guard.latest_json.clone()));
        }
        if self.shutdown.load(Ordering::Acquire) {
            return None;
        }
        let Ok((updated, _)) = self.notify.wait_timeout(guard, timeout) else {
            return Some(self.invalid_snapshot());
        };
        guard = updated;
        if guard.generation > last_seen {
            Some((guard.generation, guard.latest_json.clone()))
        } else {
            None
        }
    }

    /// Signals cooperative shutdown and wakes all SSE/subscriber waiters immediately.
    pub fn signal_shutdown(&self) {
        self.shutdown.store(true, Ordering::Release);
        self.notify.notify_all();
    }

    /// Returns `true` once shutdown has been signaled.
    #[must_use]
    pub fn is_shutdown(&self) -> bool {
        self.shutdown.load(Ordering::Acquire)
    }
}

#[cfg(all(test, panic = "unwind"))]
#[test]
fn interrupted_live_publication_retires_the_previous_snapshot() {
    let hub = LiveCockpitHub::new("prior".to_owned());
    assert_eq!(hub.snapshot().0, 1);
    let interrupted = std::panic::catch_unwind(|| {
        if let Ok(_guard) = hub.state.lock() {
            std::panic::resume_unwind(Box::new(()));
        }
    });
    assert!(interrupted.is_err());
    let unavailable = (0, LIVE_UNAVAILABLE.to_owned());
    assert_eq!(hub.wait_next(1, Duration::ZERO), Some(unavailable.clone()));
    assert!(hub.is_shutdown());
    assert_eq!(hub.snapshot(), unavailable);
}

/// Runs the cooperative `SubscribeDeltas` watcher loop inside a scoped worker thread until
/// `hub.is_shutdown()` or `lease.check()` expires.
pub fn run_delta_watcher_loop(options: &Options, lease: &Lease, hub: &LiveCockpitHub) {
    let cancelled = || hub.is_shutdown() || lease.check().is_err();
    let Some(root) = options.root.as_deref() else {
        hub.publish(LIVE_UNAVAILABLE.to_owned());
        return;
    };
    let Some(site) = options.site.as_deref() else {
        hub.publish(LIVE_UNAVAILABLE.to_owned());
        return;
    };
    let Ok(principal) = live_principal() else {
        hub.publish(LIVE_UNAVAILABLE.to_owned());
        return;
    };
    let basis = reference_contract_basis();
    let Ok(runtime) = asupersync::runtime::RuntimeBuilder::current_thread().build() else {
        hub.publish(LIVE_UNAVAILABLE.to_owned());
        return;
    };

    while !hub.is_shutdown() && lease.check().is_ok() {
        // A new connection can be a different recorder generation at the
        // same commit. Never attach prior summaries to this snapshot.
        let mut recent = VecDeque::<LiveDeltaEntry>::new();
        let (mut deltas_received, mut max_latency_ms, mut last_latency_ms) = (0u64, 0u64, None);
        let live_probe = query_live_daemon_status(root, Some(site), principal.clone());
        let channel = DeploymentClient::connect_or_direct_with_capabilities(
            root,
            site,
            &basis,
            principal.clone(),
            vec!["CAP-OBSERVE-STATUS-001".to_owned()],
        );
        let (descriptor, mut status, mut client) = match (live_probe, channel) {
            (Ok((desc, st)), Ok(DeploymentChannel::LiveDaemon(ipc))) => (desc, st, ipc),
            (Err(err), _) => {
                let rows: Vec<_> = recent.iter().cloned().collect();
                hub.refresh(assemble_live_frame(
                    root,
                    site,
                    None,
                    Some(format!("daemon offline ({err})")),
                    &rows,
                    deltas_received,
                    max_latency_ms,
                    last_latency_ms,
                    &cancelled,
                ));
                if hub.is_shutdown() || lease.check().is_err() {
                    break;
                }
                cooperative_asupersync_sleep(&runtime, hub, lease, Duration::from_millis(200));
                continue;
            }
            (
                _,
                Ok(DeploymentChannel::OfflineDirect {
                    fallback_reason, ..
                }),
            ) => {
                let rows: Vec<_> = recent.iter().cloned().collect();
                hub.refresh(assemble_live_frame(
                    root,
                    site,
                    None,
                    Some(fallback_reason),
                    &rows,
                    deltas_received,
                    max_latency_ms,
                    last_latency_ms,
                    &cancelled,
                ));
                if hub.is_shutdown() || lease.check().is_err() {
                    break;
                }
                cooperative_asupersync_sleep(&runtime, hub, lease, Duration::from_millis(200));
                continue;
            }
            (_, Err(_)) => {
                hub.publish(LIVE_UNAVAILABLE.to_owned());
                if hub.is_shutdown() || lease.check().is_err() {
                    break;
                }
                cooperative_asupersync_sleep(&runtime, hub, lease, Duration::from_millis(250));
                continue;
            }
        };

        let mut cursor = status.head_commit_sequence;
        let init_rows: Vec<_> = recent.iter().cloned().collect();
        hub.refresh(assemble_live_frame(
            root,
            site,
            Some((&descriptor, &status)),
            None,
            &init_rows,
            deltas_received,
            max_latency_ms,
            last_latency_ms,
            &cancelled,
        ));

        while !hub.is_shutdown() && lease.check().is_ok() {
            let req_id = client.next_request_id();
            let wait_started = Instant::now();
            let mut reconnect = false;
            match client.subscribe_deltas(req_id, cursor, 64) {
                Ok(sub) => {
                    for item in sub {
                        match item {
                            Ok(DeltaSubscriptionItem::Event {
                                commit_sequence,
                                delta_digest,
                                summary_canonical,
                                ..
                            }) => {
                                let elapsed_ms = u64::try_from(wait_started.elapsed().as_millis())
                                    .unwrap_or(u64::MAX);
                                let (delta_class, priority, summary) =
                                    decode_delta_summary(commit_sequence, &summary_canonical);
                                cursor = cursor.max(commit_sequence);
                                deltas_received = deltas_received.saturating_add(1);
                                max_latency_ms = max_latency_ms.max(elapsed_ms);
                                last_latency_ms = Some(elapsed_ms);
                                if recent.len() >= MAX_RECENT_DELTAS {
                                    recent.pop_front();
                                }
                                recent.push_back(LiveDeltaEntry {
                                    commit_sequence,
                                    delta_digest: delta_digest.to_text(),
                                    delta_class,
                                    priority,
                                    summary,
                                    latency_ms: Some(elapsed_ms),
                                });
                                // Render each arrival promptly while the bounded stream stays
                                // attached. Refresh status on this client only after StreamEnd.
                                let rows: Vec<_> = recent.iter().cloned().collect();
                                hub.refresh(assemble_live_frame(
                                    root,
                                    site,
                                    Some((&descriptor, &status)),
                                    None,
                                    &rows,
                                    deltas_received,
                                    max_latency_ms,
                                    last_latency_ms,
                                    &cancelled,
                                ));
                            }
                            Ok(DeltaSubscriptionItem::End { reason, .. }) => {
                                if matches!(
                                    reason,
                                    StreamEndReason::DaemonShuttingDown
                                        | StreamEndReason::Cancelled
                                        | StreamEndReason::CursorStale
                                ) {
                                    reconnect = true;
                                }
                                break;
                            }
                            Err(_) => {
                                reconnect = true;
                                break;
                            }
                        }
                    }
                }
                Err(_) => reconnect = true,
            }
            if reconnect {
                hub.publish(LIVE_UNAVAILABLE.to_owned());
                break;
            }
            let Some(refreshed) = query_status_on_client(&mut client) else {
                hub.publish(LIVE_UNAVAILABLE.to_owned());
                break;
            };
            // A standing receipt can change with no new ledger commit. Check it
            // at each bounded StreamEnd. Only events advance the follow cursor.
            status = refreshed;
            let rows: Vec<_> = recent.iter().cloned().collect();
            hub.refresh(assemble_live_frame(
                root,
                site,
                Some((&descriptor, &status)),
                None,
                &rows,
                deltas_received,
                max_latency_ms,
                last_latency_ms,
                &cancelled,
            ));
        }
    }
}

fn cooperative_asupersync_sleep(
    runtime: &asupersync::runtime::Runtime,
    hub: &LiveCockpitHub,
    lease: &Lease,
    total: Duration,
) {
    runtime.block_on(async {
        let Some(cx) = asupersync::Cx::current() else {
            return;
        };
        let slice = Duration::from_millis(20);
        let mut remaining = total;
        while !remaining.is_zero()
            && !hub.is_shutdown()
            && lease.check().is_ok()
            && !cx.is_cancel_requested()
        {
            let wait = remaining.min(slice);
            if fss_runtime::asupersync_ops::CxTimerBoundary::sleep(&cx, wait)
                .await
                .is_err()
            {
                break;
            }
            remaining = remaining.saturating_sub(wait);
        }
    });
}
