#![forbid(unsafe_code)]
//! Bounded native execution. The recorder, not this presentation loop, owns retry semantics.

use std::collections::BTreeMap;
use std::io::{self, Write};
use std::time::{Duration, Instant};

use fss_cli::agent_json::{array, object, string};
use fss_core::region::{ContextAuthority, RootAuthoritySpec};
use fss_core::{BudgetVector, OperationId};
use fss_object::{MAX_MANIFEST_CHILDREN, SpoolLimits};
use fss_publication::{
    LocalPublicationLimits, LocalRootPublisher, PublishCancellation, PublishCutPoint,
};
use fss_reference::ReplayCx;
use fss_reference::http_reconnect_history::{DurableReconnectStep, HistoryError};
use fss_reference::ingest::http_archive::HttpWirePin;
use fss_reference::ingest::http_archive::recovery::HttpWireRecoveryKey;
use fss_reference::ingest::http_camera::{
    HttpCameraAuthority, HttpCameraDenial, HttpCameraOperation, HttpCameraRoute,
};
use fss_reference::ingest::http_reconnect::{HttpReconnectOutcome, HttpReconnectStop};
use fss_reference::ingest::http_reconnect_recording::{
    HttpReconnectBoundary, HttpReconnectRecordingError, HttpReconnectRecordingStep,
};
use fss_reference::ingest::http_recording::HttpRecordingAccess;

use super::plan::{FORMAT, Options, RESERVE, reservation_json};
use super::{decode, privacy};

#[path = "driver_receipt.rs"]
mod receipt;
#[path = "recording.rs"]
mod recording;
#[path = "storage_lease.rs"]
mod storage_lease;
pub(super) use receipt::CaptureReceipt;
use recording::{Boundary, Recording, history_pin_json};

const STORAGE_CAPS: [&str; 4] = [
    "CAP-READ-MEDIA-001",
    "CAP-OBJECT-STAGE-001",
    "CAP-OBJECT-PUBLISH-001",
    "CAP-RETENTION-COMMIT-001",
];

/// Bound EINTR retries and write sizes; flushing is a sink acknowledgement, not durability proof.
pub(super) fn write_bounded(out: &mut impl Write, mut bytes: &[u8]) -> io::Result<()> {
    let mut interrupts = 0;
    while !bytes.is_empty() {
        let count = bytes.len().min(4096);
        match out.write(&bytes[..count]) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(n) if n <= count => {
                bytes = &bytes[n..];
                interrupts = 0;
            }
            Ok(_) => return Err(io::ErrorKind::InvalidData.into()),
            Err(e) if e.kind() == io::ErrorKind::Interrupted && interrupts < 7 => interrupts += 1,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}
struct Transcript<'a, W> {
    out: &'a mut W,
    used: usize,
    maximum: usize,
    sequence: u64,
    io_failed: bool,
}
impl<W: Write> Transcript<'_, W> {
    fn emit(&mut self, kind: &str, detail: String, terminal: bool) -> Result<(), Failure> {
        // A failed write may have exposed a partial row; a failed flush leaves acknowledgement
        // indeterminate. Neither permits another row, including the terminal report, on this sink.
        if self.io_failed {
            return Err(Failure::Output);
        }
        let row = object(&[
            ("format", string(FORMAT)),
            ("sequence", self.sequence.to_string()),
            ("kind", string(kind)),
            ("detail", detail),
        ]) + "\n";
        let limit = self
            .maximum
            .saturating_sub(if terminal { 0 } else { RESERVE });
        if row.len() > limit.saturating_sub(self.used) {
            return Err(Failure::Output);
        }
        self.used += row.len();
        if write_bounded(self.out, row.as_bytes())
            .and_then(|()| self.out.flush())
            .is_err()
        {
            self.io_failed = true;
            return Err(Failure::Output);
        }
        self.sequence += 1;
        Ok(())
    }
}

/// The owner's only time source. Every admission `now_ns`, live lease check and wait reads it,
/// so a test can drive the lease explicitly instead of racing wall time. Production uses
/// [`WallClock`]; nothing here is global.
pub(super) trait CaptureClock {
    /// Monotone nanoseconds since the owner started; `None` when not representable.
    fn now_ns(&self) -> Option<u64>;
    /// Wait after a `Pending` poll for peer progress, for at most `bound_ns` of the lease left.
    fn await_peer(&self, bound_ns: u64);
    /// Wait out `ns` of a retry backoff; the caller already capped it by the lease left.
    fn sleep(&self, ns: u64);
}
impl<C: CaptureClock + ?Sized> CaptureClock for &C {
    fn now_ns(&self) -> Option<u64> {
        (**self).now_ns()
    }
    fn await_peer(&self, bound_ns: u64) {
        (**self).await_peer(bound_ns);
    }
    fn sleep(&self, ns: u64) {
        (**self).sleep(ns);
    }
}
/// Wall time from the instant the owner is constructed.
pub(super) struct WallClock(Instant);
impl WallClock {
    pub(super) fn start() -> Self {
        Self(Instant::now())
    }
}
impl CaptureClock for WallClock {
    fn now_ns(&self) -> Option<u64> {
        u64::try_from(self.0.elapsed().as_nanos()).ok()
    }
    fn await_peer(&self, bound_ns: u64) {
        self.sleep(bound_ns.min(1_000_000));
    }
    fn sleep(&self, ns: u64) {
        if ns > 0 {
            let _ = fss_runtime::asupersync_ops::CxTimerBoundary::sleep_bounded_sync(
                Duration::from_nanos(ns),
                Duration::from_millis(1),
                || false,
            );
        }
    }
}

struct Owner<'a> {
    cx: &'a ReplayCx,
    authority: &'a ContextAuthority,
    routes: Vec<HttpCameraRoute>,
    clock: &'a dyn CaptureClock,
    deadline: u64,
}
impl Owner<'_> {
    fn now(&self) -> Result<u64, HttpCameraDenial> {
        let now = self.clock.now_ns().ok_or(HttpCameraDenial::Deadline)?;
        if now >= self.deadline {
            return Err(HttpCameraDenial::Deadline);
        }
        Ok(now)
    }
    fn live(&self, stage: &'static str) -> Result<(), HttpCameraDenial> {
        self.cx
            .checkpoint(stage)
            .map_err(|_| HttpCameraDenial::Cancelled)?;
        if self.authority.cancellation_reason.is_some() {
            return Err(HttpCameraDenial::Cancelled);
        }
        self.now()?;
        Ok(())
    }
    fn decode_authority(&self) -> Result<(), HttpCameraDenial> {
        self.live("capture_reconnect:decode")?;
        if !self.authority.has_capability("CAP-MEDIA-DECODE-001") {
            return Err(HttpCameraDenial::Unauthorized);
        }
        Ok(())
    }
    fn access(&self) -> Result<HttpRecordingAccess<'_>, HttpCameraDenial> {
        Ok(HttpRecordingAccess {
            now_ns: self.now()?,
            camera: self,
            storage: self,
        })
    }
    fn pause(&self, not_before: Option<u64>) -> Result<(), HttpCameraDenial> {
        self.live("capture_reconnect:wait")?;
        let now = self.now()?;
        let left = self.deadline - now;
        match not_before {
            None => self.clock.await_peer(left),
            Some(due) => self
                .clock
                .sleep(due.saturating_sub(now).min(10_000_000).min(left)),
        }
        self.live("capture_reconnect:wait")
    }
}
impl HttpCameraAuthority for Owner<'_> {
    fn checkpoint(
        &self,
        route: &HttpCameraRoute,
        operation: HttpCameraOperation,
        now: u64,
        deadline: u64,
    ) -> Result<(), HttpCameraDenial> {
        self.live("capture_reconnect:network")?;
        if !self.routes.contains(route)
            || deadline != self.deadline
            || now >= deadline
            || !self.authority.has_capability("CAP-ADAPTER-NET-001")
            || !STORAGE_CAPS
                .iter()
                .all(|cap| self.authority.has_capability(cap))
            || matches!(
                operation,
                HttpCameraOperation::Analyze | HttpCameraOperation::ReleaseResult
            )
        {
            return Err(HttpCameraDenial::Unauthorized);
        }
        Ok(())
    }
}
impl PublishCancellation for Owner<'_> {
    fn cancel_requested(&self, _: PublishCutPoint) -> bool {
        self.live("capture_reconnect:storage").is_err()
            || !STORAGE_CAPS
                .iter()
                .all(|cap| self.authority.has_capability(cap))
    }
}

#[derive(Debug)]
enum Failure {
    Source(HttpReconnectRecordingError),
    History(HistoryError),
    Authority(HttpCameraDenial),
    Output,
    FrameLimit,
    FrameShortfall { requested: u64, verified: u64 },
    Inconsistent,
    Stopped(HttpReconnectStop),
    Decode(decode::Failure),
}
impl From<HttpReconnectRecordingError> for Failure {
    fn from(e: HttpReconnectRecordingError) -> Self {
        Self::Source(e)
    }
}
impl From<HistoryError> for Failure {
    fn from(e: HistoryError) -> Self {
        Self::History(e)
    }
}
impl From<HttpCameraDenial> for Failure {
    fn from(e: HttpCameraDenial) -> Self {
        Self::Authority(e)
    }
}
impl Failure {
    fn code(&self) -> &'static str {
        match self {
            Self::Source(_) | Self::History(_) => "ERR-CAPTURE-RECONNECT-SOURCE-001",
            Self::Authority(_) => "ERR-CAPTURE-RECONNECT-AUTHORITY-001",
            Self::Output => "ERR-CAPTURE-RECONNECT-OUTPUT-001",
            Self::FrameLimit | Self::FrameShortfall { .. } | Self::Stopped(_) => {
                "ERR-CAPTURE-RECONNECT-LIMIT-001"
            }
            Self::Inconsistent => "ERR-CAPTURE-RECONNECT-STATE-001",
            Self::Decode(error) => error.code(),
        }
    }
    fn reason(&self) -> String {
        match self {
            Self::Source(e) => e.to_string(),
            Self::History(e) => e.to_string(),
            Self::Authority(e) => format!("owner authority refused: {e:?}"),
            Self::Output => "bounded transcript sink refused; preserve prior complete pins".into(),
            Self::FrameLimit => "per-generation frame allowance exhausted; not EOF".into(),
            Self::FrameShortfall {
                requested,
                verified,
            } => format!(
                "requested {requested} verified frames but retained {verified}; \
complete responses do not satisfy the frame target; no additional connection is authorized"
            ),
            Self::Inconsistent => {
                "source boundary or generation disagrees with the frozen plan".into()
            }
            Self::Stopped(reason) => format!("native reacquisition stopped: {reason:?}"),
            Self::Decode(error) => error.to_string(),
        }
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum End {
    FinalResponseComplete,
    RequestedCount,
}
#[derive(Default)]
struct Statistics {
    frames: u64,
    // A released original frame whose optional decode failed is recoverable through this key
    // and its durable prefix, not by silently retrying the network or widening the budget.
    decode_pending: Option<(u64, u64, [u8; 32])>,
    per_generation: BTreeMap<u64, u64>,
    // At most the explicitly reserved generation count, never a frame-sized history.
    prefixes: BTreeMap<u64, HttpWirePin>,
    boundaries: Vec<(Boundary, bool)>,
}

fn sha_bytes(bytes: [u8; 32]) -> String {
    format!(
        "sha256:{}",
        bytes.iter().map(|b| format!("{b:02x}")).collect::<String>()
    )
}
fn pin_json(pin: HttpWirePin) -> String {
    object(&[
        ("scope", string(&pin.scope.to_text())),
        ("head", string(&pin.head.to_text())),
        ("reads", pin.reads.to_string()),
        ("bytes", pin.bytes.to_string()),
    ])
}
fn boundary_json(boundary: HttpReconnectBoundary, released: bool) -> String {
    let receipt = boundary.source;
    let (outcome, reason) = match receipt.outcome {
        HttpReconnectOutcome::Complete => ("native_complete", "null".into()),
        HttpReconnectOutcome::ConnectFailed { reason, .. } => {
            ("connect_failed", string(&reason.to_string()))
        }
        HttpReconnectOutcome::SourceFailed(reason) => {
            ("source_failed", string(&reason.to_string()))
        }
    };
    object(&[
        ("connection", receipt.connection.to_string()),
        ("source", string(&sha_bytes(receipt.source.source))),
        ("generation", string(&receipt.source.generation.to_string())),
        ("outcome", string(outcome)),
        ("reason", reason),
        ("prefix", pin_json(boundary.prefix)),
        ("admitted_ns", string(&receipt.admitted_ns.to_string())),
        (
            "next_generation",
            receipt
                .next_source
                .map_or_else(|| "null".into(), |s| string(&s.generation.to_string())),
        ),
        (
            "retry_at_ns",
            receipt
                .retry_at_ns
                .map_or_else(|| "null".into(), |t| string(&t.to_string())),
        ),
        (
            "stop",
            receipt
                .stop
                .map_or_else(|| "null".into(), |s| string(&format!("{s:?}"))),
        ),
        ("received_bytes", receipt.totals.received_bytes.to_string()),
        ("frames_parsed", receipt.totals.frames.to_string()),
        ("peer_eof", receipt.totals.peer_eof.to_string()),
        ("released", released.to_string()),
        ("capture_continuity", "false".into()),
        ("durable_completion_root", "null".into()),
    ])
}
fn stopped(last: Option<&Boundary>) -> Result<End, Failure> {
    let boundary = last.ok_or(Failure::Inconsistent)?;
    match (boundary.complete(), boundary.stop()) {
        (true, Some(HttpReconnectStop::Complete | HttpReconnectStop::ConnectionsExhausted)) => {
            Ok(End::FinalResponseComplete)
        }
        (_, Some(reason)) => Err(Failure::Stopped(reason)),
        _ => Err(Failure::Inconsistent),
    }
}

/// Validate the caller's objective separately from the source's terminal observation.
/// This is a postcondition, never a retry decision or permission to spend another slot.
fn validate_completion(end: End, requested: Option<u64>, verified: u64) -> Result<End, Failure> {
    match (end, requested) {
        (End::FinalResponseComplete, None) => Ok(end),
        (End::RequestedCount, Some(wanted)) if wanted > 0 && verified == wanted => Ok(end),
        (End::FinalResponseComplete, Some(wanted)) if verified < wanted => {
            Err(Failure::FrameShortfall {
                requested: wanted,
                verified,
            })
        }
        // The live loop stops immediately after the requested frame's successful output.
        // Overshoot, an unsolicited count stop, or an EOF at that same count is inconsistent.
        _ => Err(Failure::Inconsistent),
    }
}

#[allow(clippy::too_many_arguments)]
fn drive<W: Write>(
    options: &Options,
    recording: &mut dyn Recording,
    publisher: &mut LocalRootPublisher,
    owner: &Owner<'_>,
    log: &mut Transcript<'_, W>,
    stats: &mut Statistics,
    mut decoder: Option<&mut decode::Decoder>,
    privacy: Option<&privacy::Context>,
) -> Result<End, Failure> {
    if options.storage_drain_ns != 0 && !options.recoverable {
        return Err(Failure::Inconsistent);
    }
    let storage = storage_lease::StorageLease::new(owner, options.storage_drain_ns)?;
    loop {
        let step = match recording.poll_step(publisher, storage.access()?)? {
            DurableReconnectStep::Source(step) => step,
            DurableReconnectStep::BoundaryPrepared(pin) => {
                let pending = recording
                    .history()
                    .and_then(|h| h.pending_boundary())
                    .filter(|p| p.pin() == pin && !p.published())
                    .ok_or(Failure::Inconsistent)?;
                let observation = pending.observation().clone();
                let generation = observation.scope().stream.generation;
                if stats.boundaries.len() >= options.generations.len()
                    || options.generations.get(stats.boundaries.len()).copied() != Some(generation)
                    || observation.connection() as usize != stats.boundaries.len() + 1
                {
                    return Err(Failure::Inconsistent);
                }
                stats.prefixes.insert(generation, observation.prefix());
                let boundary = Boundary::History(Box::new(observation), pin);
                let detail = object(&[
                    ("history_pin", history_pin_json(pin)),
                    ("boundary", boundary.json(false)),
                    ("publication", string("not_yet_confirmed")),
                ]);
                stats.boundaries.push((boundary, false));
                // The exact expected history root leaves before any history mutation.
                log.emit("history_prepared", detail, false)?;
                recording.commit_history(pin, publisher, storage.access()?)?;
                continue;
            }
            DurableReconnectStep::BoundaryDurable(pin) => {
                let (boundary, released) = stats.boundaries.last().ok_or(Failure::Inconsistent)?;
                if *released || boundary.history_pin() != Some(pin) {
                    return Err(Failure::Inconsistent);
                }
                log.emit(
                    "history_durable",
                    object(&[
                        ("history_pin", history_pin_json(pin)),
                        ("boundary", boundary.json(false)),
                        ("publication", string("durable")),
                        ("capture_continuity", "false".into()),
                    ]),
                    false,
                )?;
                // Output delays or damage never bypass the owner's second full verification.
                recording.release_history(pin, publisher, storage.access()?)?;
                stats.boundaries.last_mut().ok_or(Failure::Inconsistent)?.1 = true;
                continue;
            }
        };
        match step {
            HttpReconnectRecordingStep::Connected(basis) => {
                if !options.generations.contains(&basis.generation)
                    || basis.source != options.source.bytes()
                {
                    return Err(Failure::Inconsistent);
                }
                log.emit(
                    "connected",
                    object(&[
                        ("generation", string(&basis.generation.to_string())),
                        ("stream_continuity", "false".into()),
                    ]),
                    false,
                )?;
            }
            HttpReconnectRecordingStep::Advanced => {}
            HttpReconnectRecordingStep::Pending => storage.pause(None)?,
            HttpReconnectRecordingStep::Waiting { not_before_ns } => {
                storage.pause(Some(not_before_ns))?
            }
            HttpReconnectRecordingStep::WirePrepared(plan) => {
                let wire = plan.wire();
                let mut fields = vec![
                    ("generation", string(&wire.basis.generation.to_string())),
                    ("pin", pin_json(plan.expected_pin())),
                    ("publication", string("not_yet_confirmed")),
                ];
                if options.recoverable {
                    // Preserve the complete descriptor BEFORE storage. It grants no authority
                    // and can recover only bytes/metadata already staged by this exact attempt.
                    let key = HttpWireRecoveryKey::new(
                        recording.native().scope(),
                        recording.native().pin(),
                        wire,
                        plan.expected_pin(),
                    )
                    .and_then(|key| key.to_text())
                    .map_err(|error| {
                        Failure::Source(HttpReconnectRecordingError::Archive(error))
                    })?;
                    fields.push(("recovery_key", string(&key)));
                }
                log.emit("wire_prepared", object(&fields), false)?;
                // A sink delay never renews either lease. Explicit storage grace may publish a
                // retired read, but the unchanged camera authority cannot acknowledge or parse it.
                let committed = recording.commit_wire_step(plan, publisher, storage.access()?)?;
                stats
                    .prefixes
                    .insert(wire.basis.generation, recording.native().pin());
                log.emit(
                    "wire_durable",
                    object(&[
                        ("generation", string(&wire.basis.generation.to_string())),
                        ("pin", pin_json(recording.native().pin())),
                        (
                            "parser_acknowledged",
                            committed
                                .acknowledgement
                                .as_ref()
                                .map_or_else(|| "null".into(), |a| a.is_ok().to_string()),
                        ),
                    ]),
                    false,
                )?;
                if let Some(Err(error)) = committed.acknowledgement {
                    return Err(Failure::Source(HttpReconnectRecordingError::Source(error)));
                }
            }
            HttpReconnectRecordingStep::FrameReady(key) => {
                let generation = key.head().wire.generation;
                if key.ordinal() > options.per_slot_frames {
                    return Err(Failure::FrameLimit);
                }
                if !options.generations.contains(&generation) {
                    return Err(Failure::Inconsistent);
                }
                let frame = recording.take_frame_step(key, publisher, storage.access()?)?;
                stats.frames += 1;
                *stats.per_generation.entry(generation).or_default() += 1;
                let decoded = match (decoder.as_deref_mut(), privacy) {
                    (None, None) => None,
                    (Some(decoder), Some(privacy)) => {
                        stats.decode_pending =
                            Some((generation, key.ordinal(), key.encoded_sha256()));
                        let image = decoder
                            .decode(&frame, privacy.sensor(), || owner.decode_authority())
                            .map_err(Failure::Decode)?;
                        stats.decode_pending = None;
                        Some(image)
                    }
                    _ => return Err(Failure::Inconsistent),
                };
                // Original bytes remain private custody; only an authorized masked digest leaves.
                drop(frame);
                log.emit(
                    "frame_verified",
                    object(&[
                        ("generation", string(&generation.to_string())),
                        ("ordinal", key.ordinal().to_string()),
                        ("encoded_digest", string(&sha_bytes(key.encoded_sha256()))),
                        (
                            "response_header_digest",
                            string(&sha_bytes(key.head().header_sha256)),
                        ),
                        ("verification", string("original_source_mapping_reverified")),
                        (
                            "pixel_decode",
                            decoded.as_ref().map_or_else(
                                || "null".into(),
                                |image| privacy::frame_json(Some(image)),
                            ),
                        ),
                        ("coverage_certified", "false".into()),
                    ]),
                    false,
                )?;
                if options.stop_after == Some(stats.frames) {
                    return Ok(End::RequestedCount);
                }
            }
            HttpReconnectRecordingStep::BoundaryReady(boundary) => {
                if stats.boundaries.len() >= options.generations.len()
                    || options.generations.get(stats.boundaries.len()).copied()
                        != Some(boundary.source.source.generation)
                {
                    return Err(Failure::Inconsistent);
                }
                stats
                    .prefixes
                    .insert(boundary.source.source.generation, boundary.prefix);
                stats.boundaries.push((Boundary::Native(boundary), false));
                log.emit("boundary_verified", boundary_json(boundary, false), false)?;
                // A failed/blocked output or a vanished source prevents release AND next connect.
                recording.release_source_boundary(boundary, publisher, storage.access()?)?;
                let last = stats.boundaries.last_mut().ok_or(Failure::Inconsistent)?;
                last.1 = true;
            }
            HttpReconnectRecordingStep::Stopped => {
                return stopped(stats.boundaries.last().map(|b| &b.0));
            }
        }
    }
}

fn finish(
    options: &Options,
    recording: &dyn Recording,
    stats: &mut Statistics,
    result: &Result<End, Failure>,
    decoder: Option<&decode::Decoder>,
) -> String {
    let history = recording.history();
    let recording = recording.native();
    let totals = recording.totals();
    stats
        .prefixes
        .insert(recording.scope().stream.generation, recording.pin());
    let prefixes: Vec<_> = stats
        .prefixes
        .iter()
        .map(|(generation, pin)| {
            object(&[
                ("generation", string(&generation.to_string())),
                ("pin", pin_json(*pin)),
                (
                    "frames_taken",
                    stats
                        .per_generation
                        .get(generation)
                        .copied()
                        .unwrap_or(0)
                        .to_string(),
                ),
            ])
        })
        .collect();
    let boundaries: Vec<_> = stats
        .boundaries
        .iter()
        .map(|(b, released)| b.json(*released))
        .collect();
    let durable_bytes: u64 = stats.prefixes.values().map(|p| p.bytes).sum();
    let mut fields = vec![
        (
            "status",
            string(match result {
                Ok(End::FinalResponseComplete) => "final_response_complete",
                Ok(End::RequestedCount) => "requested_count_reached",
                Err(_) => "refused",
            }),
        ),
        ("approval_digest", string(&options.approval().to_text())),
        ("source", string(&options.source.to_text())),
        ("receive_clock", string(&options.receive_clock.to_text())),
        (
            "retention_evidence",
            string(&options.retention_evidence.to_text()),
        ),
        ("request_satisfied", result.is_ok().to_string()),
        ("capture_continuity", "false".into()),
        ("prefixes", array(&prefixes)),
        ("boundaries", array(&boundaries)),
        (
            "pending_wire",
            recording
                .pending_wire_plan()
                .map_or_else(|| "null".into(), |p| pin_json(p.expected_pin())),
        ),
        ("frames_taken", stats.frames.to_string()),
        ("frames_parsed", totals.frames.to_string()),
        ("connections_started", totals.slots_started.to_string()),
        ("connect_attempts", totals.connect_attempts.to_string()),
        (
            "responses_completed",
            totals.completed_connections.to_string(),
        ),
        ("received_bytes", totals.received_bytes.to_string()),
        ("sent_bytes", totals.sent_bytes.to_string()),
        ("durable_bytes", durable_bytes.to_string()),
        (
            "unpublished_received_bytes",
            totals
                .received_bytes
                .saturating_sub(durable_bytes)
                .to_string(),
        ),
        (
            "work",
            object(&[
                ("steps", recording.steps().to_string()),
                ("source", recording.source_work_used().to_string()),
                ("framing", totals.framing_work.to_string()),
                ("read_calls", totals.read_calls.to_string()),
                ("write_calls", totals.write_calls.to_string()),
            ]),
        ),
        (
            "error_code",
            result
                .as_ref()
                .err()
                .map_or_else(|| "null".into(), |e| string(e.code())),
        ),
        (
            "reason",
            result
                .as_ref()
                .err()
                .map_or_else(|| "null".into(), |e| string(&e.reason())),
        ),
        ("durable_completion_root", "null".into()),
        ("capture_time", string("unknown_receive_clock_only")),
        ("coverage_certified", "false".into()),
        ("event_published", "false".into()),
        ("qualification", string("implemented_not_qualified")),
    ];
    if options.storage_drain_ns != 0 {
        fields.push((
            "storage_drain",
            object(&[
                (
                    "maximum_extra_storage_ns",
                    options.storage_drain_ns.to_string(),
                ),
                ("network_deadline_ns", options.timeout_ns.to_string()),
                ("network_extended", "false".into()),
                ("decode_extended", "false".into()),
                ("budgets_refilled", "false".into()),
            ]),
        ));
    }
    if let Some(requested) = options.stop_after {
        fields.push(("requested_frames", requested.to_string()));
        fields.push((
            "frames_shortfall",
            requested.saturating_sub(stats.frames).to_string(),
        ));
    }
    if let Some(history) = history {
        fields.push((
            "durable_history",
            object(&[
                ("session", string(&options.approval().to_text())),
                (
                    "last_durable",
                    history
                        .history_pin()
                        .map_or_else(|| "null".into(), history_pin_json),
                ),
                (
                    "pending_boundary",
                    history.pending_boundary().map_or_else(
                        || "null".into(),
                        |pending| {
                            object(&[
                                ("history_pin", history_pin_json(pending.pin())),
                                ("publication_acknowledged", pending.published().to_string()),
                            ])
                        },
                    ),
                ),
                ("work_used", history.history_work_used().to_string()),
                (
                    "work_remaining",
                    history.history_work_remaining().to_string(),
                ),
                ("current_prefix_separate", "true".into()),
                ("resume_network", "false".into()),
            ]),
        ));
    }
    if let Some(decoder) = decoder {
        fields.push((
            "native_decode",
            object(&[
                ("frames_decoded", decoder.frames().to_string()),
                ("pixels_reconstructed", decoder.pixels().to_string()),
                ("work_used", decoder.used().to_string()),
                ("work_remaining", decoder.remaining().to_string()),
                (
                    "pending_frame",
                    stats.decode_pending.map_or_else(
                        || "null".into(),
                        |(generation, ordinal, encoded)| {
                            object(&[
                                ("generation", string(&generation.to_string())),
                                ("ordinal", ordinal.to_string()),
                                ("encoded_digest", string(&sha_bytes(encoded))),
                                ("custody", string("retained_original_prefix")),
                            ])
                        },
                    ),
                ),
                ("pixels_emitted", "false".into()),
            ]),
        ));
    }
    object(&fields)
}

pub(super) fn capture<W: Write>(options: &Options, out: &mut W) -> Result<bool, &'static str> {
    capture_receipt(options, out).map(|receipt| receipt.request_satisfied)
}

/// Execute the same native capture and transcript with a typed, bounded final observation.
/// The observation is available only after terminal output is acknowledged. It grants no
/// read, decode, inference, retention, or new acquisition authority.
pub(super) fn capture_receipt<W: Write>(
    options: &Options,
    out: &mut W,
) -> Result<CaptureReceipt, &'static str> {
    capture_receipt_with(options, out, WallClock::start)
}

fn storage_limits(options: &Options) -> LocalPublicationLimits {
    LocalPublicationLimits::new(
        8192 + options
            .history_work
            .map_or(0, |_| options.generations.len()),
        MAX_MANIFEST_CHILDREN,
        8192,
        65536,
        SpoolLimits::new(
            65536,
            1024 * 1024 * 1024,
            options.archive.maximum_spool_object_bytes,
            131072,
        ),
    )
}

/// [`capture`] with an explicit owner clock, started exactly where the lease begins.
#[cfg(test)]
fn capture_with<W: Write, C: CaptureClock>(
    options: &Options,
    out: &mut W,
    start_clock: impl FnOnce() -> C,
) -> Result<bool, &'static str> {
    capture_receipt_with(options, out, start_clock).map(|receipt| receipt.request_satisfied)
}

fn capture_receipt_with<W: Write, C: CaptureClock>(
    options: &Options,
    out: &mut W,
    start_clock: impl FnOnce() -> C,
) -> Result<CaptureReceipt, &'static str> {
    // Exact approval BEFORE constructing clocks, filesystem owners, or network authority.
    if options.approve != Some(options.approval()) {
        return Err("ERR-CAPTURE-RECONNECT-APPROVAL-STALE-001");
    }
    let mut capabilities: Vec<String> = STORAGE_CAPS.iter().map(|s| (*s).into()).collect();
    capabilities.extend(["ADP-REPLAY-001".into(), "CAP-ADAPTER-NET-001".into()]);
    if options.decode.is_some() {
        capabilities.push("CAP-MEDIA-DECODE-001".into());
    }
    let authority = ContextAuthority::new_root(RootAuthoritySpec {
        trace_id: "trace:http-reconnect-capture".into(),
        operation_id: OperationId::parse("operation:http-reconnect-capture")
            .map_err(|_| "ERR-CAPTURE-RECONNECT-CONFIG-001")?,
        principal: options.principal.clone(),
        capabilities,
        deadline: None,
        priority: 10,
        budgets: BudgetVector::builder()
            .bytes(1024 * 1024 * 1024)
            .storage_operations(1_000_000)
            .build()
            .map_err(|_| "ERR-CAPTURE-RECONNECT-CONFIG-001")?,
        privacy_scope: "privacy:owner-original-http-custody".into(),
        retention_scope: "retention:explicit-original-http-scope".into(),
        anchor_universe: options.approval(),
        generation: 1,
    })
    .map_err(|_| "ERR-CAPTURE-RECONNECT-CONFIG-001")?;
    authority
        .validate()
        .map_err(|_| "ERR-CAPTURE-RECONNECT-CONFIG-001")?;
    let plan = options
        .plan()
        .map_err(|_| "ERR-CAPTURE-RECONNECT-CONFIG-001")?;
    let routes = plan
        .slots
        .iter()
        .map(|slot| slot.source.route.clone())
        .collect();
    let mut recording = recording::owner(plan, options.approval(), options.history_work)
        .map_err(|_| "ERR-CAPTURE-RECONNECT-CONFIG-001")?;
    // Resolve a real current policy store BEFORE any archive open or TCP attempt. No empty
    // replacement policy store is created. The existing privacy adapter owns its own Cx.
    let privacy = options
        .decode
        .as_ref()
        .map(|decode| decode.privacy.open(&options.principal))
        .transpose()?;
    let mut decoder = options
        .decode
        .as_ref()
        .map(decode::Decoder::new)
        .transpose()
        .map_err(|_| "ERR-CAPTURE-RECONNECT-CONFIG-001")?;
    let mut log = Transcript {
        out,
        used: 0,
        maximum: options.report_bytes,
        sequence: 0,
        io_failed: false,
    };
    // The sink must accept the admission row BEFORE any filesystem owner exists: constructing
    // `ReplayCx` materializes the archive root, so a refused sink would otherwise leave an
    // archive directory behind with no transcript naming it.
    log.emit(
        "admitted",
        object(&[
            ("plan", options.preview()),
            (
                "reservation",
                reservation_json(recording.native().reservation()),
            ),
        ]),
        false,
    )
    .map_err(|_| "ERR-CAPTURE-RECONNECT-OUTPUT-001")?;
    // Inspect the operator's exact path before the Cx owner can create (or follow) it.
    match std::fs::symlink_metadata(&options.root) {
        Ok(m) if !m.file_type().is_dir() => return Err("ERR-CAPTURE-RECONNECT-ROOT-001"),
        Err(e) if e.kind() != io::ErrorKind::NotFound => {
            return Err("ERR-CAPTURE-RECONNECT-ROOT-001");
        }
        _ => {}
    }
    let cx = ReplayCx::from_context_authority(&authority, options.root.clone())
        .map_err(|_| "ERR-CAPTURE-RECONNECT-ROOT-001")?;
    let clock = start_clock();
    let owner = Owner {
        cx: &cx,
        authority: &authority,
        routes,
        clock: &clock,
        deadline: options.timeout_ns,
    };
    let result = (|| {
        owner
            .live("capture_reconnect:open")
            .map_err(|_| "ERR-CAPTURE-RECONNECT-AUTHORITY-001")?;
        let mut publisher = LocalRootPublisher::open(&options.root, storage_limits(options))
            .map_err(|_| "ERR-CAPTURE-RECONNECT-STORAGE-001")?;
        let mut stats = Statistics::default();
        let native_outcome = drive(
            options,
            recording.as_mut(),
            &mut publisher,
            &owner,
            &mut log,
            &mut stats,
            decoder.as_mut(),
            privacy.as_ref(),
        );
        // Only a native Stopped poll establishes that no active connection or future retry
        // remains. A requested frame count can succeed while its current source is unfinished.
        let terminal_observed = matches!(
            native_outcome,
            Ok(End::FinalResponseComplete) | Err(Failure::Stopped(_))
        );
        // Do not turn an earlier source, decode, authority, storage, or output failure into
        // a count failure. Native completion remains intact in the retained boundary history.
        let outcome = native_outcome
            .and_then(|end| validate_completion(end, options.stop_after, stats.frames));
        let report = finish(
            options,
            recording.as_ref(),
            &mut stats,
            &outcome,
            decoder.as_ref(),
        );
        let receipt = CaptureReceipt::from_native(
            options,
            recording.as_ref(),
            &stats,
            &outcome,
            terminal_observed,
        );
        // Retire closes the socket without a request. Only published prefix pins survive process
        // exit; report pending accepted bytes honestly instead of attempting unapproved rescue I/O.
        recording.retire_owner();
        let emitted = log
            .emit("finish", report, true)
            .map_err(|_| "ERR-CAPTURE-RECONNECT-OUTPUT-001");
        emitted?;
        Ok(receipt)
    })();
    cx.drain_and_finalize();
    result
}

#[cfg(test)]
#[path = "driver_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "driver_recovery_tests.rs"]
mod recovery_tests;

#[cfg(test)]
#[path = "driver_drain_tests.rs"]
mod drain_tests;
