#![forbid(unsafe_code)]
//! Internal laboratory RFC 8446 TLS 1.3 + RFC 6455 WebSocket simulator fixture and pluggable
//! codec for `SSO-08` (non-production lab `span-03` simulator, protocol `"lab-span03-sim/1"`).
//!
//! Semantic plane: `"cognition"`. Reusable by downstream `SSO-10..SSO-20` integration tests via
//! `std::thread::scope` (zero `std::thread::spawn`, zero global locks, zero Serde, zero floats,
//! zero `SystemTime::now()`, and zero claim of matching any unpublished production Respan
//! `span-03` wire protocol).

use core::fmt::Write as _;
use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use fss_core::semantic_observer::{
    BoundAnswer, BoundingBox2dPpm, MAX_BOXES_PER_ANSWER, MAX_HEATMAP_CELLS, MAX_HEATMAP_DIM,
    MAX_QUESTIONS_PER_CONTRACT, MIN_HEATMAP_DIM, OBSERVER_PPM_SCALE, ObserverAnswerValue,
    ObserverBeatReceipt, ObserverResetReason, QuantizedHeatmap2d, QuestionContract, QuestionSpec,
    cell_u16_to_ppm, compute_observation_lag_ns,
};
use fss_core::{CaptureInterval, ContentDigest, KnowledgeState, TimestampNs};
use fss_vault::LabEntropy;
use zeroize::Zeroizing;

use crate::net::websocket::compute_websocket_accept;
use crate::notify::ed25519::Ed25519SigningKey;
use crate::notify::tls13::Tls13Stream;
use crate::notify::x509::{CertBuilderParams, TlsTrustPolicy, build_ed25519_x509_der};
use crate::observer_net::firewall::RedactedEgressFrame;
use crate::observer_net::http_pool::{JsonVal, parse_json_bounded, push_json_string};
use crate::observer_net::span03::{Span03DecodeContext, Span03WireCodec};
use crate::observer_net::systemone::RespanPrivacyOptOut;
use crate::observer_net::{ObserverSessionConfig, ObserverTransportError};

/// Non-production internal laboratory protocol identifier carried by [`Span03LabSimCodec`].
pub const LAB_SPAN03_SIM_PROTOCOL_ID: &str = "lab-span03-sim/1";

/// Fixed Unix timestamp in seconds (`2026-12-09T04:46:50Z`) inside fixture X.509 cert validity.
pub const LAB_SPAN03_TLS_NOW_UNIX_SECS: i64 = 1_796_791_610;

/// Maximum incoming WebSocket payload accepted by [`Span03LoopbackFixture`] (`512 KiB`).
const MAX_SIM_MESSAGE_BYTES: usize = 512 * 1024;

/// Maximum HTTP/1.1 WebSocket upgrade header block read by [`Span03LoopbackFixture`] (`16 KiB`).
const MAX_SIM_HANDSHAKE_BYTES: usize = 16 * 1024;

/// Default per-socket blocking I/O timeout applied by [`Span03LoopbackFixture`] (`5 s`).
const DEFAULT_SIM_IO_TIMEOUT: Duration = Duration::from_secs(5);

/// Fixed incremental read buffer size preventing untrusted pre-allocation.
const SIM_READ_CHUNK: usize = 4096;

/// Standard RFC 4648 base64 alphabet kept local so this cognition module never imports the
/// effect-classified `crate::notify` root module.
const B64_TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn encode_base64(input: &[u8]) -> String {
    let mut out = String::new();
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = u32::from(*chunk.get(1).unwrap_or(&0));
        let b2 = u32::from(*chunk.get(2).unwrap_or(&0));
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(B64_TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(B64_TABLE[((triple >> 12) & 0x3f) as usize] as char);
        out.push(if chunk.len() > 1 {
            B64_TABLE[((triple >> 6) & 0x3f) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            B64_TABLE[(triple & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    out
}

/// Builds a validated [`QuantizedHeatmap2d`] whose `peak_mass_ppm`, `total_mass_ppm`, and peak
/// cell-center coordinates strictly match [`cell_u16_to_ppm`].
///
/// Sets `peak_x_ppm = 0` and `peak_y_ppm = 0` when every quantized cell evaluates to `0` PPM.
///
/// # Errors
/// Returns [`ObserverTransportError`] if grid dimensions, cell length, or mask flags are invalid.
pub fn build_quantized_heatmap(
    width: u16,
    height: u16,
    cells_u16: Vec<u16>,
    mask_binding_digest: ContentDigest,
    mask_applied: bool,
    renormalized_over_unmasked: bool,
    letterbox_inverted: bool,
) -> Result<QuantizedHeatmap2d, ObserverTransportError> {
    let expected = usize::from(width).saturating_mul(usize::from(height));
    if !(MIN_HEATMAP_DIM..=MAX_HEATMAP_DIM).contains(&width)
        || !(MIN_HEATMAP_DIM..=MAX_HEATMAP_DIM).contains(&height)
        || expected > MAX_HEATMAP_CELLS
        || cells_u16.len() != expected
    {
        return Err(ObserverTransportError::InvalidInput {
            detail: "heatmap dimensions or cells_u16 length out of contract bounds".to_owned(),
        });
    }
    let mut peak_mass_ppm = 0_u32;
    let mut peak_idx = 0_usize;
    let mut total_mass_ppm = 0_u64;
    for (idx, &cell) in cells_u16.iter().enumerate() {
        let ppm = cell_u16_to_ppm(cell);
        if ppm > peak_mass_ppm {
            peak_mass_ppm = ppm;
            peak_idx = idx;
        }
        total_mass_ppm = total_mass_ppm.saturating_add(u64::from(ppm));
    }
    let (peak_x_ppm, peak_y_ppm) = if peak_mass_ppm == 0 {
        (0, 0)
    } else {
        let w = u64::from(width);
        let h = u64::from(height);
        let col = (peak_idx as u64) % w;
        let row = (peak_idx as u64) / w;
        let px = ((col * 2 + 1) * u64::from(OBSERVER_PPM_SCALE)) / (w * 2);
        let py = ((row * 2 + 1) * u64::from(OBSERVER_PPM_SCALE)) / (h * 2);
        (
            u32::try_from(px)
                .unwrap_or(OBSERVER_PPM_SCALE)
                .min(OBSERVER_PPM_SCALE),
            u32::try_from(py)
                .unwrap_or(OBSERVER_PPM_SCALE)
                .min(OBSERVER_PPM_SCALE),
        )
    };
    let hm = QuantizedHeatmap2d {
        width,
        height,
        cells_u16,
        mask_applied,
        renormalized_over_unmasked,
        mask_binding_digest,
        letterbox_inverted,
        peak_x_ppm,
        peak_y_ppm,
        peak_mass_ppm,
        total_mass_ppm,
    };
    hm.validate()?;
    Ok(hm)
}

/// Deterministic JSON text-frame [`Span03WireCodec`] for [`Span03LoopbackFixture`] covering all
/// six [`ObserverAnswerValue`] schemas plus explicit [`ObserverAnswerValue::Abstained`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Span03LabSimCodec;

impl Span03WireCodec for Span03LabSimCodec {
    fn protocol_id(&self) -> &'static str {
        LAB_SPAN03_SIM_PROTOCOL_ID
    }

    fn encode_session_init(
        &self,
        cfg: &ObserverSessionConfig,
        privacy_opt_out: &RespanPrivacyOptOut,
        text_only_audio_hard_off: bool,
    ) -> Result<String, ObserverTransportError> {
        let mut out = String::new();
        out.push_str(r#"{"type":"init","protocol":"#);
        push_json_string(&mut out, LAB_SPAN03_SIM_PROTOCOL_ID);
        out.push_str(r#","session_id":"#);
        push_json_string(&mut out, &cfg.session_id);
        let _ = write!(
            &mut out,
            r#","memory_epoch":{},"question_epoch":1,"allow_provider_logging":{},"text_only_audio_hard_off":{},"questions":"#,
            cfg.memory_epoch, privacy_opt_out.allow_provider_logging, text_only_audio_hard_off
        );
        push_contract_questions_json(&mut out, &cfg.question_contract);
        out.push('}');
        Ok(out)
    }

    fn encode_frame(
        &self,
        frame: &RedactedEgressFrame,
        capture: CaptureInterval,
        capture_monotonic_ns: TimestampNs,
        memory_epoch: u64,
        question_epoch: u64,
    ) -> Result<Vec<u8>, ObserverTransportError> {
        let b64 = Zeroizing::new(encode_base64(frame.as_redacted_jpeg_for_preview()));
        let mut out = String::new();
        let _ = write!(
            &mut out,
            r#"{{"type":"frame","memory_epoch":{},"question_epoch":{},"mask_epoch":{},"width":{},"height":{},"capture_earliest_ns":{},"capture_latest_ns":{},"capture_monotonic_ns":{},"jpeg_b64":"#,
            memory_epoch,
            question_epoch,
            frame.mask_epoch(),
            frame.width(),
            frame.height(),
            capture.earliest.0,
            capture.latest.0,
            capture_monotonic_ns.0
        );
        push_json_string(&mut out, &b64);
        out.push('}');
        Ok(out.into_bytes())
    }

    fn encode_question_update(
        &self,
        contract: &QuestionContract,
        question_epoch: u64,
    ) -> Result<String, ObserverTransportError> {
        let mut out = String::new();
        let _ = write!(
            &mut out,
            r#"{{"type":"update_questions","question_epoch":{question_epoch},"questions":"#
        );
        push_contract_questions_json(&mut out, contract);
        out.push('}');
        Ok(out)
    }

    fn encode_teardown(
        &self,
        reason: ObserverResetReason,
        memory_epoch: u64,
    ) -> Result<String, ObserverTransportError> {
        let mut out = String::new();
        out.push_str(r#"{"type":"teardown","reason":"#);
        push_json_string(&mut out, reason.as_str());
        let _ = write!(&mut out, r#","memory_epoch":{memory_epoch}}}"#);
        Ok(out)
    }

    fn decode_inbound_beat(
        &self,
        payload: &[u8],
        ctx: &Span03DecodeContext<'_>,
    ) -> Result<Option<ObserverBeatReceipt>, ObserverTransportError> {
        let root = parse_json_bounded(payload, MAX_SIM_MESSAGE_BYTES)?;
        let msg_type = req_str(&root, "type")?;
        if matches!(msg_type, "ack" | "noop") {
            return Ok(None);
        }
        if msg_type != "beat" {
            return Err(proto_err("unexpected simulator message type"));
        }
        let frame = ctx
            .last_frame
            .ok_or_else(|| proto_err("simulator emitted beat before any frame was pushed"))?;
        let session_id = req_str(&root, "session_id")?.to_owned();
        let memory_epoch = req_u64(&root, "memory_epoch")?;
        let question_epoch = req_u64(&root, "question_epoch")?;
        let lag_ns = root.get("lag_ns").and_then(JsonVal::as_u64).unwrap_or(0);
        let knowledge_state = parse_knowledge_state(
            root.get("knowledge_state")
                .and_then(JsonVal::as_str)
                .unwrap_or("estimated"),
        )?;
        let stateful_memory_active = root
            .get("stateful_memory_active")
            .and_then(JsonVal::as_bool)
            .unwrap_or(true);
        let provider_latency_ms = root
            .get("provider_latency_ms")
            .and_then(JsonVal::as_u64)
            .and_then(|v| u32::try_from(v).ok());
        let raw_answers = root
            .get("answers")
            .and_then(JsonVal::as_array)
            .ok_or_else(|| proto_err("simulator beat missing answers array"))?;
        if raw_answers.len() > MAX_QUESTIONS_PER_CONTRACT {
            return Err(proto_err("simulator beat exceeds 16 answers"));
        }
        let mut answers = Vec::new();
        for item in raw_answers {
            let question_id = req_str(item, "question_id")?.to_owned();
            let value = decode_sim_answer(item, frame.mask_binding_digest)?;
            answers.push(BoundAnswer { question_id, value });
        }

        let answered_monotonic_ns = TimestampNs(
            frame
                .capture_monotonic_ns
                .0
                .saturating_add(i128::from(lag_ns)),
        );
        let observation_lag_ns =
            compute_observation_lag_ns(frame.capture_monotonic_ns, answered_monotonic_ns)
                .map_err(|_| proto_err("simulator observation lag inverted"))?;
        let receipt = ObserverBeatReceipt {
            session_id,
            memory_epoch,
            question_epoch,
            beat_seq: ctx.next_beat_seq,
            sensor_id: frame.sensor_id.clone(),
            frame_anchor_start: frame.frame_seq,
            frame_anchor_end: frame.frame_seq,
            source_frame_digest: frame.source_frame_digest,
            redaction_receipt_digest: frame.redaction_receipt_digest,
            mask_binding_digest: frame.mask_binding_digest,
            egress_extra_mask_digest: frame.egress_extra_mask_digest,
            osd_ignore_digest: frame.osd_ignore_digest,
            question_contract_digest: ctx.question_contract.contract_digest(),
            lineage: ctx.lineage.clone(),
            provenance: ctx.lineage.tier.provenance_class(),
            knowledge_state,
            stateful_memory_active,
            frames_in_memory_epoch: frame.frame_seq,
            capture: frame.capture,
            clock_basis: ctx.clock_basis,
            source_media_pts_ns: None,
            capture_monotonic_ns: frame.capture_monotonic_ns,
            answered_monotonic_ns,
            observation_lag_ns,
            reasoning_budget_ms: None,
            provider_latency_ms,
            provider_log_id: None,
            provider_logging_opt_out_requested: ctx.opt_out_requested,
            provider_cache_opt_out_requested: ctx.opt_out_requested,
            provider_retention_contract: ctx.retention_class,
            cost_micro_usd: root
                .get("cost_micro_usd")
                .and_then(JsonVal::as_u64)
                .unwrap_or(0),
            input_tokens: root
                .get("input_tokens")
                .and_then(JsonVal::as_u64)
                .unwrap_or(0),
            output_tokens: root
                .get("output_tokens")
                .and_then(JsonVal::as_u64)
                .unwrap_or(0),
            reasoning_tokens: None,
            answers,
            transcript_capsule_digest: None,
            plane_locks: fss_core::semantic_observer::ObserverPlaneLocks::all_locked(),
        };
        receipt.validate()?;
        Ok(Some(receipt))
    }
}

/// Low-level scripted server action emitted during [`Span03SimScenario::Scripted`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Span03SimAction {
    /// Sends one unmasked server-to-client UTF-8 text WebSocket frame.
    SendBeatJson(String),
    /// Sends one unmasked server-to-client RFC 6455 `Ping` frame (`0x9`).
    SendPing(Vec<u8>),
    /// Sends one unmasked server-to-client binary WebSocket frame (`0x2`).
    SendBinary(Vec<u8>),
    /// Sends one unmasked server-to-client `Close` frame (`0x8`) and ends the session.
    SendClose {
        /// Optional RFC 6455 wire close code.
        code: Option<u16>,
        /// Optional UTF-8 close reason text.
        reason: String,
    },
    /// Drops the underlying socket immediately without sending `Close` or TLS `close_notify`.
    DropConnection,
}

/// Programmable per-session laboratory behavior executed by [`Span03LoopbackFixture`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Span03SimScenario {
    /// Emits all six typed answer schemas (including `grid_dim x grid_dim` heatmap); when
    /// `include_abstain` is `true`, questions whose ID starts with `"q_abstain"` return `Abstained`.
    AllSixAnswerTypes {
        /// Square heatmap grid edge (`4..=64`, e.g., `16` or `32`).
        grid_dim: u16,
        /// Emit explicit `Abstained` for `q_abstain*` questions when present.
        include_abstain: bool,
    },
    /// Emits a `Noul` fall beat carrying explicit monotonic observation lag in nanoseconds.
    FallEventWithLag {
        /// Simulated lag (`answered_monotonic_ns - capture_monotonic_ns`) in nanoseconds.
        lag_ns: u64,
        /// Simulated `yes_ppm` probability (`0..=1_000_000`).
        yes_ppm: u32,
    },
    /// Emits a sticky high/low stateful `Noul` reading simulating recurrent camera-trap drift.
    CameraTrapRecurrentDrift {
        /// Simulated recurrent `yes_ppm` probability (`0..=1_000_000`).
        streaming_yes_ppm: u32,
    },
    /// Abstains on every question with `reason_code` and `KnowledgeState::Unknown` (`KSTATE-003`).
    DroidAbstention {
        /// Portable abstention reason identifier (e.g., `"unsure"`).
        reason_code: String,
    },
    /// Emits `high_yes_ppm` on beat 1 and drops immediately to `low_yes_ppm` on subsequent beats.
    AbruptNegativeDrop {
        /// `yes_ppm` emitted for the first frame beat.
        high_yes_ppm: u32,
        /// `yes_ppm` emitted for beat 2 onward.
        low_yes_ppm: u32,
    },
    /// Emits a single canary `[left_ppm, top_ppm, right_ppm, bottom_ppm]` bounding box.
    MaskedRectCanaryBox {
        /// Normalized egress-space `[left, top, right, bottom]` PPM coordinates.
        box_ppm: [u32; 4],
    },
    /// Floods the client with `ping_count` consecutive unmasked WebSocket `Ping` control frames.
    PingStorm {
        /// Count of consecutive `Ping` frames written before waiting for peer disconnect.
        ping_count: usize,
    },
    /// Rejects the HTTP/1.1 WebSocket upgrade request with `status` (e.g. `401`, `402`, `403`,
    /// `429`, `504`) and body text.
    HttpUpgradeError {
        /// Non-101 HTTP status code returned to the client.
        status: u16,
        /// Diagnostic body appended after `\r\n\r\n`.
        body: String,
    },
    /// Emits `after_beats` normal beats and then closes with `close_code` (or drops abruptly when
    /// `close_code` is `None`).
    MidStreamDisconnect {
        /// Number of complete beats emitted before disconnecting.
        after_beats: usize,
        /// Optional RFC 6455 wire close code; `None` performs an abrupt EOF drop.
        close_code: Option<u16>,
    },
    /// Executes an explicit ordered list of raw [`Span03SimAction`] frames on the first pushed frame.
    Scripted(Vec<Span03SimAction>),
}

/// Secret-free trace captured for one accepted session inside [`Span03LoopbackFixture`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Span03SessionRecord {
    /// Session identifier received in the client `init` frame, if completed.
    pub session_id: Option<String>,
    /// Memory epoch received in the client `init` frame, if completed.
    pub memory_epoch: Option<u64>,
    /// `true` iff no overlapping connection was queued/accepted while the prior fixture session
    /// remained active and the prior session released its state before this session began.
    pub previous_closed_before_open: bool,
    /// Ordered `question_epoch` values observed from `init` and subsequent `update_questions`.
    pub observed_question_epochs: Vec<u64>,
    /// Total client `frame` messages processed during this session.
    pub frame_count: u64,
    /// Teardown reason string emitted by the client before closing, if any.
    pub teardown_reason: Option<String>,
    /// `true` iff the `X-Data-Respan-Params` upgrade header was supplied by the client.
    pub respan_opt_out_header_present: bool,
    /// Non-secret value of the `X-Data-Respan-Params` header when present.
    pub respan_opt_out_header_value: Option<String>,
    /// Presence bit for `Authorization` (raw bearer bytes are intentionally never stored).
    pub authorization_header_present: bool,
    /// `true` iff the session terminated via RFC 6455 `Close` exchange with no status code or
    /// close code `1000`/`1001`.
    pub closed_cleanly: bool,
}

#[derive(Default)]
struct TraceInner {
    active_session_open: bool,
    sessions: Vec<Span03SessionRecord>,
}

/// Per-fixture instance trace collector guarded by an instance-local [`Mutex`] (no global locks).
#[derive(Default)]
pub struct Span03SessionTrace {
    inner: Mutex<TraceInner>,
}

impl Span03SessionTrace {
    /// Returns a cloned snapshot of all session trace records observed so far.
    ///
    /// # Errors
    /// Returns [`ObserverTransportError::ProtocolError`] if the fixture mutex was poisoned.
    pub fn snapshot(&self) -> Result<Vec<Span03SessionRecord>, ObserverTransportError> {
        self.inner
            .lock()
            .map(|guard| guard.sessions.clone())
            .map_err(|_| proto_err("span-03 loopback trace mutex poisoned"))
    }

    fn begin_session(&self, previous_closed: bool) -> Result<usize, ObserverTransportError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| proto_err("span-03 loopback trace mutex poisoned"))?;
        let previous_closed_before_open = !guard.active_session_open && previous_closed;
        guard.active_session_open = true;
        let idx = guard.sessions.len();
        guard.sessions.push(Span03SessionRecord {
            session_id: None,
            memory_epoch: None,
            previous_closed_before_open,
            observed_question_epochs: Vec::new(),
            frame_count: 0,
            teardown_reason: None,
            respan_opt_out_header_present: false,
            respan_opt_out_header_value: None,
            authorization_header_present: false,
            closed_cleanly: false,
        });
        Ok(idx)
    }

    fn update(&self, idx: usize, f: impl FnOnce(&mut Span03SessionRecord)) {
        if let Ok(mut guard) = self.inner.lock()
            && let Some(rec) = guard.sessions.get_mut(idx)
        {
            f(rec);
        }
    }

    fn finish(&self, idx: usize, closed_cleanly: bool) {
        if let Ok(mut guard) = self.inner.lock() {
            if let Some(rec) = guard.sessions.get_mut(idx) {
                rec.closed_cleanly = closed_cleanly;
            }
            guard.active_session_open = false;
        }
    }
}

struct SessionGuard<'a> {
    trace: &'a Span03SessionTrace,
    idx: usize,
    closed_cleanly: bool,
}

impl Drop for SessionGuard<'_> {
    fn drop(&mut self) {
        self.trace.finish(self.idx, self.closed_cleanly);
    }
}

/// Deterministic loopback RFC 8446 TLS 1.3 (or optional plaintext loopback) RFC 6455 WebSocket
/// simulator server bound to `127.0.0.1:0`.
///
/// Execute [`Self::serve_n_sessions`] inside `std::thread::scope` rather than detached threads.
pub struct Span03LoopbackFixture {
    listener: TcpListener,
    local_addr: SocketAddr,
    trust_policy: TlsTrustPolicy,
    cert_chain_der: Vec<Vec<u8>>,
    leaf_sk: Ed25519SigningKey,
    scenarios: Vec<Span03SimScenario>,
    trace: Span03SessionTrace,
    use_tls: bool,
    io_timeout: Duration,
}

impl Span03LoopbackFixture {
    /// Binds a loopback TLS 1.3 WebSocket simulator using a deterministic Ed25519 CA + leaf chain
    /// valid for `san_dns` and `127.0.0.1` at [`LAB_SPAN03_TLS_NOW_UNIX_SECS`].
    ///
    /// # Errors
    /// Returns [`ObserverTransportError::Io`] if binding `127.0.0.1:0` fails.
    pub fn bind_tls(
        san_dns: &[&str],
        scenarios: Vec<Span03SimScenario>,
    ) -> Result<Self, ObserverTransportError> {
        Self::bind_inner(san_dns, scenarios, true)
    }

    /// Binds a plaintext loopback (`ws://127.0.0.1:0`) WebSocket simulator for testing gated
    /// sidecar plaintext opt-in.
    ///
    /// # Errors
    /// Returns [`ObserverTransportError::Io`] if binding `127.0.0.1:0` fails.
    pub fn bind_plaintext_loopback(
        scenarios: Vec<Span03SimScenario>,
    ) -> Result<Self, ObserverTransportError> {
        Self::bind_inner(&[], scenarios, false)
    }

    fn bind_inner(
        san_dns: &[&str],
        scenarios: Vec<Span03SimScenario>,
        use_tls: bool,
    ) -> Result<Self, ObserverTransportError> {
        let ca_sk = Ed25519SigningKey::from_seed([0x53; 32]);
        let leaf_sk = Ed25519SigningKey::from_seed([0x64; 32]);
        let ca_der = build_ed25519_x509_der(
            &CertBuilderParams {
                serial: 201,
                issuer_cn: "FSS Span03 Lab Sim Root CA",
                subject_cn: "FSS Span03 Lab Sim Root CA",
                san_dns: &[],
                san_ips: &[],
                not_before_unix_s: 1_700_000_000,
                not_after_unix_s: 2_000_000_000,
                is_ca: true,
            },
            &ca_sk.verifying_key(),
            &ca_sk,
        );
        let subject_cn = san_dns.first().copied().unwrap_or("localhost");
        let leaf_der = build_ed25519_x509_der(
            &CertBuilderParams {
                serial: 202,
                issuer_cn: "FSS Span03 Lab Sim Root CA",
                subject_cn,
                san_dns,
                san_ips: &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
                not_before_unix_s: 1_700_000_000,
                not_after_unix_s: 2_000_000_000,
                is_ca: false,
            },
            &leaf_sk.verifying_key(),
            &ca_sk,
        );
        let trust_policy = TlsTrustPolicy::from_ca_certs_der(vec![ca_der.clone()]);
        let listener =
            TcpListener::bind("127.0.0.1:0").map_err(|err| ObserverTransportError::Io {
                kind: err.kind(),
                detail: "failed to bind span-03 loopback fixture listener".to_owned(),
            })?;
        listener
            .set_nonblocking(true)
            .map_err(|err| ObserverTransportError::Io {
                kind: err.kind(),
                detail: "failed to set span-03 loopback fixture listener nonblocking".to_owned(),
            })?;
        let local_addr = listener
            .local_addr()
            .map_err(|err| ObserverTransportError::Io {
                kind: err.kind(),
                detail: "failed to inspect span-03 loopback fixture local_addr".to_owned(),
            })?;
        Ok(Self {
            listener,
            local_addr,
            trust_policy,
            cert_chain_der: vec![leaf_der, ca_der],
            leaf_sk,
            scenarios,
            trace: Span03SessionTrace::default(),
            use_tls,
            io_timeout: DEFAULT_SIM_IO_TIMEOUT,
        })
    }

    /// Returns the ephemeral `127.0.0.1:<port>` address bound by this fixture.
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Returns the client [`TlsTrustPolicy`] pinned to this fixture's synthetic root CA.
    #[must_use]
    pub const fn trust_policy(&self) -> &TlsTrustPolicy {
        &self.trust_policy
    }

    /// Returns the secret-free per-instance [`Span03SessionTrace`] recorder.
    #[must_use]
    pub const fn trace(&self) -> &Span03SessionTrace {
        &self.trace
    }

    /// Sequentially accepts and serves exactly `count` loopback client connections, bounding each
    /// accept wait by the fixture I/O timeout.
    ///
    /// # Errors
    /// Returns [`ObserverTransportError::Timeout`] if a client fails to connect before the fixture
    /// I/O timeout elapses, or [`ObserverTransportError`] if accepting a connection or locking
    /// trace state fails.
    pub fn serve_n_sessions(&self, count: usize) -> Result<(), ObserverTransportError> {
        let fallback = Span03SimScenario::AllSixAnswerTypes {
            grid_dim: 16,
            include_abstain: false,
        };
        let mut pending_stream: Option<(TcpStream, bool)> = None;
        for idx in 0..count {
            let (tcp, previous_closed) = if let Some(entry) = pending_stream.take() {
                entry
            } else {
                let deadline = Instant::now()
                    .checked_add(self.io_timeout)
                    .ok_or_else(|| proto_err("span-03 loopback accept deadline overflow"))?;
                (self.accept_with_deadline(deadline)?, true)
            };
            let _ = tcp.set_read_timeout(Some(self.io_timeout));
            let _ = tcp.set_write_timeout(Some(self.io_timeout));
            let _ = tcp.set_nodelay(true);
            let scenario = self
                .scenarios
                .get(idx)
                .or_else(|| self.scenarios.last())
                .unwrap_or(&fallback);
            let trace_idx = self.trace.begin_session(previous_closed)?;
            let mut guard = SessionGuard {
                trace: &self.trace,
                idx: trace_idx,
                closed_cleanly: false,
            };
            let closed_by_protocol = self
                .serve_single(tcp, idx, scenario, &mut guard, &mut pending_stream)
                .unwrap_or(false);
            if !closed_by_protocol {
                self.probe_overlapping_connection(&mut pending_stream);
            }
            drop(guard);
        }
        drop(pending_stream);
        Ok(())
    }

    fn accept_with_deadline(&self, deadline: Instant) -> Result<TcpStream, ObserverTransportError> {
        loop {
            match self.listener.accept() {
                Ok((tcp, _)) => {
                    tcp.set_nonblocking(false)
                        .map_err(|err| ObserverTransportError::Io {
                            kind: err.kind(),
                            detail: "failed to restore span-03 loopback stream blocking mode"
                                .to_owned(),
                        })?;
                    return Ok(tcp);
                }
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                    if Instant::now() >= deadline {
                        return Err(ObserverTransportError::Timeout {
                            detail: "span-03 loopback fixture timed out awaiting client connection"
                                .to_owned(),
                        });
                    }
                    std::thread::yield_now();
                }
                Err(err) => {
                    return Err(ObserverTransportError::Io {
                        kind: err.kind(),
                        detail: "span-03 loopback fixture accept failed".to_owned(),
                    });
                }
            }
        }
    }

    fn probe_overlapping_connection(&self, pending: &mut Option<(TcpStream, bool)>) {
        if pending.is_some() {
            return;
        }
        loop {
            match self.listener.accept() {
                Ok((tcp, _)) => {
                    let _ = tcp.set_nonblocking(false);
                    *pending = Some((tcp, false));
                    return;
                }
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => return,
            }
        }
    }

    fn serve_single(
        &self,
        tcp: TcpStream,
        seq: usize,
        scenario: &Span03SimScenario,
        guard: &mut SessionGuard<'_>,
        pending_stream: &mut Option<(TcpStream, bool)>,
    ) -> Result<bool, ObserverTransportError> {
        let mut stream = if self.use_tls {
            let seed_byte = u8::try_from((seq.wrapping_add(0x21)) & 0xff).unwrap_or(0x21);
            let mut entropy = LabEntropy::from_seed([seed_byte; 32]);
            let tls = accept_fixture_tls(tcp, &self.cert_chain_der, &self.leaf_sk, &mut entropy)
                .map_err(|_| proto_err("fixture TLS 1.3 accept failed"))?;
            SimStream::Tls(Box::new(tls))
        } else {
            SimStream::Plain(tcp)
        };

        let (headers, has_auth, mut recv_buf) = read_upgrade_head(&mut stream)?;
        let ws_key = headers
            .iter()
            .find(|(k, _)| k == "sec-websocket-key")
            .map(|(_, v)| v.clone())
            .ok_or_else(|| proto_err("upgrade request missing Sec-WebSocket-Key"))?;
        let respan_hdr = headers
            .iter()
            .find(|(k, _)| k == "x-data-respan-params")
            .map(|(_, v)| v.clone());
        drop(headers);
        self.trace.update(guard.idx, |rec| {
            rec.respan_opt_out_header_present = respan_hdr.is_some();
            rec.respan_opt_out_header_value = respan_hdr;
            rec.authorization_header_present = has_auth;
        });

        if let Span03SimScenario::HttpUpgradeError { status, body } = scenario {
            self.probe_overlapping_connection(pending_stream);
            let resp = format!(
                "HTTP/1.1 {status} SimulatedError\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all_bytes(resp.as_bytes());
            stream.close_tls();
            return Ok(true);
        }

        let accept = compute_websocket_accept(&ws_key);
        let resp = format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
        );
        stream.write_all_bytes(resp.as_bytes())?;

        let mut state = SimSessionState::default();
        while let Some((opcode, payload)) = read_client_ws_frame(&mut stream, &mut recv_buf)? {
            self.probe_overlapping_connection(pending_stream);
            match opcode {
                0x8 => {
                    let code = parse_client_close_code(&payload);
                    let echo_bytes = code.map(u16::to_be_bytes);
                    let echo_payload: &[u8] = match &echo_bytes {
                        Some(bytes) => bytes.as_slice(),
                        None => &[],
                    };
                    let _ = write_server_ws_frame(&mut stream, 0x8, echo_payload);
                    stream.close_tls();
                    guard.closed_cleanly = matches!(code, None | Some(1000 | 1001));
                    return Ok(true);
                }
                0x9 => write_server_ws_frame(&mut stream, 0xA, &payload)?,
                0xA => {}
                0x1 => {
                    let root = parse_json_bounded(&payload, MAX_SIM_MESSAGE_BYTES)?;
                    match root.get("type").and_then(JsonVal::as_str) {
                        Some("init") => {
                            state.session_id = root
                                .get("session_id")
                                .and_then(JsonVal::as_str)
                                .unwrap_or("")
                                .to_owned();
                            state.memory_epoch = root
                                .get("memory_epoch")
                                .and_then(JsonVal::as_u64)
                                .unwrap_or(1);
                            state.question_epoch = root
                                .get("question_epoch")
                                .and_then(JsonVal::as_u64)
                                .unwrap_or(1);
                            state.questions = parse_wire_questions(&root);
                            let sid = state.session_id.clone();
                            let me = state.memory_epoch;
                            let qe = state.question_epoch;
                            self.trace.update(guard.idx, |rec| {
                                rec.session_id = Some(sid);
                                rec.memory_epoch = Some(me);
                                rec.observed_question_epochs.push(qe);
                            });
                        }
                        Some("update_questions") => {
                            if let Some(qe) = root.get("question_epoch").and_then(JsonVal::as_u64) {
                                state.question_epoch = qe;
                                self.trace.update(guard.idx, |rec| {
                                    rec.observed_question_epochs.push(qe);
                                });
                            }
                            state.questions = parse_wire_questions(&root);
                        }
                        Some("teardown") => {
                            let reason = root
                                .get("reason")
                                .and_then(JsonVal::as_str)
                                .map(str::to_owned);
                            self.trace.update(guard.idx, |rec| {
                                rec.teardown_reason = reason;
                            });
                        }
                        Some("frame") => {
                            state.frames_seen = state.frames_seen.saturating_add(1);
                            let count = state.frames_seen;
                            self.trace.update(guard.idx, |rec| rec.frame_count = count);
                            if handle_scenario_frame(&mut stream, scenario, &mut state, guard)? {
                                return Ok(true);
                            }
                        }
                        _ => {}
                    }
                }
                _ => break,
            }
        }
        Ok(false)
    }
}

#[cfg(test)]
fn accept_fixture_tls(
    tcp: TcpStream,
    cert_chain_der: &[Vec<u8>],
    leaf_sk: &Ed25519SigningKey,
    entropy: &mut LabEntropy,
) -> Result<Tls13Stream<TcpStream>, crate::notify::tls13::Tls13Error> {
    Tls13Stream::accept_server_with_alpn(tcp, cert_chain_der, leaf_sk, entropy, Some(b"http/1.1"))
}

#[cfg(not(test))]
fn accept_fixture_tls(
    tcp: TcpStream,
    cert_chain_der: &[Vec<u8>],
    leaf_sk: &Ed25519SigningKey,
    entropy: &mut LabEntropy,
) -> Result<Tls13Stream<TcpStream>, crate::notify::tls13::Tls13Error> {
    Tls13Stream::accept_server(tcp, cert_chain_der, leaf_sk, entropy)
}

#[derive(Default)]
struct SimQuestion {
    id: String,
    kind: String,
    keys: Vec<String>,
    level_count: usize,
    grid_width: u16,
    grid_height: u16,
}

#[derive(Default)]
struct SimSessionState {
    session_id: String,
    memory_epoch: u64,
    question_epoch: u64,
    frames_seen: u64,
    beats_sent: usize,
    questions: Vec<SimQuestion>,
}

fn handle_scenario_frame(
    stream: &mut SimStream,
    scenario: &Span03SimScenario,
    state: &mut SimSessionState,
    guard: &mut SessionGuard<'_>,
) -> Result<bool, ObserverTransportError> {
    match scenario {
        Span03SimScenario::AllSixAnswerTypes {
            grid_dim,
            include_abstain,
        } => {
            let beat = render_all_six_beat(state, *grid_dim, *include_abstain);
            write_server_ws_frame(stream, 0x1, beat.as_bytes())?;
            state.beats_sent += 1;
        }
        Span03SimScenario::FallEventWithLag { lag_ns, yes_ppm } => {
            let beat = render_noul_beat(state, *yes_ppm, *lag_ns, true);
            write_server_ws_frame(stream, 0x1, beat.as_bytes())?;
            state.beats_sent += 1;
        }
        Span03SimScenario::CameraTrapRecurrentDrift { streaming_yes_ppm } => {
            let beat = render_noul_beat(state, *streaming_yes_ppm, 0, true);
            write_server_ws_frame(stream, 0x1, beat.as_bytes())?;
            state.beats_sent += 1;
        }
        Span03SimScenario::DroidAbstention { reason_code } => {
            let beat = render_abstain_beat(state, reason_code);
            write_server_ws_frame(stream, 0x1, beat.as_bytes())?;
            state.beats_sent += 1;
        }
        Span03SimScenario::AbruptNegativeDrop {
            high_yes_ppm,
            low_yes_ppm,
        } => {
            let yes = if state.beats_sent == 0 {
                *high_yes_ppm
            } else {
                *low_yes_ppm
            };
            let beat = render_noul_beat(state, yes, 0, true);
            write_server_ws_frame(stream, 0x1, beat.as_bytes())?;
            state.beats_sent += 1;
        }
        Span03SimScenario::MaskedRectCanaryBox { box_ppm } => {
            let beat = render_canary_box_beat(state, *box_ppm);
            write_server_ws_frame(stream, 0x1, beat.as_bytes())?;
            state.beats_sent += 1;
        }
        Span03SimScenario::PingStorm { ping_count } => {
            for i in 0..*ping_count {
                let tag = format!("p{i}");
                write_server_ws_frame(stream, 0x9, tag.as_bytes())?;
            }
        }
        Span03SimScenario::MidStreamDisconnect {
            after_beats,
            close_code,
        } => {
            if state.beats_sent < *after_beats {
                let beat = render_noul_beat(state, 500_000, 0, true);
                write_server_ws_frame(stream, 0x1, beat.as_bytes())?;
                state.beats_sent += 1;
            } else {
                if let Some(code) = close_code {
                    let _ = write_server_ws_frame(stream, 0x8, &code.to_be_bytes());
                    stream.close_tls();
                    guard.closed_cleanly = *code == 1000 || *code == 1001;
                }
                return Ok(true);
            }
        }
        Span03SimScenario::Scripted(actions) if state.frames_seen == 1 => {
            for action in actions {
                match action {
                    Span03SimAction::SendBeatJson(json) => {
                        write_server_ws_frame(stream, 0x1, json.as_bytes())?;
                    }
                    Span03SimAction::SendPing(data) => {
                        write_server_ws_frame(stream, 0x9, data)?;
                    }
                    Span03SimAction::SendBinary(data) => {
                        write_server_ws_frame(stream, 0x2, data)?;
                    }
                    Span03SimAction::SendClose { code, reason } => {
                        let mut payload = Vec::new();
                        if let Some(c) = code {
                            payload.extend_from_slice(&c.to_be_bytes());
                            payload.extend_from_slice(reason.as_bytes());
                        }
                        let _ = write_server_ws_frame(stream, 0x8, &payload);
                        stream.close_tls();
                        guard.closed_cleanly = matches!(code, None | Some(1000 | 1001));
                        return Ok(true);
                    }
                    Span03SimAction::DropConnection => return Ok(true),
                }
            }
        }
        Span03SimScenario::Scripted(_) | Span03SimScenario::HttpUpgradeError { .. } => {}
    }
    Ok(false)
}

fn push_beat_header(
    out: &mut String,
    state: &SimSessionState,
    lag_ns: u64,
    knowledge_state: &str,
    stateful_memory_active: bool,
) {
    out.push_str(r#"{"type":"beat","session_id":"#);
    push_json_string(out, &state.session_id);
    let _ = write!(
        out,
        r#","memory_epoch":{},"question_epoch":{},"lag_ns":{lag_ns},"knowledge_state":"#,
        state.memory_epoch, state.question_epoch
    );
    push_json_string(out, knowledge_state);
    let _ = write!(
        out,
        r#","stateful_memory_active":{stateful_memory_active},"answers":["#
    );
}

fn render_all_six_beat(state: &SimSessionState, grid_dim: u16, include_abstain: bool) -> String {
    let mut out = String::new();
    push_beat_header(&mut out, state, 25_000_000, "estimated", true);
    for (idx, q) in state.questions.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str(r#"{"question_id":"#);
        push_json_string(&mut out, &q.id);
        if include_abstain && q.id.starts_with("q_abstain") {
            out.push_str(r#","kind":"abstained","reason_code":"lab_abstain"}"#);
            continue;
        }
        match q.kind.as_str() {
            "noul" => out.push_str(r#","kind":"noul","yes_ppm":750000,"no_ppm":250000}"#),
            "choice" => {
                let first = q.keys.first().map_or("a", String::as_str);
                out.push_str(r#","kind":"choice","selected":"#);
                push_json_string(&mut out, first);
                out.push_str(r#","probabilities_ppm":{"#);
                for (ki, key) in q.keys.iter().enumerate() {
                    if ki > 0 {
                        out.push(',');
                    }
                    push_json_string(&mut out, key);
                    let prob = if ki == 0 { 800_000_u32 } else { 0_u32 };
                    let _ = write!(&mut out, ":{prob}");
                }
                out.push_str("}}");
            }
            "score" => {
                let n = q.level_count.max(2);
                out.push_str(r#","kind":"score","selected_level":1,"probabilities_ppm":["#);
                for li in 0..n {
                    if li > 0 {
                        out.push(',');
                    }
                    let prob = if li == 1 { 700_000_u32 } else { 0_u32 };
                    let _ = write!(&mut out, "{prob}");
                }
                out.push_str("]}");
            }
            "number" => {
                out.push_str(r#","kind":"number","value_milli":2000,"raw_text":"2"}"#);
            }
            "box2d" => {
                out.push_str(r#","kind":"box2d","boxes":[{"left_ppm":500000,"top_ppm":500000,"right_ppm":800000,"bottom_ppm":800000,"confidence_ppm":820000,"label":"person"}]}"#);
            }
            "heatmap2d" => {
                let w = if q.grid_width >= MIN_HEATMAP_DIM {
                    q.grid_width
                } else {
                    grid_dim
                };
                let h = if q.grid_height >= MIN_HEATMAP_DIM {
                    q.grid_height
                } else {
                    grid_dim
                };
                let len = usize::from(w).saturating_mul(usize::from(h));
                let mut cells = vec![0_u16; len];
                if let Some(slot) = cells.get_mut(len / 2) {
                    *slot = 65_535;
                }
                let dummy = ContentDigest::sha256(b"sim-heatmap-calc");
                let hm = build_quantized_heatmap(w, h, cells, dummy, false, false, false);
                if let Ok(hm) = hm {
                    let _ = write!(
                        &mut out,
                        r#","kind":"heatmap2d","width":{},"height":{},"mask_applied":false,"renormalized_over_unmasked":false,"letterbox_inverted":false,"peak_x_ppm":{},"peak_y_ppm":{},"peak_mass_ppm":{},"total_mass_ppm":{},"cells_u16":["#,
                        hm.width,
                        hm.height,
                        hm.peak_x_ppm,
                        hm.peak_y_ppm,
                        hm.peak_mass_ppm,
                        hm.total_mass_ppm
                    );
                    for (ci, &cell) in hm.cells_u16.iter().enumerate() {
                        if ci > 0 {
                            out.push(',');
                        }
                        let _ = write!(&mut out, "{cell}");
                    }
                    out.push_str("]}");
                } else {
                    out.push_str(r#","kind":"abstained","reason_code":"invalid_grid"}"#);
                }
            }
            _ => out.push_str(r#","kind":"abstained","reason_code":"unsupported"}"#),
        }
    }
    out.push_str("]}");
    out
}

fn render_noul_beat(
    state: &SimSessionState,
    yes_ppm: u32,
    lag_ns: u64,
    stateful_memory_active: bool,
) -> String {
    let yes = yes_ppm.min(OBSERVER_PPM_SCALE);
    let no = OBSERVER_PPM_SCALE - yes;
    let mut out = String::new();
    push_beat_header(&mut out, state, lag_ns, "estimated", stateful_memory_active);
    for (idx, q) in state.questions.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str(r#"{"question_id":"#);
        push_json_string(&mut out, &q.id);
        if q.kind == "noul" {
            let _ = write!(
                &mut out,
                r#","kind":"noul","yes_ppm":{yes},"no_ppm":{no}}}"#
            );
        } else {
            out.push_str(r#","kind":"abstained","reason_code":"not_noul"}"#);
        }
    }
    out.push_str("]}");
    out
}

fn render_abstain_beat(state: &SimSessionState, reason_code: &str) -> String {
    let mut out = String::new();
    push_beat_header(&mut out, state, 0, "unknown", true);
    for (idx, q) in state.questions.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str(r#"{"question_id":"#);
        push_json_string(&mut out, &q.id);
        out.push_str(r#","kind":"abstained","reason_code":"#);
        push_json_string(&mut out, reason_code);
        out.push('}');
    }
    out.push_str("]}");
    out
}

fn render_canary_box_beat(state: &SimSessionState, box_ppm: [u32; 4]) -> String {
    let mut out = String::new();
    push_beat_header(&mut out, state, 0, "estimated", true);
    for (idx, q) in state.questions.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str(r#"{"question_id":"#);
        push_json_string(&mut out, &q.id);
        if q.kind == "box2d" {
            let _ = write!(
                &mut out,
                r#","kind":"box2d","boxes":[{{"left_ppm":{},"top_ppm":{},"right_ppm":{},"bottom_ppm":{},"confidence_ppm":900000,"label":"person"}}]}}"#,
                box_ppm[0], box_ppm[1], box_ppm[2], box_ppm[3]
            );
        } else {
            out.push_str(r#","kind":"abstained","reason_code":"not_box2d"}"#);
        }
    }
    out.push_str("]}");
    out
}

fn push_contract_questions_json(out: &mut String, contract: &QuestionContract) {
    out.push('[');
    for (idx, q) in contract.questions.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str(r#"{"question_id":"#);
        push_json_string(out, &q.question_id);
        match &q.spec {
            QuestionSpec::Noul { .. } => out.push_str(r#","kind":"noul"}"#),
            QuestionSpec::Choice { criteria, .. } => {
                out.push_str(r#","kind":"choice","keys":["#);
                for (ki, key) in criteria.keys().enumerate() {
                    if ki > 0 {
                        out.push(',');
                    }
                    push_json_string(out, key);
                }
                out.push_str("]}");
            }
            QuestionSpec::Score { levels, .. } => {
                let _ = write!(out, r#","kind":"score","level_count":{}}}"#, levels.len());
            }
            QuestionSpec::Number { .. } => out.push_str(r#","kind":"number"}"#),
            QuestionSpec::Box2d { max_boxes, .. } => {
                let _ = write!(out, r#","kind":"box2d","max_boxes":{max_boxes}}}"#);
            }
            QuestionSpec::Heatmap2d {
                grid_width,
                grid_height,
                ..
            } => {
                let _ = write!(
                    out,
                    r#","kind":"heatmap2d","grid_width":{grid_width},"grid_height":{grid_height}}}"#
                );
            }
        }
    }
    out.push(']');
}

fn parse_wire_questions(root: &JsonVal) -> Vec<SimQuestion> {
    let Some(items) = root.get("questions").and_then(JsonVal::as_array) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for item in items.iter().take(MAX_QUESTIONS_PER_CONTRACT) {
        let keys = item
            .get("keys")
            .and_then(JsonVal::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(JsonVal::as_str)
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        out.push(SimQuestion {
            id: item
                .get("question_id")
                .and_then(JsonVal::as_str)
                .unwrap_or("")
                .to_owned(),
            kind: item
                .get("kind")
                .and_then(JsonVal::as_str)
                .unwrap_or("")
                .to_owned(),
            keys,
            level_count: item
                .get("level_count")
                .and_then(JsonVal::as_u64)
                .and_then(|v| usize::try_from(v).ok())
                .unwrap_or(0),
            grid_width: item
                .get("grid_width")
                .and_then(JsonVal::as_u64)
                .and_then(|v| u16::try_from(v).ok())
                .unwrap_or(0),
            grid_height: item
                .get("grid_height")
                .and_then(JsonVal::as_u64)
                .and_then(|v| u16::try_from(v).ok())
                .unwrap_or(0),
        });
    }
    out
}

fn decode_sim_answer(
    item: &JsonVal,
    mask_binding_digest: ContentDigest,
) -> Result<ObserverAnswerValue, ObserverTransportError> {
    match req_str(item, "kind")? {
        "noul" => Ok(ObserverAnswerValue::Noul {
            yes_ppm: req_u32(item, "yes_ppm")?,
            no_ppm: req_u32(item, "no_ppm")?,
        }),
        "choice" => {
            let selected = req_str(item, "selected")?.to_owned();
            let obj = item
                .get("probabilities_ppm")
                .and_then(JsonVal::as_obj)
                .ok_or_else(|| proto_err("choice answer missing probabilities_ppm object"))?;
            let mut probabilities_ppm = BTreeMap::new();
            for (k, v) in obj {
                let _ = probabilities_ppm.insert(k.clone(), val_to_u32(v)?);
            }
            Ok(ObserverAnswerValue::Choice {
                selected,
                probabilities_ppm,
                confidence_ppm: opt_u32(item, "confidence_ppm")?,
            })
        }
        "score" => {
            let selected_level = u8::try_from(req_u64(item, "selected_level")?)
                .map_err(|_| proto_err("score selected_level exceeds u8"))?;
            let arr = item
                .get("probabilities_ppm")
                .and_then(JsonVal::as_array)
                .ok_or_else(|| proto_err("score answer missing probabilities_ppm array"))?;
            let mut probabilities_ppm = Vec::new();
            for v in arr {
                probabilities_ppm.push(val_to_u32(v)?);
            }
            Ok(ObserverAnswerValue::Score {
                selected_level,
                probabilities_ppm,
                confidence_ppm: opt_u32(item, "confidence_ppm")?,
            })
        }
        "number" => {
            let value_milli = match item.get("value_milli") {
                None | Some(JsonVal::Null) => None,
                Some(v) => {
                    let raw = v
                        .as_number_raw()
                        .ok_or_else(|| proto_err("number value_milli must be integer"))?;
                    Some(
                        raw.parse::<i64>()
                            .map_err(|_| proto_err("number value_milli outside i64"))?,
                    )
                }
            };
            let raw_text = req_str(item, "raw_text")?;
            Ok(ObserverAnswerValue::number(
                value_milli,
                raw_text,
                opt_u32(item, "confidence_ppm")?,
            )?)
        }
        "box2d" => {
            let arr = item
                .get("boxes")
                .and_then(JsonVal::as_array)
                .ok_or_else(|| proto_err("box2d answer missing boxes array"))?;
            if arr.len() > MAX_BOXES_PER_ANSWER {
                return Err(proto_err("box2d answer exceeds 16 boxes"));
            }
            let mut boxes = Vec::new();
            for b in arr {
                boxes.push(BoundingBox2dPpm {
                    left_ppm: req_u32(b, "left_ppm")?,
                    top_ppm: req_u32(b, "top_ppm")?,
                    right_ppm: req_u32(b, "right_ppm")?,
                    bottom_ppm: req_u32(b, "bottom_ppm")?,
                    confidence_ppm: opt_u32(b, "confidence_ppm")?,
                    label: b.get("label").and_then(JsonVal::as_str).map(str::to_owned),
                });
            }
            Ok(ObserverAnswerValue::Boxes2d { boxes })
        }
        "heatmap2d" => {
            let width = u16::try_from(req_u64(item, "width")?)
                .map_err(|_| proto_err("heatmap width outside u16"))?;
            let height = u16::try_from(req_u64(item, "height")?)
                .map_err(|_| proto_err("heatmap height outside u16"))?;
            let arr = item
                .get("cells_u16")
                .and_then(JsonVal::as_array)
                .ok_or_else(|| proto_err("heatmap2d missing cells_u16 array"))?;
            let expected = usize::from(width).saturating_mul(usize::from(height));
            if expected > MAX_HEATMAP_CELLS || arr.len() != expected {
                return Err(proto_err("heatmap2d cells_u16 length mismatch"));
            }
            let mut cells_u16 = Vec::new();
            for v in arr {
                let raw = v
                    .as_u64()
                    .ok_or_else(|| proto_err("heatmap cell must be integer"))?;
                cells_u16.push(u16::try_from(raw).map_err(|_| proto_err("heatmap cell > 65535"))?);
            }
            let hm = QuantizedHeatmap2d {
                width,
                height,
                cells_u16,
                mask_applied: req_bool(item, "mask_applied")?,
                renormalized_over_unmasked: req_bool(item, "renormalized_over_unmasked")?,
                mask_binding_digest,
                letterbox_inverted: req_bool(item, "letterbox_inverted")?,
                peak_x_ppm: req_u32(item, "peak_x_ppm")?,
                peak_y_ppm: req_u32(item, "peak_y_ppm")?,
                peak_mass_ppm: req_u32(item, "peak_mass_ppm")?,
                total_mass_ppm: req_u64(item, "total_mass_ppm")?,
            };
            hm.validate()?;
            Ok(ObserverAnswerValue::Heatmap2d(hm))
        }
        "abstained" => Ok(ObserverAnswerValue::Abstained {
            reason_code: req_str(item, "reason_code")?.to_owned(),
        }),
        _ => Err(proto_err("unknown simulator answer kind")),
    }
}

fn parse_knowledge_state(raw: &str) -> Result<KnowledgeState, ObserverTransportError> {
    match raw {
        "known" => Ok(KnowledgeState::Known),
        "estimated" => Ok(KnowledgeState::Estimated),
        "unknown" => Ok(KnowledgeState::Unknown),
        "conflicted" => Ok(KnowledgeState::Conflicted),
        "stale" => Ok(KnowledgeState::Stale),
        "not_observable" => Ok(KnowledgeState::NotObservable),
        "redacted" => Ok(KnowledgeState::Redacted),
        "indeterminate" => Ok(KnowledgeState::Indeterminate),
        _ => Err(proto_err("unknown simulator knowledge_state")),
    }
}

enum SimStream {
    Tls(Box<Tls13Stream<TcpStream>>),
    Plain(TcpStream),
}

impl SimStream {
    fn read_some(&mut self, dst: &mut [u8]) -> Result<usize, ObserverTransportError> {
        match self {
            Self::Tls(tls) => tls
                .read_application_data(dst)
                .map_err(|_| proto_err("fixture TLS read failed")),
            Self::Plain(tcp) => loop {
                match tcp.read(dst) {
                    Ok(n) => return Ok(n),
                    Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                    Err(err) => {
                        return Err(ObserverTransportError::Io {
                            kind: err.kind(),
                            detail: "fixture TCP read failed".to_owned(),
                        });
                    }
                }
            },
        }
    }

    fn write_all_bytes(&mut self, data: &[u8]) -> Result<(), ObserverTransportError> {
        match self {
            Self::Tls(tls) => {
                tls.write_application_data(data)
                    .map_err(|_| proto_err("fixture TLS write failed"))?;
                let _ = tls.flush_pending_writes();
                Ok(())
            }
            Self::Plain(tcp) => tcp
                .write_all(data)
                .and_then(|()| tcp.flush())
                .map_err(|err| ObserverTransportError::Io {
                    kind: err.kind(),
                    detail: "fixture TCP write failed".to_owned(),
                }),
        }
    }

    fn close_tls(&mut self) {
        if let Self::Tls(tls) = self {
            let _ = tls.close_notify();
        }
    }
}

type UpgradeHead = (Vec<(String, String)>, bool, Zeroizing<Vec<u8>>);

fn read_upgrade_head(stream: &mut SimStream) -> Result<UpgradeHead, ObserverTransportError> {
    let mut raw = Zeroizing::new(Vec::new());
    let mut chunk = Zeroizing::new([0_u8; SIM_READ_CHUNK]);
    let header_end = loop {
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        let rem = MAX_SIM_HANDSHAKE_BYTES.saturating_sub(raw.len());
        if rem == 0 {
            return Err(proto_err("upgrade request head exceeds 16 KiB"));
        }
        let n = stream.read_some(&mut chunk[..rem.min(SIM_READ_CHUNK)])?;
        if n == 0 {
            return Err(proto_err("unexpected EOF reading upgrade head"));
        }
        raw.extend_from_slice(&chunk[..n]);
    };
    let head = core::str::from_utf8(&raw[..header_end - 4])
        .map_err(|_| proto_err("upgrade request head not UTF-8"))?;
    let mut headers = Vec::new();
    let mut has_auth = false;
    for line in head.split("\r\n").skip(1) {
        if let Some((name, value)) = line.split_once(':') {
            let lower = name.trim().to_ascii_lowercase();
            if lower == "authorization" {
                has_auth = true;
            } else {
                headers.push((lower, value.trim().to_owned()));
            }
        }
    }
    let trailing = Zeroizing::new(raw[header_end..].to_vec());
    Ok((headers, has_auth, trailing))
}

fn ensure_buffered(
    stream: &mut SimStream,
    buf: &mut Zeroizing<Vec<u8>>,
    needed: usize,
) -> Result<bool, ObserverTransportError> {
    let mut chunk = Zeroizing::new([0_u8; SIM_READ_CHUNK]);
    while buf.len() < needed {
        let want = (needed - buf.len()).min(SIM_READ_CHUNK);
        let n = stream.read_some(&mut chunk[..want])?;
        if n == 0 {
            return Ok(false);
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    Ok(true)
}

fn read_client_ws_frame(
    stream: &mut SimStream,
    buf: &mut Zeroizing<Vec<u8>>,
) -> Result<Option<(u8, Vec<u8>)>, ObserverTransportError> {
    if !ensure_buffered(stream, buf, 2)? {
        return Ok(None);
    }
    let opcode = buf[0] & 0x0f;
    let masked = (buf[1] & 0x80) != 0;
    if !masked {
        return Err(proto_err("client RFC 6455 frame missing MASK bit"));
    }
    let len_code = buf[1] & 0x7f;
    let (hdr_len, payload_len) = match len_code {
        0..=125 => (2_usize, usize::from(len_code)),
        126 => {
            if !ensure_buffered(stream, buf, 4)? {
                return Ok(None);
            }
            (4_usize, usize::from(u16::from_be_bytes([buf[2], buf[3]])))
        }
        _ => {
            if !ensure_buffered(stream, buf, 10)? {
                return Ok(None);
            }
            let raw_len = u64::from_be_bytes([
                buf[2], buf[3], buf[4], buf[5], buf[6], buf[7], buf[8], buf[9],
            ]);
            let len = usize::try_from(raw_len)
                .map_err(|_| proto_err("client frame length overflows usize"))?;
            (10_usize, len)
        }
    };
    if payload_len > MAX_SIM_MESSAGE_BYTES {
        return Err(proto_err("client frame exceeds MAX_SIM_MESSAGE_BYTES"));
    }
    let total = hdr_len
        .checked_add(4)
        .and_then(|v| v.checked_add(payload_len))
        .ok_or_else(|| proto_err("client frame length overflow"))?;
    if !ensure_buffered(stream, buf, total)? {
        return Ok(None);
    }
    let mask = [
        buf[hdr_len],
        buf[hdr_len + 1],
        buf[hdr_len + 2],
        buf[hdr_len + 3],
    ];
    let mut payload = Vec::new();
    payload.extend_from_slice(&buf[hdr_len + 4..total]);
    buf.drain(..total);
    for (idx, byte) in payload.iter_mut().enumerate() {
        *byte ^= mask[idx & 3];
    }
    Ok(Some((opcode, payload)))
}

fn write_server_ws_frame(
    stream: &mut SimStream,
    opcode: u8,
    payload: &[u8],
) -> Result<(), ObserverTransportError> {
    let mut frame = Vec::new();
    frame.push(0x80 | (opcode & 0x0f));
    if payload.len() <= 125 {
        frame.push(u8::try_from(payload.len()).unwrap_or(125));
    } else if let Ok(len16) = u16::try_from(payload.len()) {
        frame.push(126);
        frame.extend_from_slice(&len16.to_be_bytes());
    } else {
        frame.push(127);
        frame.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    }
    frame.extend_from_slice(payload);
    stream.write_all_bytes(&frame)
}

fn parse_client_close_code(payload: &[u8]) -> Option<u16> {
    match payload {
        [] => None,
        [_] => Some(1002),
        [hi, lo, ..] => Some(u16::from_be_bytes([*hi, *lo])),
    }
}

fn proto_err(detail: &'static str) -> ObserverTransportError {
    ObserverTransportError::ProtocolError {
        detail: detail.to_owned(),
    }
}

fn req_str<'a>(val: &'a JsonVal, key: &str) -> Result<&'a str, ObserverTransportError> {
    val.get(key)
        .and_then(JsonVal::as_str)
        .ok_or_else(|| proto_err("simulator JSON missing expected string field"))
}

fn req_u64(val: &JsonVal, key: &str) -> Result<u64, ObserverTransportError> {
    val.get(key)
        .and_then(JsonVal::as_u64)
        .ok_or_else(|| proto_err("simulator JSON missing expected integer field"))
}

fn req_u32(val: &JsonVal, key: &str) -> Result<u32, ObserverTransportError> {
    u32::try_from(req_u64(val, key)?).map_err(|_| proto_err("simulator integer field exceeds u32"))
}

fn opt_u32(val: &JsonVal, key: &str) -> Result<Option<u32>, ObserverTransportError> {
    match val.get(key) {
        None | Some(JsonVal::Null) => Ok(None),
        Some(v) => Ok(Some(val_to_u32(v)?)),
    }
}

fn val_to_u32(val: &JsonVal) -> Result<u32, ObserverTransportError> {
    let raw = val
        .as_u64()
        .ok_or_else(|| proto_err("simulator JSON expected unsigned integer"))?;
    u32::try_from(raw).map_err(|_| proto_err("simulator JSON integer exceeds u32"))
}

fn req_bool(val: &JsonVal, key: &str) -> Result<bool, ObserverTransportError> {
    val.get(key)
        .and_then(JsonVal::as_bool)
        .ok_or_else(|| proto_err("simulator JSON missing expected boolean field"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    use fss_core::semantic_observer::{
        BoundQuestion, HeightProjectionModel, HypothesisTargetProjection, ObserverExecutionTier,
        ObserverLineage, TemporalSupportClass,
    };
    use fss_core::{ProvenanceClass, SensorId};

    use crate::ingest::privacy_mask::{MaskBinding, PrivacyMaskPolicy, RetainedMaskPolicy};
    use crate::observer_net::firewall::{
        EgressCoverageGate, EgressFirewallPolicy, EgressMediaGate, PixelRect,
        clamp_observer_spatial_outputs,
    };
    use crate::observer_net::span03::{
        RespanSpan03Config, RespanSpan03Driver, Span03AuthMode, mint_fresh_span03_session_id,
    };
    use crate::observer_net::{ObserverStreamSession, StreamingSemanticObserver};

    type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

    const SECRET_CANARY: &str = "TEST-CANARY-SPAN03-994411";

    fn bound_q(id: &str, spec: QuestionSpec, proj: HypothesisTargetProjection) -> BoundQuestion {
        BoundQuestion {
            question_id: id.to_owned(),
            spec,
            temporal_support: TemporalSupportClass::SingleFrameObservable,
            target_projection: proj,
            height_model: HeightProjectionModel::GroundContactSurface,
            supports_world: None,
            falsifier_hint: None,
            allow_abstain: true,
            calibration_key: None,
        }
    }

    fn all_six_contract() -> QuestionContract {
        let mut criteria = BTreeMap::new();
        let _ = criteria.insert("clear".to_owned(), Some("No object present".to_owned()));
        let _ = criteria.insert("occupied".to_owned(), Some("Object present".to_owned()));
        QuestionContract {
            contract_id: "qc:span03-all6:v1".to_owned(),
            version: 1,
            questions: vec![
                bound_q(
                    "q_noul",
                    QuestionSpec::Noul {
                        instructions: "Is a person visible?".to_owned(),
                        true_criteria: "Person visible.".to_owned(),
                        false_criteria: "No person visible.".to_owned(),
                    },
                    HypothesisTargetProjection::NoulYes,
                ),
                bound_q(
                    "q_choice",
                    QuestionSpec::Choice {
                        instructions: "Classify driveway state.".to_owned(),
                        criteria,
                    },
                    HypothesisTargetProjection::ChoiceSubsetSum(BTreeSet::from([
                        "occupied".to_owned()
                    ])),
                ),
                bound_q(
                    "q_score",
                    QuestionSpec::Score {
                        instructions: "Rate lighting clarity.".to_owned(),
                        levels: vec!["low".to_owned(), "medium".to_owned(), "high".to_owned()],
                    },
                    HypothesisTargetProjection::ScoreNormalizedMean,
                ),
                bound_q(
                    "q_number",
                    QuestionSpec::Number {
                        instructions: "How many vehicles are visible?".to_owned(),
                        unit: "count".to_owned(),
                        min_milli: 0,
                        max_milli: 20_000,
                    },
                    HypothesisTargetProjection::NonNumericAdvisoryOnly,
                ),
                bound_q(
                    "q_box",
                    QuestionSpec::Box2d {
                        instructions: "Locate visible objects.".to_owned(),
                        max_boxes: 4,
                    },
                    HypothesisTargetProjection::NonNumericAdvisoryOnly,
                ),
                bound_q(
                    "q_heatmap",
                    QuestionSpec::Heatmap2d {
                        instructions: "Highlight spatial focus region.".to_owned(),
                        grid_width: 16,
                        grid_height: 16,
                    },
                    HypothesisTargetProjection::NonNumericAdvisoryOnly,
                ),
                bound_q(
                    "q_abstain_extra",
                    QuestionSpec::Noul {
                        instructions: "Is a distant latch secured?".to_owned(),
                        true_criteria: "Latch fully closed.".to_owned(),
                        false_criteria: "Latch visibly open.".to_owned(),
                    },
                    HypothesisTargetProjection::NoulYes,
                ),
            ],
        }
    }

    fn single_noul_contract() -> QuestionContract {
        QuestionContract {
            contract_id: "qc:span03-noul:v1".to_owned(),
            version: 1,
            questions: vec![bound_q(
                "q_fall",
                QuestionSpec::Noul {
                    instructions: "Is someone lying on the floor?".to_owned(),
                    true_criteria: "Person lies motionless on floor.".to_owned(),
                    false_criteria: "No person lying on floor.".to_owned(),
                },
                HypothesisTargetProjection::NoulYes,
            )],
        }
    }

    fn single_box_contract() -> QuestionContract {
        QuestionContract {
            contract_id: "qc:span03-box:v1".to_owned(),
            version: 1,
            questions: vec![bound_q(
                "q_loc",
                QuestionSpec::Box2d {
                    instructions: "Locate foreground subject.".to_owned(),
                    max_boxes: 4,
                },
                HypothesisTargetProjection::NonNumericAdvisoryOnly,
            )],
        }
    }

    fn make_session_cfg(
        session_id: String,
        memory_epoch: u64,
        contract: QuestionContract,
    ) -> ObserverSessionConfig {
        ObserverSessionConfig {
            provider_id: "respan".to_owned(),
            endpoint_url: "wss://gateway.respan.ai/v1/span03".to_owned(),
            tier: ObserverExecutionTier::ExternalCloudApi,
            lineage: ObserverLineage {
                tier: ObserverExecutionTier::ExternalCloudApi,
                provider_id: "respan".to_owned(),
                requested_model: "span-03-2026-12".to_owned(),
                resolved_model: "span-03-2026-12".to_owned(),
                model_family: "span".to_owned(),
                backbone_family: "gemma4".to_owned(),
                training_lineage: "respan-span-v3".to_owned(),
                preprocess_id: "preproc:64q72".to_owned(),
                license_id: "Commercial-API-ToS".to_owned(),
                license_approved: true,
                commercial_use_allowed: true,
                terms_digest: ContentDigest::sha256(b"respan-terms-v1"),
                unpinned_lab_alias: false,
            },
            question_contract: contract,
            session_id,
            memory_epoch,
            allow_provider_logging: false,
            deadline_ms: 4_000,
            is_respan_gateway: true,
        }
    }

    fn make_driver(fixture: &Span03LoopbackFixture) -> RespanSpan03Driver<Span03LabSimCodec> {
        let cfg = RespanSpan03Config::cloud_default(
            fixture.trust_policy().clone(),
            Span03AuthMode::bearer(Zeroizing::new(SECRET_CANARY.to_owned())),
            LAB_SPAN03_TLS_NOW_UNIX_SECS,
        )
        .with_loopback_test_addr(fixture.local_addr());
        RespanSpan03Driver::with_codec(cfg, Span03LabSimCodec)
    }

    fn make_frame(mask_epoch: u64) -> TestResult<(RedactedEgressFrame, PixelRect)> {
        let sensor = SensorId::parse("sensor:lab-cam")?;
        let (w, h) = (64_u32, 64_u32);
        let rgb = vec![110_u8; (w as usize) * (h as usize) * 3];
        let src_digest = ContentDigest::sha256(&rgb);
        let mask_rect = PixelRect::new(0, 0, 16, 16);
        let policy = PrivacyMaskPolicy::new(sensor.clone(), [w, h], &[[0, 0, 16, 16]])?;
        let digest = policy.digest();
        let binding = MaskBinding::Policy(Box::new(RetainedMaskPolicy {
            policy,
            digest,
            generation: mask_epoch,
        }));
        let frame = EgressMediaGate::prepare(
            sensor,
            &rgb,
            w,
            h,
            src_digest,
            EgressCoverageGate::PrivacyMasked,
            &binding,
            mask_epoch,
            &EgressFirewallPolicy::default(),
        )?;
        Ok((frame, mask_rect))
    }

    fn wait_for_beat<S: ObserverStreamSession>(
        session: &mut S,
    ) -> Result<Option<ObserverBeatReceipt>, ObserverTransportError> {
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            if let Some(beat) = session.poll_beat()? {
                return Ok(Some(beat));
            }
        }
        Ok(None)
    }

    #[test]
    fn span03_loopback_tls13_all_six_types_heatmap_update_questions_and_mask_reset() -> TestResult {
        let fixture = Span03LoopbackFixture::bind_tls(
            &["gateway.respan.ai"],
            vec![
                Span03SimScenario::AllSixAnswerTypes {
                    grid_dim: 16,
                    include_abstain: true,
                },
                Span03SimScenario::AllSixAnswerTypes {
                    grid_dim: 16,
                    include_abstain: false,
                },
            ],
        )?;
        let driver = make_driver(&fixture);
        let (frame1, _) = make_frame(1)?;
        let (frame2, _) = make_frame(2)?;
        let cap = CaptureInterval::new(TimestampNs(10_000), TimestampNs(20_000))?;
        let mut entropy = LabEntropy::from_seed([0x7a; 32]);
        let s1 = mint_fresh_span03_session_id(&mut entropy)?;
        let s2 = mint_fresh_span03_session_id(&mut entropy)?;
        assert_ne!(s1, s2);

        std::thread::scope(|scope| -> TestResult {
            let server = scope.spawn(|| fixture.serve_n_sessions(2));

            let mut sess1 =
                driver.open_session(&make_session_cfg(s1.clone(), 1, all_six_contract()))?;
            sess1.push_frame(&frame1, cap, TimestampNs(20_000), 1)?;
            let beat1 = wait_for_beat(&mut sess1)?.ok_or("missing beat 1")?;
            assert_eq!(beat1.provenance, ProvenanceClass::VendorClaimed);
            assert!(beat1.plane_locks.is_all_locked());
            assert_eq!(beat1.question_epoch, 1);
            assert_eq!(beat1.answers.len(), 7);
            assert!(matches!(
                beat1.answers[0].value,
                ObserverAnswerValue::Noul { .. }
            ));
            assert!(matches!(
                beat1.answers[1].value,
                ObserverAnswerValue::Choice { .. }
            ));
            assert!(matches!(
                beat1.answers[2].value,
                ObserverAnswerValue::Score { .. }
            ));
            assert!(matches!(
                beat1.answers[3].value,
                ObserverAnswerValue::Number { .. }
            ));
            assert!(matches!(
                beat1.answers[4].value,
                ObserverAnswerValue::Boxes2d { .. }
            ));
            match &beat1.answers[5].value {
                ObserverAnswerValue::Heatmap2d(hm) => {
                    assert_eq!((hm.width, hm.height), (16, 16));
                    hm.validate()?;
                }
                _ => return Err("expected 16x16 Heatmap2d answer".into()),
            }
            assert!(matches!(
                beat1.answers[6].value,
                ObserverAnswerValue::Abstained { .. }
            ));

            sess1.update_questions(&single_noul_contract(), 2)?;
            sess1.push_frame(&frame1, cap, TimestampNs(30_000), 1)?;
            let beat2 = wait_for_beat(&mut sess1)?.ok_or("missing beat 2 after hot update")?;
            assert_eq!(beat2.question_epoch, 2);
            sess1.teardown(ObserverResetReason::PrivacyMaskChanged)?;
            sess1.teardown(ObserverResetReason::PrivacyMaskChanged)?;

            let mut sess2 =
                driver.open_session(&make_session_cfg(s2.clone(), 2, single_noul_contract()))?;
            sess2.push_frame(&frame2, cap, TimestampNs(40_000), 2)?;
            let beat3 = wait_for_beat(&mut sess2)?.ok_or("missing session 2 beat")?;
            assert_eq!(beat3.session_id, s2);
            assert_eq!(beat3.memory_epoch, 2);
            sess2.teardown(ObserverResetReason::SessionClosed)?;

            server
                .join()
                .map_err(|_| "fixture server thread panicked")??;
            Ok(())
        })?;

        let trace = fixture.trace().snapshot()?;
        assert_eq!(trace.len(), 2);
        assert_eq!(trace[0].session_id.as_deref(), Some(s1.as_str()));
        assert_eq!(trace[1].session_id.as_deref(), Some(s2.as_str()));
        assert!(trace[0].respan_opt_out_header_present);
        assert_eq!(
            trace[0].respan_opt_out_header_value.as_deref(),
            Some(encode_base64(br#"{"disable_log":true,"cache_enabled":false}"#).as_str())
        );
        assert_eq!(trace[0].observed_question_epochs, vec![1, 2]);
        assert_eq!(
            trace[0].teardown_reason.as_deref(),
            Some("privacy_mask_changed")
        );
        assert!(trace[1].previous_closed_before_open);
        Ok(())
    }

    #[test]
    fn span03_loopback_scenarios_lag_abstention_canary_box_clamp_ping_storm_and_http_errors()
    -> TestResult {
        let scenarios = vec![
            Span03SimScenario::FallEventWithLag {
                lag_ns: 2_000_000_000,
                yes_ppm: 910_000,
            },
            Span03SimScenario::DroidAbstention {
                reason_code: "unsure".to_owned(),
            },
            Span03SimScenario::MaskedRectCanaryBox {
                box_ppm: [10_000, 10_000, 120_000, 120_000],
            },
            Span03SimScenario::PingStorm { ping_count: 5 },
            Span03SimScenario::HttpUpgradeError {
                status: 402,
                body: "{\"error\":\"payment_required\"}".to_owned(),
            },
            Span03SimScenario::HttpUpgradeError {
                status: 429,
                body: "{\"error\":\"rate_limited\"}".to_owned(),
            },
            Span03SimScenario::HttpUpgradeError {
                status: 504,
                body: "{\"error\":\"gateway_timeout\"}".to_owned(),
            },
            Span03SimScenario::MidStreamDisconnect {
                after_beats: 0,
                close_code: None,
            },
        ];
        let scenario_count = scenarios.len();
        let fixture = Span03LoopbackFixture::bind_tls(&["gateway.respan.ai"], scenarios)?;
        let driver = make_driver(&fixture);
        let (frame, mask_rect) = make_frame(1)?;
        let raw_frame_b64 = encode_base64(frame.as_redacted_jpeg_for_preview());
        let cap = CaptureInterval::new(TimestampNs(1_000), TimestampNs(2_000))?;
        let mut entropy = LabEntropy::from_seed([0x91; 32]);
        let mut audit_jsonl = String::new();

        std::thread::scope(|scope| -> TestResult {
            let server = scope.spawn(|| fixture.serve_n_sessions(scenario_count));

            // 1. FallEventWithLag (2 s monotonic lag)
            let mut s_lag = driver.open_session(&make_session_cfg(
                mint_fresh_span03_session_id(&mut entropy)?,
                1,
                single_noul_contract(),
            ))?;
            s_lag.push_frame(&frame, cap, TimestampNs(2_000), 1)?;
            let b_lag = wait_for_beat(&mut s_lag)?.ok_or("missing lag beat")?;
            assert_eq!(b_lag.observation_lag_ns, 2_000_000_000);
            let _ = writeln!(
                &mut audit_jsonl,
                "{{\"scenario\":\"lag\",\"lag_ns\":{}}}",
                b_lag.observation_lag_ns
            );
            s_lag.teardown(ObserverResetReason::SessionClosed)?;

            // 2. DroidAbstention -> Unknown (KSTATE-003)
            let mut s_abs = driver.open_session(&make_session_cfg(
                mint_fresh_span03_session_id(&mut entropy)?,
                2,
                single_noul_contract(),
            ))?;
            s_abs.push_frame(&frame, cap, TimestampNs(3_000), 1)?;
            let b_abs = wait_for_beat(&mut s_abs)?.ok_or("missing abstention beat")?;
            assert_eq!(b_abs.knowledge_state, KnowledgeState::Unknown);
            assert_eq!(
                b_abs.answers[0].value,
                ObserverAnswerValue::Abstained {
                    reason_code: "unsure".to_owned(),
                }
            );
            s_abs.teardown(ObserverResetReason::SessionClosed)?;

            // 3. MaskedRectCanaryBox dropped cleanly by post-response spatial clamp
            let mut s_box = driver.open_session(&make_session_cfg(
                mint_fresh_span03_session_id(&mut entropy)?,
                3,
                single_box_contract(),
            ))?;
            s_box.push_frame(&frame, cap, TimestampNs(4_000), 1)?;
            let b_box = wait_for_beat(&mut s_box)?.ok_or("missing canary box beat")?;
            let (clamped, audit) = clamp_observer_spatial_outputs(
                &b_box.answers[0].value,
                &frame.receipt().letterbox_transform,
                frame.receipt().original_width,
                frame.receipt().original_height,
                &[mask_rect],
                &[],
                0,
                false,
                frame.receipt().mask_binding_digest,
            )?;
            assert_eq!(clamped, ObserverAnswerValue::Boxes2d { boxes: Vec::new() });
            assert_eq!(audit.dropped_by_privacy_mask_count, 1);
            s_box.teardown(ObserverResetReason::SessionClosed)?;

            // 4. PingStorm (5 consecutive pings -> fail-closed 1002 protocol violation)
            let mut s_ping = driver.open_session(&make_session_cfg(
                mint_fresh_span03_session_id(&mut entropy)?,
                4,
                single_noul_contract(),
            ))?;
            s_ping.push_frame(&frame, cap, TimestampNs(5_000), 1)?;
            let ping_err = wait_for_beat(&mut s_ping)
                .err()
                .ok_or("expected ping storm 1002 failure")?;
            assert!(matches!(
                ping_err,
                ObserverTransportError::ProtocolError { .. }
            ));
            assert!(ping_err.to_string().contains("1002"));
            let _ = writeln!(
                &mut audit_jsonl,
                "{{\"scenario\":\"ping\",\"err\":\"{}\"}}",
                ping_err
            );

            // 5-7. HTTP upgrade errors 402 / 429 / 504
            let err_402 = driver.open_session(&make_session_cfg(
                mint_fresh_span03_session_id(&mut entropy)?,
                5,
                single_noul_contract(),
            ));
            assert!(matches!(
                err_402,
                Err(ObserverTransportError::CreditsExhausted { .. })
            ));

            let err_429 = driver.open_session(&make_session_cfg(
                mint_fresh_span03_session_id(&mut entropy)?,
                6,
                single_noul_contract(),
            ));
            assert!(matches!(
                err_429,
                Err(ObserverTransportError::RateLimited { .. })
            ));

            let err_504 = driver.open_session(&make_session_cfg(
                mint_fresh_span03_session_id(&mut entropy)?,
                7,
                single_noul_contract(),
            ));
            assert!(matches!(
                err_504,
                Err(ObserverTransportError::Timeout { .. })
            ));

            // 8. Abrupt MidStreamDisconnect (EOF without Close)
            let mut s_drop = driver.open_session(&make_session_cfg(
                mint_fresh_span03_session_id(&mut entropy)?,
                8,
                single_noul_contract(),
            ))?;
            s_drop.push_frame(&frame, cap, TimestampNs(8_000), 1)?;
            assert!(matches!(
                wait_for_beat(&mut s_drop),
                Err(ObserverTransportError::Io { .. }
                    | ObserverTransportError::ProtocolError { .. })
            ));

            server
                .join()
                .map_err(|_| "fixture server thread panicked")??;
            Ok(())
        })?;

        let trace = fixture.trace().snapshot()?;
        let _ = writeln!(
            &mut audit_jsonl,
            "{{\"trace\":{trace:?},\"driver\":{driver:?}}}"
        );
        assert!(!audit_jsonl.contains(SECRET_CANARY));
        assert!(!audit_jsonl.contains(&raw_frame_b64));
        Ok(())
    }

    #[test]
    fn serve_n_sessions_times_out_when_client_exits_early() -> TestResult {
        let mut fixture = Span03LoopbackFixture::bind_plaintext_loopback(Vec::new())?;
        fixture.io_timeout = Duration::from_millis(100);
        let err_zero = fixture
            .serve_n_sessions(1)
            .err()
            .ok_or("expected accept timeout with zero clients")?;
        assert!(matches!(err_zero, ObserverTransportError::Timeout { .. }));

        let addr = fixture.local_addr();
        std::thread::scope(|scope| -> TestResult {
            let server = scope.spawn(|| fixture.serve_n_sessions(2));
            let first = TcpStream::connect(addr)?;
            drop(first);
            let res = server
                .join()
                .map_err(|_| "fixture server thread panicked")?;
            assert!(matches!(res, Err(ObserverTransportError::Timeout { .. })));
            Ok(())
        })?;
        Ok(())
    }

    #[test]
    fn serve_n_sessions_flags_overlapping_second_connection() -> TestResult {
        let fixture = Span03LoopbackFixture::bind_tls(
            &["gateway.respan.ai"],
            vec![Span03SimScenario::AllSixAnswerTypes {
                grid_dim: 16,
                include_abstain: false,
            }],
        )?;
        let driver = make_driver(&fixture);
        let mut entropy = LabEntropy::from_seed([0x5a; 32]);
        let sid = mint_fresh_span03_session_id(&mut entropy)?;
        let addr = fixture.local_addr();

        std::thread::scope(|scope| -> TestResult {
            let server = scope.spawn(|| fixture.serve_n_sessions(2));
            let mut sess1 =
                driver.open_session(&make_session_cfg(sid, 1, single_noul_contract()))?;
            let overlapping_tcp = TcpStream::connect(addr)?;
            sess1.teardown(ObserverResetReason::SessionClosed)?;
            drop(overlapping_tcp);
            server
                .join()
                .map_err(|_| "fixture server thread panicked")??;
            Ok(())
        })?;

        let trace = fixture.trace().snapshot()?;
        assert_eq!(trace.len(), 2);
        assert!(trace[0].previous_closed_before_open);
        assert!(trace[0].closed_cleanly);
        assert!(!trace[1].previous_closed_before_open);
        Ok(())
    }

    #[test]
    fn client_error_close_code_is_echoed_and_marked_unclean() -> TestResult {
        assert_eq!(parse_client_close_code(&[]), None);
        assert_eq!(parse_client_close_code(&[0x03]), Some(1002));
        assert_eq!(parse_client_close_code(&[0x03, 0xe8]), Some(1000));
        assert_eq!(parse_client_close_code(&[0x03, 0xe9]), Some(1001));
        assert_eq!(parse_client_close_code(&[0x03, 0xea, b'x']), Some(1002));

        let fixture = Span03LoopbackFixture::bind_plaintext_loopback(Vec::new())?;
        let addr = fixture.local_addr();
        std::thread::scope(|scope| -> TestResult {
            let server = scope.spawn(|| fixture.serve_n_sessions(1));
            let mut client = TcpStream::connect(addr)?;
            client.set_read_timeout(Some(Duration::from_secs(2)))?;
            client.set_write_timeout(Some(Duration::from_secs(2)))?;
            let upgrade = concat!(
                "GET /ws HTTP/1.1\r\n",
                "Host: 127.0.0.1\r\n",
                "Upgrade: websocket\r\n",
                "Connection: Upgrade\r\n",
                "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n",
                "Sec-WebSocket-Version: 13\r\n\r\n",
            );
            client.write_all(upgrade.as_bytes())?;
            client.flush()?;

            let mut head_buf = Vec::new();
            let mut chunk = [0_u8; 64];
            while !head_buf.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = client.read(&mut chunk)?;
                if n == 0 {
                    return Err("unexpected EOF reading plaintext 101 response".into());
                }
                head_buf.extend_from_slice(&chunk[..n]);
            }
            let header_end = head_buf
                .windows(4)
                .position(|w| w == b"\r\n\r\n")
                .ok_or("missing HTTP response header terminator")?
                + 4;
            let mut close_reply = head_buf[header_end..].to_vec();

            let mask = [0x12_u8, 0x34, 0x56, 0x78];
            let code_bytes = 1002_u16.to_be_bytes();
            let masked_close = [
                0x88_u8,
                0x82,
                mask[0],
                mask[1],
                mask[2],
                mask[3],
                code_bytes[0] ^ mask[0],
                code_bytes[1] ^ mask[1],
            ];
            client.write_all(&masked_close)?;
            client.flush()?;
            let _ = client.read_to_end(&mut close_reply)?;
            assert_eq!(close_reply, vec![0x88, 0x02, code_bytes[0], code_bytes[1]]);

            server
                .join()
                .map_err(|_| "fixture server thread panicked")??;
            Ok(())
        })?;

        let trace = fixture.trace().snapshot()?;
        assert_eq!(trace.len(), 1);
        assert!(!trace[0].closed_cleanly);
        Ok(())
    }
}
