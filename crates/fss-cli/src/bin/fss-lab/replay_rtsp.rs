#![forbid(unsafe_code)]
//! Offline replay of a recorded interleaved AVC session using the native client.

use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

use fss_core::region::{ContextAuthority, RootAuthoritySpec};
use fss_core::{BudgetVector, ContentDigest, OperationId};
use fss_packet::StreamKey;
use fss_packet::avc::{AvcReceiveLimits, AvcReceivePoll};
use fss_reference::ReplayCx;
use fss_reference::media_fixture::{TranscriptDirection, parse_transcript_bounded};
use fss_reference::rtsp::avc_client::{AvcClientPoll, RtspAvcClient};
use fss_reference::rtsp::client::{ClientCommand, ClientConfig, ClientProgress, ClientState};
use fss_reference::rtsp::tcp::SsrcPolicy;
use fss_reference::rtsp::{RtspEvent, RtspMethod, RtspParser, RtspRequest};

const MAX_BYTES: u64 = 8 * 1024 * 1024;
const MAX_RECORDS: usize = 8192;
const SCHEMA: &str = "fss.lab.rtsp_replay.v1";

pub(super) fn run(input: &Path) -> Result<String, String> {
    read_input(input, 1, |bytes, check| replay(bytes, check))
}

// Read one owner-supplied file at a time so the largest allocation stays per connection.
fn read_input<T>(
    input: &Path,
    generation: u64,
    consume: impl FnOnce(&[u8], &dyn Fn() -> Result<(), &'static str>) -> Result<T, String>,
) -> Result<T, String> {
    let error = |e: &dyn std::fmt::Display| e.to_string();
    let authority = ContextAuthority::new_root(RootAuthoritySpec {
        trace_id: "trace:lab:rtsp-replay".into(),
        operation_id: OperationId::parse("op:lab:rtsp-replay").map_err(|e| error(&e))?,
        principal: "operator:lab".into(),
        capabilities: vec![fss_reference::ADP_REPLAY_ROW_ID.into()],
        deadline: None,
        priority: 10,
        budgets: BudgetVector::builder()
            .bytes(MAX_BYTES + 1)
            .build()
            .map_err(|e| error(&e))?,
        privacy_scope: "privacy:local-authorized-files".into(),
        retention_scope: "retention:no-publication".into(),
        anchor_universe: ContentDigest::sha256(SCHEMA.as_bytes()),
        generation,
    })
    .map_err(|e| error(&e))?;
    let parent = input
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let parent = fs::canonicalize(parent).map_err(|_| "cannot resolve transcript directory")?;
    let cx =
        ReplayCx::from_context_authority_read_only(&authority, parent).map_err(|e| error(&e))?;
    let result = (|| {
        let check = || {
            cx.checkpoint("lab:rtsp-replay")
                .map_err(|_| "replay cancelled")
        };
        check()?;
        let metadata = fs::symlink_metadata(input).map_err(|_| "cannot inspect transcript")?;
        if !metadata.is_file() || metadata.len() > MAX_BYTES {
            return Err("transcript must be a regular file of at most 8 MiB".into());
        }
        let file = File::open(input).map_err(|_| "cannot open transcript")?;
        let opened = file
            .metadata()
            .map_err(|_| "cannot inspect opened transcript")?;
        if !opened.is_file() || opened.len() > MAX_BYTES {
            return Err("opened transcript exceeds regular file bounds".into());
        }
        let mut bytes = Vec::new();
        file.take(MAX_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| "transcript read failed")?;
        if bytes.len() as u64 > MAX_BYTES {
            return Err("transcript byte limit".into());
        }
        check()?;
        consume(&bytes, &check)
    })();
    cx.drain_and_finalize();
    result
}

#[derive(Default)]
struct Summary {
    rtp: usize,
    rtcp: usize,
    invalid_rtcp: usize,
    gaps: usize,
    states: Vec<&'static str>,
    ended: bool,
    refused_udp_setup: Option<u32>,
}

fn request(
    cmd: &RtspRequest,
    client: &mut RtspAvcClient,
    now: u64,
    presentation: &str,
) -> Result<(), String> {
    if cmd.headers.get("Authorization").is_some()
        || cmd.headers.get("Proxy-Authorization").is_some()
    {
        return Err("recorded credentials refused".into());
    }
    for header in ["Session", "Transport", "Range"] {
        let count = cmd
            .headers
            .iter()
            .filter(|h| h.name.eq_ignore_ascii_case(header))
            .count();
        if count > 1 {
            return Err("ambiguous recorded request headers".into());
        }
    }
    let method = match cmd.method {
        RtspMethod::Options if client.state() == ClientState::Playing => ClientCommand::KeepAlive,
        RtspMethod::Options => ClientCommand::Options,
        RtspMethod::Describe => ClientCommand::Describe,
        RtspMethod::Setup => ClientCommand::Setup,
        RtspMethod::Play => ClientCommand::Play,
        RtspMethod::GetParameter => ClientCommand::KeepAliveGetParameter,
        RtspMethod::Teardown => ClientCommand::Teardown,
        _ => return Err("unsupported recorded request".into()),
    };
    let prepared = client.request(method, now).map_err(|e| e.to_string())?;
    let events = RtspParser::new()
        .feed(prepared.bytes())
        .map_err(|e| e.to_string())?;
    let [RtspEvent::Request(expected)] = events.as_slice() else {
        return Err("invalid prepared request".into());
    };
    // Some single-track recorders send the presentation URI for session-wide commands.
    // Only exact byte equality to the initial presentation URI is an alias. SETUP still
    // names the negotiated track, and every request matches the native session and CSeq.
    let session_target = matches!(
        method,
        ClientCommand::Play
            | ClientCommand::KeepAlive
            | ClientCommand::KeepAliveGetParameter
            | ClientCommand::Teardown
    ) && cmd.uri == presentation;
    if (cmd.uri != expected.uri && !session_target)
        || cmd.headers.cseq().transpose().map_err(|e| e.to_string())? != Some(prepared.cseq())
        || cmd.headers.session_id() != expected.headers.session_id()
        || cmd.headers.get("Transport") != expected.headers.get("Transport")
        || !cmd.body.is_empty()
        || ["Require", "Proxy-Require", "Scale", "Speed", "Rate-Control"]
            .iter()
            .any(|h| cmd.headers.get(h).is_some())
        || cmd
            .headers
            .get("Range")
            .is_some_and(|range| method != ClientCommand::Play || range != "npt=0-")
    {
        return Err("recorded request differs from the negotiated session".into());
    }
    Ok(())
}

fn state_name(state: ClientState) -> &'static str {
    match state {
        ClientState::Idle => "idle",
        ClientState::Described => "described",
        ClientState::Ready => "ready",
        ClientState::Playing => "playing",
        ClientState::Closing => "closing",
        ClientState::Closed => "closed",
        ClientState::Failed => "failed",
    }
}

impl Summary {
    fn drain(&mut self, client: &mut RtspAvcClient, now: u64) -> Result<(), String> {
        // Bounded work at the recorded offset; never advance time to manufacture admission.
        for _ in 0..8192 {
            match client.poll(now).map_err(|e| e.to_string())? {
                AvcClientPoll::Control(ClientProgress::Accepted(s)) => {
                    self.states.push(state_name(s));
                }
                AvcClientPoll::Rtp { retirement, .. } => {
                    if retirement.is_some() {
                        return Err("source epoch restarted".into());
                    }
                    self.rtp += 1;
                }
                AvcClientPoll::Rtcp { validation, .. } => {
                    self.rtcp += 1;
                    self.invalid_rtcp += usize::from(validation.is_err());
                }
                AvcClientPoll::Media(AvcReceivePoll::Gap { .. }) => self.gaps += 1,
                AvcClientPoll::Control(ClientProgress::KeepAliveDue) => return Ok(()),
                AvcClientPoll::Control(_) | AvcClientPoll::Media(_) => {}
                AvcClientPoll::Backpressure { .. } => {
                    return Err("replay backpressure at recorded timestamp".into());
                }
                AvcClientPoll::Pending {
                    wake_at_ns: Some(at),
                } if at <= now => continue,
                AvcClientPoll::Pending { .. } => return Ok(()),
                AvcClientPoll::Ended { retirement, .. } => {
                    let discarded = retirement
                        .is_some_and(|r| r.pending_events != 0 || r.partial_wire_bytes != 0);
                    if discarded {
                        return Err("unconsumed input at recorded teardown".into());
                    }
                    self.ended = true;
                    return Ok(());
                }
                AvcClientPoll::Fault { reason, .. } => return Err(reason.to_string()),
            }
        }
        Err("replay exceeded per-chunk work bound".into())
    }
}

struct Epoch {
    presentation: String,
    digest: ContentDigest,
    records: usize,
    last_ms: u32,
    summary: Summary,
    acknowledged_teardown: bool,
    ssrc: Option<u32>,
    pending_cseq: Option<u32>,
    remote_session_may_exist: bool,
    partial_server_bytes: usize,
    nal_bytes_at_local_cancel: Option<usize>,
}

impl Epoch {
    fn fields(&self) -> String {
        let s = &self.summary;
        let states = s
            .states
            .iter()
            .map(|state| format!("\"{state}\""))
            .collect::<Vec<_>>()
            .join(",");
        format!(
            concat!(
                "\"source_digest\":\"{}\",\"records\":{},\"last_offset_ms\":{},",
                "\"state_trace\":[{}],\"rtp_datagrams\":{},\"rtcp_datagrams\":{},",
                "\"invalid_rtcp_datagrams\":{},\"observed_reorder_gaps\":{},",
                "\"absence_certifiable\":false,\"source_retained\":false"
            ),
            self.digest.to_text(),
            self.records,
            self.last_ms,
            states,
            s.rtp,
            s.rtcp,
            s.invalid_rtcp,
            s.gaps
        )
    }
}

fn replay(bytes: &[u8], check: impl Fn() -> Result<(), &'static str>) -> Result<String, String> {
    let epoch = replay_epoch(bytes, 1, false, check)?;
    Ok(format!("{{\"schema\":\"{SCHEMA}\",{}}}", epoch.fields()))
}

pub(super) fn run_epochs(inputs: &[PathBuf]) -> Result<String, String> {
    if !(1..=fss_cli::lab_cmd::MAX_RTSP_EPOCHS).contains(&inputs.len()) {
        return Err("expected one to sixteen recorded RTSP connections".into());
    }
    let mut epochs = Vec::with_capacity(inputs.len());
    for (index, input) in inputs.iter().enumerate() {
        let generation = index as u64 + 1;
        let epoch = read_input(input, generation, |bytes, check| {
            replay_epoch(bytes, generation, true, check)
        })
        .map_err(|reason| format!("replay generation {generation}: {reason}"))?;
        epochs.push(epoch);
    }
    render_epochs(&epochs)
}

fn render_epochs(epochs: &[Epoch]) -> Result<String, String> {
    let first = epochs.first().ok_or("missing recorded connection")?;
    let mut rows = Vec::with_capacity(epochs.len());
    for (index, epoch) in epochs.iter().enumerate() {
        if epoch.presentation != first.presentation {
            return Err("recorded presentations differ across replay generations".into());
        }
        if epochs[..index]
            .iter()
            .any(|prior| prior.digest == epoch.digest)
        {
            return Err("duplicate recorded transcript cannot identify a new connection".into());
        }
        let number = |n: Option<u32>| n.map_or_else(|| "null".into(), |v| v.to_string());
        let end = if epoch.acknowledged_teardown {
            "acknowledged_teardown"
        } else {
            "recording_ends_during_session"
        };
        let fallback = epoch.summary.refused_udp_setup.map_or_else(
            || "null".to_owned(),
            |cseq| format!(
                concat!(
                    "{{\"udp_setup_cseq\":{},\"udp_response\":461,\"tcp_setup_cseq\":{},",
                    "\"media_transport\":\"tcp_interleaved\",\"rtp_channel\":0,\"rtcp_channel\":1}}"
                ),
                cseq, u64::from(cseq) + 1
            ),
        );
        rows.push(format!(
            concat!(
                "{{\"replay_generation\":{},\"ending\":\"{}\",\"bound_ssrc\":{},",
                "\"pending_cseq\":{},\"remote_session_may_exist\":{},",
                "\"partial_server_bytes\":{},\"nal_bytes_at_local_cancel\":{},\"transport_fallback\":{},{}}}"
            ),
            index + 1,
            end,
            number(epoch.ssrc),
            number(epoch.pending_cseq),
            epoch.remote_session_may_exist,
            epoch.partial_server_bytes,
            epoch
                .nal_bytes_at_local_cancel
                .map_or_else(|| "null".into(), |n| n.to_string()),
            fallback,
            epoch.fields()
        ));
    }
    Ok(format!(
        concat!(
            "{{\"schema\":\"fss.lab.rtsp_replay_epochs.v1\",\"ordering\":\"operator_supplied\",",
            "\"epochs\":[{}],\"source_continuity_asserted\":false,\"camera_outage_asserted\":false}}"
        ),
        rows.join(",")
    ))
}

struct RecordedUdpOffer {
    request: RtspRequest,
    sent_ns: u64,
    reply: RtspParser,
    partial_since: Option<u64>,
}

impl RecordedUdpOffer {
    fn matches(request: &RtspRequest) -> bool {
        request.method == RtspMethod::Setup
            && request
                .headers
                .get("Transport")
                .and_then(|value| value.split(';').next())
                .is_some_and(|profile| {
                    let p = profile.trim();
                    p.eq_ignore_ascii_case("RTP/AVP") || p.eq_ignore_ascii_case("RTP/AVP/UDP")
                })
    }

    fn accept(
        &mut self,
        chunk: &[u8],
        now: u64,
        client: &mut RtspAvcClient,
    ) -> Result<Option<u32>, String> {
        if self.partial_since.is_some_and(|start| {
            now.saturating_sub(start) >= fss_reference::rtsp::framed::WIRE_LIFETIME_NS
        }) {
            return Err("partial UDP refusal response expired".into());
        }
        let events = self.reply.feed(chunk).map_err(|e| e.to_string())?;
        if events.is_empty() {
            self.partial_since.get_or_insert(now);
            return Ok(None);
        }
        let [RtspEvent::Response(response)] = events.as_slice() else {
            return Err("expected exactly one recorded UDP refusal".into());
        };
        if !self.reply.feed(&[]).map_err(|e| e.to_string())?.is_empty()
            || self.reply.buffered_bytes() != 0
        {
            return Err("extra input following UDP refusal".into());
        }
        client
            .observe_udp_setup_refusal(&self.request, self.sent_ns, response, now)
            .map(Some)
            .map_err(|e| e.to_string())
    }
}

fn replay_epoch(
    bytes: &[u8],
    generation: u64,
    allow_open_prefix: bool,
    check: impl Fn() -> Result<(), &'static str>,
) -> Result<Epoch, String> {
    let records = parse_transcript_bounded(bytes, MAX_RECORDS).map_err(|e| e.to_string())?;
    let mut presentation = String::new();
    let mut outgoing = RtspParser::new();
    let mut client: Option<RtspAvcClient> = None;
    let mut teardown: Option<RtspParser> = None;
    let mut final_response = false;
    let mut udp_offer: Option<RecordedUdpOffer> = None;
    let mut previous = 0;
    let mut summary = Summary::default();
    for record in &records {
        check()?;
        if record.offset_ms < previous {
            return Err("recorded clock reversed".into());
        }
        previous = record.offset_ms;
        let now = u64::from(previous) * 1_000_000;
        for chunk in record.bytes.chunks(4096) {
            check()?;
            if record.direction == TranscriptDirection::ServerToClient {
                let c = client.as_mut().ok_or("response precedes request")?;
                if let Some(offer) = &mut udp_offer {
                    if let Some(cseq) = offer.accept(chunk, now, c)? {
                        summary.refused_udp_setup = Some(cseq);
                        udp_offer = None;
                    }
                    continue;
                }
                // The native client's successful retirement can discard its parser. Validate
                // all bytes following the recorded TEARDOWN separately before retirement.
                if let Some(tail) = &mut teardown {
                    if final_response {
                        return Err("server bytes after final teardown response".into());
                    }
                    for event in tail.feed(chunk).map_err(|e| e.to_string())? {
                        match event {
                            RtspEvent::Response(response) if !final_response => {
                                final_response = response.status_code >= 200;
                            }
                            _ => return Err("unexpected input during teardown".into()),
                        }
                    }
                }
                c.ingest(chunk, now).map_err(|e| e.to_string())?;
                summary.drain(c, now)?;
            } else {
                if udp_offer.is_some() {
                    return Err("request precedes recorded UDP refusal".into());
                }
                for event in outgoing.feed(chunk).map_err(|e| e.to_string())? {
                    let RtspEvent::Request(cmd) = event else {
                        return Err("client direction contains a non-request".into());
                    };
                    if client.is_none() {
                        presentation = cmd.uri.clone();
                        let config = ClientConfig {
                            presentation_uri: cmd.uri.clone(),
                            control_root_uri: cmd.uri.clone(),
                            media_index: 0,
                            channels: (0, 1),
                            response_timeout_ns: 10_000_000_000,
                            default_session_timeout_seconds: 60,
                        };
                        let key = StreamKey {
                            ingress: 1,
                            generation,
                            ssrc: 0,
                        };
                        let receiver = RtspAvcClient::new_with_ssrc_policy(
                            config,
                            key,
                            AvcReceiveLimits::default(),
                            SsrcPolicy::LearnOnce,
                        )
                        .map_err(|e| e.to_string())?;
                        client = Some(receiver);
                    }
                    let active = client.as_mut().ok_or("missing session")?;
                    if udp_offer.is_some() {
                        return Err("request precedes recorded UDP refusal".into());
                    }
                    if allow_open_prefix && RecordedUdpOffer::matches(&cmd) {
                        if summary.refused_udp_setup.is_some()
                            || outgoing.buffered_bytes() != 0
                            || active.state() != ClientState::Described
                            || active.buffered_wire_bytes() != 0
                        {
                            return Err("UDP offer is outside initial media negotiation".into());
                        }
                        udp_offer = Some(RecordedUdpOffer {
                            request: cmd,
                            sent_ns: now,
                            reply: RtspParser::new(),
                            partial_since: None,
                        });
                        continue;
                    }
                    request(&cmd, active, now, &presentation)?;
                    if cmd.method == RtspMethod::Teardown {
                        if active.buffered_wire_bytes() != 0 {
                            return Err("partial server message at teardown request".into());
                        }
                        teardown = Some(RtspParser::new());
                    }
                }
            }
        }
    }
    if udp_offer.is_some() {
        return Err("missing complete recorded UDP refusal".into());
    }
    // A parser may return valid events first and defer the following error to its next feed.
    if !outgoing.feed(&[]).map_err(|e| e.to_string())?.is_empty() {
        return Err("undrained outgoing request at end of transcript".into());
    }
    if outgoing.buffered_bytes() != 0 {
        return Err("truncated outgoing request at end of transcript".into());
    }
    let c = client.as_mut().ok_or("missing recorded session")?;
    let ssrc = c.bound_key().map(|key| key.ssrc);
    let closed = c.state() == ClientState::Closed && summary.ended;
    if let Some(tail) = &mut teardown
        && (!tail.feed(&[]).map_err(|e| e.to_string())?.is_empty()
            || (final_response && (tail.buffered_bytes() != 0 || !closed)))
    {
        return Err("truncated or undrained teardown response".into());
    }
    let acknowledged_teardown = teardown.is_some()
        && final_response
        && closed
        && c.buffered_wire_bytes() == 0
        && summary.states.last() == Some(&"closed");
    let (pending_cseq, remote_session_may_exist, partial_server_bytes, nal_bytes_at_local_cancel) =
        if acknowledged_teardown {
            (None, false, 0, None)
        } else {
            // An input file ending is not a network EOF. Locally cancel the receiver
            // without finishing a picture or advancing the clock to drain a reorder gap.
            if !allow_open_prefix {
                return Err(
                    "incomplete transcript: a matching TEARDOWN response is required".into(),
                );
            }
            if !matches!(c.state(), ClientState::Playing | ClientState::Closing)
                || summary.rtp == 0
                || ssrc.is_none()
            {
                return Err("incomplete transcript: a matching TEARDOWN response or recorded media prefix is required".into());
            }
            let retained = c.retained_nal_bytes();
            let retirement = c.cancel();
            if retirement.pending_events != 0 || retirement.pending_media_bytes != 0 {
                return Err("undrained receiver events at end of transcript".into());
            }
            (
                retirement.session.pending_cseq,
                retirement.session.remote_session_may_exist,
                retirement.partial_wire_bytes,
                Some(retained),
            )
        };
    check()?;
    Ok(Epoch {
        presentation,
        digest: ContentDigest::sha256(bytes),
        records: records.len(),
        last_ms: previous,
        summary,
        acknowledged_teardown,
        ssrc,
        pending_cseq,
        remote_session_may_exist,
        partial_server_bytes,
        nal_bytes_at_local_cancel,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use fss_reference::media_fixture::{parse_transcript, serialize_transcript};
    use std::error::Error;

    fn fixture(name: &str) -> Result<Vec<u8>, std::io::Error> {
        let media = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/media/rtsp");
        fs::read(media.join(name))
    }

    #[test]
    fn recorded_sessions_reach_teardown_and_preserve_datagram_counts() -> Result<(), Box<dyn Error>>
    {
        for (name, rtcp) in [
            ("clean.transcript", 3),
            ("interleave_split.transcript", 3),
            ("sr_absent.transcript", 0),
            ("rtcp_rsize.transcript", 3),
            ("session_timeout_header.transcript", 3),
            ("get_parameter_keepalive.transcript", 3),
        ] {
            let bytes = fixture(name)?;
            let report = replay(&bytes, || Ok(())).map_err(|e| format!("{name}: {e}"))?;
            assert!(report.contains("\"rtp_datagrams\":15"), "{report}");
            assert!(
                report.contains(&format!("\"rtcp_datagrams\":{rtcp}")),
                "{report}"
            );
            assert!(report.contains("\"invalid_rtcp_datagrams\":0"), "{report}");
            assert!(report.contains(&ContentDigest::sha256(&bytes).to_text()));
            assert!(report.contains("\"absence_certifiable\":false"));
        }
        Ok(())
    }

    #[test]
    fn an_interrupted_prefix_and_a_new_sender_remain_independent() -> Result<(), Box<dyn Error>> {
        use fss_reference::media_fixture::{
            H264FixtureParams, RtspTranscriptParams, generate_h264_annexb,
            generate_transcript_clean,
        };

        let mut first = parse_transcript(&fixture("clean.transcript")?)?;
        let cut = first
            .iter()
            .position(|r| r.bytes.starts_with(b"TEARDOWN "))
            .ok_or("missing TEARDOWN")?;
        first.truncate(cut);
        // A complete media prefix followed by a partial interleaved header. The
        // file boundary gives no reason to turn the prefix into a native EOF.
        first
            .last_mut()
            .ok_or("missing media")?
            .bytes
            .extend_from_slice(b"$\x00");
        let bytes = serialize_transcript(&first);
        assert!(replay(&bytes, || Ok(())).is_err());
        let prefix = replay_epoch(&bytes, 1, true, || Ok(()))?;
        assert_eq!(prefix.summary.rtp, 15);
        assert_eq!(prefix.partial_server_bytes, 2);
        assert!(prefix.remote_session_may_exist);
        assert!(!prefix.acknowledged_teardown);
        assert_eq!(prefix.pending_cseq, None);

        let annexb = generate_h264_annexb(&H264FixtureParams::default())?;
        let params = RtspTranscriptParams {
            ssrc: 0,
            session_id: "independent-second-session",
            ..RtspTranscriptParams::default()
        };
        let second = generate_transcript_clean(&annexb, &params)?;
        let settled = replay_epoch(&second.bytes, 2, true, || Ok(()))?;
        assert_eq!(settled.ssrc, Some(0));
        assert!(settled.acknowledged_teardown);
        assert!(!settled.remote_session_may_exist);
        let report = render_epochs(&[prefix, settled])?;
        assert!(
            report.contains("\"replay_generation\":1,\"ending\":\"recording_ends_during_session\"")
        );
        assert!(report.contains(
            "\"replay_generation\":2,\"ending\":\"acknowledged_teardown\",\"bound_ssrc\":0"
        ));
        assert!(report.contains("\"source_continuity_asserted\":false"));
        assert!(!report.contains("independent-second-session"));
        Ok(())
    }

    #[test]
    fn a_matched_udp_refusal_then_tcp_setup_keeps_the_original_interleaved_media()
    -> Result<(), Box<dyn Error>> {
        use fss_reference::media_fixture::TranscriptRecord;

        let mut records = parse_transcript(&fixture("clean.transcript")?)?;
        let setup = records
            .iter()
            .position(|r| r.bytes.starts_with(b"SETUP "))
            .ok_or("missing SETUP")?;
        let mut udp = records[setup].clone();
        let offer = "RTP/AVP;unicast;client_port=5000-5001";
        udp.bytes = std::str::from_utf8(&udp.bytes)?
            .replace("RTP/AVP/TCP;unicast;interleaved=0-1", offer)
            .into_bytes();
        for record in &mut records[setup..] {
            if record.bytes.starts_with(b"$") {
                continue;
            }
            let mut text = std::str::from_utf8(&record.bytes)?.to_string();
            for old in (3..=5).rev() {
                text = text.replace(
                    &format!("CSeq: {old}\r\n"),
                    &format!("CSeq: {}\r\n", old + 1),
                );
            }
            record.bytes = text.into_bytes();
        }
        let reply = b"RTSP/1.0 461 Unsupported Transport\r\nCSeq: 3\r\n\r\n";
        let fragment = |bytes: &[u8]| TranscriptRecord {
            direction: TranscriptDirection::ServerToClient,
            offset_ms: udp.offset_ms,
            bytes: bytes.to_vec(),
        };
        records.splice(
            setup..setup,
            [udp.clone(), fragment(&reply[..11]), fragment(&reply[11..])],
        );
        let input = serialize_transcript(&records);
        assert!(replay(&input, || Ok(())).is_err());
        let epoch = replay_epoch(&input, 1, true, || Ok(()))?;
        assert_eq!(epoch.summary.refused_udp_setup, Some(3));
        assert_eq!((epoch.summary.rtp, epoch.summary.rtcp), (15, 3));
        let report = render_epochs(&[epoch])?;
        assert!(report.contains("\"udp_setup_cseq\":3,\"udp_response\":461,\"tcp_setup_cseq\":4"));
        assert!(report.contains("\"media_transport\":\"tcp_interleaved\""));
        assert!(!report.contains("client_port"));

        for (from, to) in [
            ("461 Unsupported Transport", "200 OK"),
            ("461 Unsupported Transport", "401 Unauthorized"),
            ("CSeq: 3", "CSeq: 33"),
            ("CSeq: 3", "CSeq: 3\r\nSession: ambiguous"),
        ] {
            let mut bad = records.clone();
            bad[setup + 1].bytes = std::str::from_utf8(reply)?.replace(from, to).into_bytes();
            bad.remove(setup + 2);
            assert!(replay_epoch(&serialize_transcript(&bad), 1, true, || Ok(())).is_err());
        }
        for bad_offer in [
            "RTP/AVP;multicast;client_port=5000-5001",
            "RTP/AVP;unicast;client_port=5000-5004",
            "RTP/AVP;unicast;client_port=5000-5001;destination=elsewhere.invalid",
        ] {
            let mut bad = records.clone();
            bad[setup].bytes = std::str::from_utf8(&udp.bytes)?
                .replace(offer, bad_offer)
                .into_bytes();
            assert!(replay_epoch(&serialize_transcript(&bad), 1, true, || Ok(())).is_err());
        }
        let mut premature_offer = records.clone();
        premature_offer[setup].bytes.extend_from_slice(b"SET");
        premature_offer[setup + 3].bytes.drain(..3);
        assert!(replay_epoch(&serialize_transcript(&premature_offer), 1, true, || Ok(())).is_err());
        let mut wrong_channel = records.clone();
        let media = wrong_channel
            .iter_mut()
            .find(|r| r.bytes.starts_with(b"$\x00"))
            .ok_or("missing RTP")?;
        media.bytes[1] = 4;
        assert!(replay_epoch(&serialize_transcript(&wrong_channel), 1, true, || Ok(())).is_err());

        // No media-bearing byte is consumed between the refusal and fresh TCP SETUP.
        records.insert(setup + 3, fragment(b"$\x00\x00\x01x"));
        assert!(replay_epoch(&serialize_transcript(&records), 1, true, || Ok(())).is_err());
        Ok(())
    }

    #[test]
    fn open_teardown_retains_unsettled_command_and_refuses_ambiguous_series()
    -> Result<(), Box<dyn Error>> {
        let bytes = fixture("clean.transcript")?;
        let mut records = parse_transcript(&bytes)?;
        records.pop().ok_or("missing response")?;
        let unacknowledged = serialize_transcript(&records);
        let epoch = replay_epoch(&unacknowledged, 1, true, || Ok(()))?;
        assert_eq!(epoch.pending_cseq, Some(5));
        assert!(epoch.remote_session_may_exist);
        assert!(!epoch.acknowledged_teardown);
        assert!(
            render_epochs(&[epoch, replay_epoch(&unacknowledged, 2, true, || Ok(()))?]).is_err()
        );

        let mut other = replay_epoch(&bytes, 2, true, || Ok(()))?;
        other.presentation.push_str("/different");
        assert!(
            render_epochs(&[replay_epoch(&unacknowledged, 1, true, || Ok(()))?, other]).is_err()
        );
        records.truncate(2);
        assert!(replay_epoch(&serialize_transcript(&records), 1, true, || Ok(())).is_err());
        for name in ["auth_required.transcript", "bad_content_length.transcript"] {
            assert!(replay_epoch(&fixture(name)?, 1, true, || Ok(())).is_err());
        }
        assert!(replay_epoch(&bytes, 1, true, || Err("cancelled")).is_err());
        Ok(())
    }

    #[test]
    fn no_success_for_unfinished_unauthorized_or_malformed_sessions() -> Result<(), Box<dyn Error>>
    {
        for name in ["auth_required.transcript", "bad_content_length.transcript"] {
            assert!(replay(&fixture(name)?, || Ok(())).is_err());
        }
        let input = fixture("clean.transcript")?;
        let mut records = parse_transcript(&input)?;
        for suffix in [&b"$"[..], &b"$\x00\x00\x00"[..], &b"malformed\r\n\r\n"[..]] {
            let mut extra = records.clone();
            let response = extra.last_mut().ok_or("missing teardown response")?;
            response.bytes.extend_from_slice(suffix);
            assert!(replay(&serialize_transcript(&extra), || Ok(())).is_err());
        }
        records.pop();
        assert!(replay(&serialize_transcript(&records), || Ok(())).is_err());
        assert!(parse_transcript_bounded(&input, 1).is_err());
        assert!(replay(&input, || Err("cancelled")).is_err());
        Ok(())
    }

    #[test]
    fn credentials_are_refused_without_disclosing_values() -> Result<(), Box<dyn Error>> {
        let mut records = parse_transcript(&fixture("clean.transcript")?)?;
        let message = &mut records.first_mut().ok_or("missing fixture request")?.bytes;
        message.truncate(message.len() - 2);
        message.extend_from_slice(b"Authorization: Basic private-test-sentinel\r\n\r\n");
        let refusal = replay(&serialize_transcript(&records), || Ok(()))
            .err()
            .ok_or("credential accepted")?;
        assert_eq!(refusal, "recorded credentials refused");
        Ok(())
    }
    #[test]
    fn refuses_mismatched_target_or_cseq() -> Result<(), Box<dyn Error>> {
        let bytes = fixture("clean.transcript")?;
        for replacement in [
            "PLAY rtsp://elsewhere.invalid/stream",
            "PLAY rtsp://fixture.invalid/other",
            "PLAY rtsp://user:private-test-sentinel@fixture.invalid/stream",
            "PLAY http://fixture.invalid/stream",
        ] {
            let mut records = parse_transcript(&bytes)?;
            let play = records
                .iter_mut()
                .find(|r| r.bytes.starts_with(b"PLAY "))
                .ok_or("missing PLAY")?;
            let request = std::str::from_utf8(&play.bytes)?;
            play.bytes = request
                .replacen("PLAY rtsp://fixture.invalid/stream", replacement, 1)
                .into_bytes();
            let refusal = replay(&serialize_transcript(&records), || Ok(()))
                .err()
                .ok_or("wrong target accepted")?;
            assert!(!refusal.contains("private-test-sentinel"));
        }
        let mut records = parse_transcript(&bytes)?;
        let request = &mut records.first_mut().ok_or("missing request")?.bytes;
        let at = request
            .windows(7)
            .position(|s| s == b"CSeq: 1")
            .ok_or("missing CSeq")?;
        request[at + 6] = b'9';
        assert!(replay(&serialize_transcript(&records), || Ok(())).is_err());
        Ok(())
    }
}
