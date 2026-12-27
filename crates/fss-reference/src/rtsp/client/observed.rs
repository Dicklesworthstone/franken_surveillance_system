#![forbid(unsafe_code)]
//! Reuse the live client's exact SDP and control-URI admission for supplied evidence.
//!
//! This validates syntax and the caller's declared scope. There is no request/response
//! correlation for standalone descriptions. Recorded negotiation advances only on a matched exchange.

use super::{
    ClientCodec, ClientConfig, ClientError, ClientMedia, NegotiatedMedia, RtspClientSession,
    RtspResponse, bounded_response, decimal, description, hevc::HevcClientMedia,
    jpeg::JpegClientMedia, singleton,
};

/// Admitted video signaling, not a decoded or currently reachable source.
#[derive(Debug)]
pub enum ObservedVideoDescription {
    /// Existing bounded AVC signaling, including exact SPS and PPS bytes.
    Avc(ClientMedia),
    /// Existing no-DON single-layer HEVC signaling; configuration remains separately checked.
    Hevc(HevcClientMedia),
    /// Existing RFC 2435 JPEG signaling; per-image reconstruction remains separately checked.
    Jpeg(JpegClientMedia),
}

/// Apply the same video-description function used by a matching live DESCRIBE response.
///
/// The supplied CSeq must be syntactically valid but is not correlated to a request.
/// No RTSP message is synthesized, transmitted, rewritten, or treated as authenticated.
/// Parameter bytes and private routing data never appear in errors or Debug output.
pub fn observe_video_description(
    config: &ClientConfig,
    response: &RtspResponse,
    codec: ClientCodec,
    payload_type: Option<u8>,
) -> Result<ObservedVideoDescription, ClientError> {
    if !matches!(
        codec,
        ClientCodec::H264 | ClientCodec::H265 | ClientCodec::Jpeg
    ) || payload_type
        .is_some_and(|pt| !(96..=127).contains(&pt) && !(codec == ClientCodec::Jpeg && pt == 26))
    {
        return Err(ClientError::Configuration);
    }
    // An inert constructor owns the exact URI/configuration rules; it creates no request.
    let _scope = RtspClientSession::new_for_codec(config.clone(), codec)?;
    bounded_response(response)?;
    if response.version != "RTSP/1.0"
        || response.status_code != 200
        || response.auth_challenge.is_some()
        || decimal(singleton(&response.headers, "CSeq")?.ok_or(ClientError::Response)?)?
            > u64::from(u32::MAX)
    {
        return Err(ClientError::Response);
    }
    // This is deliberately the live client's one semantic owner, not a parallel parser.
    match description(config, response, codec, payload_type, false, false)?.0 {
        NegotiatedMedia::H264(media) => Ok(ObservedVideoDescription::Avc(media)),
        NegotiatedMedia::H265(media) => Ok(ObservedVideoDescription::Hevc(media)),
        NegotiatedMedia::Jpeg(media) => Ok(ObservedVideoDescription::Jpeg(media)),
        _ => Err(ClientError::Description),
    }
}

impl RtspClientSession {
    /// Consume a recorded, definitively refused UDP offer before a recorded TCP SETUP.
    /// This never prepares a network request or admits a UDP socket, route or datagram.
    pub(crate) fn observe_udp_setup_refusal(
        &mut self,
        request: &crate::rtsp::RtspRequest,
        sent_ns: u64,
        response: &RtspResponse,
        now_ns: u64,
    ) -> Result<u32, ClientError> {
        if self.state != super::ClientState::Described
            || self.pending.is_some()
            || self.digest.is_some()
            || self.video_setup_done
            || self.remote_may_exist
        {
            return Err(ClientError::State);
        }
        if sent_ns < self.last_ns || now_ns < sent_ns {
            return Err(ClientError::ClockReversed);
        }
        let deadline = sent_ns
            .checked_add(self.config.response_timeout_ns)
            .ok_or(ClientError::Exhausted)?;
        if now_ns >= deadline {
            return Err(ClientError::ResponseTimeout);
        }
        let cseq = self.next_cseq;
        let next = cseq.checked_add(1).ok_or(ClientError::Exhausted)?;
        if request.method != crate::rtsp::RtspMethod::Setup
            || request.version != "RTSP/1.0"
            || request.uri != self.track_uri
            || !request.body.is_empty()
            || request.headers.len() > 128
            || request.headers.iter().any(|h| {
                h.value.len() > 4096
                    || !["CSeq", "Transport", "User-Agent", "Content-Length"]
                        .iter()
                        .any(|name| h.name.eq_ignore_ascii_case(name))
            })
            || !matches!(
                singleton(&request.headers, "Content-Length")?,
                None | Some("0")
            )
            || decimal(singleton(&request.headers, "CSeq")?.ok_or(ClientError::Response)?)?
                != u64::from(cseq)
        {
            return Err(ClientError::Response);
        }
        let transport = singleton(&request.headers, "Transport")?.ok_or(ClientError::Transport)?;
        if !udp_unicast_offer(transport) {
            return Err(ClientError::Transport);
        }
        bounded_response(response)?;
        if response.version != "RTSP/1.0"
            || response.status_code != 461
            || !response.body.is_empty()
            || response.auth_challenge.is_some()
            || [
                "Session",
                "Transport",
                "Location",
                "WWW-Authenticate",
                "Proxy-Authenticate",
            ]
            .iter()
            .any(|name| response.headers.get(name).is_some())
            || decimal(singleton(&response.headers, "CSeq")?.ok_or(ClientError::Response)?)?
                != u64::from(cseq)
        {
            return Err(ClientError::Response);
        }
        // Advance correlation only after the pair has been validated as a unit.
        self.next_cseq = next;
        self.last_ns = now_ns;
        Ok(cseq)
    }
}

// The recorded UDP offer may name local adjacent ports only. Never accept a server
// address, multicast delivery, alternatives or parameters selecting another destination.
fn udp_unicast_offer(value: &str) -> bool {
    let mut parts = value.split(';').map(str::trim);
    if !parts
        .next()
        .is_some_and(|p| p.eq_ignore_ascii_case("RTP/AVP") || p.eq_ignore_ascii_case("RTP/AVP/UDP"))
    {
        return false;
    }
    let mut unicast = false;
    let mut ports = false;
    for part in parts {
        if part.eq_ignore_ascii_case("unicast") && !unicast {
            unicast = true;
            continue;
        }
        let Some((name, pair)) = part.split_once('=') else {
            return false;
        };
        let Some((first, second)) = pair.split_once('-') else {
            return false;
        };
        let parse_port = |p: &str| {
            (p.len() <= 5 && p.bytes().all(|b| b.is_ascii_digit()))
                .then(|| p.parse::<u16>().ok())
                .flatten()
        };
        let (Some(rtp), Some(rtcp)) = (parse_port(first), parse_port(second)) else {
            return false;
        };
        if ports
            || !name.eq_ignore_ascii_case("client_port")
            || rtp == 0
            || !rtp.is_multiple_of(2)
            || rtp.checked_add(1) != Some(rtcp)
        {
            return false;
        }
        ports = true;
    }
    unicast && ports
}
