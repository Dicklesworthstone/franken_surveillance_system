#![forbid(unsafe_code)]
//! Explicit HEVC daemon route over the existing native RTSP, Digest and picture owners.
//! No codec guessing, second connection, implicit auth fallback or synthetic frame path.

use fss_packet::hevc::{
    HevcAssemblyLimits, HevcAssemblyOutput, HevcAssemblyStep, HevcConfiguration,
    HevcConfigurationLimits, HevcPictureGroup, HevcRetirementReason,
};
use fss_packet::{H265Limits, H265ReceivePoll, ReorderLimits};
use fss_reference::rtsp::client::{ClientCommand, ClientProgress, ClientState};
use fss_reference::rtsp::hevc_client::pictures::{HevcPictureClientError, HevcPictureClientPoll};
use fss_reference::rtsp::hevc_client::{HevcClientError, HevcClientPoll};
use fss_reference::rtsp::live_hevc::{
    LiveHevcConfig, LiveHevcConnection, LiveHevcError, LiveHevcFailure, LiveHevcStep,
};

use super::hevc_decode::HevcSourceDecoder;
use super::*;

#[derive(Clone, Copy)]
enum Control {
    Request(ClientCommand),
    Respond,
}

pub(super) struct HevcSessionState {
    conn: LiveHevcConnection,
    expected_dimensions: [u32; 2],
    authority: DaemonRtspAuthority,
    decoder: Option<HevcSourceDecoder>,
    started: Instant,
    last_elapsed_ns: u64,
    next: Option<Control>,
    control_blocked: bool,
    handshake_rtt_recorded: bool,
}

#[derive(Default)]
struct Progress {
    picture: Option<HevcPictureGroup>,
    ended: bool,
    pending: bool,
    request_sent: bool,
    response_received: bool,
}

impl HevcSessionState {
    pub(super) fn cancel(&mut self) {
        let _ = self.conn.cancel();
    }

    fn step(
        &mut self,
        credentials: &DigestCredentials<'_>,
        has_credentials: bool,
        now: u64,
    ) -> Result<Progress, SensorDisconnectReason> {
        if let Some(next) = self.next.filter(|_| !self.control_blocked) {
            // Draw OS entropy lazily only when an RTSP control or Digest response is prepared.
            let cnonce = generate_cnonce()?;
            let result = match next {
                Control::Request(command) => {
                    self.conn
                        .request(command, credentials, cnonce, now, &self.authority)
                }
                Control::Respond => self.conn.respond(credentials, cnonce, now, &self.authority),
            };
            match result {
                Ok(_) => self.next = None,
                Err(failure) if safe_backpressure(&failure) => self.control_blocked = true,
                Err(failure) => return Err(network_error(failure.reason)),
            }
            return Ok(Progress::default());
        }
        match self
            .conn
            .poll(
                SocketReadiness {
                    readable: true,
                    writable: true,
                },
                now,
                &self.authority,
            )
            .map_err(|failure| network_error(failure.reason))?
        {
            LiveHevcStep::Pending(_) => {
                self.control_blocked = false;
                Ok(Progress {
                    pending: true,
                    ..Progress::default()
                })
            }
            LiveHevcStep::Write(TcpWriteStep::Sent { .. }) => Ok(Progress {
                request_sent: true,
                ..Progress::default()
            }),
            LiveHevcStep::Write(_) | LiveHevcStep::Wire(_) | LiveHevcStep::InputEnded => {
                Ok(Progress::default())
            }
            LiveHevcStep::Ended => Ok(Progress {
                ended: true,
                ..Progress::default()
            }),
            LiveHevcStep::Protocol { event, transport } => {
                let progress = self.accept_event(event, has_credentials)?;
                if transport.is_some() && !progress.ended {
                    return Err(SensorDisconnectReason::NetworkDrop);
                }
                Ok(progress)
            }
        }
    }

    fn accept_event(
        &mut self,
        event: HevcPictureClientPoll,
        has_credentials: bool,
    ) -> Result<Progress, SensorDisconnectReason> {
        let mut progress = Progress::default();
        match event {
            HevcPictureClientPoll::Client { event, work } => {
                // Retirement can carry a work receipt even before the first
                // SETUP. Preserve the control refusal that caused it.
                if matches!(
                    event.as_ref(),
                    HevcClientPoll::Fault {
                        reason: HevcClientError::Session(ClientError::Description),
                        ..
                    }
                ) {
                    return Err(rtsp_description_refused());
                }
                if work.is_some() {
                    return Err(match event.as_ref() {
                        HevcClientPoll::Fault {
                            reason: HevcClientError::Session(ClientError::SourceEnded),
                            ..
                        } => SensorDisconnectReason::SourceEnded,
                        HevcClientPoll::Fault {
                            reason:
                                HevcClientError::Authentication(_)
                                | HevcClientError::AuthenticationAtEof,
                            ..
                        } => SensorDisconnectReason::AuthFailure,
                        _ => driver_error("HEVC protocol retired pending picture work"),
                    });
                }
                match *event {
                    HevcClientPoll::AuthenticationRequired { .. } => {
                        if !has_credentials {
                            return Err(SensorDisconnectReason::AuthFailure);
                        }
                        progress.response_received = true;
                        self.next = Some(Control::Respond);
                    }
                    HevcClientPoll::Control {
                        progress: ClientProgress::Accepted(ClientState::Described),
                        ..
                    } => {
                        progress.response_received = true;
                        let media = self
                            .conn
                            .media()
                            .ok_or_else(|| driver_error("HEVC selected description is missing"))?;
                        let ([vps], [sps], [pps]) = (media.vps(), media.sps(), media.pps()) else {
                            return Err(driver_error(
                                "HEVC requires exactly one selected SDP VPS/SPS/PPS tuple",
                            ));
                        };
                        let configuration = HevcConfiguration::parse(
                            vps,
                            sps,
                            pps,
                            HevcConfigurationLimits::default(),
                        )
                        .map_err(|_| {
                            driver_error("HEVC selected configuration is invalid or unsupported")
                        })?;
                        let (width, height) = configuration.display_dimensions();
                        if [width, height] != self.expected_dimensions {
                            return Err(SensorDisconnectReason::FrameDimensionsMismatch);
                        }
                        self.decoder =
                            Some(HevcSourceDecoder::new(configuration).map_err(driver_error)?);
                        self.next = Some(Control::Request(ClientCommand::Setup));
                    }
                    HevcClientPoll::Control {
                        progress: ClientProgress::Accepted(ClientState::Ready),
                        ..
                    } => {
                        progress.response_received = true;
                        self.next = Some(Control::Request(ClientCommand::Play));
                    }
                    HevcClientPoll::Control { .. } => {
                        progress.response_received = true;
                    }
                    HevcClientPoll::KeepAliveDue => {
                        self.next = Some(Control::Request(ClientCommand::KeepAlive))
                    }
                    HevcClientPoll::Fault { reason, .. } => {
                        return Err(match reason {
                            HevcClientError::Session(ClientError::SourceEnded) => {
                                SensorDisconnectReason::SourceEnded
                            }
                            HevcClientError::Authentication(_)
                            | HevcClientError::AuthenticationAtEof => {
                                SensorDisconnectReason::AuthFailure
                            }
                            _ => SensorDisconnectReason::NetworkDrop,
                        });
                    }
                    HevcClientPoll::Rtp {
                        retirement: Some(_),
                        ..
                    } => {
                        return Err(driver_error(
                            "HEVC sender restart requires a new stream generation",
                        ));
                    }
                    _ => {}
                }
            }
            HevcPictureClientPoll::Source {
                gap_before,
                fragment,
                picture,
                ..
            } => {
                if gap_before
                    || fragment.is_some()
                    || picture.is_some_and(|p| p.reason != HevcRetirementReason::NoPicture)
                {
                    return Err(driver_error("HEVC source input lost continuity"));
                }
            }
            HevcPictureClientPoll::Assembly { step, retirement } => {
                match step {
                    HevcAssemblyStep::Accepted(output) => {
                        collect_assembly(output, &mut progress.picture, false)?
                    }
                    HevcAssemblyStep::Refused(_) => {
                        return Err(driver_error("HEVC picture assembly refused input"));
                    }
                }
                // An admitted EOB closes the exact picture owner. Its complete picture must
                // still decode and drain before the sensor announces the connection loss.
                progress.ended = retirement.is_some();
            }
            HevcPictureClientPoll::Ended {
                client,
                interrupted_picture,
                tail,
            } => {
                let fragment = client.as_deref().is_some_and(|event| {
                    matches!(
                        event,
                        HevcClientPoll::Ended {
                            media: Some(H265ReceivePoll::Ended { discarded: Some(_) }),
                            ..
                        }
                    )
                });
                if interrupted_picture.is_some() || fragment {
                    return Err(driver_error(
                        "HEVC stream ended with interrupted source input",
                    ));
                }
                if let Some(output) = tail {
                    collect_assembly(output, &mut progress.picture, true)?;
                }
                progress.ended = true;
            }
            HevcPictureClientPoll::CodecRefused { .. } => {
                return Err(driver_error("HEVC packet reconstruction refused input"));
            }
            HevcPictureClientPoll::Gap { .. }
            | HevcPictureClientPoll::FragmentRetired { .. }
            | HevcPictureClientPoll::PictureRetired(_)
            | HevcPictureClientPoll::QueueRetired(_) => {
                return Err(driver_error("HEVC source input lost continuity"));
            }
            HevcPictureClientPoll::Fault { .. } => {
                return Err(driver_error("HEVC picture protocol refused input"));
            }
            HevcPictureClientPoll::Pending { .. } => progress.pending = true,
        }
        Ok(progress)
    }
}

fn collect_assembly(
    output: HevcAssemblyOutput,
    picture: &mut Option<HevcPictureGroup>,
    allow_metadata_tail: bool,
) -> Result<(), SensorDisconnectReason> {
    // EOS can follow an AUD after the preceding picture has already transferred.
    // Dropping that standalone marker would let later inter pictures reuse references
    // across a sequence boundary that the native decoder never observed.
    if output.standalone.is_some() {
        return Err(driver_error(
            "HEVC standalone sequence termination requires a new stream generation",
        ));
    }
    if output
        .retired
        .is_some_and(|p| !allow_metadata_tail || p.reason != HevcRetirementReason::NoPicture)
    {
        return Err(driver_error("HEVC incomplete picture was retired"));
    }
    if let Some(group) = output.picture {
        if picture.is_some() {
            return Err(driver_error(
                "HEVC poll exceeded its single-picture work bound",
            ));
        }
        *picture = Some(group);
    }
    Ok(())
}

fn safe_backpressure(failure: &LiveHevcFailure) -> bool {
    failure.retirement.is_none()
        && matches!(
            failure.reason,
            LiveHevcError::Backpressure
                | LiveHevcError::Protocol(HevcPictureClientError::Backpressure)
                | LiveHevcError::Protocol(HevcPictureClientError::Client(
                    HevcClientError::Backpressure
                ))
        )
}

fn network_error(error: LiveHevcError) -> SensorDisconnectReason {
    match error {
        LiveHevcError::Protocol(HevcPictureClientError::Client(HevcClientError::Session(
            ClientError::Description,
        ))) => rtsp_description_refused(),
        LiveHevcError::Protocol(HevcPictureClientError::Client(
            HevcClientError::Authentication(_) | HevcClientError::AuthenticationAtEof,
        )) => SensorDisconnectReason::AuthFailure,
        LiveHevcError::Configuration => driver_error("invalid HEVC live connection configuration"),
        _ => SensorDisconnectReason::NetworkDrop,
    }
}

fn driver_error(reason: &'static str) -> SensorDisconnectReason {
    SensorDisconnectReason::DriverError(reason.to_owned())
}

impl NetworkAdapterDriver {
    pub(super) fn connect_hevc(
        &mut self,
        generation: u64,
        addr: SocketAddr,
    ) -> Result<(), SensorDisconnectReason> {
        // These opt-ins are AVC session contracts. Silently ignoring them would broaden the
        // requested HEVC mode; this first daemon lane requires complete SDP configuration.
        if self.allow_inband_sps_pps || self.setup_companion_tracks {
            return Err(driver_error(
                "HEVC daemon mode requires SDP parameter sets and no companion-track SETUP",
            ));
        }
        let rest = strip_allowed_scheme(&self.endpoint, self.adapter)?;
        let presentation_uri = format!("rtsp://{rest}");
        let authority_str = extract_endpoint_authority(&self.endpoint, self.adapter)
            .ok_or_else(|| driver_error("invalid HEVC RTSP endpoint authority"))?;
        let binding = TcpBinding::new(
            StreamKey {
                ingress: 1,
                generation: generation.max(1),
                ssrc: 0,
            },
            addr,
            &authority_str,
            TcpSecurityPolicy::OwnerApprovedPlaintext,
        )
        .map_err(|_| driver_error("invalid HEVC RTSP TCP route binding"))?
        .with_auto_ssrc();
        let authority = DaemonRtspAuthority {
            expected_peer: addr,
        };
        let config = LiveHevcConfig {
            protocol: ClientConfig {
                presentation_uri,
                control_root_uri: format!("rtsp://{authority_str}/"),
                media_index: 0,
                channels: (0, 1),
                response_timeout_ns: 5_000_000_000,
                default_session_timeout_seconds: 60,
            },
            binding,
            transport: TcpLimits {
                connect_timeout_ns: 1_000_000_000,
                ..TcpLimits::default()
            },
            reorder: ReorderLimits::default(),
            reconstruction: H265Limits::default(),
            assembly: HevcAssemblyLimits::default(),
            realm: self.auth_realm.clone().unwrap_or_else(|| "fss".to_owned()),
            digest_policy: DigestPolicy {
                allow_legacy_md5: true,
                allow_legacy_no_qop: true,
            },
            deadline_ns: RTSP_SESSION_LEASE_NS,
            max_steps: RTSP_MAX_STEPS,
        };
        let connect_started = Instant::now();
        let conn = LiveHevcConnection::connect(config, 0, &authority)
            .map_err(|failure| network_error(failure.reason))?;
        let connect_rtt = connect_started.elapsed();
        self.session = ActiveSession::Hevc(Box::new(HevcSessionState {
            conn,
            expected_dimensions: self.dimensions,
            authority,
            decoder: None,
            started: Instant::now(),
            last_elapsed_ns: 0,
            next: Some(Control::Request(ClientCommand::Describe)),
            control_blocked: false,
            handshake_rtt_recorded: false,
        }));
        self.record_rtt_sample(connect_rtt);
        Ok(())
    }

    pub(super) fn poll_hevc(&mut self, now_ns: i128) -> SensorDriverEvent {
        let has_credentials = self.vault_username.is_some() && self.vault_password.is_some();
        let (username, password) = match (&self.vault_username, &self.vault_password) {
            (Some(username), Some(password)) => match std::str::from_utf8(password.as_slice()) {
                Ok(password) => (username.as_str(), password),
                Err(_) => {
                    self.disconnect();
                    return SensorDriverEvent::Disconnected(SensorDisconnectReason::AuthFailure);
                }
            },
            _ => ("unauthenticated", ""),
        };
        let Ok(credentials) = DigestCredentials::new(username, password) else {
            self.disconnect();
            return SensorDriverEvent::Disconnected(SensorDisconnectReason::AuthFailure);
        };
        let mut refused = None;
        let mut observed_handshake_rtt = None;
        // Scoped strictly to this poll call so cross-tick supervisor sleep is never misattributed
        // to network RTT.
        let mut control_sent_in_tick: Option<Instant> = None;
        if let ActiveSession::Hevc(state) = &mut self.session {
            for _ in 0..MAX_RTSP_POLL_STEPS_PER_TICK {
                let elapsed = u64::try_from(state.started.elapsed().as_nanos())
                    .unwrap_or(u64::MAX / 2)
                    .max(state.last_elapsed_ns);
                state.last_elapsed_ns = elapsed;
                let progress = match state.step(&credentials, has_credentials, elapsed) {
                    Ok(progress) => progress,
                    Err(reason) => {
                        refused = Some(reason);
                        break;
                    }
                };
                if progress.request_sent && !state.handshake_rtt_recorded {
                    control_sent_in_tick = Some(Instant::now());
                }
                if progress.response_received
                    && !state.handshake_rtt_recorded
                    && let Some(sent_at) = control_sent_in_tick.take()
                {
                    state.handshake_rtt_recorded = true;
                    observed_handshake_rtt = Some(sent_at.elapsed());
                }
                let had_picture = progress.picture.is_some();
                if let Some(picture) = progress.picture {
                    let result = state
                        .decoder
                        .as_mut()
                        .ok_or("HEVC picture preceded its selected configuration")
                        .and_then(|decoder| decoder.push(&picture, now_ns));
                    if let Err(reason) = result {
                        refused = Some(driver_error(reason));
                        break;
                    }
                }
                if progress.ended {
                    let result = state
                        .decoder
                        .as_mut()
                        .ok_or("HEVC stream ended before its selected configuration")
                        .and_then(HevcSourceDecoder::finish);
                    match result {
                        Ok(()) => {
                            self.pending_disconnect = Some(SensorDisconnectReason::NetworkDrop)
                        }
                        Err(reason) => refused = Some(driver_error(reason)),
                    }
                    break;
                }
                if progress.pending || had_picture {
                    break;
                }
            }
        }
        if let Some(reason) = refused {
            self.disconnect();
            return SensorDriverEvent::Disconnected(reason);
        }
        if let Some(rtt) = observed_handshake_rtt {
            self.record_rtt_sample(rtt);
        }
        self.buffered_rtsp_event()
            .unwrap_or(SensorDriverEvent::Idle)
    }

    pub(super) fn ready_hevc_frame(
        &mut self,
    ) -> Result<Option<Arc<CameraFrame>>, SensorDisconnectReason> {
        let ActiveSession::Hevc(state) = &mut self.session else {
            return Ok(None);
        };
        let Some(decoded) = state
            .decoder
            .as_mut()
            .and_then(HevcSourceDecoder::take_ready)
        else {
            return Ok(None);
        };
        let stream_id = self
            .stream_id
            .clone()
            .ok_or_else(|| driver_error("HEVC decoded picture has no active stream identity"))?;
        self.sequence = self
            .sequence
            .checked_add(1)
            .ok_or_else(|| driver_error("HEVC frame sequence exhausted its generation"))?;
        let pic = decoded.picture;
        let source = decoded.source;
        let dimensions = [pic.width(), pic.height()];
        if dimensions != self.dimensions {
            return Err(SensorDisconnectReason::FrameDimensionsMismatch);
        }
        let signal = pic.video_signal();
        let matrix = VideoColorMatrix::from_vui(
            signal.map(|s| s.full_range),
            signal.and_then(|s| s.color).map(|c| c.matrix),
            dimensions,
        );
        let pixels = i420_to_rgb_with_matrix(pic.luma(), pic.cb(), pic.cr(), dimensions, matrix)
            .map(|pixels| FramePixelInput::Rgb { pixels })
            .map_err(|_| driver_error("HEVC decoded picture has invalid RGB plane dimensions"))?;
        let (rtt_jitter_ns, node_clock_uncertainty_ns) = self.frame_timing_uncertainty_ns();
        Ok(Some(Arc::new(CameraFrame {
            sensor_id: self.sensor_id.clone(),
            stream_generation: self.generation,
            stream_id,
            sequence: self.sequence,
            media_pts_ns: source.media_pts_ns,
            host_receive_ns: source.host_receive_ns,
            rtt_jitter_ns,
            node_clock_uncertainty_ns,
            codec: MediaCodec::H265,
            is_keyframe: pic.is_irap(),
            discontinuity_before: source.discontinuity_before
                || (self.generation > 1 && self.sequence == 1),
            dimensions,
            encoded_payload: source.encoded,
            pixels,
            source_digest: source.digest,
            zone_id: self.primary_zone.clone(),
            synthetic_detections: Vec::new(),
        })))
    }
}

#[cfg(test)]
mod tests;
