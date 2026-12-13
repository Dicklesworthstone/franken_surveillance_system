#![forbid(unsafe_code)]
//! Pinned and automatic sender capture, bounded prebinding custody and cold replay.

use super::*;
use fss_packet::StreamKey;

const INGRESS: u128 = u128::MAX - 7;

fn receiver_report(ssrc: u32) -> Vec<u8> {
    let mut bytes = vec![0x80, 201, 0, 1];
    bytes.extend(ssrc.to_be_bytes());
    bytes
}

fn originals_for(ssrc: u32) -> Test<Vec<(u8, Vec<u8>)>> {
    // This reporter is deliberately unrelated to the eventual RTP sender.
    let mut frames = vec![(1, receiver_report(0xaffe_1234))];
    for (channel, mut bytes) in originals()? {
        let offset = if channel == 0 { 8 } else { 4 };
        bytes[offset..offset + 4].copy_from_slice(&ssrc.to_be_bytes());
        frames.push((channel, bytes));
    }
    Ok(frames)
}

fn auto_arguments(root: &Path, peer: SocketAddr) -> Test<Vec<OsString>> {
    let mut args = arguments(root, peer)?;
    set(&mut args, "--ssrc", "auto");
    set(&mut args, "--ingress", &INGRESS.to_string());
    Ok(args)
}

fn selected_key(options: &Options, ssrc: u32) -> StreamKey {
    StreamKey {
        ssrc,
        ..options.scope.binding.key()
    }
}

fn peer(
    listener: TcpListener,
    frames: &[(u8, Vec<u8>)],
    advertised: Option<u32>,
    eof: bool,
) -> Result<(), String> {
    let mut socket = accept_peer(listener)?;
    let description = "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=fixture\r\nt=0 0\r\na=control:*\r\nm=audio 0 RTP/AVP 0\r\na=control:audio\r\nm=video 0 RTP/AVP 26\r\na=control:jpeg\r\na=rtcp-rsize\r\n";
    let sender = advertised.map_or_else(String::new, |ssrc| format!(";ssrc={ssrc:08X}"));
    let setup = format!(
        "Session: fixture;timeout=60\r\nTransport: RTP/AVP/TCP;unicast;interleaved=0-1{sender}\r\n"
    );
    for (method, headers, body) in [
        ("DESCRIBE", "Content-Type: application/sdp\r\n", description),
        ("SETUP", setup.as_str(), ""),
        ("PLAY", "Session: fixture\r\n", ""),
    ] {
        let request = read_request(&mut socket).map_err(|e| e.to_string())?;
        if !request.starts_with(&format!("{method} rtsp://camera.test/live"))
            || request.contains("Authorization:")
        {
            return Err(format!("unexpected {method} request"));
        }
        let cseq = request
            .lines()
            .find_map(|line| line.strip_prefix("CSeq: "))
            .ok_or("missing request CSeq")?;
        let response = format!(
            "RTSP/1.0 200 OK\r\nCSeq: {cseq}\r\nContent-Length: {}\r\n{headers}\r\n{body}",
            body.len()
        );
        socket
            .write_all(response.as_bytes())
            .map_err(|e| e.to_string())?;
    }
    let mut wire = Vec::new();
    for (channel, payload) in frames {
        wire.extend([b'$', *channel]);
        wire.extend((payload.len() as u16).to_be_bytes());
        wire.extend(payload);
    }
    socket.write_all(&wire).map_err(|e| e.to_string())?;
    if eof {
        socket
            .shutdown(std::net::Shutdown::Write)
            .map_err(|e| e.to_string())?;
    }
    let mut tail = [0];
    match socket.read(&mut tail) {
        Ok(0) => Ok(()),
        Ok(_) => Err("unapproved request after fixture media".into()),
        Err(error) => Err(format!("fixture awaiting owner closure: {error}")),
    }
}

fn capture(
    listener: TcpListener,
    options: &Options,
    frames: &[(u8, Vec<u8>)],
    advertised: Option<u32>,
    eof: bool,
    owner: &dyn Owner,
    output: &mut dyn Write,
) -> Test<Report> {
    std::thread::scope(|scope| {
        let server = scope.spawn(|| peer(listener, frames, advertised, eof));
        let report = operation::run(options, owner, output);
        server
            .join()
            .map_err(|_| "fixture peer panicked")?
            .map_err(|error| format!("{error}; capture result {:?}", report.result))?;
        Ok(report)
    })
}

fn pictures(text: &str) -> Vec<&str> {
    text.lines()
        .filter(|line| line.contains("\"kind\":\"picture_validated\""))
        .collect()
}

fn no_media(text: &str) {
    assert!(pictures(text).is_empty());
    assert!(!text.contains("\"kind\":\"reconstruction_refused\""));
    assert!(!text.contains("\"kind\":\"decode_refused\""));
}

fn exact_archive(options: &Options, ssrc: u32, pin: DatagramPin, frames: &[(u8, Vec<u8>)]) -> Test {
    let publisher = LocalRootPublisher::open(&options.root, options.storage)?;
    let mut work = WorkBudget::new(1_000_000_000);
    let scope = options.resolved_scope(selected_key(options, ssrc))?;
    let archive = DatagramArchive::recover(
        &publisher,
        scope,
        options.archive,
        Some(pin),
        &NeverCancel,
        &mut work,
    )?;
    assert_eq!(pin.datagrams as usize, frames.len());
    let mut previous = 0;
    for (index, (channel, bytes)) in frames.iter().enumerate() {
        let source = archive.read(index as u64 + 1, &publisher, &NeverCancel, &mut work)?;
        assert_eq!(source.payload(), bytes);
        assert_eq!(source.record().channel, *channel);
        assert!(source.record().received_ns > previous);
        previous = source.record().received_ns;
    }
    Ok(())
}

fn replay_capture(args: &[OsString], captured: &str, pin: DatagramPin, ssrc: u32) -> Test<String> {
    let configuration = ContentDigest::parse(quoted(
        row(captured, "configuration_accepted")?,
        "configuration_evidence",
    )?)?;
    let mut replay_args = replay_arguments(args, pin, configuration);
    set(&mut replay_args, "--ssrc", &ssrc.to_string());
    // Cold replay consumes the entire selected prefix; the live target is not replay authority.
    if let Some(at) = replay_args
        .iter()
        .position(|arg| arg == "--stop-after-pictures")
    {
        replay_args.drain(at..at + 2);
    }
    let owner = FixtureOwner::new(false);
    let mut output = Vec::new();
    let mut report = operation::run(&approved(&replay_args)?, &owner, &mut output);
    assert_eq!(report.result, Ok(()));
    assert_eq!(report.pin, Some(pin));
    let replayed = finished(&mut report, &mut output)?;
    let live = pictures(captured);
    let cold = pictures(&replayed);
    assert_eq!(live.len(), cold.len());
    for (live, cold) in live.iter().zip(cold) {
        for key in ["encoded_digest", "luma_digest", "decoder"] {
            assert_eq!(quoted(live, key)?, quoted(cold, key)?);
        }
        assert!(!cold.contains("\"source_provenance\":null"));
    }
    assert!(
        !owner
            .effects
            .borrow()
            .iter()
            .any(|effect| matches!(effect, Effect::Network | Effect::Secret))
    );
    contains_field(
        row(&replayed, "operation_finished")?,
        "selected_prefix_exhausted",
        "true",
    );
    Ok(replayed)
}

#[test]
fn pinned_zero_and_one_reject_substitution_and_reopen_exact_originals() -> Test {
    for ssrc in [0u32, 1] {
        for substitute in [true, false] {
            let directory = Directory::new()?;
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
            let mut args = arguments(&directory.source(), listener.local_addr()?)?;
            set(&mut args, "--ssrc", &ssrc.to_string());
            let options = approved(&args)?;
            let other = 1 - ssrc;
            assert!(
                options
                    .resolved_scope(selected_key(&options, other))
                    .is_err()
            );
            let mut frames = originals_for(if substitute { other } else { ssrc })?;
            if substitute {
                // Send exactly the RTCP prelude and one complete wrong-sender RTP
                // datagram. Unread trailing bytes would reset the fixture socket.
                frames.truncate(2);
            }
            let mut output = Vec::new();
            // No SETUP hint. The first RTP packet cannot override a numeric pin.
            let mut report = capture(
                listener,
                &options,
                &frames,
                None,
                false,
                &FixtureOwner::new(true),
                &mut output,
            )?;
            if substitute {
                let text = terminal_failure(&mut report, &mut output, operation::SOURCE)?;
                contains_field(row(&text, "operation_finished")?, "ssrc", &ssrc.to_string());
                continue;
            }
            assert_eq!(report.result, Ok(()));
            assert!(report.pending.is_none());
            let pin = report.pin.ok_or("missing pinned originals")?;
            exact_archive(&options, ssrc, pin, &frames)?;
            let captured = finished(&mut report, &mut output)?;
            let terminal = row(&captured, "operation_finished")?;
            contains_field(terminal, "ssrc", &ssrc.to_string());
            contains_field(terminal, "selection", "\"pinned\"");
            contains_field(terminal, "unacknowledged_datagrams", "0");
            assert_eq!(pictures(&captured).len(), 1);
            let replayed = replay_capture(&args, &captured, pin, ssrc)?;
            contains_field(
                row(&replayed, "operation_finished")?,
                "ssrc",
                &ssrc.to_string(),
            );
        }
    }
    Ok(())
}

#[test]
fn auto_sender_from_setup_or_first_rtp_including_zero_reopens_exact_originals() -> Test {
    for (advertise, ssrc) in [
        (false, 0),
        (false, 0x1234_abcd),
        (true, 0),
        (true, 0x1234_abcd),
    ] {
        let directory = Directory::new()?;
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let args = auto_arguments(&directory.source(), listener.local_addr()?)?;
        let options = approved(&args)?;
        let frames = originals_for(ssrc)?;
        let mut output = Vec::new();
        let mut report = capture(
            listener,
            &options,
            &frames,
            advertise.then_some(ssrc),
            false,
            &FixtureOwner::new(true),
            &mut output,
        )?;
        assert_eq!(report.result, Ok(()));
        assert!(report.pending.is_none());
        let pin = report.pin.ok_or("missing actual source pin")?;
        exact_archive(&options, ssrc, pin, &frames)?;
        let captured = finished(&mut report, &mut output)?;
        let bound = row(&captured, "source_bound")?;
        contains_field(bound, "ssrc", &ssrc.to_string());
        assert_eq!(quoted(bound, "ingress")?, INGRESS.to_string());
        assert_eq!(quoted(bound, "scope")?, pin.scope.to_text());
        contains_field(bound, "state", "\"bound\"");
        contains_field(
            bound,
            "selection",
            "\"learn_once_from_setup_or_selected_rtp\"",
        );
        let terminal = row(&captured, "operation_finished")?;
        contains_field(terminal, "ssrc", &ssrc.to_string());
        contains_field(terminal, "unacknowledged_datagrams", "0");
        contains_field(terminal, "actual_socket_eof", "false");
        let first_rtcp = captured
            .lines()
            .find(|line| line.contains("\"kind\":\"rtcp_validated\""))
            .ok_or("missing prelude report")?;
        contains_field(
            first_rtcp,
            "source_published",
            if advertise { "true" } else { "false" },
        );
        contains_field(first_rtcp, "ordinal", if advertise { "1" } else { "null" });
        let before_picture = captured
            .split_once("\"kind\":\"picture_validated\"")
            .ok_or("missing picture")?
            .0;
        assert_eq!(
            before_picture
                .lines()
                .filter(|line| line.contains("\"kind\":\"source_published\""))
                .count(),
            frames.len()
        );
        let replayed = replay_capture(&args, &captured, pin, ssrc)?;
        let cold_picture = row(&replayed, "picture_validated")?;
        assert!(cold_picture.contains("\"ordinal\":3"));
        assert!(cold_picture.contains("\"ordinal\":6"));
    }
    Ok(())
}

fn quantized(sequence: u16, explicit: bool, ssrc: u32) -> Test<Vec<u8>> {
    let mut original = packet(sequence, 0..scan()?.len(), true)?;
    original[8..12].copy_from_slice(&ssrc.to_be_bytes());
    original[17] = 128;
    original[4..8].copy_from_slice(&(u32::from(sequence) * 9000).to_be_bytes());
    let mut out = original[..20].to_vec();
    out.extend([0, 0, 0, if explicit { 128 } else { 0 }]);
    if explicit {
        let mut tables = [0; 128];
        let mut mask = 0;
        let mut at = 2;
        while at + 4 <= JPEG.len() {
            let end = at + 2 + usize::from(u16::from_be_bytes([JPEG[at + 2], JPEG[at + 3]]));
            let body = JPEG.get(at + 4..end).ok_or("short fixture JPEG")?;
            if JPEG[at + 1] == 0xdb {
                let (entries, remainder) = body.as_chunks::<65>();
                assert!(remainder.is_empty());
                for table in entries {
                    let id = usize::from(table[0]);
                    assert!(id < 2);
                    tables[id * 64..(id + 1) * 64].copy_from_slice(&table[1..]);
                    mask |= 1 << id;
                }
            }
            if JPEG[at + 1] == 0xda {
                break;
            }
            at = end;
        }
        assert_eq!(mask, 3);
        out.extend(tables);
    }
    out.extend(&original[20..]);
    Ok(out)
}

#[test]
fn auto_zero_sender_cold_replay_keeps_earlier_cached_quantizer_original() -> Test {
    let directory = Directory::new()?;
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let mut args = auto_arguments(&directory.source(), listener.local_addr()?)?;
    set(&mut args, "--stop-after-pictures", "2");
    let options = approved(&args)?;
    let frames = vec![
        (1, receiver_report(91)),
        (0, quantized(10, true, 0)?),
        (0, quantized(11, true, 0)?),
        (0, quantized(11, true, 0)?),
        (1, receiver_report(0)),
        (0, quantized(12, false, 0)?),
    ];
    let mut output = Vec::new();
    let mut report = capture(
        listener,
        &options,
        &frames,
        None,
        false,
        &FixtureOwner::new(true),
        &mut output,
    )?;
    assert_eq!(report.result, Ok(()));
    let pin = report.pin.ok_or("missing learned-zero pin")?;
    exact_archive(&options, 0, pin, &frames)?;
    let captured = finished(&mut report, &mut output)?;
    let replayed = replay_capture(&args, &captured, pin, 0)?;
    let images = pictures(&replayed);
    assert_eq!(images.len(), 2);
    contains_field(images[1], "sequence_interval", "[12,12]");
    assert!(images[1].contains("\"sequence\":11,\"ordinal\":3"));
    assert!(images[1].contains("\"sequence\":12,\"ordinal\":6"));
    assert_eq!(
        quoted(images[0], "luma_digest")?,
        quoted(images[1], "luma_digest")?
    );
    Ok(())
}

fn terminal_failure(
    report: &mut Report,
    output: &mut Vec<u8>,
    expected: &'static str,
) -> Test<String> {
    assert_eq!(report.result, Err(expected));
    assert_eq!(report.finish(output, "null".into(), false), Err(expected));
    let text = std::str::from_utf8(output)?.to_owned();
    no_media(&text);
    contains_field(row(&text, "operation_finished")?, "validated_pictures", "0");
    Ok(text)
}

fn assert_unbound(terminal: &str, count: usize, bytes: usize) {
    contains_field(terminal, "source_prefix", "null");
    contains_field(terminal, "ssrc", "null");
    contains_field(terminal, "scope", "null");
    contains_field(terminal, "state", "\"unknown_until_session_observation\"");
    contains_field(terminal, "unacknowledged_datagrams", &count.to_string());
    contains_field(
        terminal,
        "unacknowledged_datagram_bytes",
        &bytes.to_string(),
    );
}

#[test]
fn rtcp_only_eof_never_pins_provisional_zero_and_accounts_every_original() -> Test {
    let directory = Directory::new()?;
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let options = approved(&auto_arguments(
        &directory.source(),
        listener.local_addr()?,
    )?)?;
    let frames = vec![(1, receiver_report(0)), (1, receiver_report(99))];
    let mut output = Vec::new();
    let mut report = capture(
        listener,
        &options,
        &frames,
        None,
        true,
        &FixtureOwner::new(true),
        &mut output,
    )?;
    assert!(report.pin.is_none());
    assert!(report.pending.is_none());
    let text = terminal_failure(&mut report, &mut output, "ERR-CAPTURE-RTSP-SHORTFALL-001")?;
    let terminal = row(&text, "operation_finished")?;
    assert_unbound(terminal, 2, 16);
    contains_field(terminal, "unretained_wire_tail_bytes", "24");
    contains_field(terminal, "actual_socket_eof", "true");
    assert!(!text.contains("\"kind\":\"source_bound\""));
    assert!(!text.contains("\"kind\":\"source_published\""));
    Ok(())
}

#[test]
fn malformed_first_rtp_cannot_bind_or_hide_itself_and_the_rtcp_prelude() -> Test {
    let directory = Directory::new()?;
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let options = approved(&auto_arguments(
        &directory.source(),
        listener.local_addr()?,
    )?)?;
    let mut invalid = packet(10, 0..scan()?.len(), true)?;
    invalid[1] = 0x80 | 97;
    let bytes = invalid.len() + 8;
    let frames = vec![(1, receiver_report(0)), (0, invalid)];
    let mut output = Vec::new();
    let mut report = capture(
        listener,
        &options,
        &frames,
        None,
        false,
        &FixtureOwner::new(true),
        &mut output,
    )?;
    let text = terminal_failure(&mut report, &mut output, operation::SOURCE)?;
    assert_unbound(row(&text, "operation_finished")?, 2, bytes);
    assert!(!text.contains("\"kind\":\"source_bound\""));
    assert!(!text.contains("\"kind\":\"source_published\""));
    Ok(())
}

#[test]
fn unbound_prelude_obeys_memory_count_and_archive_limits_including_refused_input() -> Test {
    for limit in 0..4 {
        let directory = Directory::new()?;
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let mut options = approved(&auto_arguments(
            &directory.source(),
            listener.local_addr()?,
        )?)?;
        match limit {
            0 => options.reorder.max_bytes = 19, // Exact wire (12) plus owned payload (8).
            1 => options.reorder.max_packets = 1,
            2 => options.archive.max_datagrams = 1,
            _ => options.archive.max_payload_bytes = 15,
        }
        options.approval = Some(options.digest()?);
        let count = if limit == 0 { 1 } else { 2 };
        let frames = vec![(1, receiver_report(0)); count];
        let mut output = Vec::new();
        let mut report = capture(
            listener,
            &options,
            &frames,
            None,
            false,
            &FixtureOwner::new(true),
            &mut output,
        )?;
        let text = terminal_failure(&mut report, &mut output, operation::STORAGE)?;
        let terminal = row(&text, "operation_finished")?;
        assert_unbound(terminal, count, count * 8);
        contains_field(
            terminal,
            "unretained_wire_tail_bytes",
            &(count * 12).to_string(),
        );
        assert!(!text.contains("\"kind\":\"source_published\""));
    }
    Ok(())
}

struct DenyStorage<'a> {
    inner: FixtureOwner,
    denied: &'a Cell<bool>,
}
impl Owner for DenyStorage<'_> {
    fn checkpoint(&self, effect: Effect) -> Result<u64, &'static str> {
        if effect == Effect::StorageWrite && self.denied.get() {
            return Err("ERR-CAPTURE-RTSP-AUTHORITY-001");
        }
        self.inner.checkpoint(effect)
    }
    fn wait(&self, wake_at_ns: Option<u64>) -> Result<(), &'static str> {
        self.inner.wait(wake_at_ns)
    }
}
struct RevokeAfterFirstSource<'a> {
    bytes: Vec<u8>,
    denied: &'a Cell<bool>,
}
impl Write for RevokeAfterFirstSource<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.bytes.extend_from_slice(bytes);
        if self
            .bytes
            .windows(b"\"kind\":\"source_published\"".len())
            .any(|window| window == b"\"kind\":\"source_published\"")
        {
            self.denied.set(true);
        }
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn prelude_flush_authority_failure_keeps_acknowledged_prefix_and_blocks_media() -> Test {
    let directory = Directory::new()?;
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let options = approved(&auto_arguments(
        &directory.source(),
        listener.local_addr()?,
    )?)?;
    let rtp = packet(10, 0..scan()?.len(), true)?;
    let unacknowledged_bytes = 8 + rtp.len();
    let frames = vec![(1, receiver_report(0)), (1, receiver_report(99)), (0, rtp)];
    let denied = Cell::new(false);
    let owner = DenyStorage {
        inner: FixtureOwner::new(true),
        denied: &denied,
    };
    let mut output = RevokeAfterFirstSource {
        bytes: Vec::new(),
        denied: &denied,
    };
    let mut report = capture(
        listener,
        &options,
        &frames,
        None,
        false,
        &owner,
        &mut output,
    )?;
    assert!(
        denied.get(),
        "fixture did not revoke the actual publication authority"
    );
    let pin = report.pin.ok_or("lost already acknowledged prefix")?;
    exact_archive(&options, 7, pin, &frames[..1])?;
    assert!(report.pending.is_none());
    let text = terminal_failure(
        &mut report,
        &mut output.bytes,
        "ERR-CAPTURE-RTSP-AUTHORITY-001",
    )?;
    let terminal = row(&text, "operation_finished")?;
    contains_field(terminal, "ssrc", "7");
    contains_field(terminal, "unacknowledged_datagrams", "2");
    contains_field(
        terminal,
        "unacknowledged_datagram_bytes",
        &unacknowledged_bytes.to_string(),
    );
    contains_field(
        terminal,
        "unretained_wire_tail_bytes",
        &(unacknowledged_bytes + 8).to_string(),
    );
    assert_eq!(
        text.lines()
            .filter(|line| line.contains("\"kind\":\"source_published\""))
            .count(),
        1
    );
    Ok(())
}
