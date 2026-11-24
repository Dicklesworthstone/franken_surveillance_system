#![forbid(unsafe_code)]
//! FSS-049 (`fss-x4a.11.7`): Deterministic transport fallback ladder, bounded exponential-backoff
//! reconnect, monotone generation fencing, coverage-gap witnesses, fail-closed quarantine, and
//! live loopback `fss-capture-rtsp reconnect` E2E verification.

use std::ffi::OsString;
use std::fs;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use fss_cli::json_input::{Value, parse};
use fss_core::{ContentDigest, ResourcePressure, TimestampNs};
use fss_reference::rtsp::transport_fallback::{
    FallbackControllerState, TRANSPORT_FALLBACK_RECEIPT_DOMAIN, TransportCandidate,
    TransportFailureClass, TransportFallbackController, TransportFallbackError,
    TransportLadderSpec, TransportMode,
};

type Test<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

const SDP: &str = "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=fixture\r\nt=0 0\r\na=control:*\r\nm=video 0 RTP/AVP 96\r\na=rtpmap:96 H264/90000\r\na=fmtp:96 packetization-mode=1;sprop-parameter-sets=Z0LAC9oKEbARAAADAAEAAAMAMg8UKqA=,aM4PLIA=\r\na=control:trackID=0\r\n";

fn emit_caplog(step: &str, duration_ms: u128, summary_json: &str) {
    println!(
        "CAPLOG {{\"step\":\"{step}\",\"verdict\":\"pass\",\"exit\":0,\"duration_ms\":{duration_ms},\"expected\":{summary_json},\"observed\":{summary_json}}}"
    );
}

fn sample_ladder(interrupted_approval: Option<ContentDigest>) -> TransportLadderSpec {
    TransportLadderSpec::seal(
        "cam:driveway-01",
        "svc:rtsp-acquisition",
        vec![
            TransportCandidate {
                mode: TransportMode::RtspInterleavedTcp,
                pinned_codec: "H264".to_owned(),
                endpoint_label: "192.168.10.42:554/stream1".to_owned(),
                max_attempts_in_mode: 2,
            },
            TransportCandidate {
                mode: TransportMode::RtspSubstreamTcp,
                pinned_codec: "H264".to_owned(),
                endpoint_label: "192.168.10.42:554/stream2".to_owned(),
                max_attempts_in_mode: 2,
            },
            TransportCandidate {
                mode: TransportMode::HttpMjpegPoll,
                pinned_codec: "MJPEG".to_owned(),
                endpoint_label: "192.168.10.42:80/mjpeg".to_owned(),
                max_attempts_in_mode: 2,
            },
        ],
        6,
        250,
        1_000,
        None,
        interrupted_approval,
        10,
    )
    .expect("seal valid transport ladder")
}

#[test]
fn fss_049_deterministic_ladder_fallback_backoff_generations_and_coverage_gaps() {
    let start = Instant::now();
    let spec = sample_ladder(None);
    assert_eq!(spec.backoff_delay_ms(1), 250);
    assert_eq!(spec.backoff_delay_ms(2), 500);
    assert_eq!(spec.backoff_delay_ms(3), 1_000);
    assert_eq!(spec.backoff_delay_ms(4), 1_000); // Capped at max_backoff_ms!

    let mut ctrl = TransportFallbackController::new(spec);
    assert_eq!(ctrl.state(), FallbackControllerState::Idle);

    // Attempt 1 (gen 10, RtspInterleavedTcp): transient connect failure -> 250 ms backoff.
    let g1 = ctrl
        .begin_next_attempt(TimestampNs(1_000_000_000), ResourcePressure::Nominal, false)
        .expect("attempt 1");
    assert_eq!(g1.attempt_ordinal, 1);
    assert_eq!(g1.stream_generation, 10);
    assert_eq!(g1.candidate.mode, TransportMode::RtspInterleavedTcp);

    let st1 = ctrl
        .record_attempt_failure(
            TransportFailureClass::ConnectTransient,
            TimestampNs(1_100_000_000),
            None,
            0,
            ResourcePressure::Nominal,
            false,
        )
        .expect("record transient");
    assert_eq!(st1, FallbackControllerState::BackoffWaiting);

    // Calling before backoff elapsed MUST fail closed!
    assert!(matches!(
        ctrl.begin_next_attempt(TimestampNs(1_200_000_000), ResourcePressure::Nominal, false),
        Err(TransportFallbackError::BackoffNotElapsed { .. })
    ));
    // Clock regression MUST fail closed!
    assert!(matches!(
        ctrl.begin_next_attempt(TimestampNs(1_000_000_000), ResourcePressure::Nominal, false),
        Err(TransportFallbackError::ClockRegressed { .. })
    ));

    // Attempt 2 (gen 11, RtspInterleavedTcp): peer returns 461 Unsupported Transport -> advance ladder!
    let g2 = ctrl
        .begin_next_attempt(TimestampNs(1_350_000_000), ResourcePressure::Nominal, false)
        .expect("attempt 2");
    assert_eq!(g2.stream_generation, 11);
    assert_eq!(g2.candidate.mode, TransportMode::RtspInterleavedTcp);
    let st2 = ctrl
        .record_attempt_failure(
            TransportFailureClass::TransportModeRejectedByPeer,
            TimestampNs(1_400_000_000),
            None,
            0,
            ResourcePressure::Nominal,
            false,
        )
        .expect("advance on 461");
    assert_eq!(st2, FallbackControllerState::BackoffWaiting);

    // Attempt 3 (gen 12, RtspSubstreamTcp): seals 5 partial durable pictures then stalls!
    let g3 = ctrl
        .begin_next_attempt(TimestampNs(2_000_000_000), ResourcePressure::Nominal, false)
        .expect("attempt 3 substream");
    assert_eq!(g3.stream_generation, 12);
    assert_eq!(g3.candidate.mode, TransportMode::RtspSubstreamTcp);
    ctrl.record_attempt_failure(
        TransportFailureClass::ProgressStalled,
        TimestampNs(2_500_000_000),
        Some(TimestampNs(2_200_000_000)),
        5,
        ResourcePressure::Nominal,
        false,
    )
    .expect("stall 1");

    // Attempt 4 (gen 13, RtspSubstreamTcp): stalls again -> mode attempts exhausted -> advance to HttpMjpegPoll!
    let g4 = ctrl
        .begin_next_attempt(TimestampNs(2_800_000_000), ResourcePressure::Nominal, false)
        .expect("attempt 4 substream");
    assert_eq!(g4.stream_generation, 13);
    assert_eq!(g4.candidate.mode, TransportMode::RtspSubstreamTcp);
    ctrl.record_attempt_failure(
        TransportFailureClass::ProgressStalled,
        TimestampNs(3_100_000_000),
        None,
        0,
        ResourcePressure::Nominal,
        false,
    )
    .expect("stall 2 advances ladder");

    // Attempt 5 (gen 14, HttpMjpegPoll): settles cleanly with 12 durable pictures!
    let g5 = ctrl
        .begin_next_attempt(TimestampNs(4_200_000_000), ResourcePressure::Nominal, false)
        .expect("attempt 5 mjpeg fallback");
    assert_eq!(g5.stream_generation, 14);
    assert_eq!(g5.candidate.mode, TransportMode::HttpMjpegPoll);
    ctrl.record_settled_success(TimestampNs(4_250_000_000), TimestampNs(4_500_000_000), 12)
        .expect("settle mjpeg");

    let receipt = ctrl.finalize_receipt();
    assert_eq!(
        receipt.terminal_state,
        FallbackControllerState::TerminalSettled
    );
    assert_eq!(receipt.total_attempts, 5);
    assert_eq!(receipt.total_durable_pictures, 17); // 5 partial + 12 settled preserved!
    assert!(!receipt.absence_certifiable);
    assert_eq!(receipt.coverage_gaps.len(), 1);
    assert_eq!(receipt.coverage_gaps[0].prior_generation, 10);
    assert_eq!(receipt.coverage_gaps[0].next_generation, 14);
    assert!(!receipt.coverage_gaps[0].absence_certifiable);
    assert!(receipt.verify().is_ok());

    // Monotone generation check across every transition!
    let gens: Vec<u64> = receipt
        .transitions
        .iter()
        .map(|t| t.stream_generation)
        .collect();
    assert_eq!(gens, vec![10, 11, 12, 13, 14]);

    // Tamper checks fail closed!
    let mut tampered = receipt.clone();
    tampered.absence_certifiable = true;
    assert_eq!(
        tampered.verify(),
        Err(TransportFallbackError::ReceiptTampered)
    );
    let mut tampered2 = receipt.clone();
    tampered2.total_durable_pictures = 999;
    assert_eq!(
        tampered2.verify(),
        Err(TransportFallbackError::ReceiptTampered)
    );

    emit_caplog(
        "fss_049_deterministic_ladder_fallback_backoff_generations_and_coverage_gaps",
        start.elapsed().as_millis(),
        &format!(
            "{{\"domain\":\"{}\",\"attempts\":{},\"durable_pictures\":{},\"coverage_gaps\":{},\"absence_certifiable\":false,\"receipt_digest\":\"{}\"}}",
            TRANSPORT_FALLBACK_RECEIPT_DOMAIN,
            receipt.total_attempts,
            receipt.total_durable_pictures,
            receipt.coverage_gaps.len(),
            receipt.receipt_digest
        ),
    );
}

#[test]
fn fss_049_fail_closed_quarantine_tls_downgrade_and_cancellation() {
    let start = Instant::now();

    // 1. Unapproved TLS -> plaintext downgrade refused at seal!
    let downgrade_attempt = TransportLadderSpec::seal(
        "cam:secure-01",
        "svc:rtsp",
        vec![
            TransportCandidate {
                mode: TransportMode::RtspsInterleavedTls,
                pinned_codec: "H264".to_owned(),
                endpoint_label: "192.168.10.50:322/stream1".to_owned(),
                max_attempts_in_mode: 1,
            },
            TransportCandidate {
                mode: TransportMode::RtspInterleavedTcp,
                pinned_codec: "H264".to_owned(),
                endpoint_label: "192.168.10.50:554/stream1".to_owned(),
                max_attempts_in_mode: 1,
            },
        ],
        2,
        100,
        500,
        None, // Missing plaintext downgrade approval!
        None,
        1,
    );
    assert_eq!(
        downgrade_attempt,
        Err(TransportFallbackError::UnapprovedTlsDowngrade)
    );

    // Credential-bearing endpoint refused at seal!
    let cred_endpoint = TransportLadderSpec::seal(
        "cam:bad-01",
        "svc:rtsp",
        vec![TransportCandidate {
            mode: TransportMode::RtspInterleavedTcp,
            pinned_codec: "H264".to_owned(),
            endpoint_label: "admin:pass@192.168.10.50:554/stream1".to_owned(),
            max_attempts_in_mode: 1,
        }],
        1,
        100,
        500,
        None,
        None,
        1,
    );
    assert!(matches!(
        cred_endpoint,
        Err(TransportFallbackError::InvalidConfiguration(_))
    ));

    // 2. Every non-retryable fatal fault quarantines immediately after 1 attempt!
    for fatal in [
        TransportFailureClass::AuthenticationDenied,
        TransportFailureClass::AuthorityOrCapabilityRevoked,
        TransportFailureClass::PolicyOrCodecMismatch,
        TransportFailureClass::StorageOrCustodyIncomplete,
        TransportFailureClass::BudgetExhausted,
    ] {
        let mut ctrl = TransportFallbackController::new(sample_ladder(None));
        let _ = ctrl
            .begin_next_attempt(TimestampNs(100), ResourcePressure::Nominal, false)
            .unwrap();
        let st = ctrl
            .record_attempt_failure(
                fatal,
                TimestampNs(200),
                None,
                3,
                ResourcePressure::Nominal,
                false,
            )
            .unwrap();
        assert_eq!(
            st,
            FallbackControllerState::TerminalQuarantined,
            "{fatal:?}"
        );
        assert!(
            ctrl.begin_next_attempt(
                TimestampNs(10_000_000_000),
                ResourcePressure::Nominal,
                false
            )
            .is_err()
        );
        let r = ctrl.finalize_receipt();
        assert_eq!(r.total_attempts, 1);
        assert_eq!(r.total_durable_pictures, 3);
        assert_eq!(r.terminal_error_id.as_deref(), Some(fatal.stable_id()));
        assert!(r.verify().is_ok());
    }

    // 3. Interrupted-prefix retry refused WITHOUT explicit approval, permitted WITH approval.
    let mut ctrl_no_app = TransportFallbackController::new(sample_ladder(None));
    let _ = ctrl_no_app
        .begin_next_attempt(TimestampNs(100), ResourcePressure::Nominal, false)
        .unwrap();
    assert_eq!(
        ctrl_no_app
            .record_attempt_failure(
                TransportFailureClass::ReadInterruptedAfterSealedPrefix,
                TimestampNs(200),
                Some(TimestampNs(150)),
                4,
                ResourcePressure::Nominal,
                false,
            )
            .unwrap(),
        FallbackControllerState::TerminalQuarantined
    );

    let mut ctrl_with_app = TransportFallbackController::new(sample_ladder(Some(
        ContentDigest::sha256(b"owner approves interrupted prefix retry"),
    )));
    let _ = ctrl_with_app
        .begin_next_attempt(TimestampNs(100), ResourcePressure::Nominal, false)
        .unwrap();
    assert_eq!(
        ctrl_with_app
            .record_attempt_failure(
                TransportFailureClass::ReadInterruptedAfterSealedPrefix,
                TimestampNs(200),
                Some(TimestampNs(150)),
                4,
                ResourcePressure::Nominal,
                false,
            )
            .unwrap(),
        FallbackControllerState::BackoffWaiting
    );

    // 4. Cooperative cancellation cleanly drains and halts retries.
    ctrl_with_app.cancel_and_drain(TimestampNs(300)).unwrap();
    assert_eq!(
        ctrl_with_app.state(),
        FallbackControllerState::TerminalCancelled
    );
    let cancel_receipt = ctrl_with_app.finalize_receipt();
    assert_eq!(
        cancel_receipt.terminal_error_id.as_deref(),
        Some("ERR-QUIESCENCE-001")
    );
    assert!(cancel_receipt.verify().is_ok());

    // 5. Critical resource pressure halts retries fail-closed without erasing sealed prefix!
    let mut ctrl_press = TransportFallbackController::new(sample_ladder(None));
    let _ = ctrl_press
        .begin_next_attempt(TimestampNs(100), ResourcePressure::Nominal, false)
        .unwrap();
    assert_eq!(
        ctrl_press
            .record_attempt_failure(
                TransportFailureClass::ConnectTransient,
                TimestampNs(200),
                None,
                2,
                ResourcePressure::Critical,
                false,
            )
            .unwrap(),
        FallbackControllerState::TerminalQuarantined
    );

    emit_caplog(
        "fss_049_fail_closed_quarantine_tls_downgrade_and_cancellation",
        start.elapsed().as_millis(),
        "{\"tls_downgrade_blocked\":true,\"fatal_faults_quarantined\":5,\"interrupted_retry_gated\":true,\"cancellation_and_pressure_fail_closed\":true}",
    );
}

struct OwnedDir(PathBuf);
impl OwnedDir {
    fn new(label: &str) -> Test<Self> {
        for idx in 0..100 {
            let p = std::env::temp_dir()
                .join(format!("fss-049-rtsp-{}-{label}-{idx}", std::process::id()));
            match fs::create_dir(&p) {
                Ok(()) => return Ok(Self(p)),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e.into()),
            }
        }
        Err("tempdir exhausted".into())
    }
}
impl Drop for OwnedDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn read_rtsp_req(peer: &mut TcpStream) -> Test<Option<(String, u32)>> {
    let mut bytes = Vec::new();
    while bytes.len() < 8192 {
        let mut b = [0_u8];
        match peer.read(&mut b)? {
            0 if bytes.is_empty() => return Ok(None),
            0 => return Err("closed mid-request".into()),
            _ => bytes.push(b[0]),
        }
        if bytes.ends_with(b"\r\n\r\n") {
            let wire = String::from_utf8(bytes)?;
            let method = wire
                .split_ascii_whitespace()
                .next()
                .ok_or("method")?
                .to_owned();
            let cseq: u32 = wire
                .split("\r\n")
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    k.eq_ignore_ascii_case("cseq").then_some(v.trim())
                })
                .ok_or("CSeq")?
                .parse()?;
            return Ok(Some((method, cseq)));
        }
    }
    Err("request too large".into())
}

fn write_rtsp_ok(peer: &mut TcpStream, cseq: u32, headers: &str, body: &str) -> Test {
    peer.write_all(
        format!(
            "RTSP/1.0 200 OK\r\nCSeq: {cseq}\r\nContent-Length: {}\r\n{headers}\r\n{body}",
            body.len()
        )
        .as_bytes(),
    )?;
    Ok(())
}

fn avc_interleaved_rtp(pictures: usize) -> Test<Vec<u8>> {
    let bytes: &'static [u8] = include_bytes!("../../fss-packet/tests/fixtures/avc/baseline.264");
    let mut starts = Vec::new();
    let mut at = 0;
    while at + 3 <= bytes.len() {
        let p = if bytes.get(at..at + 4) == Some(&[0, 0, 0, 1]) {
            4
        } else if bytes[at..at + 3] == [0, 0, 1] {
            3
        } else {
            0
        };
        if p == 0 {
            at += 1;
        } else {
            starts.push((at, at + p));
            at += p;
        }
    }
    let mut out = Vec::new();
    let mut seq = 1_u16;
    let mut count = 0;
    for (idx, (_, start)) in starts.iter().enumerate() {
        if count == pictures {
            break;
        }
        let mut end = starts.get(idx + 1).map_or(bytes.len(), |n| n.0);
        while end > *start && bytes[end - 1] == 0 {
            end -= 1;
        }
        let nal = &bytes[*start..end];
        let kind = nal.first().ok_or("empty nal")? & 31;
        if !matches!(kind, 1 | 5 | 6 | 7 | 8) {
            continue;
        }
        let is_pic = matches!(kind, 1 | 5);
        let mut pkt = vec![0x80, 96 | if is_pic { 128 } else { 0 }];
        pkt.extend_from_slice(&seq.to_be_bytes());
        pkt.extend_from_slice(&(9000_u32 + count as u32 * 3600).to_be_bytes());
        pkt.extend_from_slice(&7_u32.to_be_bytes());
        pkt.extend_from_slice(nal);
        out.extend_from_slice(&[b'$', 0]);
        out.extend_from_slice(&u16::try_from(pkt.len())?.to_be_bytes());
        out.extend_from_slice(&pkt);
        seq += 1;
        count += usize::from(is_pic);
    }
    assert_eq!(count, pictures);
    Ok(out)
}

fn serve_rtsp_attempt(listener: &TcpListener, pics: usize, auth_401: bool) -> Test {
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut peer = loop {
        match listener.accept() {
            Ok((p, _)) => break p,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock && Instant::now() < deadline => {
                thread::sleep(Duration::from_millis(2));
            }
            Err(e) => return Err(e.into()),
        }
    };
    peer.set_read_timeout(Some(Duration::from_secs(10)))?;
    peer.set_write_timeout(Some(Duration::from_secs(10)))?;
    peer.set_nodelay(true)?;
    let (m, cseq) = read_rtsp_req(&mut peer)?.ok_or("DESCRIBE")?;
    assert_eq!(m, "DESCRIBE");
    if auth_401 {
        peer.write_all(
            format!(
                "RTSP/1.0 401 Unauthorized\r\nCSeq: {cseq}\r\nWWW-Authenticate: Digest realm=\"FSS049_REALM\", nonce=\"FSS049_NONCE_999\", qop=\"auth\"\r\nContent-Length: 0\r\n\r\n"
            )
            .as_bytes(),
        )?;
        peer.shutdown(Shutdown::Write)?;
        return Ok(());
    }
    write_rtsp_ok(&mut peer, cseq, "Content-Type: application/sdp\r\n", SDP)?;
    let (m, cseq) = read_rtsp_req(&mut peer)?.ok_or("SETUP")?;
    assert_eq!(m, "SETUP");
    write_rtsp_ok(
        &mut peer,
        cseq,
        "Session: fss049;timeout=60\r\nTransport: RTP/AVP/TCP;unicast;interleaved=0-1;ssrc=7\r\n",
        "",
    )?;
    let (m, cseq) = read_rtsp_req(&mut peer)?.ok_or("PLAY")?;
    assert_eq!(m, "PLAY");
    write_rtsp_ok(&mut peer, cseq, "Session: fss049\r\n", "")?;
    peer.write_all(&avc_interleaved_rtp(pics)?)?;
    if pics < 2 {
        peer.shutdown(Shutdown::Write)?;
        return Ok(());
    }
    if let Some((m, cseq)) = read_rtsp_req(&mut peer)? {
        assert_eq!(m, "TEARDOWN");
        write_rtsp_ok(&mut peer, cseq, "Session: fss049\r\n", "")?;
    }
    Ok(())
}

fn reconnect_args(dir: &OwnedDir, peer: SocketAddr) -> Vec<OsString> {
    let d = |s: &str| ContentDigest::sha256(s.as_bytes()).to_text();
    let mut args = vec![OsString::from("reconnect")];
    for (k, v) in [
        ("--root", dir.0.join("capture").display().to_string()),
        ("--pins", dir.0.join("pins").display().to_string()),
        ("--peer", peer.to_string()),
        ("--authority", peer.to_string()),
        ("--presentation", "/live/".into()),
        ("--control-root", "/live".into()),
        ("--sensor-id", "sensor:fss049".into()),
        ("--stream-id", "stream:fss049".into()),
        ("--generation", "7".into()),
        ("--ingress", "71".into()),
        ("--ssrc", "7".into()),
        ("--anchor", d("owner anchor")),
        ("--receive-clock", d("owner receive")),
        ("--timing-evidence", d("25fps cadence")),
        ("--journal-id", d("pin epoch")),
        ("--frame-duration-ticks", "3600".into()),
        ("--stop-after-pictures", "2".into()),
        ("--owner-authorized", "yes".into()),
        ("--plaintext", "yes".into()),
        ("--retain-originals", "yes".into()),
        ("--codec", "avc".into()),
        ("--timeout-ms", "5000".into()),
        ("--drain-timeout-ms", "5000".into()),
        ("--connect-timeout-ms", "1000".into()),
        ("--response-timeout-ms", "1000".into()),
        ("--max-report-bytes", "131072".into()),
        ("--max-attempts", "3".into()),
        ("--retry-delay-ms", "5".into()),
        ("--retry-max-delay-ms", "10".into()),
    ] {
        args.extend([k.into(), v.into()]);
    }
    args
}

#[test]
fn fss_049_live_loopback_rtsp_reconnect_and_auth_stop_end_to_end() -> Test {
    let start = Instant::now();
    let bin = env!("CARGO_BIN_EXE_fss-capture-rtsp");

    // Scenario A: Attempt 1 sees early EOF after 1 picture -> Attempt 2 reconnects with fresh
    // independent generation 8 + directory capture.attempt-0002 and settles with 2 pictures!
    let dir_ok = OwnedDir::new("live-reconnect")?;
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    listener.set_nonblocking(true)?;
    let addr = listener.local_addr()?;

    let base_args = reconnect_args(&dir_ok, addr);
    let preview_out = Command::new(bin)
        .args(&base_args)
        .stdin(Stdio::null())
        .output()?;
    assert!(preview_out.status.success());
    let preview_val = parse(std::str::from_utf8(&preview_out.stdout)?)?;
    let approval = preview_val
        .object()
        .and_then(|o| o.get("approval"))
        .and_then(Value::text)
        .ok_or("missing approval")?
        .to_owned();
    let mut approved_args = base_args;
    approved_args.extend(["--approve".into(), approval.into()]);

    let server = thread::spawn(move || -> Test {
        serve_rtsp_attempt(&listener, 1, false)?; // Attempt 1: short EOF (1 pic < 2 target)
        serve_rtsp_attempt(&listener, 2, false)?; // Attempt 2: full 2 pics + TEARDOWN!
        Ok(())
    });
    let run_out = Command::new(bin)
        .args(&approved_args)
        .stdin(Stdio::null())
        .output()?;
    server.join().map_err(|_| "server panicked")??;
    assert!(
        run_out.status.success(),
        "reconnect failed: {}",
        String::from_utf8_lossy(&run_out.stderr)
    );
    assert!(dir_ok.0.join("capture.attempt-0001").is_dir());
    assert!(dir_ok.0.join("capture.attempt-0002").is_dir());

    // Scenario B: 401 Unauthorized halts immediately after attempt 1 with ZERO retry and ZERO nonce echo!
    let dir_auth = OwnedDir::new("live-auth-stop")?;
    let listener_auth = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    listener_auth.set_nonblocking(true)?;
    let addr_auth = listener_auth.local_addr()?;
    let auth_base = reconnect_args(&dir_auth, addr_auth);
    let auth_prev = Command::new(bin)
        .args(&auth_base)
        .stdin(Stdio::null())
        .output()?;
    assert!(auth_prev.status.success());
    let auth_val = parse(std::str::from_utf8(&auth_prev.stdout)?)?;
    let auth_app = auth_val
        .object()
        .and_then(|o| o.get("approval"))
        .and_then(Value::text)
        .ok_or("missing auth approval")?
        .to_owned();
    let mut auth_approved = auth_base;
    auth_approved.extend(["--approve".into(), auth_app.into()]);

    let auth_srv = thread::spawn(move || serve_rtsp_attempt(&listener_auth, 0, true));
    let auth_out = Command::new(bin)
        .args(&auth_approved)
        .stdin(Stdio::null())
        .output()?;
    auth_srv.join().map_err(|_| "auth server panicked")??;
    assert!(!auth_out.status.success(), "401 must fail closed");
    assert!(
        !dir_auth.0.join("capture.attempt-0002").exists(),
        "401 must NEVER retry"
    );
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&auth_out.stdout),
        String::from_utf8_lossy(&auth_out.stderr)
    );
    assert!(!combined.contains("FSS049_NONCE_999"), "auth nonce leaked!");

    emit_caplog(
        "fss_049_live_loopback_rtsp_reconnect_and_auth_stop_end_to_end",
        start.elapsed().as_millis(),
        "{\"live_reconnect_attempts\":2,\"fresh_attempt_dirs_verified\":true,\"auth_401_halted_without_retry\":true,\"zero_nonce_leak\":true}",
    );
    Ok(())
}
