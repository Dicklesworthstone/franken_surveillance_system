#![forbid(unsafe_code)]
//! `RC-T07` — RTP-over-UDP + RTCP SR/RR + `FORMAL-010` clock-skew clamp + `FSS-049` TCP fallback
//! fault, reorder, truncated-NAL, and live `asupersync::net::UdpSocket` loopback test suite.
//!
//! Emits mandatory 14-field structured JSONL records to `$FSS_TEST_LOG_DIR/rc-t07_rtp_udp_*.jsonl`.

use std::error::Error;
use std::fs::{self, OpenOptions};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use asupersync::Cx;
use asupersync::net::UdpSocket;
use asupersync::runtime::RuntimeBuilder;
use fss_core::{ClockBasis, ContentDigest, KnowledgeState, ResourcePressure, TimestampNs};
use fss_packet::{
    H264Limits, H264Mode, PacketLimits, ReorderLimits, RtcpCompound, RtcpMode, SenderReport,
    StreamKey,
};
use fss_reference::rtsp::transport_fallback::{
    FallbackControllerState, TransportCandidate, TransportFallbackController, TransportLadderSpec,
    TransportMode,
};
use fss_reference::rtsp::udp::{
    RtcpSrOutcome, RtpUdpAsyncSession, RtpUdpCodec, RtpUdpConfig, RtpUdpFallbackDecision,
    RtpUdpFallbackReason, RtpUdpGapReason, RtpUdpPoll, RtpUdpReceiver, build_rtcp_sender_report,
    unix_ns_to_ntp,
};

const TEST_HOST_UNIX_NS: TimestampNs = TimestampNs(1_760_000_000_i128 * 1_000_000_000);
const TEST_SSRC: u32 = 0x5254_5031;
const TEST_RECEIVER_SSRC: u32 = 0x4653_5301;
const TEST_PT: u8 = 96;

fn stream_key(generation: u64) -> StreamKey {
    StreamKey {
        ingress: 0x0008_0001,
        generation,
        ssrc: TEST_SSRC,
    }
}

fn build_rtp_packet(seq: u16, rtp_ts: u32, marker: bool, payload: &[u8]) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(12 + payload.len());
    pkt.push(0x80); // V=2, P=0, X=0, CC=0
    pkt.push((if marker { 0x80 } else { 0 }) | (TEST_PT & 0x7f));
    pkt.extend_from_slice(&seq.to_be_bytes());
    pkt.extend_from_slice(&rtp_ts.to_be_bytes());
    pkt.extend_from_slice(&TEST_SSRC.to_be_bytes());
    pkt.extend_from_slice(payload);
    pkt
}

fn jsonl_path() -> Option<PathBuf> {
    let dir = std::env::var_os("FSS_TEST_LOG_DIR")?;
    let mut p = PathBuf::from(dir);
    let _ = fs::create_dir_all(&p);
    let run_id = std::env::var("FSS_RUN_ID").unwrap_or_else(|_| "local".to_owned());
    p.push(format!("rc-t07_rtp_udp_{run_id}.jsonl"));
    Some(p)
}

#[allow(clippy::too_many_arguments)]
fn log_step(
    test_name: &str,
    step_id: &str,
    seed: u64,
    latency_ms: f64,
    input_digest: &str,
    output_digest: &str,
    outcome: &str,
    error_code: &str,
    detail: &str,
) {
    let Some(path) = jsonl_path() else {
        return;
    };
    let ts_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis());
    let esc = |s: &str| {
        s.replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace('\n', " ")
    };
    let line = format!(
        "{{\"ts_ms\":{ts_ms},\"bead_id\":\"RC-T07\",\"test_name\":\"{}\",\"step_id\":\"{}\",\
\"correlation_id\":\"rc-t07:{}:{}\",\"plane\":\"authority\",\"seed\":{seed},\
\"latency_ms\":{latency_ms:.3},\"obligations_open\":0,\"input_digest\":\"{}\",\
\"output_digest\":\"{}\",\"outcome\":\"{}\",\"error_code\":\"{}\",\"detail\":\"{}\"}}\n",
        esc(test_name),
        esc(step_id),
        esc(test_name),
        esc(step_id),
        esc(input_digest),
        esc(output_digest),
        esc(outcome),
        esc(error_code),
        esc(detail)
    );
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(&path) {
        let _ = f.write_all(line.as_bytes());
    }
}

#[test]
fn rc_t07_rtp_udp_30pct_packet_loss_bounded_jitter_and_fss049_tcp_fallback() -> TestResult {
    let t0 = Instant::now();
    let cfg = RtpUdpConfig::h264_default(stream_key(1), TEST_PT, TEST_RECEIVER_SSRC);
    let mut rx = RtpUdpReceiver::new(cfg)?;

    // Send 40 RTP packets, dropping 30% deterministically after the 2-packet RFC 3550 probation
    // baseline (sequences 100..140; drop every packet where (idx >= 2) && (idx % 10 in {2, 5, 8})).
    let mut now_ns = 1_000_000_u64;
    let mut sent = 0_u64;
    let mut dropped = 0_u64;
    for idx in 0_u16..40 {
        let seq = 100_u16.wrapping_add(idx);
        let drop_it = idx >= 2 && matches!(idx % 10, 2 | 5 | 8);
        if drop_it {
            dropped += 1;
            now_ns += 33_333_333;
            continue;
        }
        // Single-NAL non-IDR slice (type 1)
        let nal = [0x41_u8, 0x9a, (idx & 0xff) as u8, 0x11, 0x22];
        let wire = build_rtp_packet(seq, u32::from(idx) * 3000, true, &nal);
        rx.ingest_rtp_datagram(&wire, now_ns)?;
        assert!(
            rx.queued_packets() <= 128,
            "jitter buffer must stay strictly bounded <= 128"
        );
        sent += 1;
        now_ns += 33_333_333;
    }

    // Advance past reorder deadline (100 ms) and drain all buffered packets + holes.
    now_ns += 200_000_000;
    let mut nals_seen = 0_u64;
    let mut gaps_seen = 0_u64;
    loop {
        match rx.poll(
            now_ns,
            TimestampNs(TEST_HOST_UNIX_NS.0 + i128::from(now_ns)),
        )? {
            RtpUdpPoll::Nals { nals, .. } => {
                nals_seen += nals.len() as u64;
                for n in nals {
                    assert_eq!(n.clock_basis, ClockBasis::HostMonotonic);
                }
            }
            RtpUdpPoll::Gap(gap) => {
                assert_eq!(gap.knowledge_state, KnowledgeState::NotObservable);
                assert!(
                    !gap.certifies_absence,
                    "loss hole can NEVER certify absence"
                );
                assert_eq!(gap.reason, RtpUdpGapReason::PacketLossHole);
                gaps_seen += 1;
            }
            RtpUdpPoll::FragmentPending { .. } => {}
            RtpUdpPoll::Pending { .. } | RtpUdpPoll::Ended => break,
        }
    }

    assert!(
        nals_seen >= 20,
        "expected >= 20 decoded NALs, got {nals_seen}"
    );
    assert!(
        gaps_seen >= 8,
        "expected explicit packet-loss gap witnesses, got {gaps_seen}"
    );
    let stats = rx.stats();
    assert!(
        stats.sequence.missing >= 10,
        "expected >= 10 missing packets"
    );
    assert_eq!(dropped, 12);
    assert_eq!(sent, 28);

    // Build RFC 3550 RTCP Receiver Report and verify it parses cleanly and reports ~30% loss.
    let (rr_wire, rr_block) = rx
        .maybe_build_rtcp_rr(now_ns, true)
        .ok_or("forced RTCP RR must build")?;
    let parsed_rr = RtcpCompound::parse(&rr_wire, PacketLimits::default(), RtcpMode::ReducedSize)?;
    assert_eq!(parsed_rr.packet_count(), 1);
    assert!(
        rr_block.fraction_lost >= 60,
        "expected >= 23% fraction_lost in 1/256 units, got {}",
        rr_block.fraction_lost
    );
    assert!(rr_block.cumulative_lost >= 10);

    // Evaluate FSS-049 fallback policy -> MUST trigger deterministic TCP interleaved fallback!
    let decision = rx.evaluate_fallback(now_ns);
    let (failure_class, loss_bps) = match decision {
        RtpUdpFallbackDecision::FallbackToInterleavedTcp {
            reason,
            failure_class,
            loss_bps,
            ..
        } => {
            assert_eq!(reason, RtpUdpFallbackReason::SustainedPacketLoss);
            assert!(loss_bps >= 2500, "expected >= 25% loss bps, got {loss_bps}");
            (failure_class, loss_bps)
        }
        other => {
            return Err(
                format!("expected FallbackToInterleavedTcp at 30% loss, got {other:?}").into(),
            );
        }
    };

    // Drive TransportFallbackController from RtspRtpUdp -> RtspInterleavedTcp on gen 1 -> gen 2.
    let ladder = TransportLadderSpec::seal(
        "sensor:cam-udp-01",
        "principal:daemon",
        vec![
            TransportCandidate {
                mode: TransportMode::RtspRtpUdp,
                pinned_codec: "H264".to_owned(),
                endpoint_label: "127.0.0.1:554/stream1".to_owned(),
                max_attempts_in_mode: 1,
            },
            TransportCandidate {
                mode: TransportMode::RtspInterleavedTcp,
                pinned_codec: "H264".to_owned(),
                endpoint_label: "127.0.0.1:554/stream1".to_owned(),
                max_attempts_in_mode: 2,
            },
        ],
        4,
        100,
        1_000,
        None,
        None,
        1,
    )?;
    let mut ctrl = TransportFallbackController::new(ladder);
    let g1 = ctrl.begin_next_attempt(TEST_HOST_UNIX_NS, ResourcePressure::Nominal, false)?;
    assert_eq!(g1.candidate.mode, TransportMode::RtspRtpUdp);
    assert_eq!(g1.stream_generation, 1);

    let failed_at = TimestampNs(TEST_HOST_UNIX_NS.0 + 2_000_000_000);
    let retry_at = TimestampNs(failed_at.0 + 200_000_000);
    let (g2, fallback_gap) = rx.drive_fss049_tcp_fallback(
        &mut ctrl,
        failure_class,
        failed_at,
        Some(TimestampNs(TEST_HOST_UNIX_NS.0 + 1_500_000_000)),
        nals_seen,
        retry_at,
        ResourcePressure::Nominal,
        false,
    )?;
    assert_eq!(g2.candidate.mode, TransportMode::RtspInterleavedTcp);
    assert_eq!(
        g2.stream_generation, 2,
        "fallback MUST increment stream_generation"
    );
    assert_eq!(fallback_gap.knowledge_state, KnowledgeState::NotObservable);
    assert!(!fallback_gap.certifies_absence);
    assert_eq!(fallback_gap.reason, RtpUdpGapReason::FallbackToTcp);

    ctrl.record_settled_success(
        TimestampNs(retry_at.0 + 50_000_000),
        TimestampNs(retry_at.0 + 100_000_000),
        10,
    )?;
    let receipt = ctrl.finalize_receipt();
    receipt.verify()?;
    assert_eq!(
        receipt.terminal_state,
        FallbackControllerState::TerminalSettled
    );
    assert_eq!(receipt.coverage_gaps.len(), 1);
    assert!(RtpUdpAsyncSession::verify_fallback_gap_witness(
        &receipt.coverage_gaps[0]
    ));
    assert_eq!(
        receipt.coverage_gaps[0].prior_mode,
        TransportMode::RtspRtpUdp
    );
    assert_eq!(
        receipt.coverage_gaps[0].next_mode,
        TransportMode::RtspInterleavedTcp
    );

    log_step(
        "rc_t07_rtp_udp_30pct_packet_loss_bounded_jitter_and_fss049_tcp_fallback",
        "loss_30pct_and_tcp_fallback",
        30,
        t0.elapsed().as_secs_f64() * 1000.0,
        &ContentDigest::sha256(&rr_wire).to_string(),
        &receipt.receipt_digest.to_string(),
        "passed",
        "",
        &format!("nals={nals_seen},gaps={gaps_seen},loss_bps={loss_bps},gen=1->2"),
    );
    Ok(())
}

#[test]
fn rc_t07_rtp_udp_reordered_burst_and_truncated_fua_nal_isolation() -> TestResult {
    let t0 = Instant::now();
    let cfg = RtpUdpConfig {
        codec: RtpUdpCodec::H264 {
            mode: H264Mode::NonInterleaved,
            limits: H264Limits::default(),
        },
        reorder: ReorderLimits {
            max_delay_ns: 50_000_000,
            ..ReorderLimits::default()
        },
        ..RtpUdpConfig::h264_default(stream_key(1), TEST_PT, TEST_RECEIVER_SSRC)
    };
    let mut rx = RtpUdpReceiver::new(cfg)?;

    // 1. Establish baseline on seq 500, 501 (single-NAL SPS/PPS).
    rx.ingest_rtp_datagram(
        &build_rtp_packet(500, 9000, false, &[0x67, 0x42, 0x00, 0x1e]),
        1_000,
    )?;
    rx.ingest_rtp_datagram(
        &build_rtp_packet(501, 9000, false, &[0x68, 0xce, 0x3c, 0x80]),
        2_000,
    )?;

    // 2. Inject reordered burst: seq 504 arrives BEFORE 503 and 502, plus duplicate 503!
    let p504 = build_rtp_packet(504, 18_000, true, &[0x41, 0x04, 0x44]);
    let p503 = build_rtp_packet(503, 15_000, true, &[0x41, 0x03, 0x33]);
    let p502 = build_rtp_packet(502, 12_000, true, &[0x65, 0x02, 0x22]);
    rx.ingest_rtp_datagram(&p504, 3_000)?;
    rx.ingest_rtp_datagram(&p503, 4_000)?;
    rx.ingest_rtp_datagram(&p503, 5_000)?; // duplicate suppressed!
    rx.ingest_rtp_datagram(&p502, 6_000)?;

    // 3. Inject a truncated FU-A start fragment (seq 505: FU indicator 0x7c, FU header 0x85 S=1 E=0 type=5)
    //    WITHOUT its End fragment, followed by a clean IDR NAL on seq 506!
    let fua_truncated_start = build_rtp_packet(505, 21_000, false, &[0x7c, 0x85, 0xaa, 0xbb]);
    let clean_idr_506 = build_rtp_packet(506, 24_000, true, &[0x65, 0x88, 0x99, 0xaa]);
    rx.ingest_rtp_datagram(&fua_truncated_start, 7_000)?;
    rx.ingest_rtp_datagram(&clean_idr_506, 8_000)?;

    let mut delivered_seqs = Vec::new();
    let mut delivered_bytes = Vec::new();
    loop {
        match rx.poll(10_000, TEST_HOST_UNIX_NS)? {
            RtpUdpPoll::Nals { sequence, nals } => {
                delivered_seqs.push(sequence);
                for n in nals {
                    delivered_bytes.push(n.bytes);
                }
            }
            RtpUdpPoll::FragmentPending { .. } | RtpUdpPoll::Gap(_) => {}
            RtpUdpPoll::Pending { .. } | RtpUdpPoll::Ended => break,
        }
    }

    // Ordered delivery must emit 501, 502, 503, 504 (NO duplicate 503!), and recover cleanly on 506.
    assert_eq!(delivered_seqs, vec![501, 502, 503, 504, 506]);
    let last_nal = delivered_bytes.last().ok_or("missing delivered NAL")?;
    assert_eq!(last_nal, &vec![0x65, 0x88, 0x99, 0xaa]);
    assert!(
        rx.stats().truncated_nal_discards >= 1,
        "truncated FU-A must emit explicit TruncatedNalDiscard"
    );
    assert!(
        rx.coverage_gaps()
            .iter()
            .any(|g| g.reason == RtpUdpGapReason::TruncatedNalDiscard && !g.certifies_absence)
    );

    log_step(
        "rc_t07_rtp_udp_reordered_burst_and_truncated_fua_nal_isolation",
        "reorder_and_truncated_fua",
        502,
        t0.elapsed().as_secs_f64() * 1000.0,
        &ContentDigest::sha256(&fua_truncated_start).to_string(),
        &ContentDigest::sha256(last_nal).to_string(),
        "passed",
        "",
        &format!(
            "ordered_seqs={delivered_seqs:?},truncated_discards={}",
            rx.stats().truncated_nal_discards
        ),
    );
    Ok(())
}

#[test]
fn rc_t07_rtcp_sr_clock_skew_20s_formal010_clamp_and_valid_sr_acceptance() -> TestResult {
    let t0 = Instant::now();
    let cfg = RtpUdpConfig::h264_default(stream_key(1), TEST_PT, TEST_RECEIVER_SSRC);
    let mut rx = RtpUdpReceiver::new(cfg)?;

    // 1. Inject +20s skewed RTCP Sender Report -> MUST reject & clamp to host clock!
    let sr_plus_20s = SenderReport {
        ssrc: TEST_SSRC,
        ntp: unix_ns_to_ntp(TimestampNs(TEST_HOST_UNIX_NS.0 + 20_000_000_000)),
        rtp_timestamp: 90_000,
        packet_count: 10,
        octet_count: 12_000,
    };
    let wire_plus = build_rtcp_sender_report(&sr_plus_20s);
    match rx.ingest_rtcp_datagram(&wire_plus, 1_000_000, TEST_HOST_UNIX_NS)? {
        RtcpSrOutcome::ClockSkewRejected {
            observed_skew_ns,
            clamped_to_host_clock,
            ..
        } => {
            assert!(clamped_to_host_clock);
            assert!(observed_skew_ns > 19_000_000_000);
        }
        other => return Err(format!("expected +20s SR ClockSkewRejected, got {other:?}").into()),
    }
    assert!(!rx.has_validated_sr_clock());

    // 2. Inject -20s skewed RTCP Sender Report -> MUST reject & clamp to host clock!
    let sr_minus_20s = SenderReport {
        ssrc: TEST_SSRC,
        ntp: unix_ns_to_ntp(TimestampNs(TEST_HOST_UNIX_NS.0 - 20_000_000_000)),
        rtp_timestamp: 93_000,
        packet_count: 11,
        octet_count: 13_000,
    };
    let wire_minus = build_rtcp_sender_report(&sr_minus_20s);
    match rx.ingest_rtcp_datagram(&wire_minus, 2_000_000, TEST_HOST_UNIX_NS)? {
        RtcpSrOutcome::ClockSkewRejected {
            observed_skew_ns,
            clamped_to_host_clock,
            ..
        } => {
            assert!(clamped_to_host_clock);
            assert!(observed_skew_ns < -19_000_000_000);
        }
        other => return Err(format!("expected -20s SR ClockSkewRejected, got {other:?}").into()),
    }
    assert!(!rx.has_validated_sr_clock());
    assert_eq!(rx.stats().sr_clock_skew_rejected, 2);

    // 3. Inject valid +50ms RTCP SR (within ±2s FORMAL-010 bound) -> Accepted!
    let sr_valid = SenderReport {
        ssrc: TEST_SSRC,
        ntp: unix_ns_to_ntp(TimestampNs(TEST_HOST_UNIX_NS.0 + 50_000_000)),
        rtp_timestamp: 96_000,
        packet_count: 12,
        octet_count: 14_000,
    };
    let wire_valid = build_rtcp_sender_report(&sr_valid);
    match rx.ingest_rtcp_datagram(&wire_valid, 3_000_000, TEST_HOST_UNIX_NS)? {
        RtcpSrOutcome::Accepted {
            observed_skew_ns,
            clock_basis,
            ..
        } => {
            assert!(observed_skew_ns.unsigned_abs() < 60_000_000);
            assert_eq!(clock_basis, ClockBasis::UtcDisciplined);
        }
        other => return Err(format!("expected Accepted for +50ms SR, got {other:?}").into()),
    }
    assert!(rx.has_validated_sr_clock());
    assert_eq!(rx.stats().sr_accepted, 1);

    log_step(
        "rc_t07_rtcp_sr_clock_skew_20s_formal010_clamp_and_valid_sr_acceptance",
        "rtcp_sr_skew_clamp",
        20,
        t0.elapsed().as_secs_f64() * 1000.0,
        &ContentDigest::sha256(&wire_plus).to_string(),
        &ContentDigest::sha256(&wire_valid).to_string(),
        "passed",
        "",
        "rejected=+20s,-20s;accepted=+50ms",
    );
    Ok(())
}

#[test]
fn rc_t07_asupersync_udp_loopback_rtp_rtcp_and_nat_timeout_fallback() -> TestResult {
    let t0 = Instant::now();
    let rt = RuntimeBuilder::current_thread().build()?;

    rt.block_on(async {
        let cx = Cx::current().ok_or("active asupersync Cx inside block_on")?;
        let cfg = RtpUdpConfig::h264_default(stream_key(1), TEST_PT, TEST_RECEIVER_SSRC);
        let mut session = RtpUdpAsyncSession::bind_loopback_ephemeral(&cx, cfg).await?;
        let rtp_dst = session.rtp_local_addr()?;
        let rtcp_dst = session.rtcp_local_addr()?;

        let mut sender_rtp =
            UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).await?;
        let mut sender_rtcp =
            UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).await?;
        let sender_rtcp_addr = sender_rtcp.local_addr()?;

        // Send 3 live UDP RTP datagrams + 1 valid RTCP SR over real loopback sockets.
        for i in 0_u16..3 {
            let wire = build_rtp_packet(
                10 + i,
                90_000 + u32::from(i) * 3000,
                true,
                &[0x65, 0xaa, i as u8],
            );
            sender_rtp.send_to(&wire, rtp_dst).await?;
            let (n, _peer) = session
                .recv_rtp_once(&cx, 1_000_000 + u64::from(i) * 33_000_000)
                .await?;
            assert_eq!(n, wire.len());
        }

        let sr = SenderReport {
            ssrc: TEST_SSRC,
            ntp: unix_ns_to_ntp(TEST_HOST_UNIX_NS),
            rtp_timestamp: 90_000,
            packet_count: 3,
            octet_count: 9,
        };
        let sr_wire = build_rtcp_sender_report(&sr);
        sender_rtcp.send_to(&sr_wire, rtcp_dst).await?;
        let (sr_outcome, _) = session
            .recv_rtcp_once(&cx, 100_000_000, TEST_HOST_UNIX_NS)
            .await?;
        assert!(matches!(sr_outcome, RtcpSrOutcome::Accepted { .. }));

        // Emit live RTCP RR back to sender_rtcp and read it back over loopback UDP!
        let rr_block = session
            .send_rtcp_rr(&cx, sender_rtcp_addr, 150_000_000, true)
            .await?
            .ok_or("RR sent")?;
        assert_eq!(rr_block.ssrc, TEST_SSRC);
        let mut rr_rx = [0_u8; 64];
        let (rr_len, _) = sender_rtcp.recv_from(&mut rr_rx).await?;
        assert_eq!(rr_len, 32);
        let parsed = RtcpCompound::parse(
            &rr_rx[..rr_len],
            PacketLimits::default(),
            RtcpMode::ReducedSize,
        )?;
        assert_eq!(parsed.packet_count(), 1);

        // Drain emitted NALs and verify RTCP-SR clock alignment.
        let mut nals = 0_u32;
        while let Ok(step) = session.receiver_mut().poll(200_000_000, TEST_HOST_UNIX_NS) {
            match step {
                RtpUdpPoll::Nals { nals: list, .. } => {
                    for nal in list {
                        assert_eq!(nal.clock_basis, ClockBasis::UtcDisciplined);
                        nals += 1;
                    }
                }
                RtpUdpPoll::Pending { .. } | RtpUdpPoll::Ended => break,
                _ => {}
            }
        }
        assert_eq!(nals, 2); // seq 11 and 12 (seq 10 was RFC 3550 probation)

        // Verify NAT silence timeout triggers FSS-049 TCP fallback!
        let nat_decision = session.receiver().evaluate_fallback(10_000_000_000);
        assert!(matches!(
            nat_decision,
            RtpUdpFallbackDecision::FallbackToInterleavedTcp {
                reason: RtpUdpFallbackReason::NatSilenceTimeout,
                ..
            }
        ));
        Ok::<(), Box<dyn Error>>(())
    })?;

    log_step(
        "rc_t07_asupersync_udp_loopback_rtp_rtcp_and_nat_timeout_fallback",
        "asupersync_loopback_udp",
        10,
        t0.elapsed().as_secs_f64() * 1000.0,
        "sha256:0000000000000000000000000000000000000000000000000000000000000000",
        "sha256:0000000000000000000000000000000000000000000000000000000000000000",
        "passed",
        "",
        "asupersync UdpSocket RTP+RTCP SR/RR round-trip and NAT timeout fallback verified",
    );
    Ok(())
}
