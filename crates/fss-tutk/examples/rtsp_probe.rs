//! Owner-authorized LAN probe: open a TUTK session and send one vendor
//! IOCTRL command after the camera starts streaming (used to enable the Wyze
//! RTSP server, HL cmd `0x29e9`, without the app or cloud).
//!
//! Usage: rtsp_probe <uid> <enr> <mac> <ip> <port> <hl_cmd_hex> <json> <secs>
#![forbid(unsafe_code)]

use std::net::UdpSocket;
use std::time::{Duration, Instant};

use fss_tutk::session::{SessionConfig, SessionEvent, TutkSession};

fn parse_hex_bytes(hex: &str) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    if !hex.len().is_multiple_of(2) {
        return Err(format!("odd-length hex argument ({} chars)", hex.len()).into());
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    for i in (0..hex.len()).step_by(2) {
        out.push(u8::from_str_radix(&hex[i..i + 2], 16)?);
    }
    Ok(out)
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() != 8 {
        eprintln!("usage: rtsp_probe <uid> <enr> <mac> <ip> <port> <hl_cmd_hex> <json> <secs>");
        std::process::exit(2);
    }
    let cmd = u16::from_str_radix(&args[5], 16)?;
    let peer: std::net::SocketAddr = format!("{}:{}", args[3], args[4]).parse()?;
    let secs: u64 = args[7].parse()?;

    let cfg = SessionConfig {
        uid: args[0].clone(),
        enr: args[1].clone(),
        mac: args[2].clone(),
        audio: false,
        psk_truncated: false,
        seed: 0x5eed_2026_1022,
        entropy: None,
        known_tuples: vec![
            ("HL_CAM4".to_string(), "4.52.17.26".to_string()),
            ("HL_CAM4".to_string(), "4.52.9.6119".to_string()),
        ],
    };
    let mut session = TutkSession::new(cfg).ok_or("invalid TUTK session config")?;
    let bind = std::env::var("TUTK_BIND_PORT")
        .map(|p| format!("0.0.0.0:{p}"))
        .unwrap_or_else(|_| "0.0.0.0:0".to_owned());
    let sock = UdpSocket::bind(&bind)?;
    sock.set_read_timeout(Some(Duration::from_millis(5)))?;
    let mut peer = peer;

    let t0 = Instant::now();
    let mut sent = false;
    let mut streamed_at: Option<Instant> = None;
    let extra_cmds: Vec<u16> = std::env::var("TUTK_CMDS")
        .ok()
        .map(|spec| {
            spec.split(',')
                .filter_map(|x| u16::from_str_radix(x.trim().trim_start_matches("0x"), 16).ok())
                .collect()
        })
        .unwrap_or_default();
    let mut extra_i = 0usize;
    let mut next_extra: Option<Instant> = None;
    let mut buf = [0u8; 65535];

    while t0.elapsed() < Duration::from_secs(secs) {
        let now = t0.elapsed().as_nanos() as u64;
        session.advance(now);
        while let Some(datagram) = session.poll_send() {
            let _ = sock.send_to(&datagram, peer);
        }
        if let Ok((n, src)) = sock.recv_from(&mut buf) {
            if session.phase() == fss_tutk::session::PhaseName::Discovery && src.ip() == peer.ip() {
                peer = src;
            }
            if n > 0 {
                session.feed_datagram(&buf[..n], now);
            }
        }
        while let Some(event) = session.poll_event() {
            match &event {
                SessionEvent::StreamStarted { payload } => {
                    println!("stream_started {}B", payload.len());
                    streamed_at = Some(Instant::now());
                }
                SessionEvent::Failed { stage, reason } => {
                    eprintln!("failed {stage}: {reason}");
                    std::process::exit(1);
                }
                other => println!("event {other:?}"),
            }
        }
        if !sent && streamed_at.is_some_and(|at| at.elapsed() > Duration::from_millis(400)) {
            if let Some(rest) = args[6].strip_prefix("raw:") {
                let bytes = parse_hex_bytes(rest)?;
                session.send_raw_appdata(&bytes);
            } else {
                let payload = match args[6].strip_prefix("hex:") {
                    Some(h) => parse_hex_bytes(h)?,
                    None => args[6].as_bytes().to_vec(),
                };
                session.send_ioctl(cmd, &payload);
            }
            sent = true;
            println!("sent hl {cmd:#06x}");
        }
        if sent && extra_i < extra_cmds.len() {
            let now = Instant::now();
            let due = match next_extra {
                Some(t) => now >= t,
                None => {
                    next_extra = Some(now + Duration::from_millis(1500));
                    false
                }
            };
            if due {
                let c = extra_cmds[extra_i];
                extra_i += 1;
                session.send_ioctl(c, b"{}");
                println!("sent hl {c:#06x}");
                next_extra = Some(now + Duration::from_millis(1500));
            }
        }
    }
    session.close();
    while let Some(d) = session.poll_send() {
        let _ = sock.send_to(&d, peer);
    }
    println!("done");
    Ok(())
}
