//! Buffered camera→client ApplicationData stream parser.
//!
//! Dispatch model live-proven against go2rtc's worker loop and mirrored from
//! the Python reference `AVStreamParser`: messages are identified by the lead
//! u16 (LE) — `0x0009` ACK (24 B), `0x2100` login response (24 + u32 payload
//! size @16), `0x000C`/`0x7000` IOCTRL (HL scanned from offset 32), `0x1000`
//! channel message (HL from offset 36 when `[16]==0`, else a fixed 36-byte
//! status), and AV packets by channel byte `0x03`/`0x05`/`0x07`. Undecodable
//! leads resync by dropping one byte (counted, never silent) — but a buffer
//! that could still be a valid *prefix* (a partial "HL" in the unscanned
//! tail) always waits for more data instead of dropping.
//!
//! Buffer management is cursor-based: consumption and resync advance a head
//! index with periodic compaction, so adversarial garbage costs O(n) total,
//! never O(n²) front-removals. The hard cap is admitted before allocation.

use crate::av::{
    self, AvError, AvLoginResponse, AvPacket, CHANNEL_AUDIO, CHANNEL_I_VIDEO, CHANNEL_P_VIDEO,
    MAGIC_ACK, MAGIC_AV_LOGIN_RESP, MAGIC_IOCTRL,
};

/// Hard cap on buffered undispatched bytes (bound on memory per stream).
pub const STREAM_BUFFER_MAX: usize = 1 << 20;
/// Compact when the consumed prefix exceeds this many bytes.
const COMPACT_MIN_HEAD: usize = 64 << 10;
/// Maximum byte window after the wrapper prefix where an `"HL"` header may begin.
/// Real CC51 IOCTRL/channel frames place `"HL"` at offset 32..=48; bounding the scan
/// keeps adversarial `0x000C`/`0x7000`/`0x1000` garbage strictly O(n) and prevents a
/// spurious magic pair from swallowing future video frames.
const MAX_HL_HEADER_SCAN: usize = 64;

/// One parsed stream message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StreamMsg {
    /// 24-byte camera ACK of our messages (raw frame).
    Ack([u8; 24]),
    /// 0x2100 AV login response.
    LoginResp(AvLoginResponse),
    /// IOCTRL/carried HL message: (hl_cmd, hl_payload, wrapper_seq).
    Ioctrl(u16, Vec<u8>, u16),
    /// 36-byte channel status/heartbeat (raw frame, wrapper_seq).
    ChanMsg([u8; 36], u16),
    /// One AV packet (header + payload, FRAMEINFO already classified).
    Packet(AvPacket),
}

/// Errors that reject the whole datagram (per-message resync is internal).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamError {
    /// Buffer cap would be exceeded by the next feed; stream must reset.
    Overflow,
}

impl core::fmt::Display for StreamError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            StreamError::Overflow => write!(f, "stream buffer overflow without progress"),
        }
    }
}

impl std::error::Error for StreamError {}

/// Buffered dispatcher over decrypted DTLS ApplicationData.
#[derive(Debug, Default)]
pub struct AvStreamParser {
    buf: Vec<u8>,
    head: usize,
    dropped_bytes: u64,
}

impl AvStreamParser {
    /// New empty parser.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Bytes dropped by resync since creation (monotone).
    #[must_use]
    pub fn dropped_bytes(&self) -> u64 {
        self.dropped_bytes
    }

    /// Buffered undispatched bytes right now.
    #[must_use]
    pub fn buffered(&self) -> usize {
        self.buf.len() - self.head
    }

    fn view(&self) -> &[u8] {
        &self.buf[self.head..]
    }

    fn consume(&mut self, n: usize) {
        self.head += n;
        if self.head >= self.buf.len() {
            self.buf.clear();
            self.head = 0;
        } else if self.head >= COMPACT_MIN_HEAD && self.head >= self.buf.len() / 2 {
            self.buf.drain(..self.head);
            self.head = 0;
        }
    }

    /// Feed decrypted ApplicationData; emit every complete message.
    ///
    /// Message-level parse failures resync by dropping one byte (matching the
    /// live-proven Python behavior) unless the buffer could still be a valid
    /// prefix; a feed that would exceed the hard cap is refused before any
    /// allocation.
    pub fn feed(&mut self, data: &[u8]) -> Result<Vec<StreamMsg>, StreamError> {
        if self.buffered().saturating_add(data.len()) > STREAM_BUFFER_MAX {
            // parse what we already hold first; refuse only if still over
            let out = self.drain_complete();
            if self.buffered().saturating_add(data.len()) > STREAM_BUFFER_MAX {
                return Err(StreamError::Overflow);
            }
            self.buf.extend_from_slice(data);
            let mut rest = self.drain_complete();
            if out.is_empty() {
                return Ok(rest);
            }
            let mut all = out;
            all.append(&mut rest);
            return Ok(all);
        }
        self.buf.extend_from_slice(data);
        Ok(self.drain_complete())
    }

    fn drain_complete(&mut self) -> Vec<StreamMsg> {
        let mut out = Vec::new();
        loop {
            if self.view().len() < 2 {
                break;
            }
            match self.dispatch_one(&mut out) {
                Dispatch::Consumed => {}
                Dispatch::NeedMore => break,
                Dispatch::Resync => {
                    self.consume(1);
                    self.dropped_bytes += 1;
                }
            }
        }
        out
    }

    fn dispatch_one(&mut self, out: &mut Vec<StreamMsg>) -> Dispatch {
        let view = self.view();
        let magic = u16::from_le_bytes([view[0], view[1]]);
        match magic {
            MAGIC_ACK => {
                if view.len() < 24 {
                    return Dispatch::NeedMore;
                }
                let mut raw = [0u8; 24];
                raw.copy_from_slice(&view[..24]);
                out.push(StreamMsg::Ack(raw));
                self.consume(24);
                Dispatch::Consumed
            }
            MAGIC_AV_LOGIN_RESP => {
                if view.len() < 20 {
                    return Dispatch::NeedMore;
                }
                let psize = u32::from_le_bytes([view[16], view[17], view[18], view[19]]) as usize;
                // `parse_av_login_response` requires >= 44 bytes (`24 + psize >= 44`), so
                // `psize < 20` can never succeed and must resync immediately without stalling.
                if !(20..=4096).contains(&psize) {
                    return Dispatch::Resync;
                }
                let total = 24 + psize;
                if view.len() < total {
                    return Dispatch::NeedMore;
                }
                match av::parse_av_login_response(&view[..total]) {
                    Ok(resp) => {
                        out.push(StreamMsg::LoginResp(resp));
                        self.consume(total);
                        Dispatch::Consumed
                    }
                    Err(_) => Dispatch::Resync,
                }
            }
            m if m == 0x000C || m == MAGIC_IOCTRL => {
                if view.len() < 48 {
                    return Dispatch::NeedMore;
                }
                match self.find_hl(32) {
                    Scan::Found(hl_off, total) => {
                        let view = self.view();
                        let cmd = u16::from_le_bytes([view[hl_off + 4], view[hl_off + 5]]);
                        let payload = view[hl_off + 16..total].to_vec();
                        let wseq = u16::from_le_bytes([view[4], view[5]]);
                        out.push(StreamMsg::Ioctrl(cmd, payload, wseq));
                        self.consume(total);
                        Dispatch::Consumed
                    }
                    Scan::Incomplete => Dispatch::NeedMore,
                    Scan::Absent => {
                        if view.len() <= 48 || self.tail_could_start_hl(32) {
                            Dispatch::NeedMore
                        } else {
                            Dispatch::Resync
                        }
                    }
                }
            }
            0x1000 => {
                if view.len() < 36 {
                    return Dispatch::NeedMore;
                }
                if view[16] == 0 {
                    if view.len() < 52 {
                        return Dispatch::NeedMore;
                    }
                    match self.find_hl(36) {
                        Scan::Found(hl_off, total) => {
                            let view = self.view();
                            let cmd = u16::from_le_bytes([view[hl_off + 4], view[hl_off + 5]]);
                            let payload = view[hl_off + 16..total].to_vec();
                            let wseq = u16::from_le_bytes([view[4], view[5]]);
                            out.push(StreamMsg::Ioctrl(cmd, payload, wseq));
                            self.consume(total);
                            return Dispatch::Consumed;
                        }
                        Scan::Incomplete => return Dispatch::NeedMore,
                        Scan::Absent => {
                            if self.tail_could_start_hl(36) {
                                return Dispatch::NeedMore;
                            }
                            return Dispatch::Resync;
                        }
                    }
                }
                let mut raw = [0u8; 36];
                raw.copy_from_slice(&view[..36]);
                let wseq = u16::from_le_bytes([view[4], view[5]]);
                out.push(StreamMsg::ChanMsg(raw, wseq));
                self.consume(36);
                Dispatch::Consumed
            }
            _ if matches!(view[0], CHANNEL_AUDIO | CHANNEL_I_VIDEO | CHANNEL_P_VIDEO) => {
                match av::parse_av_packet(view) {
                    Ok(pkt) => {
                        let total = pkt.total;
                        out.push(StreamMsg::Packet(pkt));
                        self.consume(total);
                        Dispatch::Consumed
                    }
                    Err(AvError::NeedMoreData) => Dispatch::NeedMore,
                    Err(_) => Dispatch::Resync,
                }
            }
            _ => Dispatch::Resync,
        }
    }

    /// go2rtc FindHL: scan for "HL" within the bounded header window starting at
    /// `offset`; total = hl_off + 16 + plen.
    fn find_hl(&self, offset: usize) -> Scan {
        let view = self.view();
        if view.len() < offset.saturating_add(2) {
            return Scan::Absent;
        }
        let max_start = offset.saturating_add(MAX_HL_HEADER_SCAN);
        let scan_end = view.len().saturating_sub(15).min(max_start);
        for i in offset..scan_end {
            if view[i] == 0x48 && view[i + 1] == 0x4C {
                let plen = u16::from_le_bytes([view[i + 6], view[i + 7]]) as usize;
                let Some(total) = i.checked_add(16).and_then(|v| v.checked_add(plen)) else {
                    return Scan::Absent;
                };
                return if view.len() >= total {
                    Scan::Found(i, total)
                } else {
                    Scan::Incomplete
                };
            }
        }
        Scan::Absent
    }

    /// Could the unscanned tail of the bounded header window still begin a valid
    /// "HL" marker? Only then is waiting honest; once the buffer passes the
    /// bounded header window, the frame is definitively malformed.
    fn tail_could_start_hl(&self, offset: usize) -> bool {
        let view = self.view();
        let max_start = offset.saturating_add(MAX_HL_HEADER_SCAN);
        let tail_start = view.len().saturating_sub(15).max(offset);
        if tail_start >= max_start {
            return false;
        }
        let tail_end = view.len().min(max_start);
        view[tail_start..tail_end].contains(&0x48)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Dispatch {
    Consumed,
    NeedMore,
    Resync,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Scan {
    Found(usize, usize),
    Incomplete,
    Absent,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::av::{build_hl, build_ioctrl};

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    #[test]
    fn ack_and_login_dispatch() -> TestResult {
        let mut p = AvStreamParser::new();
        let mut wire = crate::av::build_ack(7, 1, 2, 3, 99);
        let mut login = vec![0u8; 44];
        login[0..2].copy_from_slice(&MAGIC_AV_LOGIN_RESP.to_le_bytes());
        login[4] = 0x10;
        login[16..20].copy_from_slice(&20u32.to_le_bytes()); // psize=20 -> total 44
        wire.extend_from_slice(&login);
        let msgs = p.feed(&wire)?;
        assert_eq!(msgs.len(), 2);
        assert!(matches!(msgs[0], StreamMsg::Ack(_)));
        assert!(matches!(&msgs[1], StreamMsg::LoginResp(r) if r.success));
        Ok(())
    }

    #[test]
    fn ioctrl_dispatch_and_wseq() -> TestResult {
        let mut p = AvStreamParser::new();
        let hl = build_hl(10001, b"\x03abcdefghijklmnop");
        let frame = build_ioctrl(0x1234, 2, &hl);
        let msgs = p.feed(&frame)?;
        assert_eq!(msgs.len(), 1);
        match &msgs[0] {
            StreamMsg::Ioctrl(cmd, payload, wseq) => {
                assert_eq!(*cmd, 10001);
                assert_eq!(payload, b"\x03abcdefghijklmnop");
                assert_eq!(*wseq, 0x1234);
            }
            other => return Err(format!("unexpected {other:?}").into()),
        }
        Ok(())
    }

    #[test]
    fn resync_counts_dropped_bytes() -> TestResult {
        let mut p = AvStreamParser::new();
        let mut wire = vec![0xAA, 0xBB, 0xCC];
        wire.extend_from_slice(&crate::av::build_ack(1, 0, 0, 1, 0));
        let msgs = p.feed(&wire)?;
        assert_eq!(msgs.len(), 1);
        assert!(p.dropped_bytes() >= 3);
        Ok(())
    }

    #[test]
    fn fragmented_delivery_reassembles() -> TestResult {
        let mut p = AvStreamParser::new();
        let hl = build_hl(10010, b"\x01\x01");
        let frame = build_ioctrl(9, 0, &hl);
        let (a, b) = frame.split_at(17);
        assert!(p.feed(a)?.is_empty());
        let msgs = p.feed(b)?;
        assert_eq!(msgs.len(), 1);
        assert!(matches!(msgs[0], StreamMsg::Ioctrl(10010, _, 9)));
        Ok(())
    }

    /// Every split position of a valid IOCTRL frame must deliver exactly one
    /// event with exact fields and zero dropped bytes (review finding: the
    /// 48..55-byte prefix window must wait, never resync).
    #[test]
    fn all_split_positions_preserve_valid_frames() -> TestResult {
        for plen in [0usize, 1, 3, 17, 64] {
            let payload = vec![0x5Au8; plen];
            let hl = build_hl(10001, &payload);
            let frame = build_ioctrl(0xBEEF, 3, &hl);
            for cut in 0..frame.len() {
                let mut p = AvStreamParser::new();
                let (a, b) = frame.split_at(cut);
                let mut msgs = p.feed(a)?;
                msgs.extend(p.feed(b)?);
                assert_eq!(msgs.len(), 1, "cut={cut} plen={plen}");
                match &msgs[0] {
                    StreamMsg::Ioctrl(cmd, got, wseq) => {
                        assert_eq!(*cmd, 10001, "cut={cut} plen={plen}");
                        assert_eq!(got, &payload, "cut={cut} plen={plen}");
                        assert_eq!(*wseq, 0xBEEF, "cut={cut} plen={plen}");
                    }
                    other => {
                        return Err(format!("cut={cut} plen={plen}: unexpected {other:?}").into());
                    }
                }
                assert_eq!(p.dropped_bytes(), 0, "cut={cut} plen={plen}");
            }
        }
        Ok(())
    }

    /// Adversarial garbage must cost linear time (cursor, not O(n^2) pops)
    /// and count every resynced byte.
    #[test]
    fn garbage_stream_resyncs_in_linear_time() -> TestResult {
        let mut p = AvStreamParser::new();
        let garbage = vec![0xEEu8; 200_000];
        let start = std::time::Instant::now();
        let msgs = p.feed(&garbage)?;
        assert!(msgs.is_empty());
        // 199_999 resynced; the final lone byte is retained — it could be the
        // first byte of a valid message (cannot classify under 2 bytes).
        assert_eq!(p.dropped_bytes(), 199_999);
        assert!(
            start.elapsed() < std::time::Duration::from_secs(2),
            "resync took {:?}",
            start.elapsed()
        );
        assert_eq!(p.buffered(), 1);
        Ok(())
    }

    /// The hard cap is admitted before allocation: a feed that would exceed
    /// it errors without growing the buffer.
    #[test]
    fn overflow_is_refused_before_allocation() -> TestResult {
        let mut p = AvStreamParser::new();
        let big = vec![0xEEu8; STREAM_BUFFER_MAX / 2];
        p.feed(&big)?;
        let before = p.buffered();
        let over = vec![0xEEu8; STREAM_BUFFER_MAX];
        assert!(matches!(p.feed(&over), Err(StreamError::Overflow)));
        assert_eq!(p.buffered(), before, "refused feed must not grow buffer");
        Ok(())
    }

    /// Repeated fake `0x000C` IOCTRL magic pairs without `"HL"` must resync in O(n)
    /// linear time (never O(n^2) full-buffer scans) and must not stall on trailing `'H'`.
    #[test]
    fn repeated_ioctrl_magic_garbage_resyncs_linearly_without_stalling() -> TestResult {
        let mut p = AvStreamParser::new();
        let mut wire = Vec::with_capacity(200_088);
        for _ in 0..100_000 {
            wire.extend_from_slice(&0x000Cu16.to_le_bytes());
        }
        // Pad past the 48-byte IOCTRL minimum with a lone `'H'` (0x48) followed by
        // non-magic bytes and a real ACK so the final 0x000C cannot wait as a partial prefix.
        wire.push(0x48);
        wire.extend(std::iter::repeat_n(0xEEu8, 63));
        wire.extend_from_slice(&crate::av::build_ack(11, 1, 2, 3, 4));

        let start = std::time::Instant::now();
        let msgs = p.feed(&wire)?;
        assert_eq!(msgs.len(), 1);
        assert!(matches!(msgs[0], StreamMsg::Ack(_)));
        assert_eq!(p.dropped_bytes(), 200_064);
        assert!(
            start.elapsed() < std::time::Duration::from_secs(2),
            "IOCTRL-magic resync took {:?}",
            start.elapsed()
        );
        Ok(())
    }

    #[test]
    fn login_resp_psize_below_minimum_resyncs_immediately() -> TestResult {
        let mut p = AvStreamParser::new();
        let mut wire = vec![0u8; 20];
        wire[0..2].copy_from_slice(&MAGIC_AV_LOGIN_RESP.to_le_bytes());
        // 19 is the exact boundary below the 20-byte minimum (`24 + 19 = 43 < 44`) and
        // does not collide with an AV channel byte (`0x03`/`0x05`/`0x07`).
        wire[16..20].copy_from_slice(&19u32.to_le_bytes());
        wire.extend_from_slice(&crate::av::build_ack(9, 1, 2, 3, 4));
        let msgs = p.feed(&wire)?;
        assert_eq!(msgs.len(), 1);
        assert!(matches!(msgs[0], StreamMsg::Ack(_)));
        assert_eq!(p.dropped_bytes(), 20);
        Ok(())
    }

    #[test]
    fn fragmented_0x1000_hl_and_offset48_ioctrl_preserve_frames_across_boundaries() -> TestResult {
        // Case A: 0x1000 frame with view[16]==0 and "HL" at offset 36 split right at byte 36.
        let mut f1 = [0u8; 56];
        f1[0..2].copy_from_slice(&0x1000u16.to_le_bytes());
        f1[4..6].copy_from_slice(&7u16.to_le_bytes());
        f1[16] = 0;
        f1[36..38].copy_from_slice(b"HL");
        f1[40..42].copy_from_slice(&10003u16.to_le_bytes());
        f1[42..44].copy_from_slice(&4u16.to_le_bytes());
        f1[52..56].copy_from_slice(b"ping");
        let mut p1 = AvStreamParser::new();
        assert!(p1.feed(&f1[..36])?.is_empty());
        assert_eq!(p1.dropped_bytes(), 0);
        let msgs1 = p1.feed(&f1[36..])?;
        assert_eq!(msgs1.len(), 1);
        assert!(matches!(&msgs1[0], StreamMsg::Ioctrl(10003, payload, 7) if payload == b"ping"));
        assert_eq!(p1.dropped_bytes(), 0);

        // Case B: 0x7000 IOCTRL with "HL" at offset 48 split right at byte 48.
        let mut f2 = [0u8; 68];
        f2[0..2].copy_from_slice(&MAGIC_IOCTRL.to_le_bytes());
        f2[4..6].copy_from_slice(&9u16.to_le_bytes());
        f2[48..50].copy_from_slice(b"HL");
        f2[52..54].copy_from_slice(&10011u16.to_le_bytes());
        f2[54..56].copy_from_slice(&4u16.to_le_bytes());
        f2[64..68].copy_from_slice(b"pong");
        let mut p2 = AvStreamParser::new();
        assert!(p2.feed(&f2[..48])?.is_empty());
        assert_eq!(p2.dropped_bytes(), 0);
        let msgs2 = p2.feed(&f2[48..])?;
        assert_eq!(msgs2.len(), 1);
        assert!(matches!(&msgs2[0], StreamMsg::Ioctrl(10011, payload, 9) if payload == b"pong"));
        assert_eq!(p2.dropped_bytes(), 0);
        Ok(())
    }
}
