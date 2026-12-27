#![forbid(unsafe_code)]
//! One owned socket and Asupersync's bounded HTTP/1 codec. The synchronous
//! MultipartTransport contract cannot spawn detached work. Every socket and
//! caller-clock boundary rechecks the same admitted child and finite deadline.

use std::future::Future;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::pin::Pin;
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use asupersync::{
    bytes::BytesMut,
    codec::Decoder,
    http::h1::{Http1Client, Http1ClientCodec, Request, Response},
    io::{AsyncRead, AsyncWrite, ReadBuf},
};
use fss_core::{RuntimeGrant, TimestampNs};
use fss_object::multipart::TransportCx;
use fss_vault::OsEntropy;
use zeroize::{Zeroize, Zeroizing};

use crate::notify::tls13::{MAX_TLS_PLAINTEXT_LEN, Tls13Error, Tls13Stream};

use super::{S3Clock, S3Endpoint, S3Error, S3Limits, S3TransportMode};

/// Maximum resolved candidate socket addresses tried for one HTTPS DNS lookup.
const MAX_RESOLVED_S3_ADDRS: usize = 8;

enum IoStep {
    Bytes(usize),
    Interrupted,
}

fn map_tls_err(err: Tls13Error) -> S3Error {
    match err {
        Tls13Error::Io(_) => S3Error::Io,
        Tls13Error::BudgetExceeded(_) => S3Error::Limit,
        Tls13Error::Certificate(_)
        | Tls13Error::Protocol(_)
        | Tls13Error::PeerAlert { .. }
        | Tls13Error::EntropyFailed => S3Error::Protocol,
    }
}

enum S3Stream {
    Plain(TcpStream),
    Tls(Box<Tls13Stream<TcpStream>>),
}

impl S3Stream {
    fn set_write_timeout(&self, timeout: Option<Duration>) -> std::io::Result<()> {
        match self {
            Self::Plain(sock) => sock.set_write_timeout(timeout),
            Self::Tls(stream) => stream.get_ref().set_write_timeout(timeout),
        }
    }

    fn set_read_timeout(&self, timeout: Option<Duration>) -> std::io::Result<()> {
        match self {
            Self::Plain(sock) => sock.set_read_timeout(timeout),
            Self::Tls(stream) => stream.get_ref().set_read_timeout(timeout),
        }
    }

    /// Reads bytes while preserving typed `Tls13Error` categories (`Protocol`, `Limit`, `Io`).
    /// Never signals retryable `Interrupted` for TLS streams because a partial TLS record may
    /// already have been consumed from the underlying socket.
    fn read_s3(&mut self, buf: &mut [u8]) -> Result<IoStep, S3Error> {
        match self {
            Self::Plain(sock) => match sock.read(buf) {
                Ok(n) => Ok(IoStep::Bytes(n)),
                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => {
                    Ok(IoStep::Interrupted)
                }
                Err(_) => Err(S3Error::Io),
            },
            Self::Tls(stream) => stream
                .read_application_data(buf)
                .map(IoStep::Bytes)
                .map_err(map_tls_err),
        }
    }

    /// Writes bytes capped to `MAX_TLS_PLAINTEXT_LEN` (16 KiB) per TLS record write while
    /// preserving typed `Tls13Error` categories. Never retries `Interrupted` after invoking
    /// `write_application_data` because record sequence state or partial ciphertext may have
    /// been emitted.
    fn write_s3(&mut self, buf: &[u8]) -> Result<IoStep, S3Error> {
        match self {
            Self::Plain(sock) => match sock.write(buf) {
                Ok(n) => Ok(IoStep::Bytes(n)),
                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => {
                    Ok(IoStep::Interrupted)
                }
                Err(_) => Err(S3Error::Io),
            },
            Self::Tls(stream) => {
                let take = buf.len().min(MAX_TLS_PLAINTEXT_LEN);
                stream
                    .write_application_data(&buf[..take])
                    .map_err(map_tls_err)?;
                Ok(IoStep::Bytes(take))
            }
        }
    }

    fn flush_s3(&mut self) {
        if let Self::Plain(sock) = self {
            let _ = sock.flush();
        }
    }
}

fn candidate_connect_timeout(remaining: Duration, remaining_candidates: usize) -> Duration {
    // Split remaining connect budget across the remaining candidates plus one headroom slice
    // reserved for the TLS 1.3 handshake.
    let slices = u32::try_from(remaining_candidates.saturating_add(1)).unwrap_or(u32::MAX);
    (remaining / slices).max(Duration::from_nanos(1))
}

fn classify_connect_exhaustion(
    now: TimestampNs,
    connect_deadline: TimestampNs,
    wall_now: Instant,
    wall_deadline: Instant,
    saw_timeout: bool,
    saw_other_io: bool,
) -> S3Error {
    if now >= connect_deadline || wall_now >= wall_deadline || (saw_timeout && !saw_other_io) {
        S3Error::Deadline
    } else {
        S3Error::Io
    }
}

fn connect_s3_stream<B: Boundary>(
    endpoint: &S3Endpoint,
    limits: S3Limits,
    gate: &mut Gate<'_, B>,
) -> Result<S3Stream, S3Error> {
    match &endpoint.transport {
        S3TransportMode::PlaintextLocal { peer } => {
            let timeout = gate.timeout(limits.connect_timeout_ns)?;
            match TcpStream::connect_timeout(peer, timeout) {
                Ok(socket) => Ok(S3Stream::Plain(socket)),
                Err(_) => {
                    gate.boundary()?;
                    Err(S3Error::Io)
                }
            }
        }
        S3TransportMode::HttpsTls13 {
            pinned_peer,
            port,
            sni_host,
            trust,
        } => {
            let connect_started = gate.boundary()?;
            let connect_deadline = TimestampNs(
                connect_started
                    .0
                    .checked_add(i128::from(limits.connect_timeout_ns))
                    .ok_or(S3Error::Clock)?,
            )
            .min(gate.deadline);
            let wall_deadline = Instant::now()
                .checked_add(Duration::from_nanos(limits.connect_timeout_ns))
                .ok_or(S3Error::Clock)?;
            let candidates: Vec<SocketAddr> = if let Some(addr) = pinned_peer {
                vec![*addr]
            } else {
                let iter = match (sni_host.as_str(), *port).to_socket_addrs() {
                    Ok(iter) => iter,
                    Err(_) => {
                        gate.boundary()?;
                        return Err(S3Error::Io);
                    }
                };
                let resolved: Vec<SocketAddr> = iter
                    .filter(|addr| !super::is_forbidden_s3_ip(addr.ip()))
                    .take(MAX_RESOLVED_S3_ADDRS)
                    .collect();
                if resolved.is_empty() {
                    gate.boundary()?;
                    return Err(S3Error::Io);
                }
                resolved
            };
            let mut connected = None;
            let mut saw_timeout = false;
            let mut saw_other_io = false;
            for (idx, addr) in candidates.iter().enumerate() {
                let now = gate.boundary()?;
                let clock_rem = connect_deadline.0.saturating_sub(now.0);
                if clock_rem <= 0 {
                    return Err(S3Error::Deadline);
                }
                let Some(wall_rem) = wall_deadline
                    .checked_duration_since(Instant::now())
                    .filter(|d| !d.is_zero())
                else {
                    return Err(S3Error::Deadline);
                };
                let total_rem = Duration::from_nanos(u64::try_from(clock_rem).unwrap_or(u64::MAX))
                    .min(wall_rem);
                let step_timeout = candidate_connect_timeout(total_rem, candidates.len() - idx);
                match TcpStream::connect_timeout(addr, step_timeout) {
                    Ok(sock) => {
                        connected = Some(sock);
                        break;
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::TimedOut => {
                        saw_timeout = true;
                    }
                    Err(_) => {
                        saw_other_io = true;
                    }
                }
            }
            let Some(tcp) = connected else {
                let now = gate.boundary()?;
                return Err(classify_connect_exhaustion(
                    now,
                    connect_deadline,
                    Instant::now(),
                    wall_deadline,
                    saw_timeout,
                    saw_other_io,
                ));
            };
            let now = gate.boundary()?;
            let hs_clock_rem = connect_deadline.0.saturating_sub(now.0);
            if hs_clock_rem <= 0 {
                return Err(S3Error::Deadline);
            }
            let Some(hs_wall_rem) = wall_deadline
                .checked_duration_since(Instant::now())
                .filter(|d| !d.is_zero())
            else {
                return Err(S3Error::Deadline);
            };
            let hs_timeout = Duration::from_nanos(u64::try_from(hs_clock_rem).unwrap_or(u64::MAX))
                .min(hs_wall_rem);
            tcp.set_read_timeout(Some(hs_timeout))
                .map_err(|_| S3Error::Io)?;
            tcp.set_write_timeout(Some(hs_timeout))
                .map_err(|_| S3Error::Io)?;
            let mut entropy = OsEntropy::new();
            let tls = match Tls13Stream::connect_client_with_alpn(
                tcp,
                sni_host,
                trust,
                now,
                &mut entropy,
                &[b"http/1.1"],
            )
            .map_err(map_tls_err)
            {
                Ok(stream) => stream,
                Err(S3Error::Io) => {
                    gate.boundary()?;
                    return Err(S3Error::Io);
                }
                Err(other) => return Err(other),
            };
            Ok(S3Stream::Tls(Box::new(tls)))
        }
    }
}

pub(super) struct Reply(pub(super) Response);
impl Reply {
    pub(super) fn status(&self, expected: u16) -> Result<(), S3Error> {
        if self.0.status != expected {
            return Err(S3Error::Status(self.0.status));
        }
        Ok(())
    }

    pub(super) fn unique_header(&self, name: &str) -> Result<&str, S3Error> {
        self.optional_header(name)?.ok_or(S3Error::Protocol)
    }

    pub(super) fn optional_header(&self, name: &str) -> Result<Option<&str>, S3Error> {
        let mut values = self
            .0
            .headers
            .iter()
            .filter(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str());
        let value = values.next();
        if values.next().is_some()
            || self
                .0
                .trailers
                .iter()
                .any(|(key, _)| key.eq_ignore_ascii_case(name))
        {
            return Err(S3Error::Protocol);
        }
        Ok(value)
    }
}
impl Drop for Reply {
    fn drop(&mut self) {
        self.0.body.zeroize();
        self.0.reason.zeroize();
        for (_, value) in self.0.headers.iter_mut().chain(self.0.trailers.iter_mut()) {
            value.zeroize();
        }
    }
}

struct Buffer(BytesMut);
impl Drop for Buffer {
    fn drop(&mut self) {
        self.0.as_mut().fill(0);
    }
}

/// The same wire codec serves separately owned upload and media-read contexts.
/// Implementations must revalidate their real authority before reading a clock
/// and again after it, and must preserve the latest observed time on refusal.
pub(super) trait Boundary {
    fn checkpoint(&mut self) -> Result<TimestampNs, S3Error>;
    fn deadline(&self) -> Result<Option<TimestampNs>, S3Error>;
}

struct UploadBoundary<'a, 'call, C> {
    endpoint: &'a S3Endpoint,
    clock: &'a mut C,
    cx: &'a mut TransportCx<'call>,
}
impl<C: S3Clock> Boundary for UploadBoundary<'_, '_, C> {
    fn checkpoint(&mut self) -> Result<TimestampNs, S3Error> {
        if self.cx.resource() != self.endpoint.resource() {
            return Err(S3Error::Binding);
        }
        self.cx
            .checkpoint(self.cx.now())
            .map_err(|_| S3Error::Authority)?;
        self.cx
            .authority()
            .require_grant_for(RuntimeGrant::AdapterAuth, self.endpoint.resource())
            .map_err(|_| S3Error::Authority)?;
        let now = self.clock.now(self.cx)?;
        if now < self.cx.now() {
            return Err(S3Error::Clock);
        }
        self.cx.checkpoint(now).map_err(|_| S3Error::Authority)?;
        Ok(now)
    }

    fn deadline(&self) -> Result<Option<TimestampNs>, S3Error> {
        self.cx.deadline().map_err(|_| S3Error::Authority)
    }
}

struct Gate<'a, B> {
    owner: &'a mut B,
    deadline: TimestampNs,
    remaining: u64,
}
impl<B: Boundary> Gate<'_, B> {
    fn boundary(&mut self) -> Result<TimestampNs, S3Error> {
        if self.remaining == 0 {
            return Err(S3Error::Limit);
        }
        self.remaining -= 1;
        let now = self.owner.checkpoint()?;
        if now >= self.deadline {
            return Err(S3Error::Deadline);
        }
        Ok(now)
    }

    fn timeout(&mut self, maximum: u64) -> Result<Duration, S3Error> {
        let now = self.boundary()?;
        let remaining = u64::try_from(self.deadline.0 - now.0).map_err(|_| S3Error::Clock)?;
        Ok(Duration::from_nanos(remaining.min(maximum)))
    }

    fn write(
        &mut self,
        socket: &mut S3Stream,
        mut bytes: &[u8],
        maximum: usize,
        timeout_ns: u64,
    ) -> Result<(), S3Error> {
        while !bytes.is_empty() {
            let timeout = self.timeout(timeout_ns)?;
            socket
                .set_write_timeout(Some(timeout))
                .map_err(|_| S3Error::Io)?;
            self.boundary()?;
            let count = bytes.len().min(maximum);
            match socket.write_s3(&bytes[..count]) {
                Ok(IoStep::Bytes(0)) => {
                    self.boundary()?;
                    return Err(S3Error::Io);
                }
                Ok(IoStep::Bytes(written)) => bytes = &bytes[written..],
                Ok(IoStep::Interrupted) => {}
                Err(S3Error::Io) => {
                    self.boundary()?;
                    return Err(S3Error::Io);
                }
                Err(other) => return Err(other),
            }
        }
        Ok(())
    }
}

fn validate_reply(response: &Reply) -> Result<(), S3Error> {
    if !(100..=599).contains(&response.0.status) || response.0.status == 101 {
        return Err(S3Error::Protocol);
    }
    // The codec correctly parses framed bodies. Its no-body fast path does not
    // validate these headers, so reject contradictory body framing here too.
    if response.0.status < 200 || response.0.status == 204 || response.0.status == 304 {
        if response
            .0
            .headers
            .iter()
            .any(|(name, _)| name.eq_ignore_ascii_case("transfer-encoding"))
            || !response.0.body.is_empty()
            || !response.0.trailers.is_empty()
        {
            return Err(S3Error::Protocol);
        }
        let lengths: Vec<_> = response
            .0
            .headers
            .iter()
            .filter(|(name, _)| name.eq_ignore_ascii_case("content-length"))
            .collect();
        if response.0.status == 304 {
            if lengths.len() > 1
                || lengths.first().is_some_and(|(_, value)| {
                    value.is_empty()
                        || !value.bytes().all(|byte| byte.is_ascii_digit())
                        || value.parse::<u64>().is_err()
                })
            {
                return Err(S3Error::Protocol);
            }
        } else if lengths.len() > 1 || lengths.first().is_some_and(|(_, value)| value != "0") {
            return Err(S3Error::Protocol);
        }
    }
    Ok(())
}

/// An already bounded, complete response header, with no external I/O. The
/// pinned Http1ClientCodec does not remember request methods; the pinned
/// Http1Client does, and therefore correctly ignores a HEAD Content-Length.
/// Its request encoder writes only a fixed, secret-free HEAD into this sink.
/// Every method is immediately Ready, so parsing uses exactly one poll and no
/// executor, task, socket, timer or alternate ownership tree.
struct HeadInput<'a>(&'a [u8]);
impl AsyncRead for HeadInput<'_> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let count = self.0.len().min(out.remaining());
        out.put_slice(&self.0[..count]);
        self.0 = &self.0[count..];
        Poll::Ready(Ok(()))
    }
}
impl AsyncWrite for HeadInput<'_> {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Poll::Ready(Ok(bytes.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

fn decode_head(input: &mut BytesMut, limits: S3Limits) -> Result<Option<Reply>, S3Error> {
    let Some(end) = input.windows(4).position(|bytes| bytes == b"\r\n\r\n") else {
        return if input.len() > limits.header_bytes {
            Err(S3Error::Limit)
        } else {
            Ok(None)
        };
    };
    let end = end.checked_add(4).ok_or(S3Error::Limit)?;
    if end > limits.header_bytes {
        return Err(S3Error::Limit);
    }
    let head = Buffer(input.split_to(end));

    // Informational responses are independently framed and validated by the
    // existing codec. The method-aware convenience API consumes them internally,
    // so it cannot return one isolated informational header by itself.
    let mut interim_input = Buffer(BytesMut::from(head.0.as_ref()));
    let mut interim_codec = Http1ClientCodec::new()
        .max_headers_size(limits.header_bytes)
        .max_body_size(0)
        .max_trailers_size(limits.header_bytes);
    if let Ok(Some(response)) = interim_codec.decode(&mut interim_input.0) {
        let response = Reply(response);
        if response.0.status < 200 {
            validate_reply(&response)?;
            return Ok(Some(response));
        }
    }

    let mut parsing = std::pin::pin!(Http1Client::request_with_io_and_max_body_size(
        HeadInput(head.0.as_ref()),
        Request::head("/").build(),
        0,
    ));
    let mut context = Context::from_waker(Waker::noop());
    let (response, remaining, _) = match parsing.as_mut().poll(&mut context) {
        Poll::Ready(Ok(result)) => result,
        Poll::Ready(Err(_)) | Poll::Pending => return Err(S3Error::Protocol),
    };
    let response = Reply(response);
    validate_reply(&response)?;
    if !remaining.0.is_empty()
        || !response.0.body.is_empty()
        || !response.0.trailers.is_empty()
        || response.optional_header("transfer-encoding")?.is_some()
    {
        return Err(S3Error::Protocol);
    }
    if let Some(length) = response.optional_header("content-length")?
        && (length.is_empty()
            || !length.bytes().all(|byte| byte.is_ascii_digit())
            || length.parse::<u64>().is_err())
    {
        return Err(S3Error::Protocol);
    }
    Ok(Some(response))
}

#[allow(clippy::too_many_arguments)]
pub(super) fn exchange<C: S3Clock>(
    endpoint: &S3Endpoint,
    limits: S3Limits,
    clock: &mut C,
    cx: &mut TransportCx<'_>,
    admitted_at: TimestampNs,
    head: &[u8],
    body: &[u8],
    head_response: bool,
) -> Result<Reply, S3Error> {
    let mut owner = UploadBoundary {
        endpoint,
        clock,
        cx,
    };
    exchange_with_boundary(
        endpoint,
        limits,
        &mut owner,
        admitted_at,
        head,
        body,
        head_response,
    )
}

pub(super) fn exchange_with_boundary<B: Boundary>(
    endpoint: &S3Endpoint,
    limits: S3Limits,
    owner: &mut B,
    admitted_at: TimestampNs,
    head: &[u8],
    body: &[u8],
    head_response: bool,
) -> Result<Reply, S3Error> {
    let mut deadline = TimestampNs(
        admitted_at
            .0
            .checked_add(i128::from(limits.exchange_timeout_ns))
            .ok_or(S3Error::Clock)?,
    );
    if let Some(owner_deadline) = owner.deadline()? {
        deadline = deadline.min(owner_deadline);
    }
    let mut gate = Gate {
        owner,
        deadline,
        remaining: limits.io_calls,
    };
    let mut socket = connect_s3_stream(endpoint, limits, &mut gate)?;
    gate.write(&mut socket, head, limits.io_bytes, limits.io_timeout_ns)?;
    gate.write(&mut socket, body, limits.io_bytes, limits.io_timeout_ns)?;
    socket.flush_s3();

    let mut codec = Http1ClientCodec::new()
        .max_headers_size(limits.header_bytes)
        .max_body_size(limits.response_bytes)
        .max_trailers_size(limits.header_bytes);
    let mut buffer = Buffer(BytesMut::new());
    let mut input = Zeroizing::new(vec![0_u8; limits.io_bytes]);
    let mut total = 0_usize;
    let mut interim = 0_u8;
    loop {
        loop {
            let response = if head_response {
                decode_head(&mut buffer.0, limits)?
            } else {
                codec
                    .decode(&mut buffer.0)
                    .map_err(|_| S3Error::Protocol)?
                    .map(Reply)
            };
            let Some(response) = response else {
                break;
            };
            validate_reply(&response)?;
            if response.0.status < 200 {
                interim += 1;
                if interim > 8 {
                    return Err(S3Error::Limit);
                }
            } else {
                if !buffer.0.is_empty() {
                    return Err(S3Error::Protocol);
                }
                gate.boundary()?;
                return Ok(response);
            }
        }
        let timeout = gate.timeout(limits.io_timeout_ns)?;
        socket
            .set_read_timeout(Some(timeout))
            .map_err(|_| S3Error::Io)?;
        gate.boundary()?;
        let capacity = limits.io_bytes.min(limits.wire_bytes.saturating_sub(total));
        if capacity == 0 {
            return Err(S3Error::Limit);
        }
        match socket.read_s3(&mut input[..capacity]) {
            Ok(IoStep::Bytes(0)) => {
                if head_response {
                    return Err(S3Error::Protocol);
                }
                let response = Reply(
                    codec
                        .decode_eof(&mut buffer.0)
                        .map_err(|_| S3Error::Protocol)?
                        .ok_or(S3Error::Protocol)?,
                );
                validate_reply(&response)?;
                if response.0.status < 200 || !buffer.0.is_empty() {
                    return Err(S3Error::Protocol);
                }
                gate.boundary()?;
                return Ok(response);
            }
            Ok(IoStep::Bytes(read)) => {
                total = total.checked_add(read).ok_or(S3Error::Limit)?;
                buffer.0.extend_from_slice(&input[..read]);
                input[..read].fill(0);
            }
            Ok(IoStep::Interrupted) => {}
            Err(S3Error::Io) => {
                gate.boundary()?;
                return Err(S3Error::Io);
            }
            Err(other) => return Err(other),
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn ambiguous_bodyless_and_duplicate_integrity_headers_refuse() {
        let response =
            Reply(Response::new(204, "No Content", vec![]).with_header("Content-Length", "1"));
        assert_eq!(validate_reply(&response), Err(S3Error::Protocol));
        let response = Reply(
            Response::new(200, "OK", vec![])
                .with_header("ETag", "a")
                .with_header("etag", "b"),
        );
        assert_eq!(response.unique_header("etag"), Err(S3Error::Protocol));
        let response = Reply(
            Response::new(200, "OK", vec![])
                .with_header("ETag", "a")
                .with_trailer("etag", "b"),
        );
        assert_eq!(response.unique_header("etag"), Err(S3Error::Protocol));

        // HTTP 304 refuses Transfer-Encoding, duplicate/malformed Content-Length, and body bytes,
        // while permitting a single valid decimal Content-Length metadata header.
        let ok_304 =
            Reply(Response::new(304, "Not Modified", vec![]).with_header("Content-Length", "128"));
        assert_eq!(validate_reply(&ok_304), Ok(()));
        for bad_304 in [
            Response::new(304, "Not Modified", vec![]).with_header("Transfer-Encoding", "chunked"),
            Response::new(304, "Not Modified", vec![]).with_header("Content-Length", "+12"),
            Response::new(304, "Not Modified", vec![]).with_header("Content-Length", ""),
            Response::new(304, "Not Modified", vec![])
                .with_header("Content-Length", "18446744073709551616"),
            Response::new(304, "Not Modified", vec![])
                .with_header("Content-Length", "12")
                .with_header("Content-Length", "12"),
            Response::new(304, "Not Modified", b"x".to_vec()),
        ] {
            assert_eq!(validate_reply(&Reply(bad_304)), Err(S3Error::Protocol));
        }

        // Candidate timeout reserves handshake headroom and splits evenly across candidates.
        assert_eq!(
            candidate_connect_timeout(Duration::from_millis(3000), 2),
            Duration::from_millis(1000)
        );
        assert_eq!(
            candidate_connect_timeout(Duration::from_millis(2000), 1),
            Duration::from_millis(1000)
        );
        assert_eq!(
            candidate_connect_timeout(Duration::from_nanos(1), 4),
            Duration::from_nanos(1)
        );

        // Exhausted candidate connects classify all-TimedOut as Deadline even while handshake
        // headroom remains before wall/logical deadlines.
        let wall_now = Instant::now();
        let wall_future = wall_now + Duration::from_secs(5);
        let t_now = TimestampNs(1_000);
        let t_future = TimestampNs(5_000);
        assert_eq!(
            classify_connect_exhaustion(t_now, t_future, wall_now, wall_future, true, false),
            S3Error::Deadline
        );
        assert_eq!(
            classify_connect_exhaustion(t_now, t_future, wall_now, wall_future, true, true),
            S3Error::Io
        );
        assert_eq!(
            classify_connect_exhaustion(t_now, t_future, wall_now, wall_future, false, true),
            S3Error::Io
        );
        assert_eq!(
            classify_connect_exhaustion(t_future, t_future, wall_now, wall_future, false, true),
            S3Error::Deadline
        );
        assert_eq!(
            classify_connect_exhaustion(t_now, t_future, wall_future, wall_future, false, true),
            S3Error::Deadline
        );
    }

    #[test]
    fn head_length_is_representation_metadata_and_interim_headers_stay_separate() {
        let limits = S3Limits::default();
        let mut bytes = BytesMut::from(
            b"HTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 5497558138880\r\nETag: opaque\r\n\r\n".as_slice(),
        );
        let interim = decode_head(&mut bytes, limits).unwrap().unwrap();
        assert_eq!(interim.0.status, 103);
        let response = decode_head(&mut bytes, limits).unwrap().unwrap();
        assert_eq!(response.0.status, 200);
        assert_eq!(
            response.unique_header("content-length").unwrap(),
            "5497558138880"
        );
        assert!(response.0.body.is_empty());
        assert!(bytes.is_empty());
    }

    #[test]
    fn head_rejects_ambiguous_framing_and_bounds_before_parsing() {
        let limits = S3Limits::default();
        for header in [
            "Content-Length: 3\r\nContent-Length: 3\r\n",
            "Content-Length: +3\r\n",
            "Content-Length: 18446744073709551616\r\n",
            "Content-Length: 3\r\nTransfer-Encoding: chunked\r\n",
            "Bad Header: value\r\n",
        ] {
            let mut bytes = BytesMut::from(format!("HTTP/1.1 200 OK\r\n{header}\r\n").as_bytes());
            assert!(decode_head(&mut bytes, limits).is_err(), "{header}");
        }
        let mut bytes = BytesMut::from(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n".as_slice());
        assert!(decode_head(&mut bytes, limits).unwrap().is_none());
        bytes.extend_from_slice(b"\r\n");
        assert!(decode_head(&mut bytes, limits).unwrap().is_some());
        let mut oversized = BytesMut::from(vec![b'a'; limits.header_bytes + 1].as_slice());
        assert!(matches!(
            decode_head(&mut oversized, limits),
            Err(S3Error::Limit)
        ));
    }

    struct FixedBoundary {
        now: TimestampNs,
        deadline: TimestampNs,
    }

    impl Boundary for FixedBoundary {
        fn checkpoint(&mut self) -> Result<TimestampNs, S3Error> {
            Ok(self.now)
        }

        fn deadline(&self) -> Result<Option<TimestampNs>, S3Error> {
            Ok(Some(self.deadline))
        }
    }

    #[test]
    fn https_endpoint_validation_and_object_lock_policy_enforce_strict_bounds() {
        use super::super::{S3ObjectLockMode, S3ObjectLockPolicy};
        use crate::notify::x509::TlsTrustPolicy;
        use fss_core::ContentDigest;

        let pin = ContentDigest::sha256(b"s3-leaf-spki-pin");
        let trust = TlsTrustPolicy::from_pinned_leaf_spki(pin);
        let empty = TlsTrustPolicy {
            trusted_ca_certs_der: Vec::new(),
            pinned_leaf_spki_sha256: Vec::new(),
        };
        assert_eq!(
            S3Endpoint::new_https(
                None,
                "acc123.r2.cloudflarestorage.com",
                443,
                "auto",
                "fss-cold-packs",
                "site/p1.fspk.enc",
                empty,
            )
            .unwrap_err(),
            S3Error::Configuration
        );
        let r2 = S3Endpoint::new_https(
            None,
            "acc123.r2.cloudflarestorage.com",
            443,
            "auto",
            "fss-cold-packs",
            "site/p1.fspk.enc",
            trust.clone(),
        )
        .unwrap();
        assert!(r2.is_https());
        assert_eq!(r2.host(), "acc123.r2.cloudflarestorage.com");

        let b2 = S3Endpoint::new_https(
            None,
            "s3.us-west-004.backblazeb2.com",
            8443,
            "us-west-004",
            "fss-cold-packs",
            "site/p1.fspk.enc",
            trust.clone(),
        )
        .unwrap();
        assert_eq!(b2.host(), "s3.us-west-004.backblazeb2.com:8443");

        // Reject userinfo / invalid DNS labels / port 0
        for bad in ["user@s3.example.com", "bad..host", "-lead.example.com", ""] {
            assert_eq!(
                S3Endpoint::new_https(None, bad, 443, "us-east-1", "bucket-a", "k", trust.clone())
                    .unwrap_err(),
                S3Error::Configuration,
                "host `{bad}` must fail closed"
            );
        }
        assert_eq!(
            S3Endpoint::new_https(
                None,
                "s3.example.com",
                0,
                "us-east-1",
                "bucket-a",
                "k",
                trust
            )
            .unwrap_err(),
            S3Error::Configuration
        );

        // Strict ISO-8601 UTC Object Lock policy validation
        let lock =
            S3ObjectLockPolicy::new(S3ObjectLockMode::Compliance, "2028-02-29T23:59:59Z").unwrap();
        assert_eq!(lock.mode(), S3ObjectLockMode::Compliance);
        assert_eq!(lock.retain_until_utc(), "2028-02-29T23:59:59Z");
        for bad_ts in [
            "2027-02-29T00:00:00Z", // non-leap year
            "2027-13-01T00:00:00Z",
            "2027-01-01 00:00:00Z",
            "2027-01-01T00:00:00+00:00",
            "2027-01-01T24:00:00Z",
        ] {
            assert_eq!(
                S3ObjectLockPolicy::new(S3ObjectLockMode::Governance, bad_ts).unwrap_err(),
                S3Error::Configuration,
                "timestamp `{bad_ts}` must fail closed"
            );
        }
    }

    #[test]
    fn https_tls13_loopback_exchange_signs_object_lock_and_refuses_untrusted_or_wrong_sni() {
        use super::super::{S3Credentials, S3ObjectLockMode, S3ObjectLockPolicy, signing};
        use crate::notify::ed25519::Ed25519SigningKey;
        use crate::notify::x509::{CertBuilderParams, TlsTrustPolicy, build_ed25519_x509_der};
        use fss_core::ContentDigest;
        use std::net::TcpListener;
        use std::sync::mpsc;

        let now_s: i64 = 1_760_000_000;
        let now = TimestampNs(i128::from(now_s) * 1_000_000_000);
        let leaf_sk = Ed25519SigningKey::from_seed([0x42_u8; 32]);
        let leaf_vk = leaf_sk.verifying_key();
        let cert_der = build_ed25519_x509_der(
            &CertBuilderParams {
                serial: 7,
                issuer_cn: "fss-s3-test.local",
                subject_cn: "fss-s3-test.local",
                san_dns: &["fss-s3-test.local"],
                san_ips: &[],
                not_before_unix_s: now_s - 3600,
                not_after_unix_s: now_s + 3600,
                is_ca: false,
            },
            &leaf_vk,
            &leaf_sk,
        );
        let wrong_ca_sk = Ed25519SigningKey::from_seed([0x99_u8; 32]);
        let wrong_ca_der = build_ed25519_x509_der(
            &CertBuilderParams {
                serial: 9,
                issuer_cn: "untrusted-ca.local",
                subject_cn: "untrusted-ca.local",
                san_dns: &["untrusted-ca.local"],
                san_ips: &[],
                not_before_unix_s: now_s - 3600,
                not_after_unix_s: now_s + 3600,
                is_ca: true,
            },
            &wrong_ca_sk.verifying_key(),
            &wrong_ca_sk,
        );

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = mpsc::channel::<String>();
        let server_cert = cert_der.clone();
        let server_handle = std::thread::spawn(move || {
            for idx in 0..3 {
                let (tcp, _) = listener.accept().unwrap();
                let mut entropy = OsEntropy::new();
                let res = Tls13Stream::accept_server(
                    tcp,
                    std::slice::from_ref(&server_cert),
                    &leaf_sk,
                    &mut entropy,
                );
                if idx == 0 {
                    let mut tls = res.unwrap();
                    let mut buf = [0_u8; 4096];
                    let n = tls.read_application_data(&mut buf).unwrap();
                    let req_text = String::from_utf8_lossy(&buf[..n]).into_owned();
                    let _ = tx.send(req_text);
                    let xml = b"<InitiateMultipartUploadResult><Bucket>fss-worm</Bucket><Key>p/1.fspk</Key><UploadId>up-tls-1</UploadId></InitiateMultipartUploadResult>";
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        xml.len()
                    );
                    tls.write_application_data(resp.as_bytes()).unwrap();
                    tls.write_application_data(xml).unwrap();
                } else {
                    // Client fails certificate verification during handshake.
                    let _ = res;
                }
            }
        });

        let limits = S3Limits::default();
        let creds =
            S3Credentials::new("AKIAFSSTEST12345", "secret-key-test-material", None).unwrap();
        let lock =
            S3ObjectLockPolicy::new(S3ObjectLockMode::Compliance, "2028-06-01T00:00:00Z").unwrap();

        // 1. Valid pinned CA + matching SNI + SigV4 Object Lock headers
        let ok_ep = S3Endpoint::new_https(
            Some(addr),
            "fss-s3-test.local",
            addr.port(),
            "auto",
            "fss-worm",
            "p/1.fspk",
            TlsTrustPolicy::from_ca_certs_der(vec![cert_der.clone()]),
        )
        .unwrap();
        let head = signing::request_head(
            &ok_ep,
            &creds,
            now,
            "POST",
            "uploads=",
            &lock.headers(),
            ContentDigest::sha256(b""),
            0,
            limits.header_bytes,
        )
        .unwrap();
        let mut boundary = FixedBoundary {
            now,
            deadline: TimestampNs(now.0 + 10_000_000_000),
        };
        let reply =
            exchange_with_boundary(&ok_ep, limits, &mut boundary, now, &head, b"", false).unwrap();
        assert_eq!(reply.0.status, 200);
        let received = rx.recv().unwrap();
        assert!(
            received.contains("x-amz-object-lock-mode: COMPLIANCE\r\n"),
            "missing object-lock-mode header: {received}"
        );
        assert!(
            received.contains("x-amz-object-lock-retain-until-date: 2028-06-01T00:00:00Z\r\n"),
            "missing retain-until-date header: {received}"
        );
        assert!(
            received.contains("x-amz-object-lock-mode;x-amz-object-lock-retain-until-date"),
            "object lock headers must be included in SigV4 SignedHeaders: {received}"
        );

        // 2. Untrusted CA must fail closed
        let bad_ca_ep = S3Endpoint::new_https(
            Some(addr),
            "fss-s3-test.local",
            addr.port(),
            "auto",
            "fss-worm",
            "p/1.fspk",
            TlsTrustPolicy::from_ca_certs_der(vec![wrong_ca_der]),
        )
        .unwrap();
        let mut b2 = FixedBoundary {
            now,
            deadline: TimestampNs(now.0 + 10_000_000_000),
        };
        assert_eq!(
            exchange_with_boundary(&bad_ca_ep, limits, &mut b2, now, &head, b"", false)
                .err()
                .unwrap(),
            S3Error::Protocol
        );

        // 3. Wrong SNI hostname must fail closed even with trusted cert
        let bad_sni_ep = S3Endpoint::new_https(
            Some(addr),
            "other-host.local",
            addr.port(),
            "auto",
            "fss-worm",
            "p/1.fspk",
            TlsTrustPolicy::from_ca_certs_der(vec![cert_der]),
        )
        .unwrap();
        let mut b3 = FixedBoundary {
            now,
            deadline: TimestampNs(now.0 + 10_000_000_000),
        };
        assert_eq!(
            exchange_with_boundary(&bad_sni_ep, limits, &mut b3, now, &head, b"", false)
                .err()
                .unwrap(),
            S3Error::Protocol
        );

        server_handle.join().unwrap();
    }
}
