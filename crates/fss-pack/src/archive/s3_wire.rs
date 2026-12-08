#![forbid(unsafe_code)]
//! Bounded HTTP/1.1 wire codec, AWS SigV4 (`AWS4-HMAC-SHA256`) request signing, and narrow flat
//! S3 XML parsing for [`crate::archive::s3_pack::S3CompatiblePackTransport`].

use std::collections::BTreeMap;
use std::io::{Read, Write};

use fss_core::{ContentDigest, TimestampNs};
use fss_vault::hmac_sha256;
use zeroize::{Zeroize, Zeroizing};

use crate::archive::s3_pack::{ColdS3AddressingStyle, ColdS3Credentials, ColdS3Endpoint};
use crate::crypto::envelope::encode_hex_lower;
use crate::error::PackError;

pub(super) struct HttpReply {
    pub(super) status: u16,
    pub(super) headers: Vec<(String, String)>,
    pub(super) body: Vec<u8>,
}

impl HttpReply {
    pub(super) fn unique_header(&self, name: &str) -> Result<&str, PackError> {
        let mut iter = self
            .headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str());
        let first = iter.next().ok_or_else(|| PackError::ArchiveTransport {
            detail: format!("HTTP response missing required header '{name}'"),
        })?;
        if iter.next().is_some() {
            return Err(PackError::ArchiveTransport {
                detail: format!("HTTP response contains duplicate header '{name}'"),
            });
        }
        Ok(first)
    }

    /// A 206 body is evidence for a byte interval only if the provider declares that interval.
    pub(super) fn verify_content_range(&self, start: u64, end: u64) -> Result<(), PackError> {
        let invalid = || PackError::ArchiveIntegrity {
            detail: "Range-GET Content-Range does not identify the requested interval".to_owned(),
        };
        let value = self.unique_header("content-range").map_err(|_| invalid())?;
        let (unit, spec) = value.split_once(' ').ok_or_else(invalid)?;
        let (interval, total) = spec.split_once('/').ok_or_else(invalid)?;
        let (first, last) = interval.split_once('-').ok_or_else(invalid)?;
        let decimal = |digits: &str| -> Option<u64> {
            if digits.bytes().all(|c| c.is_ascii_digit()) {
                digits.parse().ok()
            } else {
                None
            }
        };
        if !unit.eq_ignore_ascii_case("bytes")
            || decimal(first) != Some(start)
            || decimal(last) != Some(end)
            || (total != "*" && decimal(total).is_none_or(|len| len <= end))
        {
            return Err(invalid());
        }
        Ok(())
    }
}

pub(super) fn validate_object_key(key: &str) -> Result<(), PackError> {
    if key.is_empty() || key.len() > 1024 || key.chars().any(char::is_control) {
        return Err(PackError::InvalidConfig {
            detail: "invalid cold S3 object key".to_owned(),
        });
    }
    Ok(())
}

pub(super) fn write_socket_all<W: Write + ?Sized>(
    stream: &mut W,
    mut bytes: &[u8],
) -> Result<(), PackError> {
    while !bytes.is_empty() {
        match stream.write(bytes) {
            Ok(0) => {
                return Err(PackError::ArchiveTransport {
                    detail: "cold S3 socket closed during write".to_owned(),
                });
            }
            Ok(n) => bytes = &bytes[n..],
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => {
                return Err(PackError::ArchiveTransport {
                    detail: "cold S3 socket write error".to_owned(),
                });
            }
        }
    }
    Ok(())
}

const MAX_INTERIM_RESPONSES: usize = 8;
const MAX_INITIAL_BODY_CAPACITY: usize = 64 * 1024;

fn is_http_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

fn is_valid_http_field_value(value: &str) -> bool {
    value
        .bytes()
        .all(|b| b == b'\t' || (b >= 0x20 && b != 0x7f))
}

fn trim_http_ows(value: &str) -> &str {
    value.trim_matches(|c| c == ' ' || c == '\t')
}

fn parse_http_status_line(status_line: &str) -> Result<u16, PackError> {
    let rest = status_line
        .strip_prefix("HTTP/1.1 ")
        .or_else(|| status_line.strip_prefix("HTTP/1.0 "))
        .ok_or_else(|| PackError::ArchiveTransport {
            detail: "malformed or unsupported HTTP status line".to_owned(),
        })?;
    let (code_str, reason) = match rest.split_once(' ') {
        Some((code, reason)) => (code, reason),
        None => (rest, ""),
    };
    if code_str.len() != 3 || !code_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(PackError::ArchiveTransport {
            detail: "invalid HTTP status code".to_owned(),
        });
    }
    if !is_valid_http_field_value(reason)
        || reason
            .chars()
            .any(|c| c != ' ' && c != '\t' && (c.is_control() || c.is_whitespace()))
    {
        return Err(PackError::ArchiveTransport {
            detail: "invalid character in HTTP status line".to_owned(),
        });
    }
    code_str
        .parse::<u16>()
        .map_err(|_| PackError::ArchiveTransport {
            detail: "invalid HTTP status code".to_owned(),
        })
}

fn parse_http_field_line(line: &str) -> Result<(&str, &str), PackError> {
    let (name, value) = line
        .split_once(':')
        .ok_or_else(|| PackError::ArchiveTransport {
            detail: "malformed HTTP header line".to_owned(),
        })?;
    if name.is_empty() || !name.bytes().all(is_http_tchar) {
        return Err(PackError::ArchiveTransport {
            detail: "invalid HTTP header field name".to_owned(),
        });
    }
    if !is_valid_http_field_value(value) {
        return Err(PackError::ArchiveTransport {
            detail: "invalid control character in HTTP header field value".to_owned(),
        });
    }
    Ok((name, trim_http_ows(value)))
}

fn is_forbidden_trailer_name(name: &str) -> bool {
    name.eq_ignore_ascii_case("etag")
        || name.eq_ignore_ascii_case("content-length")
        || name.eq_ignore_ascii_case("transfer-encoding")
        || name.eq_ignore_ascii_case("content-range")
        || name.eq_ignore_ascii_case("x-amz-checksum-sha256")
}

fn chunked_max_wire_bytes(max_header_bytes: usize, max_body_bytes: usize) -> usize {
    max_body_bytes
        .saturating_add(max_body_bytes / 128)
        .saturating_add(max_header_bytes)
        .saturating_add(64 * 1024)
}

pub(super) fn read_http1_response<R: Read + ?Sized>(
    stream: &mut R,
    max_header_bytes: usize,
    max_body_bytes: usize,
    head_request: bool,
) -> Result<HttpReply, PackError> {
    let mut raw = Vec::new();
    let mut chunk = [0_u8; 8192];
    let mut interim_count = 0_usize;
    let (header_end, status, headers, content_length, transfer_encoding_seen, is_chunked) = loop {
        let header_end = loop {
            if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                let end = pos + 4;
                if end > max_header_bytes {
                    return Err(PackError::ArchiveTransport {
                        detail: "HTTP response headers exceeded configured limit".to_owned(),
                    });
                }
                break end;
            }
            if raw.len() >= max_header_bytes {
                return Err(PackError::ArchiveTransport {
                    detail: "HTTP response headers exceeded configured limit".to_owned(),
                });
            }
            match stream.read(&mut chunk) {
                Ok(0) => {
                    return Err(PackError::ArchiveTransport {
                        detail: "unexpected EOF while reading HTTP response headers".to_owned(),
                    });
                }
                Ok(n) => raw.extend_from_slice(&chunk[..n]),
                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => {}
                Err(_) => {
                    return Err(PackError::ArchiveTransport {
                        detail: "socket error reading HTTP response headers".to_owned(),
                    });
                }
            }
        };

        let head_str = std::str::from_utf8(&raw[..header_end - 4]).map_err(|_| {
            PackError::ArchiveTransport {
                detail: "HTTP response headers are not valid UTF-8".to_owned(),
            }
        })?;
        let mut lines = head_str.split("\r\n");
        let status_line = lines.next().ok_or_else(|| PackError::ArchiveTransport {
            detail: "missing HTTP status line".to_owned(),
        })?;
        let status = parse_http_status_line(status_line)?;
        if !(100..=599).contains(&status) || status == 101 {
            return Err(PackError::ArchiveTransport {
                detail: format!("unsupported HTTP status code {status}"),
            });
        }
        if (300..400).contains(&status) && status != 304 {
            return Err(PackError::ArchiveTransport {
                detail: format!("HTTP redirect {status} is explicitly refused"),
            });
        }

        let mut headers = Vec::new();
        let mut content_length: Option<usize> = None;
        let mut transfer_encoding_seen = false;
        let mut is_chunked = false;
        for line in lines {
            let (name, val_trimmed) = parse_http_field_line(line)?;
            if name.eq_ignore_ascii_case("content-length") {
                if content_length.is_some() {
                    return Err(PackError::ArchiveTransport {
                        detail: "duplicate Content-Length header refused".to_owned(),
                    });
                }
                if val_trimmed.is_empty() || !val_trimmed.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(PackError::ArchiveTransport {
                        detail: "invalid Content-Length value".to_owned(),
                    });
                }
                let parsed =
                    val_trimmed
                        .parse::<usize>()
                        .map_err(|_| PackError::ArchiveTransport {
                            detail: "invalid Content-Length value".to_owned(),
                        })?;
                content_length = Some(parsed);
            } else if name.eq_ignore_ascii_case("transfer-encoding") {
                if transfer_encoding_seen || !val_trimmed.eq_ignore_ascii_case("chunked") {
                    return Err(PackError::ArchiveTransport {
                        detail: "unsupported or duplicate Transfer-Encoding refused".to_owned(),
                    });
                }
                transfer_encoding_seen = true;
                is_chunked = true;
            }
            headers.push((name.to_ascii_lowercase(), val_trimmed.to_owned()));
        }

        if content_length.is_some() && transfer_encoding_seen {
            return Err(PackError::ArchiveTransport {
                detail: "ambiguous Content-Length + Transfer-Encoding refused".to_owned(),
            });
        }

        if status < 200 {
            if transfer_encoding_seen || content_length.is_some_and(|len| len != 0) {
                return Err(PackError::ArchiveTransport {
                    detail: format!("body framing headers refused on HTTP {status} response"),
                });
            }
            interim_count += 1;
            if interim_count > MAX_INTERIM_RESPONSES {
                return Err(PackError::ArchiveTransport {
                    detail: "too many HTTP 1xx interim responses".to_owned(),
                });
            }
            raw.drain(..header_end);
            continue;
        }

        break (
            header_end,
            status,
            headers,
            content_length,
            transfer_encoding_seen,
            is_chunked,
        );
    };

    let trailing = &raw[header_end..];
    let body = if status == 204 || status == 304 {
        if transfer_encoding_seen || content_length.is_some_and(|len| len != 0) {
            return Err(PackError::ArchiveTransport {
                detail: format!("body framing headers refused on HTTP {status} response"),
            });
        }
        if !trailing.is_empty() {
            return Err(PackError::ArchiveTransport {
                detail: format!("unexpected body bytes on HTTP {status} response"),
            });
        }
        Vec::new()
    } else if head_request {
        if transfer_encoding_seen {
            return Err(PackError::ArchiveTransport {
                detail: "Transfer-Encoding refused on HEAD response".to_owned(),
            });
        }
        if !trailing.is_empty() {
            return Err(PackError::ArchiveTransport {
                detail: "unexpected body bytes on HEAD response".to_owned(),
            });
        }
        Vec::new()
    } else if let Some(expected_len) = content_length {
        if expected_len > max_body_bytes {
            return Err(PackError::ArchiveTransport {
                detail: format!(
                    "HTTP response Content-Length {expected_len} exceeds max {max_body_bytes}"
                ),
            });
        }
        if trailing.len() > expected_len {
            return Err(PackError::ArchiveTransport {
                detail: "HTTP response body exceeded Content-Length".to_owned(),
            });
        }
        let mut buf = Vec::with_capacity(expected_len.min(MAX_INITIAL_BODY_CAPACITY));
        buf.extend_from_slice(trailing);
        while buf.len() < expected_len {
            let need = (expected_len - buf.len()).min(chunk.len());
            match stream.read(&mut chunk[..need]) {
                Ok(0) => {
                    return Err(PackError::ArchiveTransport {
                        detail: "unexpected EOF before Content-Length completed".to_owned(),
                    });
                }
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => {}
                Err(_) => {
                    return Err(PackError::ArchiveTransport {
                        detail: "socket read error while reading HTTP body".to_owned(),
                    });
                }
            }
        }
        buf
    } else if is_chunked {
        read_chunked_body_incremental(stream, trailing, max_header_bytes, max_body_bytes)?
    } else {
        let mut buf = trailing.to_vec();
        loop {
            if buf.len() > max_body_bytes {
                return Err(PackError::ArchiveTransport {
                    detail: "HTTP response body exceeded configured bound".to_owned(),
                });
            }
            match stream.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    if buf.len().saturating_add(n) > max_body_bytes {
                        return Err(PackError::ArchiveTransport {
                            detail: "HTTP response body exceeded configured bound".to_owned(),
                        });
                    }
                    buf.extend_from_slice(&chunk[..n]);
                }
                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => {}
                Err(_) => {
                    return Err(PackError::ArchiveTransport {
                        detail: "socket read error reading close-delimited body".to_owned(),
                    });
                }
            }
        }
        buf
    };

    Ok(HttpReply {
        status,
        headers,
        body,
    })
}

/// Incrementally decodes an RFC 9112 `Transfer-Encoding: chunked` body and stops cleanly at the
/// terminal `0\r\n` + trailer-terminating `\r\n` without waiting for TCP EOF / TLS `close_notify`.
fn read_chunked_body_incremental<R: Read + ?Sized>(
    stream: &mut R,
    initial: &[u8],
    max_header_bytes: usize,
    max_body_bytes: usize,
) -> Result<Vec<u8>, PackError> {
    const MAX_CHUNK_LINE_BYTES: usize = 4096;
    let max_wire_bytes = chunked_max_wire_bytes(max_header_bytes, max_body_bytes);
    let mut wire = initial.to_vec();
    let mut total_wire = wire.len();
    if total_wire > max_wire_bytes {
        return Err(PackError::ArchiveTransport {
            detail: "chunked HTTP response exceeded wire bound".to_owned(),
        });
    }
    let mut pos = 0_usize;
    let mut out = Vec::new();
    let mut scratch = [0_u8; 8192];

    let read_more = |stream: &mut R,
                     wire: &mut Vec<u8>,
                     pos: &mut usize,
                     total_wire: &mut usize,
                     scratch: &mut [u8; 8192]|
     -> Result<(), PackError> {
        if *pos == wire.len() {
            wire.clear();
            *pos = 0;
        } else if *pos >= 8192 {
            wire.drain(..*pos);
            *pos = 0;
        }
        loop {
            let budget = max_wire_bytes.saturating_sub(*total_wire);
            if budget == 0 {
                return Err(PackError::ArchiveTransport {
                    detail: "chunked HTTP response exceeded wire bound".to_owned(),
                });
            }
            let want = scratch.len().min(budget);
            match stream.read(&mut scratch[..want]) {
                Ok(0) => {
                    return Err(PackError::ArchiveTransport {
                        detail: "unexpected EOF in chunked HTTP response".to_owned(),
                    });
                }
                Ok(n) => {
                    *total_wire = total_wire.saturating_add(n);
                    wire.extend_from_slice(&scratch[..n]);
                    return Ok(());
                }
                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => {}
                Err(_) => {
                    return Err(PackError::ArchiveTransport {
                        detail: "socket read error during chunked HTTP body".to_owned(),
                    });
                }
            }
        }
    };

    loop {
        let rel_crlf = loop {
            if let Some(rel) = wire[pos..].windows(2).position(|w| w == b"\r\n") {
                break rel;
            }
            if wire.len().saturating_sub(pos) > MAX_CHUNK_LINE_BYTES {
                return Err(PackError::ArchiveTransport {
                    detail: "HTTP chunk size line exceeded limit".to_owned(),
                });
            }
            read_more(stream, &mut wire, &mut pos, &mut total_wire, &mut scratch)?;
        };
        if rel_crlf > MAX_CHUNK_LINE_BYTES {
            return Err(PackError::ArchiveTransport {
                detail: "HTTP chunk size line exceeded limit".to_owned(),
            });
        }
        let size_line =
            std::str::from_utf8(&wire[pos..pos + rel_crlf]).map_err(|_| {
                PackError::ArchiveTransport {
                    detail: "invalid UTF-8 in HTTP chunk size".to_owned(),
                }
            })?;
        let (size_str, chunk_ext) = match size_line.split_once(';') {
            Some((size_part, ext_part)) => (
                size_part.trim_end_matches(|c| c == ' ' || c == '\t'),
                Some(ext_part),
            ),
            None => (size_line, None),
        };
        if size_str.is_empty() || !size_str.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(PackError::ArchiveTransport {
                detail: "invalid hex HTTP chunk size".to_owned(),
            });
        }
        if let Some(ext) = chunk_ext
            && (trim_http_ows(ext).is_empty()
                || !ext
                    .bytes()
                    .all(|b| b == b'\t' || (0x20..=0x7e).contains(&b)))
        {
            return Err(PackError::ArchiveTransport {
                detail: "invalid HTTP chunk extension".to_owned(),
            });
        }
        let size =
            usize::from_str_radix(size_str, 16).map_err(|_| PackError::ArchiveTransport {
                detail: "invalid hex HTTP chunk size".to_owned(),
            })?;
        pos += rel_crlf + 2;

        if size == 0 {
            let mut trailer_bytes = 0_usize;
            loop {
                let trailer_crlf = loop {
                    if let Some(rel) = wire[pos..].windows(2).position(|w| w == b"\r\n") {
                        break rel;
                    }
                    if trailer_bytes.saturating_add(wire.len().saturating_sub(pos))
                        > max_header_bytes
                    {
                        return Err(PackError::ArchiveTransport {
                            detail: "HTTP chunked trailers exceeded header limit".to_owned(),
                        });
                    }
                    read_more(stream, &mut wire, &mut pos, &mut total_wire, &mut scratch)?;
                };
                if trailer_crlf == 0 {
                    pos += 2;
                    if pos != wire.len() {
                        return Err(PackError::ArchiveTransport {
                            detail: "unexpected trailing bytes after chunked HTTP body".to_owned(),
                        });
                    }
                    return Ok(out);
                }
                trailer_bytes = trailer_bytes
                    .saturating_add(trailer_crlf)
                    .saturating_add(2);
                if trailer_bytes > max_header_bytes {
                    return Err(PackError::ArchiveTransport {
                        detail: "HTTP chunked trailers exceeded header limit".to_owned(),
                    });
                }
                let trailer_line =
                    std::str::from_utf8(&wire[pos..pos + trailer_crlf]).map_err(|_| {
                        PackError::ArchiveTransport {
                            detail: "HTTP chunked trailer line is not valid UTF-8".to_owned(),
                        }
                    })?;
                let (trailer_name, _) = parse_http_field_line(trailer_line)?;
                if is_forbidden_trailer_name(trailer_name) {
                    return Err(PackError::ArchiveTransport {
                        detail: "HTTP chunked trailer shadows forbidden framing/integrity header"
                            .to_owned(),
                    });
                }
                pos += trailer_crlf + 2;
            }
        }

        if out.len().saturating_add(size) > max_body_bytes {
            return Err(PackError::ArchiveTransport {
                detail: "decoded chunked body exceeded configured limit".to_owned(),
            });
        }
        let mut remaining = size;
        while remaining > 0 {
            let avail = wire.len().saturating_sub(pos);
            if avail == 0 {
                read_more(stream, &mut wire, &mut pos, &mut total_wire, &mut scratch)?;
                continue;
            }
            let take = avail.min(remaining);
            out.extend_from_slice(&wire[pos..pos + take]);
            pos += take;
            remaining -= take;
        }
        while wire.len().saturating_sub(pos) < 2 {
            read_more(stream, &mut wire, &mut pos, &mut total_wire, &mut scratch)?;
        }
        if &wire[pos..pos + 2] != b"\r\n" {
            return Err(PackError::ArchiveTransport {
                detail: "missing CRLF after HTTP chunk".to_owned(),
            });
        }
        pos += 2;
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn build_sigv4_request_head(
    endpoint: &ColdS3Endpoint,
    credentials: &ColdS3Credentials,
    now: TimestampNs,
    method: &str,
    object_key: &str,
    query: &str,
    extra: &[(&'static str, String)],
    payload_digest: ContentDigest,
    payload_len: usize,
    max_header_bytes: usize,
) -> Result<Zeroizing<Vec<u8>>, PackError> {
    let timestamp = format_sigv4_timestamp(now)?;
    let encoded_key = uri_encode(object_key, true);
    let path = match endpoint.addressing_style() {
        ColdS3AddressingStyle::PathStyle => format!("/{}/{encoded_key}", endpoint.bucket()),
        ColdS3AddressingStyle::VirtualHosted => format!("/{encoded_key}"),
    };

    let mut headers: BTreeMap<&'static str, Zeroizing<String>> = BTreeMap::new();
    headers.insert("host", Zeroizing::new(endpoint.host().to_owned()));
    headers.insert("x-amz-date", Zeroizing::new(timestamp.clone()));
    headers.insert(
        "x-amz-content-sha256",
        Zeroizing::new(encode_hex_lower(&payload_digest.bytes())),
    );
    headers.insert("content-length", Zeroizing::new(payload_len.to_string()));
    if let Some(tok) = credentials.session_token() {
        let tok_str =
            std::str::from_utf8(tok.as_slice()).map_err(|_| PackError::InvalidConfig {
                detail: "S3 session token must be valid UTF-8".to_owned(),
            })?;
        headers.insert("x-amz-security-token", Zeroizing::new(tok_str.to_owned()));
    }
    for (name, value) in extra {
        if value.is_empty()
            || value.bytes().any(|b| !(33..=126).contains(&b))
            || headers
                .insert(name, Zeroizing::new(value.clone()))
                .is_some()
        {
            return Err(PackError::InvalidConfig {
                detail: "invalid or duplicate HTTP header in S3 request".to_owned(),
            });
        }
    }

    let auth = compute_sigv4_authorization(
        credentials,
        endpoint.region(),
        &timestamp,
        method,
        &path,
        query,
        &headers,
        payload_digest,
    )?;

    let target = if query.is_empty() {
        path
    } else {
        format!("{path}?{query}")
    };
    let mut out = Zeroizing::new(Vec::with_capacity(512));
    out.extend_from_slice(format!("{method} {target} HTTP/1.1\r\n").as_bytes());
    for (name, value) in &headers {
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(value.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"authorization: ");
    out.extend_from_slice(auth.as_bytes());
    out.extend_from_slice(b"\r\nconnection: close\r\n\r\n");
    if out.len() > max_header_bytes {
        return Err(PackError::ArchiveTransport {
            detail: "signed HTTP request head exceeded limit".to_owned(),
        });
    }
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn compute_sigv4_authorization(
    credentials: &ColdS3Credentials,
    region: &str,
    timestamp: &str,
    method: &str,
    canonical_uri: &str,
    canonical_query_str: &str,
    headers: &BTreeMap<&'static str, Zeroizing<String>>,
    payload_digest: ContentDigest,
) -> Result<Zeroizing<String>, PackError> {
    if timestamp.len() < 8 || !timestamp.is_ascii() {
        return Err(PackError::InvalidConfig {
            detail: "invalid SigV4 timestamp".to_owned(),
        });
    }
    let mut canonical = Zeroizing::new(format!(
        "{method}\n{canonical_uri}\n{canonical_query_str}\n"
    ));
    let mut signed_headers = String::new();
    for (name, value) in headers {
        canonical.push_str(name);
        canonical.push(':');
        canonical.push_str(value.as_str());
        canonical.push('\n');
        if !signed_headers.is_empty() {
            signed_headers.push(';');
        }
        signed_headers.push_str(name);
    }
    canonical.push('\n');
    canonical.push_str(&signed_headers);
    canonical.push('\n');
    canonical.push_str(&encode_hex_lower(&payload_digest.bytes()));

    let date_stamp = &timestamp[..8];
    let scope = format!("{date_stamp}/{region}/s3/aws4_request");
    let canonical_hash = encode_hex_lower(&ContentDigest::sha256(canonical.as_bytes()).bytes());
    let string_to_sign = Zeroizing::new(format!(
        "AWS4-HMAC-SHA256\n{timestamp}\n{scope}\n{canonical_hash}"
    ));

    let secret = credentials.secret_access_key();
    let mut initial = Zeroizing::new(Vec::with_capacity(4 + secret.len()));
    initial.extend_from_slice(b"AWS4");
    initial.extend_from_slice(secret.as_slice());

    let date_key = Zeroizing::new(hmac_sha256(&initial, date_stamp.as_bytes()));
    let region_key = Zeroizing::new(hmac_sha256(&*date_key, region.as_bytes()));
    let service_key = Zeroizing::new(hmac_sha256(&*region_key, b"s3"));
    let signing_key = Zeroizing::new(hmac_sha256(&*service_key, b"aws4_request"));
    let mut signature = hmac_sha256(&*signing_key, string_to_sign.as_bytes());
    let sig_hex = encode_hex_lower(&signature);
    signature.zeroize();

    Ok(Zeroizing::new(format!(
        "AWS4-HMAC-SHA256 Credential={}/{scope},SignedHeaders={signed_headers},Signature={sig_hex}",
        credentials.access_key_id()
    )))
}

fn format_sigv4_timestamp(now: TimestampNs) -> Result<String, PackError> {
    if now.0 < 0 || now.0 > 253_402_300_799_999_999_999 {
        return Err(PackError::InvalidConfig {
            detail: "SigV4 timestamp out of supported UTC range".to_owned(),
        });
    }
    let seconds = (now.0 / 1_000_000_000) as u64;
    let days = seconds / 86_400;
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z % 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + u64::from(month <= 2);
    let time = seconds % 86_400;
    Ok(format!(
        "{year:04}{month:02}{day:02}T{:02}{:02}{:02}Z",
        time / 3600,
        (time / 60) % 60,
        time % 60
    ))
}

fn uri_encode(value: &str, preserve_slash: bool) -> String {
    const DIGITS: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric()
            || b"-._~".contains(&byte)
            || (preserve_slash && byte == b'/')
        {
            out.push(char::from(byte));
        } else {
            out.push('%');
            out.push(char::from(DIGITS[usize::from(byte >> 4)]));
            out.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
        }
    }
    out
}

pub(super) fn canonical_query(values: &[(&str, &str)]) -> String {
    let mut fields: Vec<(String, String)> = values
        .iter()
        .map(|(k, v)| (uri_encode(k, false), uri_encode(v, false)))
        .collect();
    fields.sort();
    fields
        .into_iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&")
}

pub(super) fn encode_base64(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let a = chunk[0];
        let b = chunk.get(1).copied().unwrap_or(0);
        let c = chunk.get(2).copied().unwrap_or(0);
        out.push(char::from(DIGITS[usize::from(a >> 2)]));
        out.push(char::from(DIGITS[usize::from(((a & 3) << 4) | (b >> 4))]));
        out.push(if chunk.len() > 1 {
            char::from(DIGITS[usize::from(((b & 15) << 2) | (c >> 6))])
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            char::from(DIGITS[usize::from(c & 63)])
        } else {
            '='
        });
    }
    out
}

pub(super) fn build_complete_multipart_xml(
    parts: &[(u32, String, ContentDigest)],
) -> Result<Vec<u8>, PackError> {
    let mut out = Vec::with_capacity(parts.len() * 128 + 128);
    out.extend_from_slice(
        b"<CompleteMultipartUpload xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">",
    );
    for (part_num, etag, sha) in parts {
        out.extend_from_slice(b"<Part><PartNumber>");
        out.extend_from_slice(part_num.to_string().as_bytes());
        out.extend_from_slice(b"</PartNumber><ETag>");
        escape_xml(etag, &mut out);
        out.extend_from_slice(b"</ETag><ChecksumSHA256>");
        out.extend_from_slice(encode_base64(&sha.bytes()).as_bytes());
        out.extend_from_slice(b"</ChecksumSHA256></Part>");
    }
    out.extend_from_slice(b"</CompleteMultipartUpload>");
    Ok(out)
}

fn escape_xml(value: &str, out: &mut Vec<u8>) {
    for ch in value.chars() {
        match ch {
            '&' => out.extend_from_slice(b"&amp;"),
            '<' => out.extend_from_slice(b"&lt;"),
            '>' => out.extend_from_slice(b"&gt;"),
            '"' => out.extend_from_slice(b"&quot;"),
            '\'' => out.extend_from_slice(b"&apos;"),
            c => {
                let mut buf = [0_u8; 4];
                out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
            }
        }
    }
}

fn is_valid_xml_char(value: char) -> bool {
    matches!(value, '\t' | '\n' | '\r')
        || (value >= ' ' && value != '\u{fffe}' && value != '\u{ffff}')
}

fn decode_xml_text(value: &str) -> Result<String, PackError> {
    if value.contains('<') {
        return Err(PackError::ArchiveTransport {
            detail: "nested XML child element refused".to_owned(),
        });
    }
    if value.contains("]]>") {
        return Err(PackError::ArchiveTransport {
            detail: "forbidden XML CDATA end delimiter in text".to_owned(),
        });
    }
    let mut rest = value;
    let mut out = String::with_capacity(value.len());
    while let Some(index) = rest.find('&') {
        out.push_str(&rest[..index]);
        rest = &rest[index + 1..];
        let end = rest
            .find(';')
            .filter(|end| *end <= 12)
            .ok_or_else(|| PackError::ArchiveTransport {
                detail: "unterminated or bare XML entity reference refused".to_owned(),
            })?;
        let entity = &rest[..end];
        let ch = match entity {
            "amp" => '&',
            "lt" => '<',
            "gt" => '>',
            "quot" => '"',
            "apos" => '\'',
            _ => {
                let (digits, radix) = if let Some(digits) = entity.strip_prefix("#x") {
                    (digits, 16)
                } else if let Some(digits) = entity.strip_prefix('#') {
                    (digits, 10)
                } else {
                    return Err(PackError::ArchiveTransport {
                        detail: "unknown XML entity reference refused".to_owned(),
                    });
                };
                if digits.is_empty()
                    || !digits.bytes().all(|b| {
                        if radix == 16 {
                            b.is_ascii_hexdigit()
                        } else {
                            b.is_ascii_digit()
                        }
                    })
                {
                    return Err(PackError::ArchiveTransport {
                        detail: "invalid numeric XML character reference".to_owned(),
                    });
                }
                let code =
                    u32::from_str_radix(digits, radix).map_err(|_| PackError::ArchiveTransport {
                        detail: "invalid numeric XML character reference".to_owned(),
                    })?;
                char::from_u32(code)
                    .filter(|c| is_valid_xml_char(*c))
                    .ok_or_else(|| PackError::ArchiveTransport {
                        detail: "illegal XML 1.0 character reference refused".to_owned(),
                    })?
            }
        };
        out.push(ch);
        rest = &rest[end + 1..];
    }
    out.push_str(rest);
    if !out.chars().all(is_valid_xml_char) {
        return Err(PackError::ArchiveTransport {
            detail: "illegal XML 1.0 control character refused".to_owned(),
        });
    }
    Ok(out)
}

pub(super) fn parse_flat_s3_xml(
    bytes: &[u8],
    expected_root: &str,
) -> Result<BTreeMap<String, String>, PackError> {
    if bytes.is_empty() || bytes.len() > 64 * 1024 {
        return Err(PackError::ArchiveTransport {
            detail: "S3 XML response empty or oversized".to_owned(),
        });
    }
    let mut text = std::str::from_utf8(bytes)
        .map_err(|_| PackError::ArchiveTransport {
            detail: "S3 XML response is not valid UTF-8".to_owned(),
        })?
        .trim();
    if text.contains("<!DOCTYPE") || text.contains("<!ENTITY") {
        return Err(PackError::ArchiveTransport {
            detail: "DTD/ENTITY declarations in S3 XML refused".to_owned(),
        });
    }
    if let Some(after_decl) = text.strip_prefix("<?xml") {
        let end = after_decl
            .find("?>")
            .ok_or_else(|| PackError::ArchiveTransport {
                detail: "unterminated XML declaration".to_owned(),
            })?;
        text = after_decl[end + 2..].trim_start();
    }
    let after_lt = text
        .strip_prefix('<')
        .ok_or_else(|| PackError::ArchiveTransport {
            detail: "malformed XML root open tag".to_owned(),
        })?;
    let open_end = after_lt
        .find('>')
        .ok_or_else(|| PackError::ArchiveTransport {
            detail: "malformed XML root open tag".to_owned(),
        })?;
    let open_tag = after_lt[..open_end].trim();
    let root_name = open_tag.split_whitespace().next().unwrap_or("");
    if root_name != expected_root {
        return Err(PackError::ArchiveTransport {
            detail: format!("unexpected S3 XML root element (expected {expected_root})"),
        });
    }
    let closing = format!("</{expected_root}>");
    let mut inner = after_lt[open_end + 1..]
        .trim()
        .strip_suffix(&closing)
        .ok_or_else(|| PackError::ArchiveTransport {
            detail: "missing S3 XML closing root tag".to_owned(),
        })?;

    let mut fields = BTreeMap::new();
    while !inner.is_empty() {
        inner = inner.trim_start();
        if inner.is_empty() {
            break;
        }
        if fields.len() >= 32 {
            return Err(PackError::ArchiveTransport {
                detail: "too many elements in flat S3 XML response".to_owned(),
            });
        }
        let rest = inner
            .strip_prefix('<')
            .ok_or_else(|| PackError::ArchiveTransport {
                detail: "expected XML child open tag".to_owned(),
            })?;
        let gt = rest.find('>').ok_or_else(|| PackError::ArchiveTransport {
            detail: "unterminated XML child tag".to_owned(),
        })?;
        let raw_tag = &rest[..gt];
        let (tag, self_closing) = match raw_tag.strip_suffix('/') {
            Some(stripped) => (
                stripped.trim_end_matches(|c| matches!(c, ' ' | '\t' | '\r' | '\n')),
                true,
            ),
            None => (raw_tag, false),
        };
        if tag.is_empty()
            || tag.len() > 64
            || !tag.as_bytes()[0].is_ascii_alphabetic()
            || !tag.bytes().all(|b| b.is_ascii_alphanumeric())
        {
            return Err(PackError::ArchiveTransport {
                detail: "invalid XML child tag name".to_owned(),
            });
        }
        let after_open = &rest[gt + 1..];
        let (decoded, next_inner) = if self_closing {
            (String::new(), after_open)
        } else {
            let child_close = format!("</{tag}>");
            let close_pos =
                after_open
                    .find(&child_close)
                    .ok_or_else(|| PackError::ArchiveTransport {
                        detail: "missing XML child closing tag".to_owned(),
                    })?;
            let decoded = decode_xml_text(&after_open[..close_pos])?;
            (decoded, &after_open[close_pos + child_close.len()..])
        };
        if fields.insert(tag.to_owned(), decoded).is_some() {
            return Err(PackError::ArchiveTransport {
                detail: "duplicate XML child element refused".to_owned(),
            });
        }
        inner = next_inner;
    }
    Ok(fields)
}

#[cfg(test)]
mod tests {
    use super::*;
    use fss_vault::{AdapterFamily, SecretBytes, SecretScope};

    #[test]
    fn range_receipts_require_one_matching_content_range() {
        let mut reply = HttpReply {
            status: 206,
            headers: Vec::new(),
            body: Vec::new(),
        };
        assert!(reply.verify_content_range(8, 11).is_err());
        for (value, valid) in [
            ("bytes 8-11/12", true),
            ("BYTES 08-11/*", true),
            ("bytes 0-3/12", false),
            ("bytes 8-11/11", false),
            ("bytes 8-11/+12", false),
            ("bytes 8-11/18446744073709551616", false),
            ("items 8-11/12", false),
            ("bytes */12", false),
        ] {
            reply.headers = vec![("content-range".to_owned(), value.to_owned())];
            assert_eq!(reply.verify_content_range(8, 11).is_ok(), valid, "{value}");
        }
        reply.headers = vec![("content-range".to_owned(), "bytes 8-11/12".to_owned()); 2];
        assert!(reply.verify_content_range(8, 11).is_err());
    }

    #[test]
    fn sigv4_matches_aws_published_get_vector() -> Result<(), Box<dyn std::error::Error>> {
        let scope = SecretScope::new(AdapterFamily::ArchiveS3, "archive-test", "examplebucket")?;
        let secret = SecretBytes::from_slice(b"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY")?;
        let creds = ColdS3Credentials::new("AKIAIOSFODNN7EXAMPLE", secret, None, scope)?;
        let payload = ContentDigest::sha256(b"");
        let headers = BTreeMap::from([
            (
                "host",
                Zeroizing::new("examplebucket.s3.amazonaws.com".to_owned()),
            ),
            ("range", Zeroizing::new("bytes=0-9".to_owned())),
            (
                "x-amz-content-sha256",
                Zeroizing::new(encode_hex_lower(&payload.bytes())),
            ),
            ("x-amz-date", Zeroizing::new("20130524T000000Z".to_owned())),
        ]);
        let auth = compute_sigv4_authorization(
            &creds,
            "us-east-1",
            "20130524T000000Z",
            "GET",
            "/test.txt",
            "",
            &headers,
            payload,
        )?;
        assert!(auth.ends_with(
            "Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"
        ));
        Ok(())
    }

    struct NoEofReader {
        chunks: Vec<Vec<u8>>,
        index: usize,
    }

    impl Read for NoEofReader {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let Some(next) = self.chunks.get(self.index) else {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "reader must not poll past terminal HTTP frame boundary",
                ));
            };
            let take = next.len().min(buf.len());
            buf[..take].copy_from_slice(&next[..take]);
            if take == next.len() {
                self.index += 1;
            } else {
                self.chunks[self.index].drain(..take);
            }
            Ok(take)
        }
    }

    #[test]
    fn xml_parser_never_panics_on_malformed_or_multibyte_prefixes() {
        for bad in [
            b">".as_slice(),
            "é>".as_bytes(),
            "<é>".as_bytes(),
            b"<>".as_slice(),
            "<?xml version=\"1.0\"?>é>".as_bytes(),
            b"<?xml version=\"1.0\"?>".as_slice(),
            b"<!DOCTYPE foo><InitiateMultipartUploadResult/>".as_slice(),
            b"".as_slice(),
        ] {
            assert!(
                parse_flat_s3_xml(bad, "InitiateMultipartUploadResult").is_err(),
                "input {bad:?} must fail cleanly without panicking"
            );
        }
    }

    #[test]
    fn http1_chunked_and_bodyless_stop_without_eof_and_reject_bad_te()
    -> Result<(), Box<dyn std::error::Error>> {
        // Chunked body split across small reads (with extension + trailer) stops at 0\r\n...\r\n.
        let mut reader = NoEofReader {
            chunks: vec![
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: Chunked\r\n\r\n5\r\nhel".to_vec(),
                b"lo\r\n1;ext=1\r\n \r\n5\r\nworld\r\n0\r".to_vec(),
                b"\nX-Trailer: ok\r\n\r\n".to_vec(),
            ],
            index: 0,
        };
        let reply = read_http1_response(&mut reader, 4096, 4096, false)?;
        assert_eq!(reply.status, 200);
        assert_eq!(reply.body, b"hello world");

        // HTTP 204, HTTP 304, and HEAD return empty body immediately without polling for EOF.
        for (raw, head_req, expected_status) in [
            (b"HTTP/1.1 204 No Content\r\n\r\n".as_slice(), false, 204),
            (b"HTTP/1.1 304 Not Modified\r\n\r\n".as_slice(), false, 304),
            (
                b"HTTP/1.1 200 OK\r\nContent-Length: 999999\r\nETag: \"abc\"\r\n\r\n".as_slice(),
                true,
                200,
            ),
        ] {
            let mut r = NoEofReader {
                chunks: vec![raw.to_vec()],
                index: 0,
            };
            let rep = read_http1_response(&mut r, 4096, 4096, head_req)?;
            assert_eq!(rep.status, expected_status);
            assert!(rep.body.is_empty());
        }

        // Compound/duplicate Transfer-Encoding and TE+CL must fail closed.
        for bad in [
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n".as_slice(),
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n".as_slice(),
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n".as_slice(),
            b"HTTP/1.1 200 OK\r\nContent-Length: +5\r\n\r\nhello".as_slice(),
            b"HTTP/1.1 204 No Content\r\nContent-Length: 1\r\n\r\n".as_slice(),
            b"HTTP/1.1 302 Found\r\nLocation: https://evil.invalid/\r\n\r\n".as_slice(),
        ] {
            let mut cursor = std::io::Cursor::new(bad);
            assert!(
                read_http1_response(&mut cursor, 4096, 4096, false).is_err(),
                "expected refusal for {:?}",
                String::from_utf8_lossy(bad)
            );
        }
        Ok(())
    }

    #[test]
    fn sigv4_request_head_supports_virtual_hosted_and_path_style()
    -> Result<(), Box<dyn std::error::Error>> {
        use crate::archive::manifest::ColdProviderKind;
        use std::net::SocketAddr;

        let scope = SecretScope::new(AdapterFamily::ArchiveS3, "archive-test", "my-bucket")?;
        let secret = SecretBytes::from_slice(b"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY")?;
        let creds = ColdS3Credentials::new("AKIAIOSFODNN7EXAMPLE", secret, None, scope)?;
        let trust = ContentDigest::sha256(b"trust-binding");
        let approval = ContentDigest::sha256(b"approval");
        let now = TimestampNs(1_760_000_000_000_000_000);
        let pinned: SocketAddr = "127.0.0.1:8443".parse()?;

        let path_ep = ColdS3Endpoint::new_https_approved(
            ColdProviderKind::AwsS3,
            Some(pinned),
            "localhost",
            8443,
            "us-east-1",
            "my-bucket",
            trust,
            approval,
        )?;
        let vhost_ep = path_ep
            .clone()
            .with_addressing_style(ColdS3AddressingStyle::VirtualHosted)?;
        assert_ne!(path_ep.endpoint_digest(), vhost_ep.endpoint_digest());
        assert_eq!(vhost_ep.host(), "my-bucket.localhost:8443");
        assert_eq!(vhost_ep.sni_host(), "my-bucket.localhost");

        let vhost_head = build_sigv4_request_head(
            &vhost_ep,
            &creds,
            now,
            "PUT",
            "packs/p1.fsep",
            "",
            &[],
            ContentDigest::sha256(b""),
            0,
            8192,
        )?;
        let vhost_str = std::str::from_utf8(&vhost_head)?;
        assert!(vhost_str.starts_with("PUT /packs/p1.fsep HTTP/1.1\r\n"));
        assert!(vhost_str.contains("host: my-bucket.localhost:8443\r\n"));

        let path_head = build_sigv4_request_head(
            &path_ep,
            &creds,
            now,
            "PUT",
            "packs/p1.fsep",
            "",
            &[],
            ContentDigest::sha256(b""),
            0,
            8192,
        )?;
        let path_str = std::str::from_utf8(&path_head)?;
        assert!(path_str.starts_with("PUT /my-bucket/packs/p1.fsep HTTP/1.1\r\n"));
        assert!(path_str.contains("host: localhost:8443\r\n"));
        Ok(())
    }

    #[test]
    fn xml_single_pass_entity_decoder_handles_numeric_hex_and_self_closing()
    -> Result<(), Box<dyn std::error::Error>> {
        let xml = b"<CompleteMultipartUploadResult>\
            <ETag>&#34;abc&#x2d;&#x4F;&#39;def&#34;</ETag>\
            <Key>a&amp;lt;b&lt;c&gt;d&quot;e&apos;f</Key>\
            <Empty/>\
            <SpacedEmpty />\
        </CompleteMultipartUploadResult>";
        let fields = parse_flat_s3_xml(xml, "CompleteMultipartUploadResult")?;
        assert_eq!(
            fields.get("ETag").map(String::as_str),
            Some("\"abc-O'def\"")
        );
        // Single-pass: `&amp;lt;` MUST NOT double-unescape into `<`.
        assert_eq!(
            fields.get("Key").map(String::as_str),
            Some("a&lt;b<c>d\"e'f")
        );
        assert_eq!(fields.get("Empty").map(String::as_str), Some(""));
        assert_eq!(fields.get("SpacedEmpty").map(String::as_str), Some(""));

        for bad in [
            b"<R><K>a&b</K></R>".as_slice(),
            b"<R><K>&amp</K></R>".as_slice(),
            b"<R><K>&unknown;</K></R>".as_slice(),
            b"<R><K>&#;</K></R>".as_slice(),
            b"<R><K>&#x;</K></R>".as_slice(),
            b"<R><K>&#0;</K></R>".as_slice(),
            b"<R><K>&#x0b;</K></R>".as_slice(),
            b"<R><K>&#x0c;</K></R>".as_slice(),
            b"<R><K>&#x1f;</K></R>".as_slice(),
            b"<R><K>&#xfffe;</K></R>".as_slice(),
            b"<R><K>&#xffff;</K></R>".as_slice(),
            b"<R><K>&#xD800;</K></R>".as_slice(),
            b"<R><K>a]]>b</K></R>".as_slice(),
            b"<R><K>raw\x01ctl</K></R>".as_slice(),
            "<R><K>raw\u{fffe}</K></R>".as_bytes(),
        ] {
            assert!(
                parse_flat_s3_xml(bad, "R").is_err(),
                "XML input {bad:?} must be refused"
            );
        }
        Ok(())
    }

    #[test]
    fn http1_strict_status_headers_interim_1xx_and_chunked_rules()
    -> Result<(), Box<dyn std::error::Error>> {
        // Single 100 Continue + 103 Early Hints with Content-Length: 0 skipped cleanly.
        let mut r = NoEofReader {
            chunks: vec![
                b"HTTP/1.1 100 Continue\r\nContent-Length: 0\r\n\r\n\
                  HTTP/1.1 103 Early Hints\r\nX-Hint: ok\r\n\r\n\
                  HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
                    .to_vec(),
            ],
            index: 0,
        };
        let reply = read_http1_response(&mut r, 4096, 4096, false)?;
        assert_eq!(reply.status, 200);
        assert_eq!(reply.body, b"ok");

        // 8 interim 100 responses succeed; 9th is rejected.
        let mut eight = Vec::new();
        for _ in 0..8 {
            eight.extend_from_slice(b"HTTP/1.1 100 Continue\r\n\r\n");
        }
        eight.extend_from_slice(b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nx");
        let rep8 = read_http1_response(&mut std::io::Cursor::new(&eight), 4096, 4096, false)?;
        assert_eq!(rep8.body, b"x");

        let mut nine = b"HTTP/1.1 100 Continue\r\n\r\n".to_vec();
        nine.extend_from_slice(&eight);
        assert!(read_http1_response(&mut std::io::Cursor::new(&nine), 4096, 4096, false).is_err());

        // BWS after chunk-size allowed ONLY before `;chunk-ext`.
        let bws_ext =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2 \t;ext=1\r\nhi\r\n0\r\n\r\n";
        let rep_ext = read_http1_response(&mut std::io::Cursor::new(bws_ext), 4096, 4096, false)?;
        assert_eq!(rep_ext.body, b"hi");

        for bad in [
            b" HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".as_slice(),
            b"HTTP/1.1\t200 OK\r\nContent-Length: 0\r\n\r\n".as_slice(),
            b"HTTP/1.1  200 OK\r\nContent-Length: 0\r\n\r\n".as_slice(),
            b"HTTP/1.1 200\tOK\r\nContent-Length: 0\r\n\r\n".as_slice(),
            b"HTTP/1.1 200 OK\r\nETag : \"a\"\r\nContent-Length: 0\r\n\r\n".as_slice(),
            b"HTTP/1.1 200 OK\r\n ETag: \"a\"\r\nContent-Length: 0\r\n\r\n".as_slice(),
            b"HTTP/1.1 200 OK\r\nBad Name: 1\r\nContent-Length: 0\r\n\r\n".as_slice(),
            b"HTTP/1.1 200 OK\r\nX-Ctl: a\x00b\r\nContent-Length: 0\r\n\r\n".as_slice(),
            b"HTTP/1.1 200 OK\r\nX-Cr: a\rb\r\nContent-Length: 0\r\n\r\n".as_slice(),
            b"HTTP/1.1 200 OK\r\nX-Lf: a\nb\r\nContent-Length: 0\r\n\r\n".as_slice(),
            b"HTTP/1.1 101 Switching Protocols\r\n\r\n".as_slice(),
            b"HTTP/1.1 100 Continue\r\nTransfer-Encoding: chunked\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".as_slice(),
            b"HTTP/1.1 100 Continue\r\nContent-Length: 1\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".as_slice(),
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2 \r\nhi\r\n0\r\n\r\n".as_slice(),
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2;\r\nhi\r\n0\r\n\r\n".as_slice(),
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2;e=\x7f\r\nhi\r\n0\r\n\r\n".as_slice(),
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nX-Bad : 1\r\n\r\n".as_slice(),
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nETag: \"shadow\"\r\n\r\n".as_slice(),
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nContent-Length: 0\r\n\r\n".as_slice(),
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nTransfer-Encoding: chunked\r\n\r\n".as_slice(),
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nContent-Range: bytes 0-0/1\r\n\r\n".as_slice(),
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nx-amz-checksum-sha256: abc\r\n\r\n".as_slice(),
        ] {
            let mut cursor = std::io::Cursor::new(bad);
            assert!(
                read_http1_response(&mut cursor, 4096, 4096, false).is_err(),
                "expected refusal for {:?}",
                String::from_utf8_lossy(bad)
            );
        }

        // Huge untrusted Content-Length with immediate EOF fails cleanly without allocating 256 MiB.
        let huge_eof = b"HTTP/1.1 200 OK\r\nContent-Length: 268435456\r\n\r\n";
        assert!(
            read_http1_response(
                &mut std::io::Cursor::new(huge_eof),
                4096,
                256 * 1024 * 1024,
                false,
            )
            .is_err()
        );

        // Scaled chunked max_wire_bytes includes proportional max_body_bytes / 128 overhead.
        let body_256m = 256 * 1024 * 1024;
        assert_eq!(
            chunked_max_wire_bytes(32 * 1024, body_256m),
            body_256m + 2 * 1024 * 1024 + 32 * 1024 + 64 * 1024
        );
        assert_eq!(chunked_max_wire_bytes(usize::MAX, usize::MAX), usize::MAX);
        Ok(())
    }
}
