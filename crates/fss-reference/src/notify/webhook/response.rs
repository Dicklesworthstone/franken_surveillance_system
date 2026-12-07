#![forbid(unsafe_code)]
//! Bounded HTTPS response framing. Only a complete final head can be accepted;
//! declared and chunked bodies must finish within the same aggregate wire budget.
//! Unframed responses retain the existing head-only relay-acceptance contract.
//! Response bodies and trailers are never interpreted as provider-delivery proof.

use crate::alert::webhook::{HttpResponseHead, response_field, response_head};

use super::super::NotifyError;

#[cfg(test)]
mod tests;

const MAX_LINE_BYTES: usize = 16 * 1024;
const MAX_TRAILER_FIELDS: usize = 64;

/// The injected reader allows the same framing logic to be exercised at every
/// fragmentation boundary without requiring sockets, credentials, or TLS entropy.
pub(super) fn read_response(
    max_bytes: usize,
    read: impl FnMut(&mut [u8]) -> Result<usize, NotifyError>,
) -> Result<(u16, Vec<(String, String)>), NotifyError> {
    let mut response = BoundedResponse {
        raw: Vec::new(),
        max_bytes,
        read,
    };
    let head = loop {
        match response_head(&response.raw) {
            Ok(Some(head)) => break head,
            Ok(None) => response.more(usize::MAX)?,
            Err(()) => return Err(invalid("invalid or unbounded HTTP response head")),
        }
    };
    response.complete_body(&head)?;
    Ok((head.status, head.headers))
}

struct BoundedResponse<F> {
    raw: Vec<u8>,
    max_bytes: usize,
    read: F,
}

impl<F: FnMut(&mut [u8]) -> Result<usize, NotifyError>> BoundedResponse<F> {
    fn more(&mut self, maximum: usize) -> Result<(), NotifyError> {
        let mut buffer = [0_u8; 4096];
        let capacity = self
            .max_bytes
            .saturating_sub(self.raw.len())
            .min(maximum)
            .min(buffer.len());
        if capacity == 0 {
            return Err(invalid("HTTP response exceeded aggregate wire limit"));
        }
        let count = (self.read)(&mut buffer[..capacity])?;
        if count == 0 {
            return Err(invalid("socket closed before HTTP response completed"));
        }
        if count > capacity {
            return Err(invalid("HTTP response reader exceeded its requested bound"));
        }
        self.raw.extend_from_slice(&buffer[..count]);
        Ok(())
    }

    fn complete_body(&mut self, head: &HttpResponseHead) -> Result<(), NotifyError> {
        // A 304 Content-Length describes the selected representation, not a body.
        // The dispatcher still refuses all redirects after validating this head.
        if matches!(head.status, 204 | 304) {
            return self.require_end(head.consumed);
        }
        if head.chunked {
            return self.chunked(head.consumed, head.status == 205);
        }
        if let Some(length) = head.content_length {
            let length = usize::try_from(length)
                .map_err(|_| invalid("HTTP Content-Length exceeds platform bounds"))?;
            let end = head
                .consumed
                .checked_add(length)
                .filter(|end| *end <= self.max_bytes)
                .ok_or_else(|| invalid("HTTP body and heads exceed aggregate wire limit"))?;
            while self.raw.len() < end {
                self.more(end - self.raw.len())?;
            }
            return self.require_end(end);
        }
        if head.status == 205 {
            return self.require_end(head.consumed);
        }
        // With no explicit framing, preserve the established head-only contract:
        // same-read bytes count against the bound, but no entity completion or
        // provider delivery is inferred and no close-delimited body is awaited.
        Ok(())
    }

    fn require_end(&self, end: usize) -> Result<(), NotifyError> {
        if self.raw.len() != end {
            return Err(invalid("bytes follow the completed HTTP response framing"));
        }
        Ok(())
    }

    /// Returns one complete CRLF line without rescanning consumed chunk data.
    fn line(&mut self, start: usize) -> Result<(usize, usize), NotifyError> {
        let mut scanned = start;
        loop {
            if let Some(relative) = self.raw[scanned..]
                .windows(2)
                .position(|bytes| bytes == b"\r\n")
            {
                let end = scanned + relative;
                if end - start > MAX_LINE_BYTES {
                    return Err(invalid("HTTP chunk or trailer line exceeds limit"));
                }
                return Ok((end, end + 2));
            }
            if self.raw.len() - start > MAX_LINE_BYTES {
                return Err(invalid("HTTP chunk or trailer line exceeds limit"));
            }
            // Preserve the last byte so a split CRLF is recognized next time.
            scanned = self.raw.len().saturating_sub(1).max(start);
            self.more(MAX_LINE_BYTES + 2 - (self.raw.len() - start))?;
        }
    }

    fn chunked(&mut self, mut cursor: usize, empty_only: bool) -> Result<(), NotifyError> {
        loop {
            let (line_end, next) = self.line(cursor)?;
            let size = chunk_size(&self.raw[cursor..line_end])?;
            cursor = next;
            if size == 0 {
                return self.trailers(cursor);
            }
            if empty_only {
                return Err(invalid("HTTP 205 response cannot contain chunk data"));
            }
            let data_end = cursor
                .checked_add(size)
                .ok_or_else(|| invalid("HTTP chunk size overflow"))?;
            let chunk_end = data_end
                .checked_add(2)
                .filter(|end| *end <= self.max_bytes)
                .ok_or_else(|| invalid("HTTP chunks and heads exceed aggregate wire limit"))?;
            while self.raw.len() < chunk_end {
                self.more(chunk_end - self.raw.len())?;
            }
            if &self.raw[data_end..chunk_end] != b"\r\n" {
                return Err(invalid("HTTP chunk data lacks its terminating CRLF"));
            }
            cursor = chunk_end;
        }
    }

    fn trailers(&mut self, mut cursor: usize) -> Result<(), NotifyError> {
        let start = cursor;
        let mut count = 0;
        loop {
            let (line_end, next) = self.line(cursor)?;
            if next - start > MAX_LINE_BYTES {
                return Err(invalid("HTTP trailers exceed their aggregate limit"));
            }
            if line_end == cursor {
                return self.require_end(next);
            }
            count += 1;
            if count > MAX_TRAILER_FIELDS {
                return Err(invalid("HTTP response has too many trailer fields"));
            }
            let (name, _) = response_field(&self.raw[cursor..line_end])
                .map_err(|()| invalid("invalid HTTP trailer field"))?;
            if matches!(
                name.as_str(),
                "content-length"
                    | "transfer-encoding"
                    | "host"
                    | "connection"
                    | "trailer"
                    | "te"
                    | "upgrade"
            ) {
                return Err(invalid(
                    "HTTP trailer cannot change response framing or routing",
                ));
            }
            // Trailers are checked and discarded; they cannot override final
            // headers, including the relay's request/message identifier.
            cursor = next;
        }
    }
}

fn invalid(detail: &'static str) -> NotifyError {
    NotifyError::indeterminate(detail)
}

fn token_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == 0x60 || b"!#$%&'*+-.^_|~".contains(&byte)
}

fn skip_whitespace(line: &[u8], cursor: &mut usize) {
    while line
        .get(*cursor)
        .is_some_and(|byte| matches!(byte, b' ' | b'\t'))
    {
        *cursor += 1;
    }
}

/// Strict chunk-size and extension grammar, including quoted-string escapes.
/// Extension values are ignored only after their complete syntax is checked.
fn chunk_size(line: &[u8]) -> Result<usize, NotifyError> {
    let mut cursor = 0;
    let mut size = 0_usize;
    while let Some(byte) = line.get(cursor) {
        let digit = match byte {
            b'0'..=b'9' => byte - b'0',
            b'a'..=b'f' => byte - b'a' + 10,
            b'A'..=b'F' => byte - b'A' + 10,
            _ => break,
        };
        size = size
            .checked_mul(16)
            .and_then(|size| size.checked_add(usize::from(digit)))
            .ok_or_else(|| invalid("HTTP chunk size overflow"))?;
        cursor += 1;
    }
    if cursor == 0 {
        return Err(invalid("HTTP chunk size is missing or invalid"));
    }
    while cursor < line.len() {
        skip_whitespace(line, &mut cursor);
        if line.get(cursor) != Some(&b';') {
            return Err(invalid("HTTP chunk extension requires a separator"));
        }
        cursor += 1;
        skip_whitespace(line, &mut cursor);
        let name_start = cursor;
        while line.get(cursor).is_some_and(|byte| token_byte(*byte)) {
            cursor += 1;
        }
        if cursor == name_start {
            return Err(invalid("HTTP chunk extension name is invalid"));
        }
        skip_whitespace(line, &mut cursor);
        if line.get(cursor) == Some(&b'=') {
            cursor += 1;
            skip_whitespace(line, &mut cursor);
            if line.get(cursor) == Some(&b'"') {
                cursor += 1;
                loop {
                    match line.get(cursor).copied() {
                        Some(b'"') => {
                            cursor += 1;
                            break;
                        }
                        Some(b'\\') => {
                            cursor += 1;
                            if !line
                                .get(cursor)
                                .is_some_and(|byte| *byte == b'\t' || (32..=126).contains(byte))
                            {
                                return Err(invalid("HTTP chunk extension escape is invalid"));
                            }
                            cursor += 1;
                        }
                        Some(byte) if byte == b'\t' || (32..=126).contains(&byte) => {
                            cursor += 1;
                        }
                        _ => return Err(invalid("HTTP chunk extension string is incomplete")),
                    }
                }
            } else {
                let value_start = cursor;
                while line.get(cursor).is_some_and(|byte| token_byte(*byte)) {
                    cursor += 1;
                }
                if cursor == value_start {
                    return Err(invalid("HTTP chunk extension value is invalid"));
                }
            }
        }
    }
    Ok(size)
}
