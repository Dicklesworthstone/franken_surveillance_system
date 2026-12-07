#![forbid(unsafe_code)]
//! Narrow HTTP/1 response-head profile. No redirects, cookies, authentication,
//! body processing or provider-delivery interpretation. Raw prefixes stay owned.
use super::{WebhookDenial, WebhookEndpoint, WebhookError, WebhookInterruption, WebhookOutcome};
use crate::ReferenceAlertPlan;
use fss_core::{CanonicalEncoder, ContentDigest};

pub(super) fn hex(value: ContentDigest) -> String {
    value.bytes().iter().map(|b| format!("{b:02x}")).collect()
}
pub(super) fn request(
    plan: &ReferenceAlertPlan,
    endpoint: &WebhookEndpoint,
) -> Result<Vec<u8>, WebhookError> {
    if plan.channel != endpoint.channel() {
        return Err(WebhookError::RouteMismatch);
    }
    super::profile::request(
        &super::profile::RequestFields {
            intent: &plan.intent,
            event_root: plan.event_root,
            event_revision_digest: plan.event_revision_digest,
            event_revision_encoding: &plan.event_revision_encoding,
        },
        endpoint.peer(),
        endpoint.target(),
        endpoint.profile(),
    )
    .map_err(WebhookError::Disclosure)
}

fn token(bytes: &[u8]) -> bool {
    !bytes.is_empty()
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(b))
}
fn trim(mut b: &[u8]) -> &[u8] {
    while matches!(b.first(), Some(b' ' | b'\t')) {
        b = &b[1..];
    }
    while matches!(b.last(), Some(b' ' | b'\t')) {
        b = &b[..b.len() - 1];
    }
    b
}
fn decimal(bytes: &[u8]) -> Result<u64, ()> {
    if bytes.is_empty() {
        return Err(());
    }
    bytes.iter().try_fold(0_u64, |n, &b| {
        if !b.is_ascii_digit() {
            return Err(());
        }
        n.checked_mul(10)
            .and_then(|n| n.checked_add(u64::from(b - b'0')))
            .ok_or(())
    })
}
/// One complete final head after any bounded informational responses. Consumed
/// bytes include all informational heads and the final head's terminating CRLF.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct HttpResponseHead {
    pub(crate) status: u16,
    pub(crate) headers: Vec<(String, String)>,
    pub(crate) consumed: usize,
    pub(crate) content_length: Option<u64>,
    pub(crate) chunked: bool,
}

/// Shared narrow field grammar for final headers and chunked trailers.
pub(crate) fn response_field(line: &[u8]) -> Result<(String, String), ()> {
    if line.iter().any(|b| *b > 126 || (*b < 32 && *b != b'\t')) {
        return Err(());
    }
    let colon = line.iter().position(|b| *b == b':').ok_or(())?;
    let name = &line[..colon];
    if !token(name) {
        return Err(());
    }
    let value = trim(&line[colon + 1..]);
    Ok((
        std::str::from_utf8(name)
            .map_err(|_| ())?
            .to_ascii_lowercase(),
        std::str::from_utf8(value).map_err(|_| ())?.to_owned(),
    ))
}

/// None is an incomplete prefix, never a successful empty response. A status is
/// returned only after a complete final head. Same-read body bytes remain evidence
/// but are not parsed, awaited, or interpreted as a terminal delivery proof.
pub(super) fn response(bytes: &[u8]) -> Result<Option<u16>, ()> {
    if bytes.len() > 16384 {
        return Err(());
    }
    response_head(bytes).map(|head| head.map(|head| head.status))
}

/// Parses at most 16 KiB of response heads, independent of a following body.
/// The head-only wrapper above retains its original total-prefix byte bound.
pub(crate) fn response_head(bytes: &[u8]) -> Result<Option<HttpResponseHead>, ()> {
    let mut offset = 0;
    let mut interim = 0;
    loop {
        let tail = &bytes[offset..bytes.len().min(16384)];
        let Some(end) = tail.windows(4).position(|b| b == b"\r\n\r\n") else {
            if bytes.len() > 16384 {
                return Err(());
            }
            // Reject invalid line endings/control bytes immediately, while allowing
            // one trailing CR split across reads. Only headers, not body, reach here.
            for (i, b) in tail.iter().copied().enumerate() {
                if b == b'\n' && (i == 0 || tail[i - 1] != b'\r')
                    || b == b'\r' && i + 1 < tail.len() && tail[i + 1] != b'\n'
                    || b < 32 && !matches!(b, b'\r' | b'\n' | b'\t')
                    || b > 126
                {
                    return Err(());
                }
            }
            return Ok(None);
        };
        let head = &tail[..end];
        if head
            .iter()
            .any(|b| *b > 126 || (*b < 32 && !matches!(b, b'\r' | b'\n' | b'\t')))
        {
            return Err(());
        }
        for (i, b) in head.iter().copied().enumerate() {
            if b == b'\n' && (i == 0 || head[i - 1] != b'\r')
                || b == b'\r' && (i + 1 == head.len() || head[i + 1] != b'\n')
            {
                return Err(());
            }
        }
        let mut lines = head.split(|b| *b == b'\n');
        let raw_status = lines.next().ok_or(())?;
        let status = raw_status.strip_suffix(b"\r").unwrap_or(raw_status);
        if status.len() < 13
            || ![b"HTTP/1.1 ".as_slice(), b"HTTP/1.0 ".as_slice()]
                .iter()
                .any(|prefix| status.starts_with(prefix))
            || status[12] != b' '
            || !status[9..12].iter().all(u8::is_ascii_digit)
            || status[13..].iter().any(|b| *b < 32 || *b > 126)
        {
            return Err(());
        }
        let code = u16::from(status[9] - b'0') * 100
            + u16::from(status[10] - b'0') * 10
            + u16::from(status[11] - b'0');
        if !(100..=599).contains(&code) || code == 101 {
            return Err(());
        }
        let mut length = None;
        let mut transfer = false;
        let mut count = 0;
        let mut headers = Vec::new();
        for raw in lines {
            count += 1;
            if count > 64 {
                return Err(());
            }
            let line = raw.strip_suffix(b"\r").unwrap_or(raw);
            let (name, value) = response_field(line)?;
            if name == "content-length" {
                if length.is_some() {
                    return Err(());
                }
                length = Some(decimal(value.as_bytes())?);
            } else if name == "transfer-encoding" {
                if transfer || !value.eq_ignore_ascii_case("chunked") {
                    return Err(());
                }
                transfer = true;
            }
            headers.push((name, value));
        }
        if transfer && (length.is_some() || status.starts_with(b"HTTP/1.0 "))
            || (code < 200 || code == 204) && (transfer || length.is_some())
            || code == 205 && length.is_some_and(|n| n != 0)
        {
            return Err(());
        }
        if code < 200 {
            interim += 1;
            if interim > 8 {
                return Err(());
            }
            offset += end + 4;
            continue;
        }
        return Ok(Some(HttpResponseHead {
            status: code,
            headers,
            consumed: offset + end + 4,
            content_length: length,
            chunked: transfer,
        }));
    }
}

pub(super) fn encode_outcome(e: &mut CanonicalEncoder, outcome: WebhookOutcome) {
    match outcome {
        WebhookOutcome::ReceiverAccepted(code) => {
            e.u8(0);
            e.u32(u32::from(code));
        }
        WebhookOutcome::ReceiverStatus(code) => {
            e.u8(1);
            e.u32(u32::from(code));
        }
        WebhookOutcome::Interrupted(reason) => {
            e.u8(2);
            let (tag, detail) = match reason {
                WebhookInterruption::Deadline => (0, 0),
                WebhookInterruption::Denied(reason) => (
                    1,
                    match reason {
                        WebhookDenial::Unauthorized => 0,
                        WebhookDenial::Revoked => 1,
                        WebhookDenial::Cancelled => 2,
                        WebhookDenial::Deadline => 3,
                        WebhookDenial::Budget => 4,
                    },
                ),
                WebhookInterruption::ClockReversed => (8, 0),
                WebhookInterruption::EventAuthorityRefused => (2, 0),
                WebhookInterruption::Limit => (3, 0),
                WebhookInterruption::Io => (4, 0),
                WebhookInterruption::Disconnected => (5, 0),
                WebhookInterruption::InvalidResponse => (6, 0),
                WebhookInterruption::Retired => (7, 0),
            };
            e.u8(tag);
            e.u8(detail);
        }
    }
}

#[cfg(test)]
mod parsed_head_tests {
    use super::{response, response_head};

    #[test]
    fn final_head_exposes_only_final_headers_and_all_consumed_head_bytes() {
        let input = b"HTTP/1.1 103 Early Hints\r\nX-Request-Id: interim\r\n\r\nHTTP/1.1 202 Accepted\r\nContent-Length: 4\r\nX-Request-Id:\t final \t\r\n\r\nbody";
        let parsed = response_head(input)
            .expect("valid heads")
            .expect("final head");
        assert_eq!(parsed.status, 202);
        assert_eq!(parsed.content_length, Some(4));
        assert!(!parsed.chunked);
        assert_eq!(parsed.consumed, input.len() - 4);
        assert_eq!(
            parsed.headers,
            [
                ("content-length".to_owned(), "4".to_owned()),
                ("x-request-id".to_owned(), "final".to_owned()),
            ]
        );
        assert_eq!(response(input), Ok(Some(202)));
    }

    #[test]
    fn parsed_head_budget_excludes_body_but_plaintext_wrapper_keeps_its_bound() {
        let mut input = b"HTTP/1.1 202 Accepted\r\nContent-Length: 20000\r\n\r\n".to_vec();
        let head_end = input.len();
        input.extend(std::iter::repeat_n(0xff, 20_000));
        assert_eq!(response(&input), Err(()));
        let parsed = response_head(&input)
            .expect("bounded head")
            .expect("final head");
        assert_eq!(parsed.consumed, head_end);
        assert_eq!(parsed.content_length, Some(20_000));

        let mut oversized = b"HTTP/1.1 202 Accepted\r\nX-Large: ".to_vec();
        oversized.extend(std::iter::repeat_n(b'a', 16_384));
        oversized.extend_from_slice(b"\r\n\r\n");
        assert_eq!(response_head(&oversized), Err(()));
    }

    #[test]
    fn final_headers_keep_the_existing_field_and_interim_bounds() {
        let mut many = b"HTTP/1.1 202 Accepted\r\n".to_vec();
        many.extend_from_slice(&b"X: y\r\n".repeat(65));
        many.extend_from_slice(b"\r\n");
        assert_eq!(response_head(&many), Err(()));
        let mut interim = b"HTTP/1.1 100 Continue\r\n\r\n".repeat(8);
        interim.extend_from_slice(b"HTTP/1.1 202 Accepted\r\n\r\n");
        assert_eq!(response(&interim), Ok(Some(202)));
    }
}
