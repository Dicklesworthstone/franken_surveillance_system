#![forbid(unsafe_code)]

use super::read_response;
use crate::notify::NotifyError;

fn fragmented(
    input: &[u8],
    fragment: usize,
    max_bytes: usize,
) -> Result<(u16, Vec<(String, String)>), NotifyError> {
    let mut offset = 0;
    read_response(max_bytes, |buffer| {
        let count = buffer.len().min(fragment).min(input.len() - offset);
        buffer[..count].copy_from_slice(&input[offset..offset + count]);
        offset += count;
        Ok(count)
    })
}

fn refused(input: &[u8], fragment: usize, limit: usize) {
    let error = fragmented(input, fragment, limit).expect_err("response must remain unresolved");
    assert!(!error.pre_send, "a malformed response cannot prove no send");
}

#[test]
fn informational_heads_wait_for_final_response_at_every_fragment_width() {
    let input = b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\nX-Request-Id: preliminary\r\n\r\nHTTP/1.1 202 Accepted\r\nContent-Length: 3\r\nX-Request-Id: final\r\n\r\nok!";
    for fragment in 1..=input.len() {
        let (status, headers) =
            fragmented(input, fragment, input.len()).expect("complete final response");
        assert_eq!(status, 202);
        assert_eq!(
            headers.iter().find(|(name, _)| name == "x-request-id"),
            Some(&("x-request-id".to_owned(), "final".to_owned()))
        );
        assert!(!headers.iter().any(|(_, value)| value == "preliminary"));
    }
    refused(b"HTTP/1.1 100 Continue\r\n\r\n", 1, 256);
}

#[test]
fn chunks_extensions_binary_data_and_trailers_complete_across_all_fragments() {
    let input = b"HTTP/1.1 202 Accepted\r\nTransfer-Encoding: chunked\r\nX-Request-Id: header\r\n\r\n3 ; first = \"a;\\\"b\"; flag\r\n\xff\x00!\r\n2;second=token\r\nok\r\n0;done\r\nX-Request-Id: trailer\r\nX-Trace: complete\r\n\r\n";
    for fragment in 1..=input.len() {
        let (status, headers) =
            fragmented(input, fragment, input.len()).expect("complete chunked response");
        assert_eq!(status, 202);
        assert_eq!(
            headers.iter().find(|(name, _)| name == "x-request-id"),
            Some(&("x-request-id".to_owned(), "header".to_owned()))
        );
        assert!(!headers.iter().any(|(_, value)| value == "trailer"));
        assert!(!headers.iter().any(|(name, _)| name == "x-trace"));
    }
}

#[test]
fn declared_body_and_chunked_body_never_accept_a_truncated_prefix() {
    for input in [
        b"HTTP/1.1 202 Accepted\r\nContent-Length: 5\r\n\r\nhello".as_slice(),
        b"HTTP/1.1 202 Accepted\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\nX-Trace: ok\r\n\r\n",
    ] {
        for end in 0..input.len() {
            refused(&input[..end], 1, input.len());
        }
        assert_eq!(
            fragmented(input, 1, input.len()).expect("complete response").0,
            202
        );
    }
}

#[test]
fn complete_wire_limit_counts_informational_heads_body_and_chunk_framing() {
    for input in [
        b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 202 Accepted\r\nContent-Length: 5\r\n\r\nhello".as_slice(),
        b"HTTP/1.1 202 Accepted\r\nTransfer-Encoding: chunked\r\n\r\n1\r\na\r\n1\r\nb\r\n0\r\nX-Trace: ok\r\n\r\n",
    ] {
        for fragment in [1, 7, 4096] {
            refused(input, fragment, input.len() - 1);
            assert!(fragmented(input, fragment, input.len()).is_ok());
        }
    }
    refused(
        b"HTTP/1.1 202 Accepted\r\nContent-Length: 64\r\n\r\n",
        4096,
        64,
    );
    refused(b"", 1, 0);
}

#[test]
fn response_body_can_exceed_the_head_budget_within_the_approved_total() {
    let mut input = b"HTTP/1.1 202 Accepted\r\nContent-Length: 20000\r\n\r\n".to_vec();
    input.extend(std::iter::repeat_n(0xff, 20_000));
    assert_eq!(
        fragmented(&input, 4096, input.len())
            .expect("bounded large body")
            .0,
        202
    );
}

#[test]
fn malformed_status_and_ambiguous_headers_never_establish_acceptance() {
    for input in [
        b"HTTP/1.1 +200 OK\r\n\r\n".as_slice(),
        b"HTTP/1.1 0200 OK\r\n\r\n",
        b"HTTP/1.1 600 Nope\r\n\r\n",
        b"HTTP/1.1 101 Upgrade\r\n\r\n",
        b"HTTP/2 200 OK\r\n\r\n",
        b"HTTP/1.1 200 OK\nX: y\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nBad Name: x\r\n\r\n",
        b"HTTP/1.1 200 OK\r\n Content-Length: 0\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nContent-Length: 0\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nTransfer-Encoding: chunked\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n",
        b"HTTP/1.0 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
        b"HTTP/1.1 100 Continue\r\nContent-Length: 0\r\n\r\nHTTP/1.1 200 OK\r\n\r\n",
        b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n",
    ] {
        for fragment in [1, 4096] {
            refused(input, fragment, 32 * 1024);
        }
    }
    let mut input = b"HTTP/1.1 100 Continue\r\n\r\n".repeat(9);
    input.extend_from_slice(b"HTTP/1.1 200 OK\r\n\r\n");
    refused(&input, 1, input.len());
}

#[test]
fn malformed_chunks_extensions_and_framing_trailers_remain_indeterminate() {
    let head = b"HTTP/1.1 202 Accepted\r\nTransfer-Encoding: chunked\r\n\r\n";
    for body in [
        b"+1\r\na\r\n0\r\n\r\n".as_slice(),
        b"z\r\na\r\n0\r\n\r\n",
        b"100000000000000000000000000000000\r\n",
        b"1\r\naXX0\r\n\r\n",
        b"1;=value\r\na\r\n0\r\n\r\n",
        b"1;name=\r\na\r\n0\r\n\r\n",
        b"1;name=\"unterminated\r\na\r\n0\r\n\r\n",
        b"1;name=\"bad\x7f\"\r\na\r\n0\r\n\r\n",
        b"1;name=\"ok\"suffix\r\na\r\n0\r\n\r\n",
        b"0\r\nContent-Length: 0\r\n\r\n",
        b"0\r\nTransfer-Encoding: chunked\r\n\r\n",
        b"0\r\nConnection: close\r\n\r\n",
        b"0\r\n X-Trace: folded\r\n\r\n",
        b"0\r\nX-Trace: bad\0value\r\n\r\n",
    ] {
        let input = [head.as_slice(), body].concat();
        for fragment in [1, 4096] {
            refused(&input, fragment, 32 * 1024);
        }
    }
    let input = [
        head.as_slice(),
        b"0\r\n",
        &b"X-Trace: t\r\n".repeat(65),
        b"\r\n",
    ]
    .concat();
    refused(&input, 1, input.len());
}

#[test]
fn no_content_and_reset_content_enforce_empty_framed_bodies() {
    for input in [
        b"HTTP/1.1 204 No Content\r\n\r\n".as_slice(),
        b"HTTP/1.1 205 Reset Content\r\nContent-Length: 0\r\n\r\n",
        b"HTTP/1.1 205 Reset Content\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        b"HTTP/1.1 304 Not Modified\r\nContent-Length: 999999\r\n\r\n",
    ] {
        assert!(fragmented(input, 1, input.len()).is_ok());
    }
    for input in [
        b"HTTP/1.1 205 Reset Content\r\nContent-Length: 1\r\n\r\na".as_slice(),
        b"HTTP/1.1 205 Reset Content\r\nTransfer-Encoding: chunked\r\n\r\n1\r\na\r\n0\r\n\r\n",
    ] {
        refused(input, 1, input.len());
    }
    for input in [
        b"HTTP/1.1 204 No Content\r\n\r\nunexpected".as_slice(),
        b"HTTP/1.1 205 Reset Content\r\n\r\nunexpected",
        b"HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\n\r\nunexpected",
        b"HTTP/1.1 202 Accepted\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nunexpected",
    ] {
        refused(input, input.len(), input.len());
    }
}

#[test]
fn unframed_reply_retains_head_only_acceptance_and_does_not_await_close() {
    let input = b"HTTP/1.1 202 Accepted\r\nX-Request-Id: relay\r\n\r\n";
    let mut offset = 0;
    let result = read_response(256, |buffer| {
        assert!(offset < input.len(), "must not read an unframed entity");
        let count = buffer.len().min(input.len() - offset);
        buffer[..count].copy_from_slice(&input[offset..offset + count]);
        offset += count;
        Ok(count)
    })
    .expect("head-only relay acceptance");
    assert_eq!(result.0, 202);
}
