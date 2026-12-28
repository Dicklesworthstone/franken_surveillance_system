#![forbid(unsafe_code)]
//! One RFC 4648 decoder for the media renderer and the independent response reader.

/// Decode standard Base64, requiring canonical padding and zero unused bits.
/// The caller bounds the input before allocating the result.
pub fn decode_base64(input: &str) -> Result<Vec<u8>, &'static str> {
    let (chunks, rest) = input.as_bytes().as_chunks::<4>();
    if !rest.is_empty() {
        return Err("base64 input length must be a multiple of four");
    }
    let value = |byte: u8| match byte {
        b'A'..=b'Z' => Ok(byte - b'A'),
        b'a'..=b'z' => Ok(byte - b'a' + 26),
        b'0'..=b'9' => Ok(byte - b'0' + 52),
        b'+' => Ok(62),
        b'/' => Ok(63),
        _ => Err("invalid base64 character"),
    };
    let mut out = Vec::with_capacity(chunks.len() * 3);
    for (i, &[a, b, c, d]) in chunks.iter().enumerate() {
        let (a, b) = (value(a)?, value(b)?);
        let last = i + 1 == chunks.len();
        out.push((a << 2) | (b >> 4));
        if c == b'=' {
            if !last || d != b'=' || (b & 15) != 0 {
                return Err("malformed base64 padding");
            }
            break;
        }
        let c = value(c)?;
        out.push((b << 4) | (c >> 2));
        if d == b'=' {
            if !last {
                return Err("malformed base64 padding");
            }
            if (c & 3) != 0 {
                return Err("non-canonical base64 trailing bits");
            }
            break;
        }
        out.push((c << 6) | value(d)?);
    }
    Ok(out)
}
