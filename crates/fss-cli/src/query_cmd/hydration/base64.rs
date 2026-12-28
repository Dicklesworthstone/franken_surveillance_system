#![forbid(unsafe_code)]
//! Pure-Rust RFC 4648 standard Base64 codec (zero third-party dependencies).

use super::HydrationError;

/// Pure-Rust RFC 4648 standard Base64 encoder (zero third-party dependencies).
#[must_use]
pub fn encode_base64(input: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut output = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let a = chunk[0];
        let b = chunk.get(1).copied().unwrap_or(0);
        let c = chunk.get(2).copied().unwrap_or(0);
        output.push(char::from(ALPHABET[usize::from(a >> 2)]));
        output.push(char::from(ALPHABET[usize::from(((a & 3) << 4) | (b >> 4))]));
        output.push(if chunk.len() > 1 {
            char::from(ALPHABET[usize::from(((b & 15) << 2) | (c >> 6))])
        } else {
            '='
        });
        output.push(if chunk.len() > 2 {
            char::from(ALPHABET[usize::from(c & 63)])
        } else {
            '='
        });
    }
    output
}

/// Pure-Rust RFC 4648 standard Base64 decoder (strict padding and canonical trailing bits).
pub fn decode_base64(input: &str) -> Result<Vec<u8>, HydrationError> {
    fss_core::contract_basis::media_hydration::decode_base64(input)
        .map_err(|why| HydrationError::InvalidRequest(why.to_owned()))
}
