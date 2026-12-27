//! Canonical content digests and a dependency-free SHA-256 reference implementation.

use core::fmt;
use core::str::FromStr;

use crate::{CanonicalDecode, CanonicalDecoder, CanonicalEncode, CanonicalEncoder, ContractError};

const SHA256_INITIAL: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

// Indexed inside the loop. Keep a single immutable copy even without optimizations.
static SHA256_ROUND: [u32; 64] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];

/// The algorithm named by a content digest.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum DigestAlgorithm {
    /// SHA-256, used by the reference kernel for canonical identities.
    Sha256,
    /// BLAKE3, accepted for interoperability with existing Franken artifacts.
    Blake3,
}

impl DigestAlgorithm {
    /// Returns the canonical lower-case algorithm name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sha256 => "sha256",
            Self::Blake3 => "blake3",
        }
    }
}

impl fmt::Display for DigestAlgorithm {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl FromStr for DigestAlgorithm {
    type Err = ContractError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "sha256" => Ok(Self::Sha256),
            "blake3" => Ok(Self::Blake3),
            _ => Err(ContractError::UnsupportedDigestAlgorithm),
        }
    }
}

impl CanonicalEncode for DigestAlgorithm {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        encoder.tag(match self {
            Self::Sha256 => 1,
            Self::Blake3 => 2,
        });
    }
}

impl CanonicalDecode for DigestAlgorithm {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        match decoder.tag()? {
            1 => Ok(Self::Sha256),
            2 => Ok(Self::Blake3),
            _ => Err(ContractError::UnsupportedDigestAlgorithm),
        }
    }
}

/// A 256-bit algorithm-qualified content digest.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct ContentDigest {
    algorithm: DigestAlgorithm,
    is_laboratory: bool,
    bytes: [u8; 32],
}

impl ContentDigest {
    /// Creates a digest from an algorithm and exact digest bytes.
    #[must_use]
    pub const fn new(algorithm: DigestAlgorithm, bytes: [u8; 32]) -> Self {
        Self {
            algorithm,
            is_laboratory: false,
            bytes,
        }
    }

    /// Creates a digest with explicit laboratory marker.
    #[must_use]
    pub const fn new_laboratory(algorithm: DigestAlgorithm, bytes: [u8; 32]) -> Self {
        Self {
            algorithm,
            is_laboratory: true,
            bytes,
        }
    }

    /// Returns whether this content digest carries a quarantined laboratory evidence marker.
    #[must_use]
    pub const fn is_laboratory(self) -> bool {
        self.is_laboratory
    }

    /// Sets or clears the laboratory evidence marker.
    #[must_use]
    pub const fn with_laboratory(mut self, is_laboratory: bool) -> Self {
        self.is_laboratory = is_laboratory;
        self
    }

    /// Computes the canonical SHA-256 digest of bytes.
    #[must_use]
    pub fn sha256(bytes: &[u8]) -> Self {
        Self::new(DigestAlgorithm::Sha256, sha256(bytes))
    }

    /// Computes the canonical SHA-256 digest of bytes, returning an error on overflow.
    pub fn try_sha256(bytes: &[u8]) -> Result<Self, ContractError> {
        let digest_bytes = Sha256Hasher::digest(bytes)?;
        Ok(Self::new(DigestAlgorithm::Sha256, digest_bytes))
    }

    /// Parses `sha256:<64 lower-case hex>` or `blake3:<64 lower-case hex>`.
    pub fn parse(value: impl AsRef<str>) -> Result<Self, ContractError> {
        value.as_ref().parse()
    }

    /// Returns the named digest algorithm.
    #[must_use]
    pub const fn algorithm(self) -> DigestAlgorithm {
        self.algorithm
    }

    /// Returns the raw 32-byte digest.
    #[must_use]
    pub const fn bytes(self) -> [u8; 32] {
        self.bytes
    }

    /// Renders the canonical algorithm-qualified text form.
    #[must_use]
    pub fn to_text(self) -> String {
        let mut output = String::with_capacity(self.algorithm.as_str().len() + 65);
        output.push_str(self.algorithm.as_str());
        output.push(':');
        write_hex(&self.bytes, &mut output);
        output
    }
}

impl fmt::Display for ContentDigest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.algorithm.as_str())?;
        formatter.write_str(":")?;
        for byte in self.bytes {
            write!(formatter, "{byte:02x}")?;
        }
        Ok(())
    }
}

impl FromStr for ContentDigest {
    type Err = ContractError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let Some((algorithm_text, hex)) = value.split_once(':') else {
            return Err(ContractError::InvalidDigest);
        };
        let algorithm = match algorithm_text {
            "sha256" => DigestAlgorithm::Sha256,
            "blake3" => DigestAlgorithm::Blake3,
            _ => return Err(ContractError::UnsupportedDigestAlgorithm),
        };
        if hex.len() != 64 || !hex.bytes().all(is_lower_hex) {
            return Err(ContractError::InvalidDigest);
        }
        let mut bytes = [0_u8; 32];
        for (index, slot) in bytes.iter_mut().enumerate() {
            let offset = index * 2;
            let high = decode_nibble(hex.as_bytes()[offset]).ok_or(ContractError::InvalidDigest)?;
            let low =
                decode_nibble(hex.as_bytes()[offset + 1]).ok_or(ContractError::InvalidDigest)?;
            *slot = (high << 4) | low;
        }
        Ok(Self::new(algorithm, bytes))
    }
}

/// Incremental streaming SHA-256 hasher without heap allocations.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Sha256Hasher {
    state: [u32; 8],
    buffer: [u8; 64],
    buffer_len: usize,
    total_bytes: u64,
    overflowed: bool,
}

impl Default for Sha256Hasher {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha256Hasher {
    /// Maximum message byte length supported by SHA-256 (FIPS 180-4 specifies bit length `l < 2^64`).
    pub const MAX_MESSAGE_BYTES: u64 = (1_u64 << 61) - 1;

    /// Creates an incremental SHA-256 hasher initialized to FIPS 180-4 standard state.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: SHA256_INITIAL,
            buffer: [0_u8; 64],
            buffer_len: 0,
            total_bytes: 0,
            overflowed: false,
        }
    }

    /// Creates a hasher initialized with an explicit total byte count.
    ///
    /// This constructor enables deterministic testing of boundary conditions
    /// near the FIPS 180-4 message length limit (`2^61 - 1` bytes) without
    /// allocating exabytes of data.
    #[must_use]
    pub const fn with_total_bytes(total_bytes: u64) -> Self {
        let overflowed = total_bytes > Self::MAX_MESSAGE_BYTES;
        Self {
            state: SHA256_INITIAL,
            buffer: [0_u8; 64],
            buffer_len: 0,
            total_bytes,
            overflowed,
        }
    }

    /// Returns whether the hasher has encountered an arithmetic overflow in its length counter.
    #[must_use]
    pub const fn is_overflowed(&self) -> bool {
        self.overflowed
    }

    /// Returns the current total byte count tracked by the hasher.
    #[must_use]
    pub const fn total_bytes(&self) -> u64 {
        self.total_bytes
    }

    /// Feeds input bytes into the streaming hasher.
    pub fn update(&mut self, mut data: &[u8]) {
        if self.overflowed {
            return;
        }

        let data_len = data.len() as u64;
        match self.total_bytes.checked_add(data_len) {
            Some(new_total) if new_total <= Self::MAX_MESSAGE_BYTES => {
                self.total_bytes = new_total;
            }
            _ => {
                self.overflowed = true;
                return;
            }
        }

        if self.buffer_len > 0 {
            let to_fill = 64 - self.buffer_len;
            if data.len() < to_fill {
                self.buffer[self.buffer_len..self.buffer_len + data.len()].copy_from_slice(data);
                self.buffer_len += data.len();
                return;
            }
            self.buffer[self.buffer_len..64].copy_from_slice(&data[..to_fill]);
            process_block(&mut self.state, &self.buffer);
            self.buffer_len = 0;
            data = &data[to_fill..];
        }

        let (blocks, remainder) = data.as_chunks::<64>();
        for block in blocks {
            process_block(&mut self.state, block);
        }

        if !remainder.is_empty() {
            self.buffer[..remainder.len()].copy_from_slice(remainder);
            self.buffer_len = remainder.len();
        }
    }

    /// Finalizes the hash computation, applying FIPS 180-4 padding and returning the 32-byte digest.
    pub fn finalize(mut self) -> Result<[u8; 32], ContractError> {
        if self.overflowed || self.total_bytes > Self::MAX_MESSAGE_BYTES {
            return Err(ContractError::ArithmeticOverflow);
        }

        let bit_len = match self.total_bytes.checked_mul(8) {
            Some(bits) => bits,
            None => return Err(ContractError::ArithmeticOverflow),
        };
        let encoded_bit_len = bit_len.to_be_bytes();

        self.buffer[self.buffer_len] = 0x80;
        self.buffer_len += 1;

        if self.buffer_len > 56 {
            self.buffer[self.buffer_len..64].fill(0);
            process_block(&mut self.state, &self.buffer);
            self.buffer = [0_u8; 64];
            self.buffer_len = 0;
        }

        self.buffer[self.buffer_len..56].fill(0);
        self.buffer[56..64].copy_from_slice(&encoded_bit_len);
        process_block(&mut self.state, &self.buffer);

        let mut output = [0_u8; 32];
        for (index, word) in self.state.iter().enumerate() {
            let offset = index * 4;
            output[offset..offset + 4].copy_from_slice(&word.to_be_bytes());
        }
        Ok(output)
    }

    /// Computes the SHA-256 digest of input in one shot without heap allocations.
    pub fn digest(input: &[u8]) -> Result<[u8; 32], ContractError> {
        let mut hasher = Self::new();
        hasher.update(input);
        hasher.finalize()
    }

    /// Computes the SHA-256 digest of input in one shot, returning an error on overflow.
    pub fn try_digest(input: &[u8]) -> Result<[u8; 32], ContractError> {
        Self::digest(input)
    }

    fn finalize_in_memory(mut self) -> [u8; 32] {
        let bit_len = self.total_bytes.wrapping_mul(8);
        let encoded_bit_len = bit_len.to_be_bytes();

        self.buffer[self.buffer_len] = 0x80;
        self.buffer_len += 1;

        if self.buffer_len > 56 {
            self.buffer[self.buffer_len..64].fill(0);
            process_block(&mut self.state, &self.buffer);
            self.buffer = [0_u8; 64];
            self.buffer_len = 0;
        }

        self.buffer[self.buffer_len..56].fill(0);
        self.buffer[56..64].copy_from_slice(&encoded_bit_len);
        process_block(&mut self.state, &self.buffer);

        let mut output = [0_u8; 32];
        for (index, word) in self.state.iter().enumerate() {
            let offset = index * 4;
            output[offset..offset + 4].copy_from_slice(&word.to_be_bytes());
        }
        output
    }
}

/// Computes SHA-256 without native bindings, third-party crates, or heap allocations.
#[must_use]
pub fn sha256(input: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256Hasher::new();
    hasher.update(input);
    hasher.finalize_in_memory()
}

fn process_block(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut schedule = [0_u32; 64];
    let (words, _) = block.as_chunks::<4>();
    // A fixed-size block has exactly 16 input words. Carry the same
    // position into expansion without building a chain of iterators
    // for every block in unoptimized builds.
    let mut index = 0;
    while index < words.len() {
        schedule[index] = u32::from_be_bytes(words[index]);
        index += 1;
    }
    while index < schedule.len() {
        let s0 = schedule[index - 15].rotate_right(7)
            ^ schedule[index - 15].rotate_right(18)
            ^ (schedule[index - 15] >> 3);
        let s1 = schedule[index - 2].rotate_right(17)
            ^ schedule[index - 2].rotate_right(19)
            ^ (schedule[index - 2] >> 10);
        schedule[index] = schedule[index - 16]
            .wrapping_add(s0)
            .wrapping_add(schedule[index - 7])
            .wrapping_add(s1);
        index += 1;
    }

    let mut a = state[0];
    let mut b = state[1];
    let mut c = state[2];
    let mut d = state[3];
    let mut e = state[4];
    let mut f = state[5];
    let mut g = state[6];
    let mut h = state[7];

    let mut index = 0;
    while index < schedule.len() {
        let sum1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let choice = (e & f) ^ ((!e) & g);
        let temporary1 = h
            .wrapping_add(sum1)
            .wrapping_add(choice)
            .wrapping_add(SHA256_ROUND[index])
            .wrapping_add(schedule[index]);
        let sum0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let majority = (a & b) ^ (a & c) ^ (b & c);
        let temporary2 = sum0.wrapping_add(majority);

        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(temporary1);
        d = c;
        c = b;
        b = a;
        a = temporary1.wrapping_add(temporary2);
        index += 1;
    }

    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
    state[5] = state[5].wrapping_add(f);
    state[6] = state[6].wrapping_add(g);
    state[7] = state[7].wrapping_add(h);
}

fn is_lower_hex(byte: u8) -> bool {
    byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)
}

fn decode_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

fn write_hex(bytes: &[u8], output: &mut String) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for byte in bytes {
        output.push(char::from(HEX[usize::from(byte >> 4)]));
        output.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_matches_public_vectors() {
        assert_eq!(
            ContentDigest::sha256(b"").to_text(),
            "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            ContentDigest::sha256(b"abc").to_text(),
            "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            ContentDigest::sha256(b"message digest").to_text(),
            "sha256:f7846f55cf23e14eebeab5b4e1550cad5b509e3348fbc4efa3a1413d393cb650"
        );
        assert_eq!(
            ContentDigest::sha256(&[b'a'; 64]).to_text(),
            "sha256:ffe054fe7ae0cb6dc65c3af9b61d5209f439851db43d0ba5997337df154668eb"
        );
        assert_eq!(
            ContentDigest::sha256(&[b'a'; 65]).to_text(),
            "sha256:635361c48bb9eab14198e76ea8ab7f1a41685d6ad62aa9146d301d4f17eb0ae0"
        );
        assert_eq!(
            ContentDigest::sha256(&[b'a'; 128]).to_text(),
            "sha256:6836cf13bac400e9105071cd6af47084dfacad4e5e302c94bfed24e013afb73e"
        );
    }

    #[test]
    fn digest_parser_rejects_noncanonical_hex() {
        assert_eq!(
            ContentDigest::parse(
                "sha256:BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD"
            ),
            Err(ContractError::InvalidDigest)
        );
    }
}
