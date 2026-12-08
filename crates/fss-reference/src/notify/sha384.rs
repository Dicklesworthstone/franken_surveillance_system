#![forbid(unsafe_code)]
//! First-party pure-Rust FIPS 180-4 SHA-384, HMAC-SHA-384, and RFC 5869 HKDF-SHA-384
//! (plus SHA-512 convenience re-exports).
//!
//! Used for `TLS_AES_256_GCM_SHA384` (`0x1302`), `ecdsa_secp384r1_sha384` (`0x0503`),
//! `rsa_pss_rsae_sha384` (`0x0805`), `rsa_pss_rsae_sha512` (`0x0806`),
//! `sha384WithRSAEncryption`, and `sha512WithRSAEncryption`.
//! Streaming hasher state, compression schedule words, HMAC pads/outputs, and HKDF derived
//! outputs are zeroized on drop via [`Zeroize`] and [`Zeroizing`].
//!
//! Semantic plane: "support" (notification TLS cryptography helper).

use core::fmt;

use zeroize::{Zeroize, Zeroizing};

pub use super::ed25519::Sha512Hasher;

/// Output byte length of FIPS 180-4 SHA-384 (`384 / 8`).
pub const SHA384_DIGEST_LEN: usize = 48;
/// Compression block byte length of SHA-384 and SHA-512 (`1024 / 8`).
pub const SHA384_BLOCK_LEN: usize = 128;
/// Maximum RFC 5869 HKDF-SHA-384 expand output length (`255 * 48`).
pub const HKDF_SHA384_MAX_OUTPUT_LEN: usize = 255 * SHA384_DIGEST_LEN;

/// FIPS 180-4 §5.3.4 SHA-384 initial state constants.
const SHA384_IV: [u64; 8] = [
    0xcbbb_9d5d_c105_9ed8,
    0x629a_292a_367c_d507,
    0x9159_015a_3070_dd17,
    0x152f_ecd8_f70e_5939,
    0x6733_2667_ffc0_0b31,
    0x8eb4_4a87_6858_1511,
    0xdb0c_2e0d_64f9_8fa7,
    0x47b5_481d_befa_4fa4,
];

/// FIPS 180-4 §4.2.3 SHA-384 / SHA-512 round constants.
const SHA512_K: [u64; 80] = [
    0x428a_2f98_d728_ae22,
    0x7137_4491_23ef_65cd,
    0xb5c0_fbcf_ec4d_3b2f,
    0xe9b5_dba5_8189_dbbc,
    0x3956_c25b_f348_b538,
    0x59f1_11f1_b605_d019,
    0x923f_82a4_af19_4f9b,
    0xab1c_5ed5_da6d_8118,
    0xd807_aa98_a303_0242,
    0x1283_5b01_4570_6fbe,
    0x2431_85be_4ee4_b28c,
    0x550c_7dc3_d5ff_b4e2,
    0x72be_5d74_f27b_896f,
    0x80de_b1fe_3b16_96b1,
    0x9bdc_06a7_25c7_1235,
    0xc19b_f174_cf69_2694,
    0xe49b_69c1_9ef1_4ad2,
    0xefbe_4786_384f_25e3,
    0x0fc1_9dc6_8b8c_d5b5,
    0x240c_a1cc_77ac_9c65,
    0x2de9_2c6f_592b_0275,
    0x4a74_84aa_6ea6_e483,
    0x5cb0_a9dc_bd41_fbd4,
    0x76f9_88da_8311_53b5,
    0x983e_5152_ee66_dfab,
    0xa831_c66d_2db4_3210,
    0xb003_27c8_98fb_213f,
    0xbf59_7fc7_beef_0ee4,
    0xc6e0_0bf3_3da8_8fc2,
    0xd5a7_9147_930a_a725,
    0x06ca_6351_e003_826f,
    0x1429_2967_0a0e_6e70,
    0x27b7_0a85_46d2_2ffc,
    0x2e1b_2138_5c26_c926,
    0x4d2c_6dfc_5ac4_2aed,
    0x5338_0d13_9d95_b3df,
    0x650a_7354_8baf_63de,
    0x766a_0abb_3c77_b2a8,
    0x81c2_c92e_47ed_aee6,
    0x9272_2c85_1482_353b,
    0xa2bf_e8a1_4cf1_0364,
    0xa81a_664b_bc42_3001,
    0xc24b_8b70_d0f8_9791,
    0xc76c_51a3_0654_be30,
    0xd192_e819_d6ef_5218,
    0xd699_0624_5565_a910,
    0xf40e_3585_5771_202a,
    0x106a_a070_32bb_d1b8,
    0x19a4_c116_b8d2_d0c8,
    0x1e37_6c08_5141_ab53,
    0x2748_774c_df8e_eb99,
    0x34b0_bcb5_e19b_48a8,
    0x391c_0cb3_c5c9_5a63,
    0x4ed8_aa4a_e341_8acb,
    0x5b9c_ca4f_7763_e373,
    0x682e_6ff3_d6b2_b8a3,
    0x748f_82ee_5def_b2fc,
    0x78a5_636f_4317_2f60,
    0x84c8_7814_a1f0_ab72,
    0x8cc7_0208_1a64_39ec,
    0x90be_fffa_2363_1e28,
    0xa450_6ceb_de82_bde9,
    0xbef9_a3f7_b2c6_7915,
    0xc671_78f2_e372_532b,
    0xca27_3ece_ea26_619c,
    0xd186_b8c7_21c0_c207,
    0xeada_7dd6_cde0_eb1e,
    0xf57d_4f7f_ee6e_d178,
    0x06f0_67aa_7217_6fba,
    0x0a63_7dc5_a2c8_98a6,
    0x113f_9804_bef9_0dae,
    0x1b71_0b35_131c_471b,
    0x28db_77f5_2304_7d84,
    0x32ca_ab7b_40c7_2493,
    0x3c9e_be0a_15c9_bebc,
    0x431d_67c4_9c10_0d4c,
    0x4cc5_d4be_cb3e_42b6,
    0x597f_299c_fc65_7e2a,
    0x5fcb_6fab_3ad6_faec,
    0x6c44_198c_4a47_5817,
];

/// Errors returned by HKDF-SHA-384 derivation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Sha384Error {
    /// Requested HKDF-Expand output exceeds RFC 5869 limit (`255 * 48` bytes).
    OutputTooLong,
}

impl fmt::Display for Sha384Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OutputTooLong => {
                f.write_str("HKDF-SHA-384 requested output exceeds 255 * 48 bytes")
            }
        }
    }
}

impl std::error::Error for Sha384Error {}

/// Maximum message byte length defined by FIPS 180-4 SHA-384 (`l < 2^128` bits).
pub const SHA384_MAX_MESSAGE_BYTES: u128 = (1_u128 << 125) - 1;

/// Pure-Rust FIPS 180-4 SHA-384 streaming hasher (state and block buffer zeroized on drop).
#[derive(Clone)]
pub struct Sha384Hasher {
    state: [u64; 8],
    buffer: [u8; SHA384_BLOCK_LEN],
    buffer_len: usize,
    total_len: u128,
}

impl Drop for Sha384Hasher {
    fn drop(&mut self) {
        self.state.zeroize();
        self.buffer.zeroize();
        self.buffer_len = 0;
        self.total_len = 0;
    }
}

impl Default for Sha384Hasher {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha384Hasher {
    /// Initializes a new FIPS 180-4 SHA-384 hasher.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: SHA384_IV,
            buffer: [0_u8; SHA384_BLOCK_LEN],
            buffer_len: 0,
            total_len: 0,
        }
    }

    /// Absorbs `data` into the running SHA-384 digest state.
    ///
    /// This API is infallible; callers must keep total absorbed length within the FIPS 180-4
    /// domain (`<= SHA384_MAX_MESSAGE_BYTES`, `2^125 - 1` bytes). Beyond that unreachable limit,
    /// `total_len` saturates cleanly without panicking.
    pub fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.saturating_add(data.len() as u128);
        if self.buffer_len > 0 {
            let need = SHA384_BLOCK_LEN - self.buffer_len;
            if data.len() < need {
                self.buffer[self.buffer_len..self.buffer_len + data.len()].copy_from_slice(data);
                self.buffer_len += data.len();
                return;
            }
            self.buffer[self.buffer_len..SHA384_BLOCK_LEN].copy_from_slice(&data[..need]);
            compress_block(&mut self.state, &self.buffer);
            self.buffer_len = 0;
            data = &data[need..];
        }
        let (blocks, rem) = data.as_chunks::<SHA384_BLOCK_LEN>();
        for block in blocks {
            compress_block(&mut self.state, block);
        }
        if !rem.is_empty() {
            self.buffer[..rem.len()].copy_from_slice(rem);
            self.buffer_len = rem.len();
        }
    }

    /// Finalizes the streaming state and returns the 48-byte SHA-384 digest.
    ///
    /// Assumes total absorbed length is within `SHA384_MAX_MESSAGE_BYTES` (`2^125 - 1` bytes);
    /// internal state and the staging block buffer are zeroized when `self` is dropped.
    #[must_use]
    pub fn finalize(mut self) -> [u8; SHA384_DIGEST_LEN] {
        let bit_len = self.total_len.wrapping_mul(8);
        self.buffer[self.buffer_len] = 0x80;
        self.buffer_len += 1;
        if self.buffer_len > 112 {
            self.buffer[self.buffer_len..SHA384_BLOCK_LEN].fill(0);
            compress_block(&mut self.state, &self.buffer);
            self.buffer = [0_u8; SHA384_BLOCK_LEN];
            self.buffer_len = 0;
        }
        self.buffer[self.buffer_len..112].fill(0);
        self.buffer[112..SHA384_BLOCK_LEN].copy_from_slice(&bit_len.to_be_bytes());
        compress_block(&mut self.state, &self.buffer);

        let mut out = [0_u8; SHA384_DIGEST_LEN];
        for (idx, word) in self.state.iter().take(6).enumerate() {
            out[idx * 8..idx * 8 + 8].copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    /// Computes one-shot SHA-384 over `input`.
    #[must_use]
    pub fn digest(input: &[u8]) -> [u8; SHA384_DIGEST_LEN] {
        let mut h = Self::new();
        h.update(input);
        h.finalize()
    }
}

/// Computes one-shot FIPS 180-4 SHA-384 over `input`.
#[must_use]
pub fn sha384(input: &[u8]) -> [u8; SHA384_DIGEST_LEN] {
    Sha384Hasher::digest(input)
}

/// Computes one-shot FIPS 180-4 SHA-512 over `input`.
#[must_use]
pub fn sha512(input: &[u8]) -> [u8; 64] {
    Sha512Hasher::digest(input)
}

/// Computes RFC 2104 HMAC-SHA-384 with zeroized internal key pads and output digest.
#[must_use]
pub fn hmac_sha384(key: &[u8], data: &[u8]) -> Zeroizing<[u8; SHA384_DIGEST_LEN]> {
    let mut key_block = Zeroizing::new([0_u8; SHA384_BLOCK_LEN]);
    if key.len() > SHA384_BLOCK_LEN {
        let hashed = Zeroizing::new(sha384(key));
        key_block[..SHA384_DIGEST_LEN].copy_from_slice(&*hashed);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = Zeroizing::new([0x36_u8; SHA384_BLOCK_LEN]);
    let mut opad = Zeroizing::new([0x5c_u8; SHA384_BLOCK_LEN]);
    for i in 0..SHA384_BLOCK_LEN {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }

    let mut inner = Sha384Hasher::new();
    inner.update(&*ipad);
    inner.update(data);
    let inner_digest = Zeroizing::new(inner.finalize());

    let mut outer = Sha384Hasher::new();
    outer.update(&*opad);
    outer.update(&*inner_digest);
    Zeroizing::new(outer.finalize())
}

/// Computes RFC 5869 `HKDF-Extract` using SHA-384.
#[must_use]
pub fn hkdf_sha384_extract(salt: &[u8], ikm: &[u8]) -> Zeroizing<[u8; SHA384_DIGEST_LEN]> {
    let zero_salt = [0_u8; SHA384_DIGEST_LEN];
    let effective_salt = if salt.is_empty() {
        &zero_salt[..]
    } else {
        salt
    };
    hmac_sha384(effective_salt, ikm)
}

/// Computes RFC 5869 `HKDF-Expand` using SHA-384, returning zeroized output key material.
pub fn hkdf_sha384_expand(
    prk: &[u8; SHA384_DIGEST_LEN],
    info: &[u8],
    len: usize,
) -> Result<Zeroizing<Vec<u8>>, Sha384Error> {
    if len > HKDF_SHA384_MAX_OUTPUT_LEN {
        return Err(Sha384Error::OutputTooLong);
    }
    let mut okm = Zeroizing::new(Vec::with_capacity(len));
    if len == 0 {
        return Ok(okm);
    }
    let blocks = len.div_ceil(SHA384_DIGEST_LEN);
    let mut prev = Zeroizing::new([0_u8; SHA384_DIGEST_LEN]);
    let mut has_prev = false;
    let mut input = Zeroizing::new(Vec::with_capacity(SHA384_DIGEST_LEN + info.len() + 1));

    for counter in 1..=blocks {
        input.clear();
        if has_prev {
            input.extend_from_slice(&*prev);
        }
        input.extend_from_slice(info);
        input.push(counter as u8);
        prev = hmac_sha384(prk, &input);
        has_prev = true;
        let take = (len - okm.len()).min(SHA384_DIGEST_LEN);
        okm.extend_from_slice(&prev[..take]);
    }
    Ok(okm)
}

fn compress_block(state: &mut [u64; 8], block: &[u8; SHA384_BLOCK_LEN]) {
    let mut w = Zeroizing::new([0_u64; 80]);
    let (chunks, _) = block.as_chunks::<8>();
    for (slot, chunk) in w.iter_mut().take(16).zip(chunks) {
        *slot = u64::from_be_bytes(*chunk);
    }
    for i in 16..80 {
        let s0 = w[i - 15].rotate_right(1) ^ w[i - 15].rotate_right(8) ^ (w[i - 15] >> 7);
        let s1 = w[i - 2].rotate_right(19) ^ w[i - 2].rotate_right(61) ^ (w[i - 2] >> 6);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }

    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for i in 0..80 {
        let s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
        let ch = (e & f) ^ ((!e) & g);
        let temp1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(SHA512_K[i])
            .wrapping_add(w[i]);
        let s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let temp2 = s0.wrapping_add(maj);

        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(temp1);
        d = c;
        c = b;
        b = a;
        a = temp1.wrapping_add(temp2);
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
