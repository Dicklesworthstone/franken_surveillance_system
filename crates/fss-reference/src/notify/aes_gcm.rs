#![forbid(unsafe_code)]
//! First-party pure-Rust zero-`unsafe` FIPS 197 AES-128 / AES-256 and NIST SP 800-38D
//! Galois/Counter Mode (`AES-128-GCM`, `AES-256-GCM`) AEAD for RFC 8446 TLS 1.3.
//!
//! Uses branchless algebraic $GF(2^8)$ S-box evaluation (zero secret-dependent lookup tables),
//! branchless $GF(2^{128})$ GHASH multiplication, [`Zeroizing`] round keys and subkeys, and
//! constant-time tag verification via [`fss_vault::constant_time_eq`].
//!
//! Semantic plane: "support" (notification TLS cryptography helper).

use core::fmt;

use fss_vault::constant_time_eq;
use zeroize::Zeroizing;

/// Authentication tag length in bytes for AES-GCM (`128` bits).
pub const AES_GCM_TAG_LEN: usize = 16;
/// Standard 96-bit nonce length in bytes for TLS 1.3 AES-GCM.
pub const AES_GCM_NONCE_LEN: usize = 12;
/// Maximum permitted single-message length per NIST SP 800-38D §5.2.1.1 (`2^36 - 32` bytes).
const MAX_GCM_PLAINTEXT_BYTES: u64 = (1_u64 << 36) - 32;
/// GCM field reduction constant for `x^128 + x^7 + x^2 + x + 1` in reflected bit order.
const GHASH_POLY_R: u128 = 0xe100_0000_0000_0000_0000_0000_0000_0000;

/// Round constants for AES key expansion (`Rcon[1..=10]`).
const RCON: [u8; 10] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];

/// Errors returned by AES-128-GCM / AES-256-GCM encryption or decryption.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AesGcmError {
    /// Input plaintext, ciphertext, or AAD exceeds NIST SP 800-38D bounds.
    InputTooLarge,
    /// Ciphertext is shorter than the 16-byte authentication tag or tag check failed.
    AuthenticationFailed,
}

impl fmt::Display for AesGcmError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InputTooLarge => f.write_str("AES-GCM input exceeds maximum length"),
            Self::AuthenticationFailed => f.write_str("AES-GCM authentication failed"),
        }
    }
}

impl std::error::Error for AesGcmError {}

/// FIPS 197 AES-128 in NIST SP 800-38D GCM mode (`TLS_AES_128_GCM_SHA256`, `0x1301`).
pub struct Aes128Gcm {
    round_keys: Zeroizing<[[u8; 16]; 11]>,
    ghash_h: Zeroizing<u128>,
}

impl fmt::Debug for Aes128Gcm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Aes128Gcm([REDACTED])")
    }
}

impl Aes128Gcm {
    /// Expands a 16-byte AES-128 key and derives the zeroized GHASH subkey `H = AES_K(0)`.
    #[must_use]
    pub fn new(key: &[u8; 16]) -> Self {
        let round_keys = expand_key_128(key);
        let h_block = Zeroizing::new(aes_encrypt_block(&*round_keys, &[0_u8; 16]));
        let ghash_h = Zeroizing::new(u128::from_be_bytes(*h_block));
        Self {
            round_keys,
            ghash_h,
        }
    }

    /// Encrypts `plaintext` with `aad` and 96-bit `nonce`, returning `ciphertext || tag`.
    pub fn encrypt(
        &self,
        nonce: &[u8; AES_GCM_NONCE_LEN],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, AesGcmError> {
        gcm_encrypt(&*self.round_keys, *self.ghash_h, nonce, aad, plaintext)
    }

    /// Authenticates and decrypts `ciphertext_and_tag` (`ciphertext || 16-byte tag`).
    ///
    /// Tag verification executes before decryption so unauthenticated bytes are never emitted.
    pub fn decrypt(
        &self,
        nonce: &[u8; AES_GCM_NONCE_LEN],
        aad: &[u8],
        ciphertext_and_tag: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, AesGcmError> {
        gcm_decrypt(
            &*self.round_keys,
            *self.ghash_h,
            nonce,
            aad,
            ciphertext_and_tag,
        )
    }
}

/// FIPS 197 AES-256 in NIST SP 800-38D GCM mode (`TLS_AES_256_GCM_SHA384`, `0x1302`).
pub struct Aes256Gcm {
    round_keys: Zeroizing<[[u8; 16]; 15]>,
    ghash_h: Zeroizing<u128>,
}

impl fmt::Debug for Aes256Gcm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Aes256Gcm([REDACTED])")
    }
}

impl Aes256Gcm {
    /// Expands a 32-byte AES-256 key and derives the zeroized GHASH subkey `H = AES_K(0)`.
    #[must_use]
    pub fn new(key: &[u8; 32]) -> Self {
        let round_keys = expand_key_256(key);
        let h_block = Zeroizing::new(aes_encrypt_block(&*round_keys, &[0_u8; 16]));
        let ghash_h = Zeroizing::new(u128::from_be_bytes(*h_block));
        Self {
            round_keys,
            ghash_h,
        }
    }

    /// Encrypts `plaintext` with `aad` and 96-bit `nonce`, returning `ciphertext || tag`.
    pub fn encrypt(
        &self,
        nonce: &[u8; AES_GCM_NONCE_LEN],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, AesGcmError> {
        gcm_encrypt(&*self.round_keys, *self.ghash_h, nonce, aad, plaintext)
    }

    /// Authenticates and decrypts `ciphertext_and_tag` (`ciphertext || 16-byte tag`).
    ///
    /// Tag verification executes before decryption so unauthenticated bytes are never emitted.
    pub fn decrypt(
        &self,
        nonce: &[u8; AES_GCM_NONCE_LEN],
        aad: &[u8],
        ciphertext_and_tag: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, AesGcmError> {
        gcm_decrypt(
            &*self.round_keys,
            *self.ghash_h,
            nonce,
            aad,
            ciphertext_and_tag,
        )
    }
}

fn check_gcm_lengths(aad_len: usize, data_len: usize) -> Result<(u64, u64), AesGcmError> {
    let data_u64 = u64::try_from(data_len).map_err(|_| AesGcmError::InputTooLarge)?;
    if data_u64 > MAX_GCM_PLAINTEXT_BYTES {
        return Err(AesGcmError::InputTooLarge);
    }
    let aad_bits = u64::try_from(aad_len)
        .ok()
        .and_then(|n| n.checked_mul(8))
        .ok_or(AesGcmError::InputTooLarge)?;
    let data_bits = data_u64.checked_mul(8).ok_or(AesGcmError::InputTooLarge)?;
    Ok((aad_bits, data_bits))
}

fn build_j0(nonce: &[u8; AES_GCM_NONCE_LEN]) -> [u8; 16] {
    let mut j0 = [0_u8; 16];
    j0[..12].copy_from_slice(nonce);
    j0[15] = 1;
    j0
}

fn inc32(counter: &mut [u8; 16]) {
    let ctr = u32::from_be_bytes([counter[12], counter[13], counter[14], counter[15]]);
    counter[12..16].copy_from_slice(&ctr.wrapping_add(1).to_be_bytes());
}

fn gcm_encrypt(
    round_keys: &[[u8; 16]],
    ghash_h: u128,
    nonce: &[u8; AES_GCM_NONCE_LEN],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, AesGcmError> {
    let (aad_bits, ct_bits) = check_gcm_lengths(aad.len(), plaintext.len())?;
    let j0 = build_j0(nonce);
    let mut counter = j0;
    inc32(&mut counter);

    let out_len = plaintext
        .len()
        .checked_add(AES_GCM_TAG_LEN)
        .ok_or(AesGcmError::InputTooLarge)?;
    let mut out = Vec::with_capacity(out_len);
    out.extend_from_slice(plaintext);
    gctr_xor(round_keys, &mut counter, &mut out);

    let tag = compute_tag(round_keys, ghash_h, &j0, aad, &out, aad_bits, ct_bits);
    out.extend_from_slice(&tag);
    Ok(out)
}

fn gcm_decrypt(
    round_keys: &[[u8; 16]],
    ghash_h: u128,
    nonce: &[u8; AES_GCM_NONCE_LEN],
    aad: &[u8],
    ciphertext_and_tag: &[u8],
) -> Result<Zeroizing<Vec<u8>>, AesGcmError> {
    if ciphertext_and_tag.len() < AES_GCM_TAG_LEN {
        return Err(AesGcmError::AuthenticationFailed);
    }
    let split = ciphertext_and_tag.len() - AES_GCM_TAG_LEN;
    let (ciphertext, tag) = ciphertext_and_tag.split_at(split);
    let (aad_bits, ct_bits) = check_gcm_lengths(aad.len(), ciphertext.len())?;

    let j0 = build_j0(nonce);
    let expected = compute_tag(
        round_keys, ghash_h, &j0, aad, ciphertext, aad_bits, ct_bits,
    );
    if !constant_time_eq(&expected, tag) {
        return Err(AesGcmError::AuthenticationFailed);
    }

    let mut counter = j0;
    inc32(&mut counter);
    let mut plain = Zeroizing::new(ciphertext.to_vec());
    gctr_xor(round_keys, &mut counter, &mut plain);
    Ok(plain)
}

fn gctr_xor(round_keys: &[[u8; 16]], counter: &mut [u8; 16], data: &mut [u8]) {
    let mut keystream = Zeroizing::new([0_u8; 16]);
    for chunk in data.chunks_mut(16) {
        *keystream = aes_encrypt_block(round_keys, counter);
        inc32(counter);
        for (dst, &ks) in chunk.iter_mut().zip(keystream.iter()) {
            *dst ^= ks;
        }
    }
}

fn compute_tag(
    round_keys: &[[u8; 16]],
    ghash_h: u128,
    j0: &[u8; 16],
    aad: &[u8],
    ciphertext: &[u8],
    aad_bits: u64,
    ct_bits: u64,
) -> [u8; AES_GCM_TAG_LEN] {
    let mut acc = 0_u128;
    ghash_update(&mut acc, ghash_h, aad);
    ghash_update(&mut acc, ghash_h, ciphertext);
    let len_block = (u128::from(aad_bits) << 64) | u128::from(ct_bits);
    acc = ghash_mul(acc ^ len_block, ghash_h);
    let j0_mask = Zeroizing::new(aes_encrypt_block(round_keys, j0));
    (acc ^ u128::from_be_bytes(*j0_mask)).to_be_bytes()
}

fn ghash_update(acc: &mut u128, h: u128, data: &[u8]) {
    let (blocks, rem) = data.as_chunks::<16>();
    for block in blocks {
        *acc = ghash_mul(*acc ^ u128::from_be_bytes(*block), h);
    }
    if !rem.is_empty() {
        let mut padded = [0_u8; 16];
        padded[..rem.len()].copy_from_slice(rem);
        *acc = ghash_mul(*acc ^ u128::from_be_bytes(padded), h);
    }
}

/// Branchless NIST SP 800-38D §6.3 multiplication in `GF(2^128)`.
#[inline]
fn ghash_mul(x: u128, y: u128) -> u128 {
    let mut z = 0_u128;
    let mut v = y;
    for i in 0..128 {
        let x_bit = (x >> (127 - i)) & 1;
        z ^= v & 0_u128.wrapping_sub(x_bit);
        let v_lsb = v & 1;
        v = (v >> 1) ^ (GHASH_POLY_R & 0_u128.wrapping_sub(v_lsb));
    }
    z
}

/// Branchless multiplication in AES field `GF(2^8) = GF(2)[x] / (x^8 + x^4 + x^3 + x + 1)`.
#[inline]
const fn gf256_mul(mut a: u8, mut b: u8) -> u8 {
    let mut acc = 0_u8;
    let mut i = 0;
    while i < 8 {
        let mask_b = 0_u8.wrapping_sub(b & 1);
        acc ^= a & mask_b;
        let hi = a >> 7;
        a = (a << 1) ^ (0_u8.wrapping_sub(hi) & 0x1b);
        b >>= 1;
        i += 1;
    }
    acc
}

/// Constant-time algebraic FIPS 197 AES SubBytes S-box (`0 -> 0x63`, else `aff(x^{-1})`).
#[inline]
pub(crate) const fn aes_sbox_ct(x: u8) -> u8 {
    // Compute x^254 in GF(2^8) using addition chain (maps 0 -> 0 and nonzero x -> x^-1):
    // 254 = 2 + 4 + 8 + 16 + 32 + 64 + 128
    let x2 = gf256_mul(x, x);
    let x3 = gf256_mul(x2, x);
    let x6 = gf256_mul(x3, x3);
    let x12 = gf256_mul(x6, x6);
    let x14 = gf256_mul(x12, x2);
    let x15 = gf256_mul(x14, x);
    let x30 = gf256_mul(x15, x15);
    let x60 = gf256_mul(x30, x30);
    let x120 = gf256_mul(x60, x60);
    let x240 = gf256_mul(x120, x120);
    let inv = gf256_mul(x240, x14);

    // FIPS 197 §5.1.1 affine transform over GF(2)
    inv ^ inv.rotate_left(1) ^ inv.rotate_left(2) ^ inv.rotate_left(3) ^ inv.rotate_left(4) ^ 0x63
}

#[inline]
const fn xtime(a: u8) -> u8 {
    (a << 1) ^ (0_u8.wrapping_sub(a >> 7) & 0x1b)
}

#[inline]
const fn sub_word(w: [u8; 4]) -> [u8; 4] {
    [
        aes_sbox_ct(w[0]),
        aes_sbox_ct(w[1]),
        aes_sbox_ct(w[2]),
        aes_sbox_ct(w[3]),
    ]
}

fn expand_key_128(key: &[u8; 16]) -> Zeroizing<[[u8; 16]; 11]> {
    let mut words = Zeroizing::new([[0_u8; 4]; 44]);
    for (i, chunk) in key.as_chunks::<4>().0.iter().enumerate() {
        words[i] = *chunk;
    }
    for i in 4..44 {
        let mut temp = words[i - 1];
        if i.is_multiple_of(4) {
            temp = sub_word([temp[1], temp[2], temp[3], temp[0]]);
            temp[0] ^= RCON[i / 4 - 1];
        }
        let prev = words[i - 4];
        words[i] = [
            prev[0] ^ temp[0],
            prev[1] ^ temp[1],
            prev[2] ^ temp[2],
            prev[3] ^ temp[3],
        ];
    }
    let mut rk = Zeroizing::new([[0_u8; 16]; 11]);
    for (r, slot) in rk.iter_mut().enumerate() {
        for c in 0..4 {
            slot[c * 4..c * 4 + 4].copy_from_slice(&words[r * 4 + c]);
        }
    }
    rk
}

fn expand_key_256(key: &[u8; 32]) -> Zeroizing<[[u8; 16]; 15]> {
    let mut words = Zeroizing::new([[0_u8; 4]; 60]);
    for (i, chunk) in key.as_chunks::<4>().0.iter().enumerate() {
        words[i] = *chunk;
    }
    for i in 8..60 {
        let mut temp = words[i - 1];
        if i.is_multiple_of(8) {
            temp = sub_word([temp[1], temp[2], temp[3], temp[0]]);
            temp[0] ^= RCON[i / 8 - 1];
        } else if i % 8 == 4 {
            temp = sub_word(temp);
        }
        let prev = words[i - 8];
        words[i] = [
            prev[0] ^ temp[0],
            prev[1] ^ temp[1],
            prev[2] ^ temp[2],
            prev[3] ^ temp[3],
        ];
    }
    let mut rk = Zeroizing::new([[0_u8; 16]; 15]);
    for (r, slot) in rk.iter_mut().enumerate() {
        for c in 0..4 {
            slot[c * 4..c * 4 + 4].copy_from_slice(&words[r * 4 + c]);
        }
    }
    rk
}

/// Encrypts a single 16-byte AES block (FIPS 197 §5.1) for `round_keys.len() - 1` rounds.
pub(crate) fn aes_encrypt_block(round_keys: &[[u8; 16]], input: &[u8; 16]) -> [u8; 16] {
    let mut s = *input;
    let last_round = round_keys.len().saturating_sub(1);
    if let Some(first_key) = round_keys.first() {
        add_round_key(&mut s, first_key);
    }
    for rk in round_keys.iter().take(last_round).skip(1) {
        sub_bytes(&mut s);
        shift_rows(&mut s);
        mix_columns(&mut s);
        add_round_key(&mut s, rk);
    }
    if let Some(final_key) = round_keys.get(last_round)
        && last_round > 0
    {
        sub_bytes(&mut s);
        shift_rows(&mut s);
        add_round_key(&mut s, final_key);
    }
    s
}

#[inline]
fn add_round_key(state: &mut [u8; 16], rk: &[u8; 16]) {
    for (dst, &k) in state.iter_mut().zip(rk.iter()) {
        *dst ^= k;
    }
}

#[inline]
fn sub_bytes(state: &mut [u8; 16]) {
    for b in state.iter_mut() {
        *b = aes_sbox_ct(*b);
    }
}

#[inline]
fn shift_rows(s: &mut [u8; 16]) {
    // Row 1: shift left 1
    let t = s[1];
    s[1] = s[5];
    s[5] = s[9];
    s[9] = s[13];
    s[13] = t;
    // Row 2: shift left 2
    s.swap(2, 10);
    s.swap(6, 14);
    // Row 3: shift left 3 (right 1)
    let t = s[15];
    s[15] = s[11];
    s[11] = s[7];
    s[7] = s[3];
    s[3] = t;
}

#[inline]
fn mix_columns(s: &mut [u8; 16]) {
    for c in 0..4 {
        let i = c * 4;
        let (a0, a1, a2, a3) = (s[i], s[i + 1], s[i + 2], s[i + 3]);
        let t = a0 ^ a1 ^ a2 ^ a3;
        s[i] ^= t ^ xtime(a0 ^ a1);
        s[i + 1] ^= t ^ xtime(a1 ^ a2);
        s[i + 2] ^= t ^ xtime(a2 ^ a3);
        s[i + 3] ^= t ^ xtime(a3 ^ a0);
    }
}
