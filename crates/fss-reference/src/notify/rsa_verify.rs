#![forbid(unsafe_code)]
//! First-party pure-Rust zero-`unsafe` RFC 8017 RSA public-key signature verification.
//!
//! Supports 2048..=4096 bit odd moduli and small odd public exponents (`3 <= e <= u32::MAX`,
//! covering `3`, `17`, `257`, `65537`). Strictly rejects weak moduli below 2048 bits,
//! even moduli, even exponents, and `e < 3`.
//!
//! Implements:
//! - CIOS Montgomery big-integer modular exponentiation (up to 64 `u64` limbs = 4096 bits).
//! - **RSASSA-PSS** (RFC 8017 §8.1.2 / §9.1.2) with SHA-256, SHA-384, SHA-512 and MGF1
//!   (used for TLS 1.3 `CertificateVerify` `0x0804`/`0x0805`/`0x0806` and X.509 `id-RSASSA-PSS`).
//! - **RSASSA-PKCS1-v1_5** (RFC 8017 §8.2.2 / §9.2) with full-block constant-time comparison
//!   against canonical DER `DigestInfo` prefixes (strictly for X.509 certificate chains —
//!   **never** permitted for TLS 1.3 `CertificateVerify` per RFC 8446 §4.4.3).
//!
//! Semantic plane: "support" (notification TLS cryptography helper).

use core::cmp::Ordering;
use core::fmt;

use fss_core::sha256;
use fss_vault::constant_time_eq;

use super::sha384::{sha384, sha512};

/// Minimum accepted RSA modulus bit length (`2048` bits).
pub const MIN_RSA_MODULUS_BITS: usize = 2048;
/// Maximum accepted RSA modulus bit length (`4096` bits).
pub const MAX_RSA_MODULUS_BITS: usize = 4096;
/// Maximum accepted small odd RSA public exponent (`2^32 - 1`, bounded for DoS resistance).
pub const MAX_RSA_PUBLIC_EXPONENT: u64 = u32::MAX as u64;
/// Minimum accepted RSA-PSS salt length in X.509 certificates (RFC 4055 default = 20).
pub const MIN_X509_PSS_SALT_LEN: usize = 20;

const MAX_RSA_LIMBS: usize = MAX_RSA_MODULUS_BITS / 64; // 64 limbs = 4096 bits

/// RFC 8017 §9.2 Note 1 canonical DER `DigestInfo` prefix for SHA-256 (with NULL parameter).
const DIGEST_INFO_SHA256: &[u8] = &[
    0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05,
    0x00, 0x04, 0x20,
];
/// RFC 8017 §9.2 Note 1 canonical DER `DigestInfo` prefix for SHA-384 (with NULL parameter).
const DIGEST_INFO_SHA384: &[u8] = &[
    0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02, 0x05,
    0x00, 0x04, 0x30,
];
/// RFC 8017 §9.2 Note 1 canonical DER `DigestInfo` prefix for SHA-512 (with NULL parameter).
const DIGEST_INFO_SHA512: &[u8] = &[
    0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03, 0x05,
    0x00, 0x04, 0x40,
];

/// Supported cryptographic hash algorithms for RSA-PSS and RSA PKCS#1 v1.5 verification.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RsaHashAlgorithm {
    /// FIPS 180-4 SHA-256 (32-byte digest).
    Sha256,
    /// FIPS 180-4 SHA-384 (48-byte digest).
    Sha384,
    /// FIPS 180-4 SHA-512 (64-byte digest).
    Sha512,
}

impl RsaHashAlgorithm {
    /// Output byte length of this digest algorithm.
    #[must_use]
    pub const fn digest_len(self) -> usize {
        match self {
            Self::Sha256 => 32,
            Self::Sha384 => 48,
            Self::Sha512 => 64,
        }
    }

    fn hash(self, data: &[u8], out: &mut [u8; 64]) -> usize {
        match self {
            Self::Sha256 => {
                out[..32].copy_from_slice(&sha256(data));
                32
            }
            Self::Sha384 => {
                out[..48].copy_from_slice(&sha384(data));
                48
            }
            Self::Sha512 => {
                out[..64].copy_from_slice(&sha512(data));
                64
            }
        }
    }

    const fn pkcs1_digest_info_prefix(self) -> &'static [u8] {
        match self {
            Self::Sha256 => DIGEST_INFO_SHA256,
            Self::Sha384 => DIGEST_INFO_SHA384,
            Self::Sha512 => DIGEST_INFO_SHA512,
        }
    }
}

/// Explicit RFC 4055 `RSASSA-PSS-params` for X.509 certificate verification.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RsaPssParams {
    /// Message digest hash algorithm.
    pub hash: RsaHashAlgorithm,
    /// MGF1 mask-generation hash algorithm.
    pub mgf1_hash: RsaHashAlgorithm,
    /// Expected salt byte length.
    pub salt_len: usize,
}

impl RsaPssParams {
    /// Canonical TLS 1.3 RFC 8446 §4.2.3 PSS parameters (`mgf1 == hash`, `salt_len == hLen`).
    #[must_use]
    pub const fn tls13_standard(hash: RsaHashAlgorithm) -> Self {
        Self {
            hash,
            mgf1_hash: hash,
            salt_len: hash.digest_len(),
        }
    }
}

/// Errors returned by RSA public-key parsing or signature verification.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RsaError {
    /// Public key DER is malformed, modulus outside `2048..=4096` bits, even `n`, or invalid `e`.
    InvalidPublicKey,
    /// RSA signature length, integer range (`s >= n`), padding, or hash check failed.
    InvalidSignature,
}

impl fmt::Display for RsaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPublicKey => {
                f.write_str("invalid or weak RSA public key (2048..=4096 bit odd modulus required)")
            }
            Self::InvalidSignature => f.write_str("RSA signature verification failed"),
        }
    }
}

impl std::error::Error for RsaError {}

/// Validated RFC 8017 RSA public key (`2048..=4096` bit odd modulus, small odd public exponent).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RsaPublicKey {
    n_be: Vec<u8>,
    e: u64,
    modulus_bits: usize,
    limbs: [u64; MAX_RSA_LIMBS],
    num_limbs: usize,
    m0_inv: u64,
    r2: [u64; MAX_RSA_LIMBS],
}

impl RsaPublicKey {
    /// Parses a DER-encoded PKCS#1 `RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER }`.
    pub fn from_pkcs1_der(der: &[u8]) -> Result<Self, RsaError> {
        let (seq, rest) = read_strict_der_tlv(der, 0x30)?;
        if !rest.is_empty() {
            return Err(RsaError::InvalidPublicKey);
        }
        let (n_raw, after_n) = read_strict_der_tlv(seq, 0x02)?;
        let (e_raw, after_e) = read_strict_der_tlv(after_n, 0x02)?;
        if !after_e.is_empty() {
            return Err(RsaError::InvalidPublicKey);
        }
        let n_be = parse_positive_der_uint(n_raw)?;
        let e_be = parse_positive_der_uint(e_raw)?;
        if e_be.len() > 8 {
            return Err(RsaError::InvalidPublicKey);
        }
        let mut e = 0_u64;
        for &b in e_be {
            e = (e << 8) | u64::from(b);
        }
        Self::from_components(n_be, e)
    }

    /// Constructs and validates an RSA public key from canonical big-endian modulus `n_be` and `e`.
    pub fn from_components(n_be: &[u8], e: u64) -> Result<Self, RsaError> {
        if n_be.is_empty() || n_be[0] == 0 || n_be.len() > MAX_RSA_MODULUS_BITS / 8 {
            return Err(RsaError::InvalidPublicKey);
        }
        let top_bits = 8 - n_be[0].leading_zeros() as usize;
        let modulus_bits = (n_be.len() - 1) * 8 + top_bits;
        if !(MIN_RSA_MODULUS_BITS..=MAX_RSA_MODULUS_BITS).contains(&modulus_bits) {
            return Err(RsaError::InvalidPublicKey);
        }
        let last_byte = *n_be.last().ok_or(RsaError::InvalidPublicKey)?;
        if (last_byte & 1) == 0 {
            return Err(RsaError::InvalidPublicKey);
        }
        if e < 3 || (e & 1) == 0 || e > MAX_RSA_PUBLIC_EXPONENT {
            return Err(RsaError::InvalidPublicKey);
        }

        let num_limbs = n_be.len().div_ceil(8);
        if num_limbs == 0 || num_limbs > MAX_RSA_LIMBS {
            return Err(RsaError::InvalidPublicKey);
        }
        let limbs = be_bytes_to_limbs(n_be, num_limbs).map_err(|_| RsaError::InvalidPublicKey)?;
        let m0_inv = compute_m0_inv(limbs[0]);
        let r2 = compute_mont_r2(&limbs, num_limbs, modulus_bits, m0_inv);

        Ok(Self {
            n_be: n_be.to_vec(),
            e,
            modulus_bits,
            limbs,
            num_limbs,
            m0_inv,
            r2,
        })
    }

    /// Exact modulus bit length (`2048..=4096`).
    #[must_use]
    pub const fn modulus_bits(&self) -> usize {
        self.modulus_bits
    }

    /// Canonical modulus byte length (`ceil(modulus_bits / 8)`, `256..=512`).
    #[must_use]
    pub fn modulus_len_bytes(&self) -> usize {
        self.n_be.len()
    }

    /// Public exponent `e`.
    #[must_use]
    pub const fn exponent(&self) -> u64 {
        self.e
    }

    /// Canonical big-endian unsigned modulus bytes without leading zeros.
    #[must_use]
    pub fn modulus_be(&self) -> &[u8] {
        &self.n_be
    }

    /// Verifies an RSASSA-PSS signature using RFC 8446 standard parameters
    /// (`mgf1_hash == hash`, `salt_len == hash.digest_len()`).
    pub fn verify_pss(
        &self,
        hash: RsaHashAlgorithm,
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), RsaError> {
        self.verify_pss_with_params(RsaPssParams::tls13_standard(hash), message, signature)
    }

    /// Verifies an RSASSA-PSS signature using explicit X.509 `RSASSA-PSS-params` (RFC 8017 §8.1.2).
    pub fn verify_pss_with_params(
        &self,
        params: RsaPssParams,
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), RsaError> {
        if params.salt_len < MIN_X509_PSS_SALT_LEN {
            return Err(RsaError::InvalidSignature);
        }
        let m_be = self.rsavp1(signature)?;
        let em_bits = self.modulus_bits - 1;
        let em_len = em_bits.div_ceil(8);
        let em = if em_len == m_be.len() {
            &m_be[..]
        } else if em_len + 1 == m_be.len() {
            if m_be[0] != 0 {
                return Err(RsaError::InvalidSignature);
            }
            &m_be[1..]
        } else {
            return Err(RsaError::InvalidSignature);
        };
        emsa_pss_verify(params, message, em, em_bits)
    }

    /// Verifies an RSASSA-PKCS1-v1_5 signature (RFC 8017 §8.2.2 / §9.2) using full-block comparison.
    ///
    /// **Security notice**: MUST be used only for X.509 certificate chain signatures — NEVER for
    /// TLS 1.3 `CertificateVerify` (RFC 8446 §4.4.3 forbids PKCS#1 v1.5 in `CertificateVerify`).
    pub fn verify_pkcs1_v15(
        &self,
        hash: RsaHashAlgorithm,
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), RsaError> {
        let em = self.rsavp1(signature)?;
        let k = self.n_be.len();
        let prefix = hash.pkcs1_digest_info_prefix();
        let mut digest_buf = [0_u8; 64];
        let h_len = hash.hash(message, &mut digest_buf);
        let t_len = prefix.len() + h_len;
        if k < t_len + 11 {
            return Err(RsaError::InvalidSignature);
        }
        let ps_len = k - t_len - 3;
        let mut expected = Vec::with_capacity(k);
        expected.push(0x00);
        expected.push(0x01);
        expected.resize(2 + ps_len, 0xff);
        expected.push(0x00);
        expected.extend_from_slice(prefix);
        expected.extend_from_slice(&digest_buf[..h_len]);
        if constant_time_eq(&em, &expected) {
            Ok(())
        } else {
            Err(RsaError::InvalidSignature)
        }
    }

    /// Computes RFC 8017 §5.2.2 `RSAVP1((n, e), s) = s^e mod n` as a `k`-byte big-endian block.
    fn rsavp1(&self, signature: &[u8]) -> Result<Vec<u8>, RsaError> {
        let k = self.n_be.len();
        if signature.len() != k {
            return Err(RsaError::InvalidSignature);
        }
        let sig_limbs = be_bytes_to_limbs(signature, self.num_limbs)?;
        if cmp_le(&sig_limbs[..self.num_limbs], &self.limbs[..self.num_limbs]) != Ordering::Less {
            return Err(RsaError::InvalidSignature);
        }

        let base = mont_mul(
            &sig_limbs,
            &self.r2,
            &self.limbs,
            self.num_limbs,
            self.m0_inv,
        );
        let top_bit = 63 - self.e.leading_zeros();
        let mut acc = base;
        for bit in (0..top_bit).rev() {
            acc = mont_mul(&acc, &acc, &self.limbs, self.num_limbs, self.m0_inv);
            if (self.e >> bit) & 1 == 1 {
                acc = mont_mul(&acc, &base, &self.limbs, self.num_limbs, self.m0_inv);
            }
        }
        let mut one = [0_u64; MAX_RSA_LIMBS];
        one[0] = 1;
        let out_limbs = mont_mul(&acc, &one, &self.limbs, self.num_limbs, self.m0_inv);
        Ok(limbs_to_be_bytes(&out_limbs, self.num_limbs, k))
    }
}

fn emsa_pss_verify(
    params: RsaPssParams,
    message: &[u8],
    em: &[u8],
    em_bits: usize,
) -> Result<(), RsaError> {
    let mut m_hash_buf = [0_u8; 64];
    let h_len = params.hash.hash(message, &mut m_hash_buf);
    let m_hash = &m_hash_buf[..h_len];
    let em_len = em.len();
    let min_len = h_len
        .checked_add(params.salt_len)
        .and_then(|v| v.checked_add(2))
        .ok_or(RsaError::InvalidSignature)?;
    if em_len < min_len {
        return Err(RsaError::InvalidSignature);
    }
    if em[em_len - 1] != 0xbc {
        return Err(RsaError::InvalidSignature);
    }
    let db_len = em_len - h_len - 1;
    let masked_db = &em[..db_len];
    let h = &em[db_len..db_len + h_len];

    let unused_bits = em_len * 8 - em_bits;
    if unused_bits >= 8 {
        return Err(RsaError::InvalidSignature);
    }
    if unused_bits > 0 && (masked_db[0] & (0xff_u8 << (8 - unused_bits))) != 0 {
        return Err(RsaError::InvalidSignature);
    }

    let mut db = mgf1(params.mgf1_hash, h, db_len);
    for (d, &m) in db.iter_mut().zip(masked_db.iter()) {
        *d ^= m;
    }
    if unused_bits > 0 {
        db[0] &= 0xff_u8 >> unused_bits;
    }

    let ps_len = em_len - h_len - params.salt_len - 2;
    if db[..ps_len].iter().any(|&b| b != 0x00) || db[ps_len] != 0x01 {
        return Err(RsaError::InvalidSignature);
    }
    let salt = &db[db_len - params.salt_len..];

    let mut m_prime = Vec::with_capacity(8 + h_len + params.salt_len);
    m_prime.extend_from_slice(&[0_u8; 8]);
    m_prime.extend_from_slice(m_hash);
    m_prime.extend_from_slice(salt);

    let mut h_prime_buf = [0_u8; 64];
    let hp_len = params.hash.hash(&m_prime, &mut h_prime_buf);
    if constant_time_eq(h, &h_prime_buf[..hp_len]) {
        Ok(())
    } else {
        Err(RsaError::InvalidSignature)
    }
}

/// RFC 8017 §B.2.1 Mask Generation Function MGF1.
fn mgf1(hash: RsaHashAlgorithm, seed: &[u8], mask_len: usize) -> Vec<u8> {
    let h_len = hash.digest_len();
    let mut out = Vec::with_capacity(mask_len);
    let mut input = Vec::with_capacity(seed.len() + 4);
    input.extend_from_slice(seed);
    input.extend_from_slice(&[0_u8; 4]);
    let mut counter = 0_u32;
    let mut digest = [0_u8; 64];
    while out.len() < mask_len {
        let ctr_pos = seed.len();
        input[ctr_pos..ctr_pos + 4].copy_from_slice(&counter.to_be_bytes());
        let produced = hash.hash(&input, &mut digest);
        let take = (mask_len - out.len()).min(produced.min(h_len));
        out.extend_from_slice(&digest[..take]);
        counter = counter.wrapping_add(1);
    }
    out
}

/// Computes `(-m0)^{-1} mod 2^64` via Newton-Raphson iteration (requires odd `m0`).
const fn compute_m0_inv(m0: u64) -> u64 {
    let mut inv = 1_u64;
    let mut i = 0;
    while i < 6 {
        inv = inv.wrapping_mul(2_u64.wrapping_sub(m0.wrapping_mul(inv)));
        i += 1;
    }
    inv.wrapping_neg()
}

/// Computes `R^2 mod m` where `R = 2^{64 * n}` in `<= 64` doublings + `<= 12` muls.
fn compute_mont_r2(
    m: &[u64; MAX_RSA_LIMBS],
    n: usize,
    modulus_bits: usize,
    m0_inv: u64,
) -> [u64; MAX_RSA_LIMBS] {
    let mut r1 = [0_u64; MAX_RSA_LIMBS];
    let top_bit = modulus_bits - 1;
    r1[top_bit / 64] = 1_u64 << (top_bit % 64);
    let steps = n * 64 - top_bit;
    for _ in 0..steps {
        double_mod_assign(&mut r1, m, n);
    }
    let mut two_r = r1;
    double_mod_assign(&mut two_r, m, n);

    let mut acc = r1;
    let mut base = two_r;
    let mut exp = (n * 64) as u64;
    while exp > 0 {
        if (exp & 1) == 1 {
            acc = mont_mul(&acc, &base, m, n, m0_inv);
        }
        exp >>= 1;
        if exp > 0 {
            base = mont_mul(&base, &base, m, n, m0_inv);
        }
    }
    acc
}

fn double_mod_assign(a: &mut [u64; MAX_RSA_LIMBS], m: &[u64; MAX_RSA_LIMBS], n: usize) {
    let mut carry = 0_u64;
    for slot in a.iter_mut().take(n) {
        let next = *slot >> 63;
        *slot = (*slot << 1) | carry;
        carry = next;
    }
    if carry != 0 || cmp_le(&a[..n], &m[..n]) != Ordering::Less {
        sub_assign_le(&mut a[..n], &m[..n]);
    }
}

/// CIOS Montgomery multiplication: `a * b * R^{-1} mod m` (`a, b < m`, `m` odd of `n` limbs).
fn mont_mul(
    a: &[u64; MAX_RSA_LIMBS],
    b: &[u64; MAX_RSA_LIMBS],
    m: &[u64; MAX_RSA_LIMBS],
    n: usize,
    m0_inv: u64,
) -> [u64; MAX_RSA_LIMBS] {
    let mut t = [0_u64; MAX_RSA_LIMBS];
    let mut t_hi = 0_u64;
    for &ai_raw in a.iter().take(n) {
        let ai = u128::from(ai_raw);
        let mut carry = 0_u128;
        for j in 0..n {
            let sum = u128::from(t[j]) + ai * u128::from(b[j]) + carry;
            t[j] = sum as u64;
            carry = sum >> 64;
        }
        let sum = u128::from(t_hi) + carry;
        t_hi = sum as u64;
        let t_ov = (sum >> 64) as u64;

        let q = u128::from(t[0].wrapping_mul(m0_inv));
        let first = u128::from(t[0]) + q * u128::from(m[0]);
        let mut rcarry = first >> 64;
        for j in 1..n {
            let sum = u128::from(t[j]) + q * u128::from(m[j]) + rcarry;
            t[j - 1] = sum as u64;
            rcarry = sum >> 64;
        }
        let sum = u128::from(t_hi) + rcarry;
        t[n - 1] = sum as u64;
        t_hi = t_ov.wrapping_add((sum >> 64) as u64);
    }
    if t_hi != 0 || cmp_le(&t[..n], &m[..n]) != Ordering::Less {
        sub_assign_le(&mut t[..n], &m[..n]);
    }
    t
}

#[inline]
fn cmp_le(a: &[u64], b: &[u64]) -> Ordering {
    for i in (0..a.len()).rev() {
        if a[i] != b[i] {
            return a[i].cmp(&b[i]);
        }
    }
    Ordering::Equal
}

#[inline]
fn sub_assign_le(a: &mut [u64], b: &[u64]) {
    let mut borrow = 0_u128;
    for i in 0..a.len() {
        let lhs = u128::from(a[i]);
        let rhs = u128::from(b[i]) + borrow;
        if lhs >= rhs {
            a[i] = (lhs - rhs) as u64;
            borrow = 0;
        } else {
            a[i] = ((1_u128 << 64) + lhs - rhs) as u64;
            borrow = 1;
        }
    }
}

fn be_bytes_to_limbs(bytes: &[u8], num_limbs: usize) -> Result<[u64; MAX_RSA_LIMBS], RsaError> {
    if num_limbs > MAX_RSA_LIMBS || bytes.len() > num_limbs.saturating_mul(8) {
        return Err(RsaError::InvalidSignature);
    }
    let mut out = [0_u64; MAX_RSA_LIMBS];
    for (idx_from_end, &byte) in bytes.iter().rev().enumerate() {
        let limb_idx = idx_from_end / 8;
        let shift = (idx_from_end % 8) * 8;
        out[limb_idx] |= u64::from(byte) << shift;
    }
    Ok(out)
}

fn limbs_to_be_bytes(limbs: &[u64; MAX_RSA_LIMBS], num_limbs: usize, out_len: usize) -> Vec<u8> {
    let mut out = vec![0_u8; out_len];
    for (idx_from_end, slot) in out.iter_mut().rev().enumerate() {
        let limb_idx = idx_from_end / 8;
        if limb_idx < num_limbs {
            let shift = (idx_from_end % 8) * 8;
            *slot = ((limbs[limb_idx] >> shift) & 0xff) as u8;
        }
    }
    out
}

fn read_strict_der_tlv(input: &[u8], expected_tag: u8) -> Result<(&[u8], &[u8]), RsaError> {
    if input.len() < 2 || input[0] != expected_tag {
        return Err(RsaError::InvalidPublicKey);
    }
    let first = input[1];
    let (len, header_len): (usize, usize) = if (first & 0x80) == 0 {
        (usize::from(first), 2)
    } else {
        let count = usize::from(first & 0x7f);
        if count == 0 || count > 2 {
            return Err(RsaError::InvalidPublicKey);
        }
        let mut acc = 0_usize;
        for i in 0..count {
            let b = *input.get(2 + i).ok_or(RsaError::InvalidPublicKey)?;
            if i == 0 && b == 0 {
                return Err(RsaError::InvalidPublicKey);
            }
            acc = (acc << 8) | usize::from(b);
        }
        if acc < 0x80 {
            return Err(RsaError::InvalidPublicKey);
        }
        (acc, 2 + count)
    };
    let end = header_len
        .checked_add(len)
        .ok_or(RsaError::InvalidPublicKey)?;
    let body = input
        .get(header_len..end)
        .ok_or(RsaError::InvalidPublicKey)?;
    Ok((body, &input[end..]))
}

fn parse_positive_der_uint(bytes: &[u8]) -> Result<&[u8], RsaError> {
    if bytes.is_empty() || (bytes[0] & 0x80) != 0 {
        return Err(RsaError::InvalidPublicKey);
    }
    let trimmed = if bytes[0] == 0x00 {
        if bytes.len() == 1 || (bytes[1] & 0x80) == 0 {
            return Err(RsaError::InvalidPublicKey);
        }
        &bytes[1..]
    } else {
        bytes
    };
    if trimmed.is_empty() {
        return Err(RsaError::InvalidPublicKey);
    }
    Ok(trimmed)
}
