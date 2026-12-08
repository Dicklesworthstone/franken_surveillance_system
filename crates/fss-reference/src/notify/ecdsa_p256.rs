#![forbid(unsafe_code)]
//! First-party pure-Rust zero-`unsafe` NIST P-256 (`secp256r1`) and P-384 (`secp384r1`)
//! ECDSA public-key signature verification (FIPS 186-4 / SEC 1 v2.0).
//!
//! Public-key verification only (no private scalar operations). Uses fixed-limb CIOS
//! Montgomery modular arithmetic, Shamir's simultaneous double-scalar multiplication
//! in complete-branched Jacobian coordinates (`a = p - 3`), strict uncompressed SEC1
//! point validation (`0x04 || X || Y`, canonical coordinates, on-curve check), strict
//! minimal DER `SEQUENCE { INTEGER r, INTEGER s }` decoding, range checks `1 <= r, s < n`,
//! and constant-time final comparison via [`fss_vault::constant_time_eq`].
//!
//! Semantic plane: "support" (notification TLS cryptography helper).

use core::cmp::Ordering;
use core::fmt;

use fss_core::sha256;
use fss_vault::constant_time_eq;

use super::sha384::sha384;

/// Uncompressed SEC1 byte length for a NIST P-256 public key (`0x04 || X(32) || Y(32)`).
pub const P256_PUBLIC_KEY_LEN: usize = 65;
/// Uncompressed SEC1 byte length for a NIST P-384 public key (`0x04 || X(48) || Y(48)`).
pub const P384_PUBLIC_KEY_LEN: usize = 97;

/// Minimum digest byte length accepted by `verify_prehashed` (rejects weak SHA-1 / shorter).
const MIN_DIGEST_LEN: usize = 32;

// FIPS 186-4 §D.1.2.3 NIST P-256 (secp256r1) constants in 4x64 little-endian limbs.
const P256_P: [u64; 4] = [
    0xffff_ffff_ffff_ffff,
    0x0000_0000_ffff_ffff,
    0x0000_0000_0000_0000,
    0xffff_ffff_0000_0001,
];
const P256_N: [u64; 4] = [
    0xf3b9_cac2_fc63_2551,
    0xbce6_faad_a717_9e84,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_0000_0000,
];
const P256_B: [u64; 4] = [
    0x3bce_3c3e_27d2_604b,
    0x651d_06b0_cc53_b0f6,
    0xb3eb_bd55_7698_86bc,
    0x5ac6_35d8_aa3a_93e7,
];
const P256_GX: [u64; 4] = [
    0xf4a1_3945_d898_c296,
    0x7703_7d81_2deb_33a0,
    0xf8bc_e6e5_63a4_40f2,
    0x6b17_d1f2_e12c_4247,
];
const P256_GY: [u64; 4] = [
    0xcbb6_4068_37bf_51f5,
    0x2bce_3357_6b31_5ece,
    0x8ee7_eb4a_7c0f_9e16,
    0x4fe3_42e2_fe1a_7f9b,
];
const P256_FIELD: MontMod<4> = MontMod {
    m: P256_P,
    m0_inv: 0x0000_0000_0000_0001,
    r1: [
        0x0000_0000_0000_0001,
        0xffff_ffff_0000_0000,
        0xffff_ffff_ffff_ffff,
        0x0000_0000_ffff_fffe,
    ],
    r2: [
        0x0000_0000_0000_0003,
        0xffff_fffb_ffff_ffff,
        0xffff_ffff_ffff_fffe,
        0x0000_0004_ffff_fffd,
    ],
    m_minus_2: [
        0xffff_ffff_ffff_fffd,
        0x0000_0000_ffff_ffff,
        0x0000_0000_0000_0000,
        0xffff_ffff_0000_0001,
    ],
};
const P256_SCALAR: MontMod<4> = MontMod {
    m: P256_N,
    m0_inv: 0xccd1_c8aa_ee00_bc4f,
    r1: [
        0x0c46_353d_039c_daaf,
        0x4319_0552_58e8_617b,
        0x0000_0000_0000_0000,
        0x0000_0000_ffff_ffff,
    ],
    r2: [
        0x8324_4c95_be79_eea2,
        0x4699_799c_49bd_6fa6,
        0x2845_b239_2b6b_ec59,
        0x66e1_2d94_f3d9_5620,
    ],
    m_minus_2: [
        0xf3b9_cac2_fc63_254f,
        0xbce6_faad_a717_9e84,
        0xffff_ffff_ffff_ffff,
        0xffff_ffff_0000_0000,
    ],
};

// FIPS 186-4 §D.1.2.4 NIST P-384 (secp384r1) constants in 6x64 little-endian limbs.
const P384_P: [u64; 6] = [
    0x0000_0000_ffff_ffff,
    0xffff_ffff_0000_0000,
    0xffff_ffff_ffff_fffe,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
];
const P384_N: [u64; 6] = [
    0xecec_196a_ccc5_2973,
    0x581a_0db2_48b0_a77a,
    0xc763_4d81_f437_2ddf,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
];
const P384_B: [u64; 6] = [
    0x2a85_c8ed_d3ec_2aef,
    0xc656_398d_8a2e_d19d,
    0x0314_088f_5013_875a,
    0x181d_9c6e_fe81_4112,
    0x988e_056b_e3f8_2d19,
    0xb331_2fa7_e23e_e7e4,
];
const P384_GX: [u64; 6] = [
    0x3a54_5e38_7276_0ab7,
    0x5502_f25d_bf55_296c,
    0x59f7_41e0_8254_2a38,
    0x6e1d_3b62_8ba7_9b98,
    0x8eb1_c71e_f320_ad74,
    0xaa87_ca22_be8b_0537,
];
const P384_GY: [u64; 6] = [
    0x7a43_1d7c_90ea_0e5f,
    0x0a60_b1ce_1d7e_819d,
    0xe9da_3113_b5f0_b8c0,
    0xf8f4_1dbd_289a_147c,
    0x5d9e_98bf_9292_dc29,
    0x3617_de4a_9626_2c6f,
];
const P384_FIELD: MontMod<6> = MontMod {
    m: P384_P,
    m0_inv: 0x0000_0001_0000_0001,
    r1: [
        0xffff_ffff_0000_0001,
        0x0000_0000_ffff_ffff,
        0x0000_0000_0000_0001,
        0x0000_0000_0000_0000,
        0x0000_0000_0000_0000,
        0x0000_0000_0000_0000,
    ],
    r2: [
        0xffff_fffe_0000_0001,
        0x0000_0002_0000_0000,
        0xffff_fffe_0000_0000,
        0x0000_0002_0000_0000,
        0x0000_0000_0000_0001,
        0x0000_0000_0000_0000,
    ],
    m_minus_2: [
        0x0000_0000_ffff_fffd,
        0xffff_ffff_0000_0000,
        0xffff_ffff_ffff_fffe,
        0xffff_ffff_ffff_ffff,
        0xffff_ffff_ffff_ffff,
        0xffff_ffff_ffff_ffff,
    ],
};
const P384_SCALAR: MontMod<6> = MontMod {
    m: P384_N,
    m0_inv: 0x6ed4_6089_e88f_dc45,
    r1: [
        0x1313_e695_333a_d68d,
        0xa7e5_f24d_b74f_5885,
        0x389c_b27e_0bc8_d220,
        0x0000_0000_0000_0000,
        0x0000_0000_0000_0000,
        0x0000_0000_0000_0000,
    ],
    r2: [
        0x2d31_9b24_19b4_09a9,
        0xff3d_81e5_df1a_a419,
        0xbc3e_483a_fcb8_2947,
        0xd40d_4917_4aab_1cc5,
        0x3fb0_5b7a_2826_6895,
        0x0c84_ee01_2b39_bf21,
    ],
    m_minus_2: [
        0xecec_196a_ccc5_2971,
        0x581a_0db2_48b0_a77a,
        0xc763_4d81_f437_2ddf,
        0xffff_ffff_ffff_ffff,
        0xffff_ffff_ffff_ffff,
        0xffff_ffff_ffff_ffff,
    ],
};

/// Errors returned by NIST P-256 / P-384 public-key parsing or ECDSA verification.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EcdsaError {
    /// Public key is not a valid uncompressed SEC1 point on the curve.
    InvalidPublicKey,
    /// DER signature encoding, scalar range, digest length, or cryptographic check failed.
    InvalidSignature,
}

impl fmt::Display for EcdsaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPublicKey => f.write_str("invalid ECDSA uncompressed SEC1 public key"),
            Self::InvalidSignature => f.write_str("ECDSA signature verification failed"),
        }
    }
}

impl std::error::Error for EcdsaError {}

/// Validated uncompressed SEC1 NIST P-256 (`secp256r1`) public verifying key.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct P256VerifyingKey {
    sec1: [u8; P256_PUBLIC_KEY_LEN],
    qx: [u64; 4],
    qy: [u64; 4],
}

impl P256VerifyingKey {
    /// Parses and validates a 65-byte uncompressed SEC1 point (`0x04 || X || Y`) on P-256.
    pub fn from_sec1_uncompressed(bytes: &[u8]) -> Result<Self, EcdsaError> {
        let sec1: [u8; P256_PUBLIC_KEY_LEN] =
            bytes.try_into().map_err(|_| EcdsaError::InvalidPublicKey)?;
        let (qx, qy) = parse_curve_point(&P256_FIELD, &P256_B, &sec1)?;
        Ok(Self { sec1, qx, qy })
    }

    /// Returns the raw 65-byte uncompressed SEC1 encoding.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; P256_PUBLIC_KEY_LEN] {
        &self.sec1
    }

    /// Verifies a DER-encoded ECDSA signature over `SHA-256(message)` (`0x0403`).
    pub fn verify_sha256(&self, message: &[u8], der_sig: &[u8]) -> Result<(), EcdsaError> {
        let digest = sha256(message);
        self.verify_prehashed(&digest, der_sig)
    }

    /// Verifies a DER-encoded ECDSA signature over a precomputed digest (`>= 32` bytes).
    pub fn verify_prehashed(&self, digest: &[u8], der_sig: &[u8]) -> Result<(), EcdsaError> {
        verify_ecdsa(
            &P256_FIELD,
            &P256_SCALAR,
            &P256_GX,
            &P256_GY,
            &self.qx,
            &self.qy,
            digest,
            der_sig,
        )
    }
}

/// Validated uncompressed SEC1 NIST P-384 (`secp384r1`) public verifying key.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct P384VerifyingKey {
    sec1: [u8; P384_PUBLIC_KEY_LEN],
    qx: [u64; 6],
    qy: [u64; 6],
}

impl P384VerifyingKey {
    /// Parses and validates a 97-byte uncompressed SEC1 point (`0x04 || X || Y`) on P-384.
    pub fn from_sec1_uncompressed(bytes: &[u8]) -> Result<Self, EcdsaError> {
        let sec1: [u8; P384_PUBLIC_KEY_LEN] =
            bytes.try_into().map_err(|_| EcdsaError::InvalidPublicKey)?;
        let (qx, qy) = parse_curve_point(&P384_FIELD, &P384_B, &sec1)?;
        Ok(Self { sec1, qx, qy })
    }

    /// Returns the raw 97-byte uncompressed SEC1 encoding.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; P384_PUBLIC_KEY_LEN] {
        &self.sec1
    }

    /// Verifies a DER-encoded ECDSA signature over `SHA-384(message)` (`0x0503`).
    pub fn verify_sha384(&self, message: &[u8], der_sig: &[u8]) -> Result<(), EcdsaError> {
        let digest = sha384(message);
        self.verify_prehashed(&digest, der_sig)
    }

    /// Verifies a DER-encoded ECDSA signature over a precomputed digest (`>= 32` bytes).
    pub fn verify_prehashed(&self, digest: &[u8], der_sig: &[u8]) -> Result<(), EcdsaError> {
        verify_ecdsa(
            &P384_FIELD,
            &P384_SCALAR,
            &P384_GX,
            &P384_GY,
            &self.qx,
            &self.qy,
            digest,
            der_sig,
        )
    }
}

/// Prime modulus parameters for fixed-limb CIOS Montgomery arithmetic.
struct MontMod<const N: usize> {
    m: [u64; N],
    m0_inv: u64,
    r1: [u64; N],
    r2: [u64; N],
    m_minus_2: [u64; N],
}

impl<const N: usize> MontMod<N> {
    fn to_mont(&self, x: &[u64; N]) -> [u64; N] {
        self.mont_mul(x, &self.r2)
    }

    fn from_mont(&self, x: &[u64; N]) -> [u64; N] {
        let mut one = [0_u64; N];
        one[0] = 1;
        self.mont_mul(x, &one)
    }

    fn add(&self, a: &[u64; N], b: &[u64; N]) -> [u64; N] {
        let mut out = [0_u64; N];
        let mut carry = 0_u128;
        for i in 0..N {
            let sum = u128::from(a[i]) + u128::from(b[i]) + carry;
            out[i] = sum as u64;
            carry = sum >> 64;
        }
        if carry != 0 || cmp_le(&out, &self.m) != Ordering::Less {
            sub_assign_le(&mut out, &self.m);
        }
        out
    }

    fn sub(&self, a: &[u64; N], b: &[u64; N]) -> [u64; N] {
        let mut out = *a;
        let borrow = sub_assign_le(&mut out, b);
        if borrow {
            add_assign_le(&mut out, &self.m);
        }
        out
    }

    fn double(&self, a: &[u64; N]) -> [u64; N] {
        self.add(a, a)
    }

    fn mont_mul(&self, a: &[u64; N], b: &[u64; N]) -> [u64; N] {
        let mut t = [0_u64; N];
        let mut t_hi = 0_u64;
        for &ai_raw in a {
            let ai = u128::from(ai_raw);
            let mut carry = 0_u128;
            for j in 0..N {
                let sum = u128::from(t[j]) + ai * u128::from(b[j]) + carry;
                t[j] = sum as u64;
                carry = sum >> 64;
            }
            let sum = u128::from(t_hi) + carry;
            t_hi = sum as u64;
            let t_ov = (sum >> 64) as u64;

            let q = u128::from(t[0].wrapping_mul(self.m0_inv));
            let first = u128::from(t[0]) + q * u128::from(self.m[0]);
            let mut rcarry = first >> 64;
            for j in 1..N {
                let sum = u128::from(t[j]) + q * u128::from(self.m[j]) + rcarry;
                t[j - 1] = sum as u64;
                rcarry = sum >> 64;
            }
            let sum = u128::from(t_hi) + rcarry;
            t[N - 1] = sum as u64;
            t_hi = t_ov.wrapping_add((sum >> 64) as u64);
        }
        if t_hi != 0 || cmp_le(&t, &self.m) != Ordering::Less {
            sub_assign_le(&mut t, &self.m);
        }
        t
    }

    fn square(&self, a: &[u64; N]) -> [u64; N] {
        self.mont_mul(a, a)
    }

    /// Computes `a^{-1} mod m` in Montgomery form via Fermat's little theorem (`a^{m-2}`).
    fn inv(&self, a_mont: &[u64; N]) -> [u64; N] {
        let mut acc = self.r1;
        for limb in self.m_minus_2.iter().rev() {
            for bit in (0..64).rev() {
                acc = self.square(&acc);
                if (limb >> bit) & 1 == 1 {
                    acc = self.mont_mul(&acc, a_mont);
                }
            }
        }
        acc
    }

    /// Reduces a value `x < 2 * m` modulo `m`.
    fn reduce_once(&self, mut x: [u64; N]) -> [u64; N] {
        if cmp_le(&x, &self.m) != Ordering::Less {
            sub_assign_le(&mut x, &self.m);
        }
        x
    }
}

/// Jacobian projective point `(X : Y : Z)` with affine `(X / Z^2, Y / Z^3)` in Montgomery form.
#[derive(Clone, Copy)]
struct JacPoint<const N: usize> {
    x: [u64; N],
    y: [u64; N],
    z: [u64; N],
    infinity: bool,
}

impl<const N: usize> JacPoint<N> {
    fn infinity() -> Self {
        Self {
            x: [0_u64; N],
            y: [0_u64; N],
            z: [0_u64; N],
            infinity: true,
        }
    }

    fn from_affine_raw(field: &MontMod<N>, x: &[u64; N], y: &[u64; N]) -> Self {
        Self {
            x: field.to_mont(x),
            y: field.to_mont(y),
            z: field.r1,
            infinity: false,
        }
    }

    /// Complete Jacobian doubling for short Weierstrass curves with `a = p - 3` (`dbl-2001-b`).
    fn double(&self, field: &MontMod<N>) -> Self {
        if self.infinity || is_zero_le(&self.y) {
            return Self::infinity();
        }
        let delta = field.square(&self.z);
        let gamma = field.square(&self.y);
        let beta = field.mont_mul(&self.x, &gamma);
        let x_minus_d = field.sub(&self.x, &delta);
        let x_plus_d = field.add(&self.x, &delta);
        let t = field.mont_mul(&x_minus_d, &x_plus_d);
        let alpha = field.add(&field.double(&t), &t); // 3 * (X - Z^2) * (X + Z^2)

        let beta2 = field.double(&beta);
        let beta4 = field.double(&beta2);
        let beta8 = field.double(&beta4);
        let x3 = field.sub(&field.square(&alpha), &beta8);

        let y_plus_z = field.add(&self.y, &self.z);
        let z3 = field.sub(&field.sub(&field.square(&y_plus_z), &gamma), &delta);

        let gamma2 = field.square(&gamma);
        let gamma2_8 = field.double(&field.double(&field.double(&gamma2)));
        let y3 = field.sub(&field.mont_mul(&alpha, &field.sub(&beta4, &x3)), &gamma2_8);

        Self {
            x: x3,
            y: y3,
            z: z3,
            infinity: false,
        }
    }

    /// Complete-branched Jacobian point addition handling identity, doubling, and inverses.
    fn add(&self, other: &Self, field: &MontMod<N>) -> Self {
        if self.infinity {
            return *other;
        }
        if other.infinity {
            return *self;
        }
        let z1z1 = field.square(&self.z);
        let z2z2 = field.square(&other.z);
        let u1 = field.mont_mul(&self.x, &z2z2);
        let u2 = field.mont_mul(&other.x, &z1z1);
        let s1 = field.mont_mul(&self.y, &field.mont_mul(&other.z, &z2z2));
        let s2 = field.mont_mul(&other.y, &field.mont_mul(&self.z, &z1z1));

        if u1 == u2 {
            if s1 == s2 {
                return self.double(field);
            }
            return Self::infinity();
        }
        let h = field.sub(&u2, &u1);
        let r = field.sub(&s2, &s1);
        let hh = field.square(&h);
        let hhh = field.mont_mul(&h, &hh);
        let v = field.mont_mul(&u1, &hh);

        let x3 = field.sub(&field.sub(&field.square(&r), &hhh), &field.double(&v));
        let y3 = field.sub(
            &field.mont_mul(&r, &field.sub(&v, &x3)),
            &field.mont_mul(&s1, &hhh),
        );
        let z3 = field.mont_mul(&h, &field.mont_mul(&self.z, &other.z));

        Self {
            x: x3,
            y: y3,
            z: z3,
            infinity: false,
        }
    }
}

fn parse_curve_point<const N: usize>(
    field: &MontMod<N>,
    b_raw: &[u64; N],
    sec1: &[u8],
) -> Result<([u64; N], [u64; N]), EcdsaError> {
    let coord_len = N * 8;
    if sec1.len() != 1 + 2 * coord_len || sec1[0] != 0x04 {
        return Err(EcdsaError::InvalidPublicKey);
    }
    let x = be_bytes_to_limbs(&sec1[1..1 + coord_len]).map_err(|_| EcdsaError::InvalidPublicKey)?;
    let y = be_bytes_to_limbs(&sec1[1 + coord_len..]).map_err(|_| EcdsaError::InvalidPublicKey)?;
    if cmp_le(&x, &field.m) != Ordering::Less || cmp_le(&y, &field.m) != Ordering::Less {
        return Err(EcdsaError::InvalidPublicKey);
    }
    // Check y^2 == x^3 - 3*x + b (mod p) in Montgomery form.
    // Note (0, 0) fails this check since b != 0, and cofactor h = 1 for P-256 and P-384.
    let xm = field.to_mont(&x);
    let ym = field.to_mont(&y);
    let bm = field.to_mont(b_raw);
    let lhs = field.square(&ym);
    let x3 = field.mont_mul(&field.square(&xm), &xm);
    let three_x = field.add(&field.double(&xm), &xm);
    let rhs = field.add(&field.sub(&x3, &three_x), &bm);
    if lhs != rhs {
        return Err(EcdsaError::InvalidPublicKey);
    }
    Ok((x, y))
}

#[allow(clippy::too_many_arguments)]
fn verify_ecdsa<const N: usize>(
    field: &MontMod<N>,
    scalar: &MontMod<N>,
    gx: &[u64; N],
    gy: &[u64; N],
    qx: &[u64; N],
    qy: &[u64; N],
    digest: &[u8],
    der_sig: &[u8],
) -> Result<(), EcdsaError> {
    if digest.len() < MIN_DIGEST_LEN {
        return Err(EcdsaError::InvalidSignature);
    }
    let coord_len = N * 8;
    let (r_bytes, s_bytes) = parse_der_ecdsa_sig(der_sig, coord_len)?;
    let r = be_bytes_to_limbs(r_bytes)?;
    let s = be_bytes_to_limbs(s_bytes)?;
    if is_zero_le(&r)
        || cmp_le(&r, &scalar.m) != Ordering::Less
        || is_zero_le(&s)
        || cmp_le(&s, &scalar.m) != Ordering::Less
    {
        return Err(EcdsaError::InvalidSignature);
    }

    // FIPS 186-4 §4.6: take leftmost min(len, coord_len) bytes as big-endian integer, mod n.
    let take = digest.len().min(coord_len);
    let z = scalar.reduce_once(be_bytes_to_limbs(&digest[..take])?);

    let w_mont = scalar.inv(&scalar.to_mont(&s));
    let u1 = scalar.from_mont(&scalar.mont_mul(&scalar.to_mont(&z), &w_mont));
    let u2 = scalar.from_mont(&scalar.mont_mul(&scalar.to_mont(&r), &w_mont));

    // Shamir's trick: compute R = u1 * G + u2 * Q simultaneously.
    let g_pt = JacPoint::from_affine_raw(field, gx, gy);
    let q_pt = JacPoint::from_affine_raw(field, qx, qy);
    let g_plus_q = g_pt.add(&q_pt, field);

    let mut acc = JacPoint::infinity();
    for limb_idx in (0..N).rev() {
        for bit in (0..64).rev() {
            if !acc.infinity {
                acc = acc.double(field);
            }
            let b1 = (u1[limb_idx] >> bit) & 1;
            let b2 = (u2[limb_idx] >> bit) & 1;
            acc = match (b1, b2) {
                (1, 0) => acc.add(&g_pt, field),
                (0, 1) => acc.add(&q_pt, field),
                (1, 1) => acc.add(&g_plus_q, field),
                _ => acc,
            };
        }
    }
    if acc.infinity || is_zero_le(&acc.z) {
        return Err(EcdsaError::InvalidSignature);
    }

    let z_inv = field.inv(&acc.z);
    let z_inv2 = field.square(&z_inv);
    let x_affine = field.from_mont(&field.mont_mul(&acc.x, &z_inv2));
    // Both P-256 and P-384 satisfy n < p < 2*n, so a single conditional subtraction reduces mod n.
    let v = scalar.reduce_once(x_affine);

    let mut v_bytes = [0_u8; 48];
    let mut r_norm_bytes = [0_u8; 48];
    for i in 0..N {
        v_bytes[i * 8..i * 8 + 8].copy_from_slice(&v[i].to_le_bytes());
        r_norm_bytes[i * 8..i * 8 + 8].copy_from_slice(&r[i].to_le_bytes());
    }
    if constant_time_eq(&v_bytes[..coord_len], &r_norm_bytes[..coord_len]) {
        Ok(())
    } else {
        Err(EcdsaError::InvalidSignature)
    }
}

/// Strictly parses minimal DER `SEQUENCE { INTEGER r, INTEGER s }` with positive canonical ints.
fn parse_der_ecdsa_sig(der: &[u8], max_bytes: usize) -> Result<(&[u8], &[u8]), EcdsaError> {
    let (seq_body, rest) = read_strict_der_tlv(der, 0x30)?;
    if !rest.is_empty() {
        return Err(EcdsaError::InvalidSignature);
    }
    let (r_raw, after_r) = read_strict_der_tlv(seq_body, 0x02)?;
    let (s_raw, after_s) = read_strict_der_tlv(after_r, 0x02)?;
    if !after_s.is_empty() {
        return Err(EcdsaError::InvalidSignature);
    }
    let r = parse_positive_der_uint(r_raw, max_bytes)?;
    let s = parse_positive_der_uint(s_raw, max_bytes)?;
    Ok((r, s))
}

fn read_strict_der_tlv(input: &[u8], expected_tag: u8) -> Result<(&[u8], &[u8]), EcdsaError> {
    if input.len() < 2 || input[0] != expected_tag {
        return Err(EcdsaError::InvalidSignature);
    }
    let first = input[1];
    let (len, header_len): (usize, usize) = if (first & 0x80) == 0 {
        (usize::from(first), 2)
    } else if first == 0x81 {
        let len_byte = *input.get(2).ok_or(EcdsaError::InvalidSignature)?;
        if len_byte < 0x80 {
            return Err(EcdsaError::InvalidSignature);
        }
        (usize::from(len_byte), 3)
    } else {
        return Err(EcdsaError::InvalidSignature);
    };
    let end = header_len
        .checked_add(len)
        .ok_or(EcdsaError::InvalidSignature)?;
    let body = input
        .get(header_len..end)
        .ok_or(EcdsaError::InvalidSignature)?;
    Ok((body, &input[end..]))
}

fn parse_positive_der_uint(bytes: &[u8], max_bytes: usize) -> Result<&[u8], EcdsaError> {
    if bytes.is_empty() || (bytes[0] & 0x80) != 0 {
        return Err(EcdsaError::InvalidSignature);
    }
    let trimmed = if bytes[0] == 0x00 {
        // Minimal DER requires a leading 0x00 ONLY when the next byte has its MSB set.
        if bytes.len() == 1 || (bytes[1] & 0x80) == 0 {
            return Err(EcdsaError::InvalidSignature);
        }
        &bytes[1..]
    } else {
        bytes
    };
    if trimmed.is_empty() || trimmed.len() > max_bytes {
        return Err(EcdsaError::InvalidSignature);
    }
    Ok(trimmed)
}

fn be_bytes_to_limbs<const N: usize>(bytes: &[u8]) -> Result<[u64; N], EcdsaError> {
    let max_len = N * 8;
    if bytes.len() > max_len {
        return Err(EcdsaError::InvalidSignature);
    }
    let mut padded = [0_u8; 48];
    let offset = max_len - bytes.len();
    padded[offset..max_len].copy_from_slice(bytes);
    let mut out = [0_u64; N];
    for (i, slot) in out.iter_mut().enumerate() {
        let start = (N - 1 - i) * 8;
        let chunk: [u8; 8] = padded[start..start + 8]
            .try_into()
            .map_err(|_| EcdsaError::InvalidSignature)?;
        *slot = u64::from_be_bytes(chunk);
    }
    Ok(out)
}

#[inline]
fn is_zero_le<const N: usize>(a: &[u64; N]) -> bool {
    a.iter().all(|&w| w == 0)
}

#[inline]
fn cmp_le<const N: usize>(a: &[u64; N], b: &[u64; N]) -> Ordering {
    for i in (0..N).rev() {
        if a[i] != b[i] {
            return a[i].cmp(&b[i]);
        }
    }
    Ordering::Equal
}

#[inline]
fn add_assign_le<const N: usize>(a: &mut [u64; N], b: &[u64; N]) -> bool {
    let mut carry = 0_u128;
    for i in 0..N {
        let sum = u128::from(a[i]) + u128::from(b[i]) + carry;
        a[i] = sum as u64;
        carry = sum >> 64;
    }
    carry != 0
}

#[inline]
fn sub_assign_le<const N: usize>(a: &mut [u64; N], b: &[u64; N]) -> bool {
    let mut borrow = 0_u128;
    for i in 0..N {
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
    borrow != 0
}
