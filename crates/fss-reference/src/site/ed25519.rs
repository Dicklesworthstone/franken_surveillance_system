#![forbid(unsafe_code)]
//! First-party pure-Rust RFC 6234 SHA-512 and RFC 8032 Ed25519 signing/verification (`VIT-010`).
//!
//! Enforces strict canonical Ed25519 verification:
//! - rejects non-canonical signature scalars (`S >= L`);
//! - rejects non-canonical point coordinates (`y >= p`) and non-canonical `-0` sign bits;
//! - rejects small-order / identity public keys (`[8]A == identity`);
//! - performs exact verification `[S]B == R + [k]A` with constant-time byte comparison.
//!
//! Zero unsafe code, zero panics/unwraps, zero external cryptographic crates.

/// FIPS 180-4 SHA-512 initial hash values.
const SHA512_INITIAL: [u64; 8] = [
    0x6a09_e667_f3bc_c908,
    0xbb67_ae85_84ca_a73b,
    0x3c6e_f372_fe94_f82b,
    0xa54f_f53a_5f1d_36f1,
    0x510e_527f_ade6_82d1,
    0x9b05_688c_2b3e_6c1f,
    0x1f83_d9ab_fb41_bd6b,
    0x5be0_cd19_137e_2179,
];

/// FIPS 180-4 SHA-512 round constants.
#[rustfmt::skip]
const SHA512_K: [u64; 80] = [
    0x428a_2f98_d728_ae22, 0x7137_4491_23ef_65cd, 0xb5c0_fbcf_ec4d_3b2f, 0xe9b5_dba5_8189_dbbc,
    0x3956_c25b_f348_b538, 0x59f1_11f1_b605_d019, 0x923f_82a4_af19_4f9b, 0xab1c_5ed5_da6d_8118,
    0xd807_aa98_a303_0242, 0x1283_5b01_4570_6fbe, 0x2431_85be_4ee4_b28c, 0x550c_7dc3_d5ff_b4e2,
    0x72be_5d74_f27b_896f, 0x80de_b1fe_3b16_96b1, 0x9bdc_06a7_25c7_1235, 0xc19b_f174_cf69_2694,
    0xe49b_69c1_9ef1_4ad2, 0xefbe_4786_384f_25e3, 0x0fc1_9dc6_8b8c_d5b5, 0x240c_a1cc_77ac_9c65,
    0x2de9_2c6f_592b_0275, 0x4a74_84aa_6ea6_e483, 0x5cb0_a9dc_bd41_fbd4, 0x76f9_88da_8311_53b5,
    0x983e_5152_ee66_dfab, 0xa831_c66d_2db4_3210, 0xb003_27c8_98fb_213f, 0xbf59_7fc7_beef_0ee4,
    0xc6e0_0bf3_3da8_8fc2, 0xd5a7_9147_930a_a725, 0x06ca_6351_e003_826f, 0x1429_2967_0a0e_6e70,
    0x27b7_0a85_46d2_2ffc, 0x2e1b_2138_5c26_c926, 0x4d2c_6dfc_5ac4_2aed, 0x5338_0d13_9d95_b3df,
    0x650a_7354_8baf_63de, 0x766a_0abb_3c77_b2a8, 0x81c2_c92e_47ed_aee6, 0x9272_2c85_1482_353b,
    0xa2bf_e8a1_4cf1_0364, 0xa81a_664b_bc42_3001, 0xc24b_8b70_d0f8_9791, 0xc76c_51a3_0654_be30,
    0xd192_e819_d6ef_5218, 0xd699_0624_5565_a910, 0xf40e_3585_5771_202a, 0x106a_a070_32bb_d1b8,
    0x19a4_c116_b8d2_d0c8, 0x1e37_6c08_5141_ab53, 0x2748_774c_df8e_eb99, 0x34b0_bcb5_e19b_48a8,
    0x391c_0cb3_c5c9_5a63, 0x4ed8_aa4a_e341_8acb, 0x5b9c_ca4f_7763_e373, 0x682e_6ff3_d6b2_b8a3,
    0x748f_82ee_5def_b2fc, 0x78a5_636f_4317_2f60, 0x84c8_7814_a1f0_ab72, 0x8cc7_0208_1a64_39ec,
    0x90be_fffa_2363_1e28, 0xa450_6ceb_de82_bde9, 0xbef9_a3f7_b2c6_7915, 0xc671_78f2_e372_532b,
    0xca27_3ece_ea26_619c, 0xd186_b8c7_21c0_c207, 0xeada_7dd6_cde0_eb1e, 0xf57d_4f7f_ee6e_d178,
    0x06f0_67aa_7217_6fba, 0x0a63_7dc5_a2c8_98a6, 0x113f_9804_bef9_0dae, 0x1b71_0b35_131c_471b,
    0x28db_77f5_2304_7d84, 0x32ca_ab7b_40c7_2493, 0x3c9e_be0a_15c9_bebc, 0x431d_67c4_9c10_0d4c,
    0x4cc5_d4be_cb3e_42b6, 0x597f_299c_fc65_7e2a, 0x5fcb_6fab_3ad6_faec, 0x6c44_198c_4a47_5817,
];

/// Streaming FIPS 180-4 SHA-512 hasher.
struct Sha512Hasher {
    state: [u64; 8],
    buffer: [u8; 128],
    buffer_len: usize,
    total_bytes: u128,
}

impl Sha512Hasher {
    const fn new() -> Self {
        Self {
            state: SHA512_INITIAL,
            buffer: [0u8; 128],
            buffer_len: 0,
            total_bytes: 0,
        }
    }

    fn update(&mut self, mut data: &[u8]) {
        self.total_bytes = self.total_bytes.saturating_add(data.len() as u128);
        if self.buffer_len > 0 {
            let need = 128 - self.buffer_len;
            if data.len() < need {
                self.buffer[self.buffer_len..self.buffer_len + data.len()].copy_from_slice(data);
                self.buffer_len += data.len();
                return;
            }
            self.buffer[self.buffer_len..128].copy_from_slice(&data[..need]);
            sha512_compress(&mut self.state, &self.buffer);
            self.buffer_len = 0;
            data = &data[need..];
        }
        let (blocks, rem) = data.as_chunks::<128>();
        for block in blocks {
            sha512_compress(&mut self.state, block);
        }
        if !rem.is_empty() {
            self.buffer[..rem.len()].copy_from_slice(rem);
            self.buffer_len = rem.len();
        }
    }

    fn finalize(mut self) -> [u8; 64] {
        let bit_len = self.total_bytes.wrapping_mul(8);
        self.buffer[self.buffer_len] = 0x80;
        self.buffer_len += 1;
        if self.buffer_len > 112 {
            self.buffer[self.buffer_len..128].fill(0);
            sha512_compress(&mut self.state, &self.buffer);
            self.buffer = [0u8; 128];
            self.buffer_len = 0;
        }
        self.buffer[self.buffer_len..112].fill(0);
        self.buffer[112..128].copy_from_slice(&bit_len.to_be_bytes());
        sha512_compress(&mut self.state, &self.buffer);
        let mut out = [0u8; 64];
        for (i, w) in self.state.iter().enumerate() {
            out[i * 8..i * 8 + 8].copy_from_slice(&w.to_be_bytes());
        }
        out
    }
}

fn sha512_compress(state: &mut [u64; 8], block: &[u8; 128]) {
    let mut w = [0u64; 80];
    let (chunks, _) = block.as_chunks::<8>();
    for (dst, src) in w.iter_mut().take(16).zip(chunks) {
        *dst = u64::from_be_bytes(*src);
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
        let t1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(SHA512_K[i])
            .wrapping_add(w[i]);
        let s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let t2 = s0.wrapping_add(maj);

        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(t1);
        d = c;
        c = b;
        b = a;
        a = t1.wrapping_add(t2);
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

/// Computes FIPS 180-4 SHA-512 over `parts`.
fn sha512_parts(parts: &[&[u8]]) -> [u8; 64] {
    let mut h = Sha512Hasher::new();
    for part in parts {
        h.update(part);
    }
    h.finalize()
}

// ---- Field arithmetic over GF(2^255 - 19) using 16 base-2^16 limbs ----

type Gf = [i64; 16];

const GF0: Gf = [0; 16];
const GF1: Gf = [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

/// `d = -121665 / 121666 mod p`.
const D: Gf = [
    0x78a3, 0x1359, 0x4dca, 0x75eb, 0xd8ab, 0x4141, 0x0a4d, 0x0070, 0xe898, 0x7779, 0x4079,
    0x8cc7, 0xfe73, 0x2b6f, 0x6cee, 0x5203,
];

/// `2 * d mod p`.
const D2: Gf = [
    0xf159, 0x26b2, 0x9b94, 0xebd6, 0xb156, 0x8283, 0x149a, 0x00e0, 0xd130, 0xeef3, 0x80f2,
    0x198e, 0xfce7, 0x56df, 0xd9dc, 0x2406,
];

/// `sqrt(-1) = 2^((p - 1) / 4) mod p`.
const SQRT_M1: Gf = [
    0xa0b0, 0x4a0e, 0x1b27, 0xc4ee, 0xe478, 0xad2f, 0x1806, 0x2f43, 0xd7a7, 0x3dfb, 0x0099,
    0x2b4d, 0xdf0b, 0x4fc1, 0x2480, 0x2b83,
];

/// Base point `B` coordinates `(Bx, By)`.
const BX: Gf = [
    0xd51a, 0x8f25, 0x2d60, 0xc956, 0xa7b2, 0x9525, 0xc760, 0x692c, 0xdc5c, 0xfdd6, 0xe231,
    0xc0a4, 0x53fe, 0xcd6e, 0x36d3, 0x2169,
];
const BY: Gf = [
    0x6658, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666,
    0x6666, 0x6666, 0x6666, 0x6666, 0x6666,
];

/// Prime `p = 2^255 - 19` in little-endian bytes.
const P_LE: [u8; 32] = [
    0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f,
];

/// Group order `L = 2^252 + 27742317777372353535851937790883648493` in little-endian bytes.
const L_LE: [u8; 32] = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
];

fn car25519(o: &mut Gf) {
    for i in 0..16 {
        o[i] += 1 << 16;
        let c = o[i] >> 16;
        if i < 15 {
            o[i + 1] += c - 1;
        } else {
            o[0] += 38 * (c - 1);
        }
        o[i] -= c << 16;
    }
}

fn sel25519(p: &mut Gf, q: &mut Gf, b: i64) {
    let c = !(b - 1);
    for i in 0..16 {
        let t = c & (p[i] ^ q[i]);
        p[i] ^= t;
        q[i] ^= t;
    }
}

fn gf_add(a: &Gf, b: &Gf) -> Gf {
    let mut o = GF0;
    for i in 0..16 {
        o[i] = a[i] + b[i];
    }
    o
}

fn gf_sub(a: &Gf, b: &Gf) -> Gf {
    let mut o = GF0;
    for i in 0..16 {
        o[i] = a[i] - b[i];
    }
    o
}

fn gf_mul(a: &Gf, b: &Gf) -> Gf {
    let mut t = [0i64; 31];
    for i in 0..16 {
        for j in 0..16 {
            t[i + j] += a[i] * b[j];
        }
    }
    for i in 0..15 {
        t[i] += 38 * t[i + 16];
    }
    let mut o = GF0;
    o.copy_from_slice(&t[..16]);
    car25519(&mut o);
    car25519(&mut o);
    o
}

fn gf_sqr(a: &Gf) -> Gf {
    gf_mul(a, a)
}

fn gf_inv(i: &Gf) -> Gf {
    let mut c = *i;
    for a in (0..=253).rev() {
        c = gf_sqr(&c);
        if a != 2 && a != 4 {
            c = gf_mul(&c, i);
        }
    }
    c
}

/// Computes `i^((p - 5) / 8) = i^(2^252 - 3) mod p`.
fn gf_pow2523(i: &Gf) -> Gf {
    let mut c = *i;
    for a in (0..=250).rev() {
        c = gf_sqr(&c);
        if a != 1 {
            c = gf_mul(&c, i);
        }
    }
    c
}

fn gf_pack(n: &Gf) -> [u8; 32] {
    let mut t = *n;
    car25519(&mut t);
    car25519(&mut t);
    car25519(&mut t);
    for _ in 0..2 {
        let mut m = GF0;
        m[0] = t[0] - 0xffed;
        for i in 1..15 {
            m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1);
            m[i - 1] &= 0xffff;
        }
        m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
        let b = (m[15] >> 16) & 1;
        m[14] &= 0xffff;
        sel25519(&mut t, &mut m, 1 - b);
    }
    let mut out = [0u8; 32];
    for i in 0..16 {
        out[2 * i] = (t[i] & 0xff) as u8;
        out[2 * i + 1] = ((t[i] >> 8) & 0xff) as u8;
    }
    out
}

fn gf_unpack(n: &[u8; 32]) -> Gf {
    let mut o = GF0;
    for i in 0..16 {
        o[i] = i64::from(n[2 * i]) | (i64::from(n[2 * i + 1]) << 8);
    }
    o[15] &= 0x7fff;
    o
}

/// Returns `true` iff 32-byte little-endian unsigned integer `a < b`.
fn le32_lt(a: &[u8; 32], b: &[u8; 32]) -> bool {
    for i in (0..32).rev() {
        if a[i] != b[i] {
            return a[i] < b[i];
        }
    }
    false
}

/// Constant-time 32-byte equality check.
fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

// ---- Twisted Edwards extended homogeneous coordinates (X, Y, Z, T) ----

#[derive(Clone, Copy)]
struct Point {
    x: Gf,
    y: Gf,
    z: Gf,
    t: Gf,
}

impl Point {
    const IDENTITY: Self = Self {
        x: GF0,
        y: GF1,
        z: GF1,
        t: GF0,
    };

    fn base() -> Self {
        Self {
            x: BX,
            y: BY,
            z: GF1,
            t: gf_mul(&BX, &BY),
        }
    }
}

/// Complete unified twisted Edwards point addition (`P + Q`).
fn point_add(p: &Point, q: &Point) -> Point {
    let a = gf_mul(&gf_sub(&p.y, &p.x), &gf_sub(&q.y, &q.x));
    let b = gf_mul(&gf_add(&p.y, &p.x), &gf_add(&q.y, &q.x));
    let c = gf_mul(&gf_mul(&p.t, &q.t), &D2);
    let d = gf_mul(&gf_add(&p.z, &p.z), &q.z);
    let e = gf_sub(&b, &a);
    let f = gf_sub(&d, &c);
    let g = gf_add(&d, &c);
    let h = gf_add(&b, &a);
    Point {
        x: gf_mul(&e, &f),
        y: gf_mul(&g, &h),
        z: gf_mul(&f, &g),
        t: gf_mul(&e, &h),
    }
}

fn point_cswap(p: &mut Point, q: &mut Point, b: i64) {
    sel25519(&mut p.x, &mut q.x, b);
    sel25519(&mut p.y, &mut q.y, b);
    sel25519(&mut p.z, &mut q.z, b);
    sel25519(&mut p.t, &mut q.t, b);
}

/// Constant-time double-and-add scalar multiplication `[s]P`.
fn scalar_mul(s: &[u8; 32], base: &Point) -> Point {
    let mut p = Point::IDENTITY;
    let mut q = *base;
    for i in (0..256).rev() {
        let bit = i64::from((s[i >> 3] >> (i & 7)) & 1);
        point_cswap(&mut p, &mut q, bit);
        q = point_add(&q, &p);
        p = point_add(&p, &p);
        point_cswap(&mut p, &mut q, bit);
    }
    p
}

/// Encodes an extended point into canonical 32-byte RFC 8032 compressed form.
fn encode_point(p: &Point) -> [u8; 32] {
    let zi = gf_inv(&p.z);
    let tx = gf_mul(&p.x, &zi);
    let ty = gf_mul(&p.y, &zi);
    let mut out = gf_pack(&ty);
    let x_bytes = gf_pack(&tx);
    out[31] ^= (x_bytes[0] & 1) << 7;
    out
}

/// Decodes a canonical 32-byte RFC 8032 point, rejecting `y >= p`, off-curve points,
/// and non-canonical negative zero (`x == 0` with sign bit `1`).
fn decode_point(enc: &[u8; 32]) -> Option<Point> {
    let mut y_bytes = *enc;
    let x_sign = (y_bytes[31] >> 7) & 1;
    y_bytes[31] &= 0x7f;
    if !le32_lt(&y_bytes, &P_LE) {
        return None;
    }
    let y = gf_unpack(&y_bytes);
    let y2 = gf_sqr(&y);
    let u = gf_sub(&y2, &GF1);
    let v = gf_add(&gf_mul(&y2, &D), &GF1);

    let v3 = gf_mul(&gf_sqr(&v), &v);
    let v7 = gf_mul(&gf_sqr(&v3), &v);
    let mut x = gf_mul(&gf_mul(&u, &v3), &gf_pow2523(&gf_mul(&u, &v7)));

    let check = gf_sub(&gf_mul(&v, &gf_sqr(&x)), &u);
    if !ct_eq_32(&gf_pack(&check), &[0u8; 32]) {
        x = gf_mul(&x, &SQRT_M1);
        let check2 = gf_sub(&gf_mul(&v, &gf_sqr(&x)), &u);
        if !ct_eq_32(&gf_pack(&check2), &[0u8; 32]) {
            return None;
        }
    }

    let x_bytes = gf_pack(&x);
    if ct_eq_32(&x_bytes, &[0u8; 32]) && x_sign == 1 {
        return None;
    }
    if (x_bytes[0] & 1) != x_sign {
        x = gf_sub(&GF0, &x);
    }

    Some(Point {
        x,
        y,
        z: GF1,
        t: gf_mul(&x, &y),
    })
}

/// Returns `true` iff `[8]P` equals the identity point `(0, 1)`.
fn is_small_order(p: &Point) -> bool {
    let p2 = point_add(p, p);
    let p4 = point_add(&p2, &p2);
    let p8 = point_add(&p4, &p4);
    let mut id_bytes = [0u8; 32];
    id_bytes[0] = 1;
    ct_eq_32(&encode_point(&p8), &id_bytes)
}

/// Reduces a 64-byte little-endian integer modulo `L` (TweetNaCl `modL`).
fn mod_l(x: &mut [i64; 64]) -> [u8; 32] {
    for i in (32..64).rev() {
        let mut carry = 0i64;
        for j in (i - 32)..(i - 12) {
            x[j] += carry - 16 * x[i] * i64::from(L_LE[j - (i - 32)]);
            carry = (x[j] + 128) >> 8;
            x[j] -= carry << 8;
        }
        x[i - 12] += carry;
        x[i] = 0;
    }
    let mut carry = 0i64;
    for j in 0..32 {
        x[j] += carry - (x[31] >> 4) * i64::from(L_LE[j]);
        carry = x[j] >> 8;
        x[j] &= 255;
    }
    for j in 0..32 {
        x[j] -= carry * i64::from(L_LE[j]);
    }
    let mut r = [0u8; 32];
    for i in 0..32 {
        if i < 31 {
            x[i + 1] += x[i] >> 8;
        }
        r[i] = (x[i] & 255) as u8;
    }
    r
}

fn reduce_scalar(h: &[u8; 64]) -> [u8; 32] {
    let mut x = [0i64; 64];
    for i in 0..64 {
        x[i] = i64::from(h[i]);
    }
    mod_l(&mut x)
}

/// Derives the canonical 32-byte RFC 8032 Ed25519 verifying public key from a 32-byte seed.
#[must_use]
pub fn ed25519_public_key(seed: &[u8; 32]) -> [u8; 32] {
    let h = sha512_parts(&[seed]);
    let mut a = [0u8; 32];
    a.copy_from_slice(&h[..32]);
    a[0] &= 248;
    a[31] &= 127;
    a[31] |= 64;
    encode_point(&scalar_mul(&a, &Point::base()))
}

/// Produces a canonical 64-byte RFC 8032 Ed25519 signature over `message` using `seed`.
#[must_use]
pub fn ed25519_sign(seed: &[u8; 32], message: &[u8]) -> [u8; 64] {
    let h = sha512_parts(&[seed]);
    let mut a = [0u8; 32];
    a.copy_from_slice(&h[..32]);
    a[0] &= 248;
    a[31] &= 127;
    a[31] |= 64;
    let pk = encode_point(&scalar_mul(&a, &Point::base()));

    let r_hash = sha512_parts(&[&h[32..64], message]);
    let r = reduce_scalar(&r_hash);
    let r_bytes = encode_point(&scalar_mul(&r, &Point::base()));

    let k_hash = sha512_parts(&[&r_bytes, &pk, message]);
    let k = reduce_scalar(&k_hash);

    let mut x = [0i64; 64];
    for i in 0..32 {
        x[i] = i64::from(r[i]);
    }
    for i in 0..32 {
        for j in 0..32 {
            x[i + j] += i64::from(k[i]) * i64::from(a[j]);
        }
    }
    let s_bytes = mod_l(&mut x);

    let mut sig = [0u8; 64];
    sig[..32].copy_from_slice(&r_bytes);
    sig[32..64].copy_from_slice(&s_bytes);
    sig
}

/// Validates that `public_key` is a canonical, non-small-order Edwards25519 point.
#[must_use]
pub fn ed25519_public_key_is_valid(public_key: &[u8; 32]) -> bool {
    match decode_point(public_key) {
        Some(a) => !is_small_order(&a),
        None => false,
    }
}

/// Strictly verifies a canonical 64-byte RFC 8032 Ed25519 signature over `message`.
///
/// Rejects non-canonical `S >= L`, non-canonical point encodings (`y >= p`, `-0`),
/// and small-order / identity public keys.
#[must_use]
pub fn ed25519_verify(public_key: &[u8; 32], message: &[u8], signature: &[u8; 64]) -> bool {
    let mut r_bytes = [0u8; 32];
    let mut s_bytes = [0u8; 32];
    r_bytes.copy_from_slice(&signature[..32]);
    s_bytes.copy_from_slice(&signature[32..64]);

    if !le32_lt(&s_bytes, &L_LE) {
        return false;
    }
    let Some(a_point) = decode_point(public_key) else {
        return false;
    };
    if is_small_order(&a_point) {
        return false;
    }
    let Some(r_point) = decode_point(&r_bytes) else {
        return false;
    };

    let k_hash = sha512_parts(&[&r_bytes, public_key, message]);
    let k = reduce_scalar(&k_hash);

    let lhs = scalar_mul(&s_bytes, &Point::base());
    let rhs = point_add(&r_point, &scalar_mul(&k, &a_point));
    ct_eq_32(&encode_point(&lhs), &encode_point(&rhs))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_decode<const N: usize>(hex: &str) -> [u8; N] {
        assert_eq!(hex.len(), N * 2);
        let mut out = [0u8; N];
        let b = hex.as_bytes();
        for i in 0..N {
            let hi = (b[2 * i] as char).to_digit(16).unwrap_or(0) as u8;
            let lo = (b[2 * i + 1] as char).to_digit(16).unwrap_or(0) as u8;
            out[i] = (hi << 4) | lo;
        }
        out
    }

    #[test]
    fn sha512_matches_fips_180_4_vectors() {
        let empty = sha512_parts(&[b""]);
        assert_eq!(
            empty,
            hex_decode::<64>(
                "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce\
                 47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"
            )
        );
        let abc = sha512_parts(&[b"abc"]);
        assert_eq!(
            abc,
            hex_decode::<64>(
                "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
                 2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
            )
        );
    }

    #[test]
    fn rfc8032_section_7_1_test_vectors_1_2_3_match_byte_exact() {
        // Test Vector 1 (empty message)
        let sk1 = hex_decode::<32>(
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
        );
        let pk1 = hex_decode::<32>(
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        );
        let sig1 = hex_decode::<64>(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
             5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        );
        assert_eq!(ed25519_public_key(&sk1), pk1);
        assert_eq!(ed25519_sign(&sk1, b""), sig1);
        assert!(ed25519_verify(&pk1, b"", &sig1));
        assert!(!ed25519_verify(&pk1, b"x", &sig1));

        // Test Vector 2 (1-byte message 0x72)
        let sk2 = hex_decode::<32>(
            "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
        );
        let pk2 = hex_decode::<32>(
            "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        );
        let sig2 = hex_decode::<64>(
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da\
             085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
        );
        assert_eq!(ed25519_public_key(&sk2), pk2);
        assert_eq!(ed25519_sign(&sk2, &[0x72]), sig2);
        assert!(ed25519_verify(&pk2, &[0x72], &sig2));

        // Test Vector 3 (2-byte message 0xaf82)
        let sk3 = hex_decode::<32>(
            "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
        );
        let pk3 = hex_decode::<32>(
            "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
        );
        let sig3 = hex_decode::<64>(
            "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac\
             18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
        );
        assert_eq!(ed25519_public_key(&sk3), pk3);
        assert_eq!(ed25519_sign(&sk3, &[0xaf, 0x82]), sig3);
        assert!(ed25519_verify(&pk3, &[0xaf, 0x82], &sig3));
    }

    #[test]
    fn rejects_malleable_s_and_small_order_keys() {
        let sk = hex_decode::<32>(
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
        );
        let pk = ed25519_public_key(&sk);
        let sig = ed25519_sign(&sk, b"lease");
        assert!(ed25519_verify(&pk, b"lease", &sig));

        // Add L to S -> malleable signature MUST be rejected!
        let mut malleable = sig;
        let mut carry = 0u16;
        for i in 0..32 {
            let sum = u16::from(malleable[32 + i]) + u16::from(L_LE[i]) + carry;
            malleable[32 + i] = (sum & 0xff) as u8;
            carry = sum >> 8;
        }
        assert!(!ed25519_verify(&pk, b"lease", &malleable));

        // Identity point (order 1) public key MUST be rejected!
        let mut identity_pk = [0u8; 32];
        identity_pk[0] = 1;
        assert!(!ed25519_public_key_is_valid(&identity_pk));
        assert!(!ed25519_verify(&identity_pk, b"lease", &sig));

        // Non-canonical y == p MUST be rejected!
        assert!(!ed25519_public_key_is_valid(&P_LE));
    }
}
