#![forbid(unsafe_code)]
//! Local Reconstruction Codes (`LRC(k, r, p)`) local-parity tier over global MDS/RaptorQ
//! archive stripes (`RC-103`, `RC-T96`, Alien Graveyard §1.4 LRC).
//!
//! Semantic plane: `"storage"` / `"archive"`.
//!
//! Divides `k` data chunks into local XOR parity groups of width `r` (`O(r)` single-chunk local
//! repair I/O instead of full `k`-chunk global fetch!) while retaining `p` global GF(256)
//! Vandermonde parity chunks for automatic multi-chunk global repair fallback and strict
//! post-repair SHA-256 verification. Legacy archives without LRC local parities fall back
//! cleanly to global repair / direct reads.

use std::collections::BTreeMap;
use std::num::NonZeroUsize;

use fss_core::ContentDigest;

/// Repair tier actually invoked to reconstruct erased archive chunks.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RepairTier {
    /// No erasure detected; zero repair reads required.
    IntactNoRepair,
    /// Reconstructed in `O(r)` local reads using only the local XOR parity group!
    LrcLocal,
    /// Multi-chunk erasure in a local group (or legacy archive without LRC) escalated to global GF(256) parity.
    GlobalRaptorQFallback,
}

/// Typed refusal from [`LrcArchiveStripe`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum LrcError {
    /// Invalid `(k, r, p)` geometry or mismatched chunk lengths.
    InvalidGeometry(&'static str),
    /// More chunks erased than recoverable by local + global parity -> fail closed!
    UnrecoverableErasure {
        /// Number of missing/corrupted data chunks.
        erased_count: usize,
        /// Maximum simultaneous erasures recoverable by global parity.
        max_global_erasures: usize,
    },
    /// Post-repair SHA-256 verification failed -> refuse to publish corrupt root!
    PostRepairDigestMismatch {
        /// Chunk index that failed verification.
        chunk_index: usize,
    },
}

/// Measured I/O telemetry proving `O(r)` local repair vs `O(k)` global fallback.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RepairIoReport {
    /// Tier used to execute repair.
    pub tier: RepairTier,
    /// Number of chunk reads executed during reconstruction.
    pub chunks_read: usize,
    /// Number of data chunks reconstructed.
    pub chunks_repaired: usize,
    /// Local group width `r` (`0` for legacy non-LRC stripe).
    pub local_group_width_r: usize,
    /// Total stripe data width `k`.
    pub stripe_data_width_k: usize,
    /// True iff every repaired chunk matched its exact sealed SHA-256 digest!
    pub post_repair_sha256_verified: bool,
}

/// One LRC-encoded archive stripe with `k` data chunks, `ceil(k/r)` local XOR parity chunks,
/// `p` global GF(256) parity chunks, and per-chunk SHA-256 digests.
#[derive(Clone, Debug)]
pub struct LrcArchiveStripe {
    /// Stripe data width `k`.
    pub data_width_k: usize,
    /// Local parity group width `r` (`0` = legacy archive with no LRC manifest).
    pub local_group_width_r: usize,
    /// Global parity count `p` (`1..=4`).
    pub global_parity_p: usize,
    /// Fixed byte length of every chunk in this stripe.
    pub chunk_len: usize,
    /// Sealed SHA-256 digest of each original data chunk `0..k`.
    pub data_digests: Vec<ContentDigest>,
    /// Stored data chunks (`None` = erased / missing / bit-rot detected).
    pub data_chunks: Vec<Option<Vec<u8>>>,
    /// Local XOR parity chunks (`None` for legacy non-LRC archives or erased local parity).
    pub local_parities: Vec<Option<Vec<u8>>>,
    /// Global GF(256) parity chunks (`p` chunks; row `m` uses coefficients `gf_pow(alpha_j, m)`).
    pub global_parities: Vec<Option<Vec<u8>>>,
}

impl LrcArchiveStripe {
    /// Encodes `k` equal-length data chunks into an LRC `(k, r, p)` archive stripe.
    ///
    /// Setting `local_group_width_r = 0` produces a legacy v1/v2 stripe without LRC metadata
    /// (still recoverable via global parity fallback).
    pub fn encode(
        chunks: Vec<Vec<u8>>,
        local_group_width_r: usize,
        global_parity_p: usize,
    ) -> Result<Self, LrcError> {
        let k = chunks.len();
        if k == 0 || k > 64 {
            return Err(LrcError::InvalidGeometry("data_width_k must be in 1..=64"));
        }
        if global_parity_p == 0 || global_parity_p > 4 {
            return Err(LrcError::InvalidGeometry(
                "global_parity_p must be in 1..=4",
            ));
        }
        let chunk_len = chunks[0].len();
        if chunk_len == 0 || chunks.iter().any(|c| c.len() != chunk_len) {
            return Err(LrcError::InvalidGeometry(
                "all data chunks must be non-empty and equal length",
            ));
        }

        let data_digests: Vec<ContentDigest> =
            chunks.iter().map(|c| ContentDigest::sha256(c)).collect();

        // 1. Compute local XOR parity chunks for each group of size `r`.
        let mut local_parities = Vec::new();
        if local_group_width_r > 0 {
            let groups = k.div_ceil(local_group_width_r);
            for g in 0..groups {
                let start = g * local_group_width_r;
                let end = (start + local_group_width_r).min(k);
                let mut parity = vec![0u8; chunk_len];
                for chunk in &chunks[start..end] {
                    xor_into(&mut parity, chunk);
                }
                local_parities.push(Some(parity));
            }
        }

        // 2. Compute `p` global GF(256) Vandermonde parity chunks:
        //    G_m[b] = sum_{j=0..k} coeff(m, j) * D_j[b] over GF(256) (poly 0x11d).
        let mut global_parities = Vec::with_capacity(global_parity_p);
        for m in 0..global_parity_p {
            let mut parity = vec![0u8; chunk_len];
            for (j, chunk) in chunks.iter().enumerate() {
                let c = vandermonde_coeff(m, j);
                gf256_mul_add_into(&mut parity, chunk, c);
            }
            global_parities.push(Some(parity));
        }

        Ok(Self {
            data_width_k: k,
            local_group_width_r,
            global_parity_p,
            chunk_len,
            data_digests,
            data_chunks: chunks.into_iter().map(Some).collect(),
            local_parities,
            global_parities,
        })
    }

    /// Simulates corruption or chunk loss by erasing data chunk `idx`.
    pub fn erase_data_chunk(&mut self, idx: usize) {
        if let Some(slot) = self.data_chunks.get_mut(idx) {
            *slot = None;
        }
    }

    /// Injects silent bit-rot into data chunk `idx` (detected via SHA-256 before repair!).
    pub fn corrupt_data_chunk_byte(&mut self, idx: usize, byte_offset: usize) {
        if let Some(Some(buf)) = self.data_chunks.get_mut(idx)
            && let Some(b) = buf.get_mut(byte_offset)
        {
            *b ^= 0xFF;
        }
    }

    /// Detects missing or SHA-256-corrupted data chunks and repairs them using:
    /// 1. `O(r)` LRC local XOR repair whenever every damaged local group has at most 1 erasure
    ///    and its local parity is intact;
    /// 2. Automatic global GF(256) RaptorQ/MDS fallback for multi-chunk erasures or legacy
    ///    non-LRC archives;
    /// 3. Fail-closed refusal if erasures exceed parity capacity or post-repair SHA-256 fails.
    pub fn repair(&mut self) -> Result<RepairIoReport, LrcError> {
        // Detect both missing slots and silent bit-rot against sealed per-chunk SHA-256 digests.
        let mut erased: Vec<usize> = Vec::new();
        for idx in 0..self.data_width_k {
            let intact = match &self.data_chunks[idx] {
                Some(buf) if buf.len() == self.chunk_len => {
                    ContentDigest::sha256(buf) == self.data_digests[idx]
                }
                _ => false,
            };
            if !intact {
                self.data_chunks[idx] = None;
                erased.push(idx);
            }
        }

        if erased.is_empty() {
            return Ok(RepairIoReport {
                tier: RepairTier::IntactNoRepair,
                chunks_read: 0,
                chunks_repaired: 0,
                local_group_width_r: self.local_group_width_r,
                stripe_data_width_k: self.data_width_k,
                post_repair_sha256_verified: true,
            });
        }

        // Fast path: LRC local XOR repair if LRC metadata exists AND every affected local group
        // has <= 1 erasure and its local parity is intact!
        if let Some(group_width) = NonZeroUsize::new(self.local_group_width_r) {
            let group_width = group_width.get();
            let mut by_group: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
            for &idx in &erased {
                by_group.entry(idx / group_width).or_default().push(idx);
            }
            let can_local_repair = by_group.iter().all(|(&g, idxs)| {
                idxs.len() == 1
                    && self
                        .local_parities
                        .get(g)
                        .and_then(Option::as_ref)
                        .is_some_and(|p| p.len() == self.chunk_len)
            });

            if can_local_repair {
                let mut chunks_read = 0usize;
                let mut local_recovered: Vec<(usize, Vec<u8>)> = Vec::with_capacity(by_group.len());
                let mut local_parity_corrupt = false;
                for (&g, idxs) in &by_group {
                    let target = idxs[0];
                    let start = g * self.local_group_width_r;
                    let end = (start + self.local_group_width_r).min(self.data_width_k);
                    let Some(local_p) = self.local_parities[g].as_ref() else {
                        local_parity_corrupt = true;
                        break;
                    };
                    let mut recovered = local_p.clone();
                    chunks_read += 1; // 1 local parity read
                    for (offset, chunk) in self.data_chunks[start..end].iter().enumerate() {
                        let peer = start + offset;
                        if peer == target {
                            continue;
                        }
                        if let Some(peer_buf) = chunk.as_ref() {
                            xor_into(&mut recovered, peer_buf);
                            chunks_read += 1; // r - 1 local peer reads -> total exactly r reads!
                        }
                    }
                    if ContentDigest::sha256(&recovered) != self.data_digests[target] {
                        // Local XOR parity itself suffered silent bit-rot: quarantine it and
                        // fall through to global GF(256) parity recovery!
                        self.local_parities[g] = None;
                        local_parity_corrupt = true;
                        break;
                    }
                    local_recovered.push((target, recovered));
                }
                if !local_parity_corrupt {
                    for (target, recovered) in local_recovered {
                        self.data_chunks[target] = Some(recovered);
                    }
                    return Ok(RepairIoReport {
                        tier: RepairTier::LrcLocal,
                        chunks_read,
                        chunks_repaired: erased.len(),
                        local_group_width_r: self.local_group_width_r,
                        stripe_data_width_k: self.data_width_k,
                        post_repair_sha256_verified: true,
                    });
                }
            }
        }

        // Global MDS / RaptorQ fallback over GF(256) Vandermonde parity equations!
        let available_parities: Vec<(usize, &Vec<u8>)> = self
            .global_parities
            .iter()
            .enumerate()
            .filter_map(|(m, opt)| {
                opt.as_ref()
                    .filter(|p| p.len() == self.chunk_len)
                    .map(|p| (m, p))
            })
            .collect();

        let e = erased.len();
        if e > available_parities.len() {
            return Err(LrcError::UnrecoverableErasure {
                erased_count: e,
                max_global_erasures: available_parities.len(),
            });
        }

        // Build `e x e` linear system A * x = rhs over GF(256).
        let mut matrix = vec![vec![0u8; e]; e];
        let mut rhs_chunks: Vec<Vec<u8>> = Vec::with_capacity(e);
        let mut chunks_read = 0usize;
        let intact_indices: Vec<usize> = (0..self.data_width_k)
            .filter(|i| !erased.contains(i))
            .collect();
        chunks_read += intact_indices.len(); // read each surviving data chunk once

        for (row, &(parity_m, parity_buf)) in available_parities.iter().take(e).enumerate() {
            chunks_read += 1; // 1 global parity read
            let mut rhs = parity_buf.clone();
            for &j in &intact_indices {
                if let Some(buf) = self.data_chunks[j].as_ref() {
                    let c = vandermonde_coeff(parity_m, j);
                    gf256_mul_add_into(&mut rhs, buf, c);
                }
            }
            rhs_chunks.push(rhs);
            for (col, &erased_j) in erased.iter().enumerate() {
                matrix[row][col] = vandermonde_coeff(parity_m, erased_j);
            }
        }

        let inv = invert_gf256_matrix(&matrix).ok_or(LrcError::UnrecoverableErasure {
            erased_count: e,
            max_global_erasures: available_parities.len(),
        })?;

        for (row_idx, &target) in erased.iter().enumerate() {
            let mut recovered = vec![0u8; self.chunk_len];
            for (col_idx, rhs_buf) in rhs_chunks.iter().enumerate() {
                let coeff = inv[row_idx][col_idx];
                gf256_mul_add_into(&mut recovered, rhs_buf, coeff);
            }
            if ContentDigest::sha256(&recovered) != self.data_digests[target] {
                return Err(LrcError::PostRepairDigestMismatch {
                    chunk_index: target,
                });
            }
            self.data_chunks[target] = Some(recovered);
        }

        Ok(RepairIoReport {
            tier: RepairTier::GlobalRaptorQFallback,
            chunks_read,
            chunks_repaired: e,
            local_group_width_r: self.local_group_width_r,
            stripe_data_width_k: self.data_width_k,
            post_repair_sha256_verified: true,
        })
    }
}

fn xor_into(dst: &mut [u8], src: &[u8]) {
    for (d, &s) in dst.iter_mut().zip(src.iter()) {
        *d ^= s;
    }
}

/// GF(256) multiplication with primitive polynomial `x^8 + x^4 + x^3 + x^2 + 1` (`0x11d`).
fn gf256_mul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    for _ in 0..8 {
        if (b & 1) != 0 {
            p ^= a;
        }
        let hi = a & 0x80;
        a <<= 1;
        if hi != 0 {
            a ^= 0x1d;
        }
        b >>= 1;
    }
    p
}

fn gf256_pow(mut base: u8, mut exp: usize) -> u8 {
    let mut acc = 1u8;
    while exp > 0 {
        if (exp & 1) != 0 {
            acc = gf256_mul(acc, base);
        }
        base = gf256_mul(base, base);
        exp >>= 1;
    }
    acc
}

fn gf256_inv(a: u8) -> Option<u8> {
    if a == 0 {
        return None;
    }
    Some(gf256_pow(a, 254))
}

fn vandermonde_coeff(parity_row: usize, data_col: usize) -> u8 {
    // Distinct non-zero field points x_j = (j + 1) in GF(256); row m has entry x_j^m.
    gf256_pow((data_col as u8).wrapping_add(1), parity_row)
}

fn gf256_mul_add_into(dst: &mut [u8], src: &[u8], coeff: u8) {
    if coeff == 0 {
        return;
    }
    if coeff == 1 {
        xor_into(dst, src);
        return;
    }
    for (d, &s) in dst.iter_mut().zip(src.iter()) {
        *d ^= gf256_mul(s, coeff);
    }
}

fn invert_gf256_matrix(matrix: &[Vec<u8>]) -> Option<Vec<Vec<u8>>> {
    let n = matrix.len();
    let mut aug = vec![vec![0u8; 2 * n]; n];
    for r in 0..n {
        for c in 0..n {
            aug[r][c] = matrix[r][c];
        }
        aug[r][n + r] = 1;
    }

    for col in 0..n {
        let pivot_row = (col..n).find(|&r| aug[r][col] != 0)?;
        aug.swap(col, pivot_row);
        let inv_pivot = gf256_inv(aug[col][col])?;
        for cell in &mut aug[col] {
            *cell = gf256_mul(*cell, inv_pivot);
        }
        for r in 0..n {
            if r == col {
                continue;
            }
            let factor = aug[r][col];
            if factor != 0 {
                let pivot_copy = aug[col].clone();
                for c in 0..(2 * n) {
                    aug[r][c] ^= gf256_mul(factor, pivot_copy[c]);
                }
            }
        }
    }

    let mut inv = vec![vec![0u8; n]; n];
    for r in 0..n {
        inv[r].copy_from_slice(&aug[r][n..(2 * n)]);
    }
    Some(inv)
}
