#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unreachable))]
//! `ALG-LEAPFROG-001` — Pure-Rust worst-case optimal Leapfrog Triejoin (AGM bound) and
//! hybrid Roaring Bitmap masks for multi-camera graph & ledger conjunctive queries (`RC-100`).
//!
//! # Architecture
//!
//! - **Roaring Bitmap Masks (`RoaringMask`, `RoaringContainer`)**: Pure-Rust `#![forbid(unsafe_code)]`
//!   sorted `u32` sets partitioned by 16-bit high chunk keys into hybrid `Array` (`<= 4096`),
//!   word-level `Bitset` (`> 4096`, `Box<[u64; 1024]>`), and `Runs` (`Vec<(u16, u16)>` inclusive
//!   intervals) containers. Performs word-level pre-intersection of per-variable domains prior to
//!   trie descent.
//! - **Flat Sorted $k$-ary Tries (`TrieRelation`, `TrieCursor`)**: Cache-friendly contiguous key
//!   arrays with signed `i64` Abelian `Z-set` multiplicities (`ALG-ZSET-001`), consolidating
//!   duplicate tuples by checked summation and retracting zero-weight tuples. Supports
//!   exponential/galloping `seek` and `next` with zero intermediate Cartesian blowup.
//! - **Worst-Case Optimal Leapfrog Triejoin (`execute_leapfrog_join`)**: Variable-at-a-time
//!   intersection achieving $O(\text{AGM} \cdot \log N)$ work where
//!   $|\text{Join}(R_1, \dots, R_m)| \le \prod_j |R_j|^{x_j^*}$ for a valid fractional edge cover
//!   $x^*$. Enforces explicit `LeapfrogBudget` caps (`max_seeks`, `max_trie_bytes`,
//!   `max_output_rows`), cooperative cancellation (`Cx` probe), deterministic CGSE canonical
//!   ordering, and deterministic fallback to the independent `canonical_sort_merge_oracle`.
//! - **Epistemic Anti-Laundering (`CoverageGapRecord`, `CoverageGapWitness`)**: An empty join over
//!   an unverified or gapped coverage window MUST set `absence_certifiable = false` and retain
//!   explicit overlapping coverage gaps (`AGENTS.md`).
//!
//! Nothing here reads a clock, the filesystem, or the network, and no output grants authority.

use std::collections::{BTreeMap, BTreeSet};

use fss_core::{
    CanonicalEncoder, ContentDigest, ContractError, GraphAlgorithmWitness,
    GraphAlgorithmWitnessParams, LedgerAnchor,
};

use crate::certified::{AlgorithmIdentity, OUTPUT_ENTRIES};
use crate::graph::GraphError;

/// Canonical digest domain for `RoaringMask`.
pub const ROARING_DIGEST_DOMAIN: &str = "fss.graph.roaring_mask.v1";
/// Canonical digest domain for `TrieRelation`.
pub const TRIE_RELATION_DOMAIN: &str = "fss.graph.leapfrog_trie_relation.v1";
/// Canonical digest domain for `LeapfrogJoinProblem` input identity.
pub const LEAPFROG_INPUT_DOMAIN: &str = "fss.graph.leapfrog_input.v1";
/// Canonical digest domain for `LeapfrogJoinResult` output rows.
pub const LEAPFROG_OUTPUT_DOMAIN: &str = "fss.graph.leapfrog_output.v1";
/// Canonical digest domain for `LeapfrogJoinWitness` decision path.
pub const LEAPFROG_DECISION_PATH_DOMAIN: &str = "fss.graph.leapfrog_decision_path.v1";
/// Canonical digest domain for `CoverageGapWitness`.
pub const COVERAGE_GAP_WITNESS_DOMAIN: &str = "fss.graph.leapfrog_coverage_gap_witness.v1";

/// Cardinality threshold where a Roaring container switches from `Array` to `Bitset`.
pub const ROARING_ARRAY_MAX_CARDINALITY: usize = 4096;
/// Number of 64-bit words in one 65,536-bit Roaring `Bitset` container.
pub const ROARING_BITSET_WORDS: usize = 1024;

/// Registered identity for `ALG-LEAPFROG-001`.
pub static IDENTITY: AlgorithmIdentity = AlgorithmIdentity {
    algorithm_id: "ALG-LEAPFROG-001",
    algorithm_name: "leapfrog_triejoin_wcoj_roaring",
    tie_break_rule: "ascending variable index then ascending canonical u32 tuple key",
    complexity_witness: "AGM fractional edge-cover bound, trie seeks, roaring container ops",
    output_size_witness: "<= min(AGM_bound, max_output_rows) canonical weighted tuples",
    exactness: "exact",
    implementation_id: "fss-graph-algorithms:alg-leapfrog-001:wcoj-roaring-zset:v1",
    tie_break_policy_id: "tie:cgse-ascending-var-order-u32-lexicographic:v1",
    policy_id: "graph-policy:leapfrog-triejoin:wcoj-agm:roaring-preintersect:zset-i64:cgse-lex:v1",
    complexity_bound_id: "bound:alg-leapfrog-001:agm-fractional-cover-log-n:v1",
    output_domain: LEAPFROG_OUTPUT_DOMAIN,
    decision_path_domain: LEAPFROG_DECISION_PATH_DOMAIN,
};

// ============================================================================
// Pure-Rust `#![forbid(unsafe_code)]` Roaring Bitmap Masks
// ============================================================================

/// One 16-bit chunk container inside a [`RoaringMask`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RoaringContainer {
    /// Sorted unique 16-bit values (used for sparse chunks with cardinality `<= 4096`).
    Array(Vec<u16>),
    /// Dense 65,536-bit bitset (`1024 * 64` bits, used for cardinality `> 4096`).
    Bitset(Box<[u64; ROARING_BITSET_WORDS]>),
    /// Sorted, disjoint, non-adjacent inclusive `(start, end)` runs (used when more compact).
    Runs(Vec<(u16, u16)>),
}

impl RoaringContainer {
    /// Exact cardinality of this container.
    #[must_use]
    pub fn len(&self) -> usize {
        match self {
            Self::Array(values) => values.len(),
            Self::Bitset(words) => words.iter().map(|w| w.count_ones() as usize).sum(),
            Self::Runs(runs) => runs
                .iter()
                .map(|&(start, end)| usize::from(end) - usize::from(start) + 1)
                .sum(),
        }
    }

    /// Whether this container holds zero values.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Exact heap/inline payload byte footprint of this container.
    #[must_use]
    pub fn memory_bytes(&self) -> u64 {
        match self {
            Self::Array(values) => (values.len() as u64).saturating_mul(2),
            Self::Bitset(_) => (ROARING_BITSET_WORDS as u64).saturating_mul(8),
            Self::Runs(runs) => (runs.len() as u64).saturating_mul(4),
        }
    }

    /// Membership test for a 16-bit low key.
    #[must_use]
    pub fn contains(&self, low: u16) -> bool {
        match self {
            Self::Array(values) => values.binary_search(&low).is_ok(),
            Self::Bitset(words) => {
                let word = usize::from(low >> 6);
                let bit = u32::from(low & 63);
                ((words[word] >> bit) & 1) == 1
            }
            Self::Runs(runs) => {
                let idx = runs.partition_point(|&(_, end)| end < low);
                runs.get(idx)
                    .is_some_and(|&(start, end)| low >= start && low <= end)
            }
        }
    }

    /// Smallest value `>= target` inside this container, if any.
    #[must_use]
    pub fn seek(&self, target: u16) -> Option<u16> {
        match self {
            Self::Array(values) => {
                let idx = values.partition_point(|&v| v < target);
                values.get(idx).copied()
            }
            Self::Bitset(words) => {
                let start_word = usize::from(target >> 6);
                let start_bit = u32::from(target & 63);
                let first_masked = words[start_word] & (!0_u64 << start_bit);
                if first_masked != 0 {
                    let bit = first_masked.trailing_zeros();
                    return Some(((start_word as u32) * 64 + bit) as u16);
                }
                for (offset, &word) in words.iter().enumerate().skip(start_word + 1) {
                    if word != 0 {
                        let bit = word.trailing_zeros();
                        return Some(((offset as u32) * 64 + bit) as u16);
                    }
                }
                None
            }
            Self::Runs(runs) => {
                let idx = runs.partition_point(|&(_, end)| end < target);
                runs.get(idx).map(|&(start, _)| start.max(target))
            }
        }
    }

    /// Materializes all 16-bit low values in strictly ascending order.
    pub fn extend_lows(&self, out: &mut Vec<u16>) {
        match self {
            Self::Array(values) => out.extend_from_slice(values),
            Self::Bitset(words) => {
                for (word_idx, &word_val) in words.iter().enumerate() {
                    let mut w = word_val;
                    let base = (word_idx as u32) * 64;
                    while w != 0 {
                        let bit = w.trailing_zeros();
                        out.push((base + bit) as u16);
                        w &= w - 1;
                    }
                }
            }
            Self::Runs(runs) => {
                for &(start, end) in runs {
                    for v in start..=end {
                        out.push(v);
                    }
                }
            }
        }
    }

    /// Constructs the optimal `Array` or `Bitset` container from strictly sorted unique values.
    #[must_use]
    fn from_sorted_unique(values: Vec<u16>) -> Option<Self> {
        if values.is_empty() {
            return None;
        }
        if values.len() <= ROARING_ARRAY_MAX_CARDINALITY {
            Some(Self::Array(values))
        } else {
            let mut words = Box::new([0_u64; ROARING_BITSET_WORDS]);
            for v in values {
                let word = usize::from(v >> 6);
                let bit = u32::from(v & 63);
                words[word] |= 1_u64 << bit;
            }
            Some(Self::Bitset(words))
        }
    }

    /// Converts a dense bitset to `Array` if cardinality `<= 4096`, `None` if empty, or keeps `Bitset`.
    #[must_use]
    fn normalize_bitset(words: Box<[u64; ROARING_BITSET_WORDS]>) -> Option<Self> {
        let card: usize = words.iter().map(|w| w.count_ones() as usize).sum();
        if card == 0 {
            return None;
        }
        if card <= ROARING_ARRAY_MAX_CARDINALITY {
            let mut values = Vec::with_capacity(card);
            for (word_idx, &word_val) in words.iter().enumerate() {
                let mut w = word_val;
                let base = (word_idx as u32) * 64;
                while w != 0 {
                    let bit = w.trailing_zeros();
                    values.push((base + bit) as u16);
                    w &= w - 1;
                }
            }
            Some(Self::Array(values))
        } else {
            Some(Self::Bitset(words))
        }
    }

    /// Converts this container to `Runs` if `Runs` uses strictly fewer bytes than the current form.
    #[must_use]
    pub fn optimize_runs(self) -> Self {
        let runs = match &self {
            Self::Runs(_) => return self,
            Self::Array(values) => {
                if values.is_empty() {
                    return self;
                }
                let mut runs = Vec::new();
                let mut start = values[0];
                let mut end = values[0];
                for &v in &values[1..] {
                    if v == end.saturating_add(1) {
                        end = v;
                    } else {
                        runs.push((start, end));
                        start = v;
                        end = v;
                    }
                }
                runs.push((start, end));
                runs
            }
            Self::Bitset(words) => {
                let mut runs = Vec::new();
                let mut in_run = false;
                let mut start: u16 = 0;
                let mut end: u16 = 0;
                for (word_idx, &word_val) in words.iter().enumerate() {
                    if word_val == 0 {
                        if in_run {
                            runs.push((start, end));
                            in_run = false;
                        }
                        continue;
                    }
                    let base = (word_idx as u32) * 64;
                    if word_val == u64::MAX {
                        let w_start = base as u16;
                        let w_end = (base + 63) as u16;
                        if in_run && w_start == end.saturating_add(1) {
                            end = w_end;
                        } else {
                            if in_run {
                                runs.push((start, end));
                            }
                            start = w_start;
                            end = w_end;
                            in_run = true;
                        }
                        continue;
                    }
                    let mut w = word_val;
                    while w != 0 {
                        let bit = w.trailing_zeros();
                        let v = (base + bit) as u16;
                        if in_run && v == end.saturating_add(1) {
                            end = v;
                        } else {
                            if in_run {
                                runs.push((start, end));
                            }
                            start = v;
                            end = v;
                            in_run = true;
                        }
                        w &= w - 1;
                    }
                }
                if in_run {
                    runs.push((start, end));
                }
                runs
            }
        };
        let run_bytes = (runs.len() as u64).saturating_mul(4);
        if run_bytes < self.memory_bytes() {
            Self::Runs(runs)
        } else {
            self
        }
    }

    /// Exact intersection of two containers, incrementing `ops` with word/element comparisons.
    #[must_use]
    pub fn intersect(&self, other: &Self, ops: &mut u64) -> Option<Self> {
        match (self, other) {
            (Self::Array(a), Self::Array(b)) => intersect_arrays(a, b, ops),
            (Self::Array(a), Self::Bitset(b)) | (Self::Bitset(b), Self::Array(a)) => {
                let mut out = Vec::new();
                for &v in a {
                    *ops = ops.saturating_add(1);
                    let word = usize::from(v >> 6);
                    let bit = u32::from(v & 63);
                    if ((b[word] >> bit) & 1) == 1 {
                        out.push(v);
                    }
                }
                Self::from_sorted_unique(out)
            }
            (Self::Array(a), Self::Runs(r)) | (Self::Runs(r), Self::Array(a)) => {
                intersect_array_runs(a, r, ops)
            }
            (Self::Bitset(a), Self::Bitset(b)) => {
                let mut words = Box::new([0_u64; ROARING_BITSET_WORDS]);
                for i in 0..ROARING_BITSET_WORDS {
                    words[i] = a[i] & b[i];
                }
                *ops = ops.saturating_add(ROARING_BITSET_WORDS as u64);
                Self::normalize_bitset(words)
            }
            (Self::Bitset(b), Self::Runs(r)) | (Self::Runs(r), Self::Bitset(b)) => {
                intersect_bitset_runs(b, r, ops)
            }
            (Self::Runs(a), Self::Runs(b)) => intersect_runs(a, b, ops),
        }
    }

    /// Exact union of two containers, incrementing `ops`.
    #[must_use]
    pub fn union(&self, other: &Self, ops: &mut u64) -> Self {
        match (self, other) {
            (Self::Bitset(a), Self::Bitset(b)) => {
                let mut words = Box::new([0_u64; ROARING_BITSET_WORDS]);
                for i in 0..ROARING_BITSET_WORDS {
                    words[i] = a[i] | b[i];
                }
                *ops = ops.saturating_add(ROARING_BITSET_WORDS as u64);
                Self::Bitset(words)
            }
            (Self::Bitset(b), Self::Array(a)) | (Self::Array(a), Self::Bitset(b)) => {
                let mut words = b.clone();
                for &v in a {
                    *ops = ops.saturating_add(1);
                    words[usize::from(v >> 6)] |= 1_u64 << u32::from(v & 63);
                }
                Self::Bitset(words)
            }
            (Self::Bitset(b), Self::Runs(r)) | (Self::Runs(r), Self::Bitset(b)) => {
                let mut words = b.clone();
                for &(start, end) in r {
                    *ops = ops.saturating_add(1);
                    set_bitset_range(&mut words, start, end);
                }
                Self::Bitset(words)
            }
            (Self::Array(a), Self::Array(b)) => {
                let mut out = Vec::with_capacity(a.len() + b.len());
                let (mut i, mut j) = (0, 0);
                while i < a.len() && j < b.len() {
                    *ops = ops.saturating_add(1);
                    match a[i].cmp(&b[j]) {
                        std::cmp::Ordering::Less => {
                            out.push(a[i]);
                            i += 1;
                        }
                        std::cmp::Ordering::Greater => {
                            out.push(b[j]);
                            j += 1;
                        }
                        std::cmp::Ordering::Equal => {
                            out.push(a[i]);
                            i += 1;
                            j += 1;
                        }
                    }
                }
                out.extend_from_slice(&a[i..]);
                out.extend_from_slice(&b[j..]);
                Self::from_sorted_unique(out).unwrap_or_else(|| Self::Array(Vec::new()))
            }
            _ => {
                // General union via bitset when runs are involved with arrays or runs.
                let mut words = Box::new([0_u64; ROARING_BITSET_WORDS]);
                self.or_into_bitset(&mut words, ops);
                other.or_into_bitset(&mut words, ops);
                Self::normalize_bitset(words)
                    .map(Self::optimize_runs)
                    .unwrap_or_else(|| Self::Array(Vec::new()))
            }
        }
    }

    fn or_into_bitset(&self, words: &mut [u64; ROARING_BITSET_WORDS], ops: &mut u64) {
        match self {
            Self::Array(values) => {
                for &v in values {
                    *ops = ops.saturating_add(1);
                    words[usize::from(v >> 6)] |= 1_u64 << u32::from(v & 63);
                }
            }
            Self::Bitset(src) => {
                for i in 0..ROARING_BITSET_WORDS {
                    words[i] |= src[i];
                }
                *ops = ops.saturating_add(ROARING_BITSET_WORDS as u64);
            }
            Self::Runs(runs) => {
                for &(start, end) in runs {
                    *ops = ops.saturating_add(1);
                    set_bitset_range(words, start, end);
                }
            }
        }
    }
}

fn set_bitset_range(words: &mut [u64; ROARING_BITSET_WORDS], start: u16, end: u16) {
    let w_start = usize::from(start >> 6);
    let w_end = usize::from(end >> 6);
    let b_start = u32::from(start & 63);
    let b_end = u32::from(end & 63);
    if w_start == w_end {
        let width = b_end - b_start + 1;
        let mask = if width == 64 {
            u64::MAX
        } else {
            ((1_u64 << width) - 1) << b_start
        };
        words[w_start] |= mask;
    } else {
        words[w_start] |= !0_u64 << b_start;
        for w in &mut words[(w_start + 1)..w_end] {
            *w = u64::MAX;
        }
        let end_mask = if b_end == 63 {
            u64::MAX
        } else {
            (1_u64 << (b_end + 1)) - 1
        };
        words[w_end] |= end_mask;
    }
}

fn intersect_arrays(a: &[u16], b: &[u16], ops: &mut u64) -> Option<RoaringContainer> {
    if a.is_empty() || b.is_empty() {
        return None;
    }
    let (small, large) = if a.len() <= b.len() { (a, b) } else { (b, a) };
    let mut out = Vec::new();
    // Use galloping search when large is substantially bigger than small.
    if large.len() > small.len().saturating_mul(8) {
        let mut lo = 0_usize;
        for &target in small {
            *ops = ops.saturating_add(1);
            if lo >= large.len() {
                break;
            }
            let pos = gallop_lower_bound_u16(large, lo, target, ops);
            if pos < large.len() && large[pos] == target {
                out.push(target);
                lo = pos + 1;
            } else {
                lo = pos;
            }
        }
    } else {
        let (mut i, mut j) = (0_usize, 0_usize);
        while i < small.len() && j < large.len() {
            *ops = ops.saturating_add(1);
            match small[i].cmp(&large[j]) {
                std::cmp::Ordering::Less => i += 1,
                std::cmp::Ordering::Greater => j += 1,
                std::cmp::Ordering::Equal => {
                    out.push(small[i]);
                    i += 1;
                    j += 1;
                }
            }
        }
    }
    RoaringContainer::from_sorted_unique(out)
}

fn gallop_lower_bound_u16(slice: &[u16], start: usize, target: u16, ops: &mut u64) -> usize {
    if start >= slice.len() || slice[start] >= target {
        return start;
    }
    let mut step = 1_usize;
    let mut prev = start;
    let mut curr = start.saturating_add(step);
    while curr < slice.len() && slice[curr] < target {
        *ops = ops.saturating_add(1);
        prev = curr;
        step = step.saturating_mul(2);
        curr = start.saturating_add(step);
    }
    let hi = curr.min(slice.len());
    let rel = slice[prev..hi].partition_point(|&v| v < target);
    *ops = ops.saturating_add(1);
    prev + rel
}

fn intersect_array_runs(
    arr: &[u16],
    runs: &[(u16, u16)],
    ops: &mut u64,
) -> Option<RoaringContainer> {
    if arr.is_empty() || runs.is_empty() {
        return None;
    }
    let mut out = Vec::new();
    let mut r_idx = 0_usize;
    for &v in arr {
        while r_idx < runs.len() && runs[r_idx].1 < v {
            *ops = ops.saturating_add(1);
            r_idx += 1;
        }
        if r_idx >= runs.len() {
            break;
        }
        *ops = ops.saturating_add(1);
        if v >= runs[r_idx].0 {
            out.push(v);
        }
    }
    RoaringContainer::from_sorted_unique(out)
}

fn intersect_bitset_runs(
    bits: &[u64; ROARING_BITSET_WORDS],
    runs: &[(u16, u16)],
    ops: &mut u64,
) -> Option<RoaringContainer> {
    if runs.is_empty() {
        return None;
    }
    let mut words = Box::new([0_u64; ROARING_BITSET_WORDS]);
    for &(start, end) in runs {
        let w_start = usize::from(start >> 6);
        let w_end = usize::from(end >> 6);
        let b_start = u32::from(start & 63);
        let b_end = u32::from(end & 63);
        if w_start == w_end {
            let width = b_end - b_start + 1;
            let mask = if width == 64 {
                u64::MAX
            } else {
                ((1_u64 << width) - 1) << b_start
            };
            words[w_start] |= bits[w_start] & mask;
            *ops = ops.saturating_add(1);
        } else {
            words[w_start] |= bits[w_start] & (!0_u64 << b_start);
            for w in (w_start + 1)..w_end {
                words[w] |= bits[w];
            }
            let end_mask = if b_end == 63 {
                u64::MAX
            } else {
                (1_u64 << (b_end + 1)) - 1
            };
            words[w_end] |= bits[w_end] & end_mask;
            *ops = ops.saturating_add((w_end - w_start + 1) as u64);
        }
    }
    RoaringContainer::normalize_bitset(words)
}

fn intersect_runs(a: &[(u16, u16)], b: &[(u16, u16)], ops: &mut u64) -> Option<RoaringContainer> {
    let mut out = Vec::new();
    let (mut i, mut j) = (0_usize, 0_usize);
    while i < a.len() && j < b.len() {
        *ops = ops.saturating_add(1);
        let (a_start, a_end) = a[i];
        let (b_start, b_end) = b[j];
        let lo = a_start.max(b_start);
        let hi = a_end.min(b_end);
        if lo <= hi {
            out.push((lo, hi));
        }
        if a_end <= b_end {
            i += 1;
        } else {
            j += 1;
        }
    }
    if out.is_empty() {
        return None;
    }
    // Check if Array would be even smaller than Runs.
    let card: usize = out
        .iter()
        .map(|&(s, e)| usize::from(e) - usize::from(s) + 1)
        .sum();
    if card <= ROARING_ARRAY_MAX_CARDINALITY
        && card.saturating_mul(2) <= out.len().saturating_mul(4)
    {
        let mut vals = Vec::with_capacity(card);
        for (s, e) in out {
            for v in s..=e {
                vals.push(v);
            }
        }
        Some(RoaringContainer::Array(vals))
    } else {
        Some(RoaringContainer::Runs(out))
    }
}

/// Structural summary of containers inside a [`RoaringMask`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RoaringStats {
    /// Number of `Array` containers.
    pub array_containers: usize,
    /// Number of `Bitset` containers.
    pub bitset_containers: usize,
    /// Number of `Runs` containers.
    pub run_containers: usize,
    /// Total exact cardinality across all containers.
    pub cardinality: u64,
    /// Exact container payload bytes.
    pub memory_bytes: u64,
}

/// Pure-Rust `#![forbid(unsafe_code)]` Roaring Bitmap over `u32` domain identifiers.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct RoaringMask {
    /// Sorted unique high 16-bit chunk keys paired with non-empty containers.
    chunks: Vec<(u16, RoaringContainer)>,
}

impl RoaringMask {
    /// Empty mask.
    #[must_use]
    pub const fn new() -> Self {
        Self { chunks: Vec::new() }
    }

    /// Builds a mask from any unsorted/duplicate iterator of `u32` values.
    #[must_use]
    pub fn from_iter_values<I: IntoIterator<Item = u32>>(iter: I) -> Self {
        let mut vals: Vec<u32> = iter.into_iter().collect();
        vals.sort_unstable();
        vals.dedup();
        Self::from_sorted_unique(&vals)
    }

    /// Builds a mask from a strictly ascending unique `u32` slice.
    #[must_use]
    pub fn from_sorted_unique(values: &[u32]) -> Self {
        if values.is_empty() {
            return Self::new();
        }
        let mut chunks = Vec::new();
        let mut idx = 0_usize;
        while idx < values.len() {
            let high = (values[idx] >> 16) as u16;
            let mut lows = Vec::new();
            while idx < values.len() && ((values[idx] >> 16) as u16) == high {
                lows.push((values[idx] & 0xFFFF) as u16);
                idx += 1;
            }
            if let Some(container) = RoaringContainer::from_sorted_unique(lows) {
                chunks.push((high, container));
            }
        }
        Self { chunks }
    }

    /// Compresses eligible `Array`/`Bitset` chunks into `Runs` when strictly smaller.
    #[must_use]
    pub fn optimize_runs(self) -> Self {
        let chunks = self
            .chunks
            .into_iter()
            .map(|(high, c)| (high, c.optimize_runs()))
            .collect();
        Self { chunks }
    }

    /// Whether the mask contains zero elements.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.chunks.is_empty()
    }

    /// Exact cardinality.
    #[must_use]
    pub fn len(&self) -> u64 {
        self.chunks.iter().map(|(_, c)| c.len() as u64).sum()
    }

    /// Membership test.
    #[must_use]
    pub fn contains(&self, value: u32) -> bool {
        let high = (value >> 16) as u16;
        let low = (value & 0xFFFF) as u16;
        self.chunks
            .binary_search_by_key(&high, |&(h, _)| h)
            .ok()
            .is_some_and(|idx| self.chunks[idx].1.contains(low))
    }

    /// Smallest value `>= target` in this mask, if any.
    #[must_use]
    pub fn seek(&self, target: u32) -> Option<u32> {
        let high = (target >> 16) as u16;
        let low = (target & 0xFFFF) as u16;
        let start_chunk = self.chunks.partition_point(|&(h, _)| h < high);
        for &(chunk_high, ref container) in self.chunks.get(start_chunk..)? {
            let min_low = if chunk_high == high { low } else { 0 };
            if let Some(found_low) = container.seek(min_low) {
                return Some((u32::from(chunk_high) << 16) | u32::from(found_low));
            }
        }
        None
    }

    /// Exact intersection of two Roaring masks.
    #[must_use]
    pub fn intersect(&self, other: &Self, ops: &mut u64) -> Self {
        let mut chunks = Vec::new();
        let (mut i, mut j) = (0_usize, 0_usize);
        while i < self.chunks.len() && j < other.chunks.len() {
            *ops = ops.saturating_add(1);
            match self.chunks[i].0.cmp(&other.chunks[j].0) {
                std::cmp::Ordering::Less => i += 1,
                std::cmp::Ordering::Greater => j += 1,
                std::cmp::Ordering::Equal => {
                    if let Some(c) = self.chunks[i].1.intersect(&other.chunks[j].1, ops) {
                        chunks.push((self.chunks[i].0, c));
                    }
                    i += 1;
                    j += 1;
                }
            }
        }
        Self { chunks }
    }

    /// Exact intersection across multiple masks, ordered smallest-cardinality first.
    #[must_use]
    pub fn intersect_many(masks: &[&Self], ops: &mut u64) -> Self {
        if masks.is_empty() {
            return Self::new();
        }
        let mut ordered: Vec<&Self> = masks.to_vec();
        ordered.sort_by_key(|m| m.len());
        let mut acc = ordered[0].clone();
        if acc.is_empty() {
            return acc;
        }
        for mask in &ordered[1..] {
            acc = acc.intersect(mask, ops);
            if acc.is_empty() {
                break;
            }
        }
        acc
    }

    /// Exact union of two Roaring masks.
    #[must_use]
    pub fn union(&self, other: &Self, ops: &mut u64) -> Self {
        let mut chunks = Vec::new();
        let (mut i, mut j) = (0_usize, 0_usize);
        while i < self.chunks.len() && j < other.chunks.len() {
            *ops = ops.saturating_add(1);
            match self.chunks[i].0.cmp(&other.chunks[j].0) {
                std::cmp::Ordering::Less => {
                    chunks.push(self.chunks[i].clone());
                    i += 1;
                }
                std::cmp::Ordering::Greater => {
                    chunks.push(other.chunks[j].clone());
                    j += 1;
                }
                std::cmp::Ordering::Equal => {
                    let merged = self.chunks[i].1.union(&other.chunks[j].1, ops);
                    chunks.push((self.chunks[i].0, merged));
                    i += 1;
                    j += 1;
                }
            }
        }
        chunks.extend_from_slice(&self.chunks[i..]);
        chunks.extend_from_slice(&other.chunks[j..]);
        Self { chunks }
    }

    /// Materializes every element in strictly ascending order.
    #[must_use]
    pub fn to_vec(&self) -> Vec<u32> {
        let mut out = Vec::with_capacity(self.len() as usize);
        let mut lows = Vec::new();
        for &(high, ref container) in &self.chunks {
            lows.clear();
            container.extend_lows(&mut lows);
            let prefix = u32::from(high) << 16;
            for &low in &lows {
                out.push(prefix | u32::from(low));
            }
        }
        out
    }

    /// Inspects container counts, cardinality, and byte footprint.
    #[must_use]
    pub fn stats(&self) -> RoaringStats {
        let mut stats = RoaringStats::default();
        for (_, container) in &self.chunks {
            match container {
                RoaringContainer::Array(_) => stats.array_containers += 1,
                RoaringContainer::Bitset(_) => stats.bitset_containers += 1,
                RoaringContainer::Runs(_) => stats.run_containers += 1,
            }
            stats.cardinality = stats.cardinality.saturating_add(container.len() as u64);
            stats.memory_bytes = stats
                .memory_bytes
                .saturating_add(container.memory_bytes())
                .saturating_add(2);
        }
        stats
    }

    /// Representation-independent canonical content digest (identical regardless of `Array`/`Bitset`/`Runs` encoding).
    #[must_use]
    pub fn digest(&self) -> ContentDigest {
        let mut encoder = CanonicalEncoder::new();
        encoder.text(ROARING_DIGEST_DOMAIN);
        let values = self.to_vec();
        encoder.u64(values.len() as u64);
        for v in values {
            encoder.u32(v);
        }
        ContentDigest::sha256(&encoder.finish())
    }
}

// ============================================================================
// Flat Sorted k-ary TrieRelation & Exponential Galloping TrieCursor
// ============================================================================

/// One immutable, anchor-pinned $k$-ary relation stored as a flat sorted trie with
/// signed `i64` Abelian `Z-set` multiplicities and per-column [`RoaringMask`]s.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TrieRelation {
    relation_id: String,
    /// Strictly ascending global variable indices bound by the columns of this relation.
    variables: Vec<u16>,
    /// Flat row-major key storage (`row_count * variables.len()`).
    keys: Vec<u32>,
    /// Non-zero signed `i64` multiplicities (`row_count`).
    weights: Vec<i64>,
    /// One run-optimized [`RoaringMask`] per column in `variables`.
    column_masks: Vec<RoaringMask>,
    /// Domain-separated canonical digest of `(relation_id, variables, rows)`.
    digest: ContentDigest,
}

impl TrieRelation {
    /// Builds a canonical `TrieRelation` from an arbitrary variable schema and `(tuple, weight)` rows.
    ///
    /// Columns are automatically permuted into strictly ascending global variable order so
    /// variable-at-a-time Leapfrog Triejoin sees exact CGSE lexicographic ordering. Duplicate keys
    /// have their `i64` multiplicities summed with checked arithmetic, and zero-weight keys are
    /// retracted (Abelian `Z-set` consolidation).
    ///
    /// # Errors
    ///
    /// Returns [`GraphError::PreconditionFailed`] on empty/invalid schema or mismatched tuple arity,
    /// or [`GraphError::ArithmeticOverflow`] if duplicate `i64` weights overflow.
    pub fn from_weighted_tuples<I>(
        relation_id: impl Into<String>,
        raw_variables: &[u16],
        tuples: I,
    ) -> Result<Self, GraphError>
    where
        I: IntoIterator<Item = (Vec<u32>, i64)>,
    {
        let relation_id = relation_id.into();
        if relation_id.is_empty() || relation_id.chars().any(char::is_control) {
            return Err(GraphError::PreconditionFailed(
                "relation_id must be non-empty and control-free".to_owned(),
            ));
        }
        if raw_variables.is_empty() {
            return Err(GraphError::PreconditionFailed(
                "relation must bind at least one variable".to_owned(),
            ));
        }
        let arity = raw_variables.len();
        let mut perm: Vec<(u16, usize)> = raw_variables
            .iter()
            .enumerate()
            .map(|(col, &var)| (var, col))
            .collect();
        perm.sort_unstable_by_key(|&(var, _)| var);
        for window in perm.windows(2) {
            if window[0].0 == window[1].0 {
                return Err(GraphError::PreconditionFailed(format!(
                    "relation {relation_id:?} binds duplicate variable {}",
                    window[0].0
                )));
            }
        }
        let variables: Vec<u16> = perm.iter().map(|&(var, _)| var).collect();

        // Consolidate multiplicities in canonical sorted order.
        let mut consolidated: BTreeMap<Vec<u32>, i64> = BTreeMap::new();
        for (raw_tuple, weight) in tuples {
            if raw_tuple.len() != arity {
                return Err(GraphError::PreconditionFailed(format!(
                    "tuple arity {} does not match relation {relation_id:?} arity {arity}",
                    raw_tuple.len()
                )));
            }
            if weight == 0 {
                continue;
            }
            let mut key = Vec::with_capacity(arity);
            for &(_, orig_col) in &perm {
                key.push(raw_tuple[orig_col]);
            }
            let entry = consolidated.entry(key).or_insert(0);
            *entry = entry
                .checked_add(weight)
                .ok_or(GraphError::ArithmeticOverflow("trie_relation_zset_weight"))?;
        }
        consolidated.retain(|_, w| *w != 0);

        let row_count = consolidated.len();
        let mut keys = Vec::with_capacity(row_count.saturating_mul(arity));
        let mut weights = Vec::with_capacity(row_count);
        let mut col_vals: Vec<Vec<u32>> = vec![Vec::with_capacity(row_count); arity];
        for (tuple, weight) in consolidated {
            for (col, &val) in tuple.iter().enumerate() {
                col_vals[col].push(val);
            }
            keys.extend_from_slice(&tuple);
            weights.push(weight);
        }

        let column_masks: Vec<RoaringMask> = col_vals
            .into_iter()
            .map(|mut vals| {
                vals.sort_unstable();
                vals.dedup();
                RoaringMask::from_sorted_unique(&vals).optimize_runs()
            })
            .collect();

        let mut encoder = CanonicalEncoder::new();
        encoder.text(TRIE_RELATION_DOMAIN);
        encoder.text(&relation_id);
        encoder.u64(variables.len() as u64);
        for &v in &variables {
            encoder.u32(u32::from(v));
        }
        encoder.u64(row_count as u64);
        for (row_idx, &weight) in weights.iter().enumerate().take(row_count) {
            let base = row_idx * arity;
            for col in 0..arity {
                encoder.u32(keys[base + col]);
            }
            encoder.i128(i128::from(weight));
        }
        let digest = ContentDigest::sha256(&encoder.finish());

        Ok(Self {
            relation_id,
            variables,
            keys,
            weights,
            column_masks,
            digest,
        })
    }

    /// Convenience constructor for unit-weight (`+1`) set tuples.
    pub fn from_tuples<I>(
        relation_id: impl Into<String>,
        raw_variables: &[u16],
        tuples: I,
    ) -> Result<Self, GraphError>
    where
        I: IntoIterator<Item = Vec<u32>>,
    {
        Self::from_weighted_tuples(
            relation_id,
            raw_variables,
            tuples.into_iter().map(|t| (t, 1_i64)),
        )
    }

    /// Stable relation identifier.
    #[must_use]
    pub fn relation_id(&self) -> &str {
        &self.relation_id
    }

    /// Strictly ascending global variable indices bound by this relation.
    #[must_use]
    pub fn variables(&self) -> &[u16] {
        &self.variables
    }

    /// Number of columns (arity).
    #[must_use]
    pub fn arity(&self) -> usize {
        self.variables.len()
    }

    /// Number of non-zero weighted rows.
    #[must_use]
    pub fn len(&self) -> usize {
        self.weights.len()
    }

    /// Whether this relation has zero non-zero rows.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.weights.is_empty()
    }

    /// Canonical digest of this immutable relation.
    #[must_use]
    pub const fn digest(&self) -> ContentDigest {
        self.digest
    }

    /// Roaring bitmap mask of distinct keys for column `col_idx`.
    #[must_use]
    pub fn column_mask(&self, col_idx: usize) -> Option<&RoaringMask> {
        self.column_masks.get(col_idx)
    }

    /// Roaring bitmap mask for global variable `var`, if bound by this relation.
    #[must_use]
    pub fn variable_mask(&self, var: u16) -> Option<&RoaringMask> {
        let col = self.variables.binary_search(&var).ok()?;
        self.column_masks.get(col)
    }

    /// Deterministically accounted memory footprint of the trie keys, weights, and Roaring masks.
    #[must_use]
    pub fn memory_bytes(&self) -> u64 {
        let key_bytes = (self.keys.len() as u64).saturating_mul(4);
        let weight_bytes = (self.weights.len() as u64).saturating_mul(8);
        let mask_bytes: u64 = self
            .column_masks
            .iter()
            .map(|m| m.stats().memory_bytes)
            .sum();
        key_bytes
            .saturating_add(weight_bytes)
            .saturating_add(mask_bytes)
    }

    /// Key at `(row, col)`.
    #[inline]
    #[must_use]
    pub fn key_at(&self, row: usize, col: usize) -> u32 {
        self.keys[row * self.variables.len() + col]
    }

    /// Signed `i64` weight at `row`.
    #[inline]
    #[must_use]
    pub fn weight_at(&self, row: usize) -> i64 {
        self.weights[row]
    }

    /// Iterates over `(row_slice, weight)` in canonical sorted order.
    pub fn iter_rows(&self) -> impl Iterator<Item = (&[u32], i64)> {
        let arity = self.variables.len();
        self.weights
            .iter()
            .enumerate()
            .map(move |(idx, &w)| (&self.keys[idx * arity..(idx + 1) * arity], w))
    }
}

/// Stateful sorted trie iterator supporting `open`, `up`, exponential/galloping `seek`, and `next`.
#[derive(Clone, Debug)]
pub struct TrieCursor<'a> {
    relation: &'a TrieRelation,
    arity: usize,
    /// Stack of `(lo, hi)` row bounds for each opened level (`stack.len() == depth + 1`).
    bounds: Vec<(usize, usize)>,
    /// Current row position at each opened level.
    positions: Vec<usize>,
}

impl<'a> TrieCursor<'a> {
    /// Creates a cursor positioned above the root (call [`Self::open`] before reading level 0).
    #[must_use]
    pub fn new(relation: &'a TrieRelation) -> Self {
        Self {
            relation,
            arity: relation.arity(),
            bounds: Vec::with_capacity(relation.arity()),
            positions: Vec::with_capacity(relation.arity()),
        }
    }

    /// Opens the next trie level (`0` initially, or `depth + 1` narrowed to the rows sharing
    /// the current key at `depth`). Returns `false` if the opened level is empty.
    pub fn open(&mut self) -> bool {
        if self.bounds.is_empty() {
            if self.relation.is_empty() {
                return false;
            }
            self.bounds.push((0, self.relation.len()));
            self.positions.push(0);
            return true;
        }
        let depth = self.bounds.len() - 1;
        let (lo, hi) = self.bounds[depth];
        let pos = self.positions[depth];
        if pos >= hi || depth + 1 >= self.arity {
            return false;
        }
        let cur_key = self.relation.key_at(pos, depth);
        let group_end = self.gallop_upper_bound(depth, pos, hi, cur_key);
        let _ = lo;
        self.bounds.push((pos, group_end));
        self.positions.push(pos);
        pos < group_end
    }

    /// Pops back to the parent trie level.
    pub fn up(&mut self) {
        self.bounds.pop();
        self.positions.pop();
    }

    /// Whether the current level cursor is exhausted.
    #[inline]
    #[must_use]
    pub fn at_end(&self) -> bool {
        match (self.bounds.last(), self.positions.last()) {
            (Some(&(_, hi)), Some(&pos)) => pos >= hi,
            _ => true,
        }
    }

    /// Current key at the active level (caller must ensure `!self.at_end()`).
    #[inline]
    #[must_use]
    pub fn key(&self) -> Option<u32> {
        let depth = self.bounds.len().checked_sub(1)?;
        let &(_, hi) = self.bounds.last()?;
        let &pos = self.positions.last()?;
        if pos >= hi {
            None
        } else {
            Some(self.relation.key_at(pos, depth))
        }
    }

    /// Signed `i64` multiplicity at the leaf level (valid once all columns are opened).
    #[inline]
    #[must_use]
    pub fn leaf_weight(&self) -> Option<i64> {
        if self.bounds.len() != self.arity {
            return None;
        }
        let &(_, hi) = self.bounds.last()?;
        let &pos = self.positions.last()?;
        if pos >= hi {
            None
        } else {
            Some(self.relation.weight_at(pos))
        }
    }

    /// Exponential/galloping seek to the first distinct key `>= target` at the active level.
    /// Returns `true` if positioned on a valid key, `false` if exhausted.
    pub fn seek(&mut self, target: u32, seeks: &mut u64) -> bool {
        let Some(depth) = self.bounds.len().checked_sub(1) else {
            return false;
        };
        let &(_, hi) = &self.bounds[depth];
        let pos = self.positions[depth];
        if pos >= hi {
            return false;
        }
        *seeks = seeks.saturating_add(1);
        if self.relation.key_at(pos, depth) >= target {
            return true;
        }
        // Exponential galloping from `pos`.
        let mut step = 1_usize;
        let mut prev = pos;
        let mut curr = pos.saturating_add(step);
        while curr < hi && self.relation.key_at(curr, depth) < target {
            *seeks = seeks.saturating_add(1);
            prev = curr;
            step = step.saturating_mul(2);
            curr = pos.saturating_add(step);
        }
        let mut lo = prev + 1;
        let mut right = curr.min(hi);
        while lo < right {
            let mid = lo + (right - lo) / 2;
            if self.relation.key_at(mid, depth) < target {
                lo = mid + 1;
            } else {
                right = mid;
            }
        }
        self.positions[depth] = lo;
        lo < hi
    }

    /// Advances to the next distinct key strictly greater than the current key at the active level.
    pub fn next(&mut self, seeks: &mut u64) -> bool {
        let Some(depth) = self.bounds.len().checked_sub(1) else {
            return false;
        };
        let &(_, hi) = &self.bounds[depth];
        let pos = self.positions[depth];
        if pos >= hi {
            return false;
        }
        *seeks = seeks.saturating_add(1);
        let cur_key = self.relation.key_at(pos, depth);
        let next_pos = self.gallop_upper_bound(depth, pos, hi, cur_key);
        self.positions[depth] = next_pos;
        next_pos < hi
    }

    /// Finds the first index in `[pos, hi)` with `key_at(idx, depth) > cur_key` via galloping.
    fn gallop_upper_bound(&self, depth: usize, pos: usize, hi: usize, cur_key: u32) -> usize {
        let mut step = 1_usize;
        let mut prev = pos;
        let mut curr = pos.saturating_add(step);
        while curr < hi && self.relation.key_at(curr, depth) == cur_key {
            prev = curr;
            step = step.saturating_mul(2);
            curr = pos.saturating_add(step);
        }
        let mut lo = prev + 1;
        let mut right = curr.min(hi);
        while lo < right {
            let mid = lo + (right - lo) / 2;
            if self.relation.key_at(mid, depth) <= cur_key {
                lo = mid + 1;
            } else {
                right = mid;
            }
        }
        lo
    }
}

// ============================================================================
// AGM Fractional Edge-Cover Bound & Galaxy-Brain Transparency Card
// ============================================================================

/// Computed Atserias–Grohe–Marx (AGM) fractional edge-cover bound for a conjunctive query.
#[derive(Clone, Debug, PartialEq)]
pub struct AgmBound {
    /// Fractional cover weights `x_j >= 0` (one per relation) satisfying `sum_{j: v in S_j} x_j >= 1`.
    pub fractional_weights: Vec<f64>,
    /// Sum of fractional cover weights `rho* = sum_j x_j`.
    pub cover_exponent_sum: f64,
    /// Upper bound `ceil(prod_j |R_j|^(x_j))` on output cardinality (0 if any relation is empty).
    pub agm_bound_rows: u64,
}

/// Computes a deterministic, feasible fractional edge cover `x*` minimizing `sum_j x_j * ln(|R_j|)`
/// for a conjunctive query over `0..num_vars`.
#[must_use]
pub fn compute_agm_bound(num_vars: u16, relations: &[TrieRelation]) -> AgmBound {
    let m = relations.len();
    let n = usize::from(num_vars);
    if m == 0 || n == 0 {
        return AgmBound {
            fractional_weights: vec![0.0; m],
            cover_exponent_sum: 0.0,
            agm_bound_rows: 0,
        };
    }
    if relations.iter().any(TrieRelation::is_empty) {
        return AgmBound {
            fractional_weights: vec![0.0; m],
            cover_exponent_sum: 0.0,
            agm_bound_rows: 0,
        };
    }

    // Build incidence: for each variable v, which relations cover v.
    let mut var_holders: Vec<Vec<usize>> = vec![Vec::new(); n];
    for (j, rel) in relations.iter().enumerate() {
        for &v in rel.variables() {
            if usize::from(v) < n {
                var_holders[usize::from(v)].push(j);
            }
        }
    }

    // Start from uniform fractional cover x_j = max_{v in S_j} (1 / deg(v)), which is always
    // feasible (and already exact for symmetric cliques/cycles like triangles and 4-cliques!).
    let mut weights = vec![0.0_f64; m];
    for holders in &var_holders {
        if !holders.is_empty() {
            let share = 1.0 / (holders.len() as f64);
            for &j in holders {
                if share > weights[j] {
                    weights[j] = share;
                }
            }
        }
    }

    // Also compute a greedy integral cover (preferring smaller ln(|R_j|) per newly covered var)
    // and pick whichever feasible cover gives the tighter AGM bound, then coordinate-tighten.
    let mut greedy = vec![0.0_f64; m];
    let mut uncovered: BTreeSet<usize> = (0..n).collect();
    while !uncovered.is_empty() {
        let mut best_j = None;
        let mut best_cost_per_var = f64::INFINITY;
        for (j, rel) in relations.iter().enumerate() {
            let newly_covered = rel
                .variables()
                .iter()
                .filter(|&&v| uncovered.contains(&usize::from(v)))
                .count();
            if newly_covered == 0 {
                continue;
            }
            let log_size = (rel.len() as f64).max(1.0).ln();
            let ratio = log_size / (newly_covered as f64);
            if ratio < best_cost_per_var {
                best_cost_per_var = ratio;
                best_j = Some(j);
            }
        }
        let Some(chosen) = best_j else {
            break;
        };
        greedy[chosen] = 1.0;
        for &v in relations[chosen].variables() {
            uncovered.remove(&usize::from(v));
        }
    }

    let eval_log = |w: &[f64]| -> f64 {
        w.iter()
            .enumerate()
            .map(|(j, &xj)| xj * (relations[j].len() as f64).max(1.0).ln())
            .sum()
    };

    if eval_log(&greedy) < eval_log(&weights) {
        weights = greedy;
    }

    // Deterministic coordinate tightening: reduce any x_j that has slack across all variables it covers,
    // ordered by descending relation size so large relations shrink first.
    let mut order: Vec<usize> = (0..m).collect();
    order.sort_by(|&a, &b| {
        relations[b]
            .len()
            .cmp(&relations[a].len())
            .then_with(|| a.cmp(&b))
    });
    for &j in &order {
        if weights[j] <= 0.0 {
            continue;
        }
        let mut min_slack = weights[j];
        for &v in relations[j].variables() {
            let vi = usize::from(v);
            if vi < n {
                let cov: f64 = var_holders[vi].iter().map(|&k| weights[k]).sum();
                let slack = (cov - 1.0).max(0.0);
                if slack < min_slack {
                    min_slack = slack;
                }
            }
        }
        if min_slack > 1e-12 {
            weights[j] = (weights[j] - min_slack).max(0.0);
        }
    }

    let cover_exponent_sum: f64 = weights.iter().sum();
    let log_bound = eval_log(&weights);
    let agm_bound_rows = if !log_bound.is_finite() || log_bound >= 43.0 {
        u64::MAX
    } else {
        log_bound.exp().ceil().clamp(0.0, (u64::MAX - 1) as f64) as u64
    };

    AgmBound {
        fractional_weights: weights,
        cover_exponent_sum,
        agm_bound_rows,
    }
}

/// Galaxy-Brain Transparency Card emitted on every Leapfrog Triejoin run (`RC-100`).
#[derive(Clone, Debug, PartialEq)]
pub struct AgmTransparencyCard {
    /// Human-readable AGM inequality equation.
    pub equation: String,
    /// Per-relation `(relation_id, row_count, fractional_weight)` summary.
    pub relation_cover: Vec<(String, u64, f64)>,
    /// Computed AGM fractional edge-cover upper bound on output rows.
    pub agm_bound_rows: u64,
    /// Fractional cover exponent sum `sum_j x_j*`.
    pub cover_exponent_sum: f64,
    /// Observed trie seeks performed by Leapfrog Triejoin.
    pub observed_leapfrog_seeks: u64,
    /// Observed Roaring container intersection operations.
    pub observed_roaring_ops: u64,
    /// Observed output rows emitted.
    pub observed_output_rows: u64,
    /// Conservative pairwise intermediate tuple estimate (`max` pairwise product without WCOJ).
    pub naive_intermediate_estimate: u64,
    /// Explicit assumptions required for optimality.
    pub assumptions: Vec<String>,
    /// Explicit fallback trigger, if fallback occurred.
    pub fallback_trigger: Option<String>,
}

// ============================================================================
// Coverage-Gap Anti-Laundering Witness (`AGENTS.md` Negative-Read Rule)
// ============================================================================

/// One recorded sensor/zone coverage gap that overlaps a query domain.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CoverageGapRecord {
    /// Sensor whose coverage had a gap or was not observable.
    pub sensor_id: String,
    /// Zone affected by the gap.
    pub zone_id: String,
    /// Inclusive start time bucket of the gap.
    pub time_bucket_start: u32,
    /// Inclusive end time bucket of the gap.
    pub time_bucket_end: u32,
    /// Canonical digest of the retained `CoverageWitness` or liveness record establishing this gap.
    pub witness_digest: ContentDigest,
    /// Deterministic explanation (`not_observable`, `stale`, `hot_unplug_gap`, etc.).
    pub reason: String,
}

/// Epistemic coverage witness attached to every Leapfrog join answer.
///
/// An empty join can NEVER certify physical absence unless `coverage_verified == true` AND
/// `overlapping_gaps.is_empty()`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CoverageGapWitness {
    /// Whether the caller supplied verified coverage evidence for the queried sensors/zones.
    pub coverage_verified: bool,
    /// Whether an empty join result may certify absence (`false` whenever unverified or any gap exists).
    pub absence_certifiable: bool,
    /// Overlapping coverage gaps preserved verbatim (never laundered away).
    pub overlapping_gaps: Vec<CoverageGapRecord>,
    /// Domain-separated canonical digest of this coverage witness.
    pub witness_digest: ContentDigest,
}

impl CoverageGapWitness {
    /// Constructs a coverage witness enforcing the strict anti-laundering invariant.
    #[must_use]
    pub fn build(coverage_verified: bool, mut gaps: Vec<CoverageGapRecord>) -> Self {
        gaps.sort_by(|a, b| {
            a.sensor_id
                .cmp(&b.sensor_id)
                .then_with(|| a.zone_id.cmp(&b.zone_id))
                .then_with(|| a.time_bucket_start.cmp(&b.time_bucket_start))
                .then_with(|| a.time_bucket_end.cmp(&b.time_bucket_end))
                .then_with(|| a.witness_digest.cmp(&b.witness_digest))
                .then_with(|| a.reason.cmp(&b.reason))
        });
        let absence_certifiable = coverage_verified && gaps.is_empty();
        let mut encoder = CanonicalEncoder::new();
        encoder.text(COVERAGE_GAP_WITNESS_DOMAIN);
        encoder.bool(coverage_verified);
        encoder.bool(absence_certifiable);
        encoder.u64(gaps.len() as u64);
        for gap in &gaps {
            encoder.text(&gap.sensor_id);
            encoder.text(&gap.zone_id);
            encoder.u32(gap.time_bucket_start);
            encoder.u32(gap.time_bucket_end);
            encoder.digest(gap.witness_digest);
            encoder.text(&gap.reason);
        }
        let witness_digest = ContentDigest::sha256(&encoder.finish());
        Self {
            coverage_verified,
            absence_certifiable,
            overlapping_gaps: gaps,
            witness_digest,
        }
    }
}

// ============================================================================
// Leapfrog Join Problem, Budget, Fallback, Execution, and Witness
// ============================================================================

/// Explicit resource caps for one Leapfrog Triejoin execution.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LeapfrogBudget {
    /// Maximum trie seeks before tripping budget exhaustion or fallback.
    pub max_seeks: u64,
    /// Maximum total trie memory bytes across input relations.
    pub max_trie_bytes: u64,
    /// Maximum output rows emitted before tripping budget exhaustion or fallback.
    pub max_output_rows: u64,
    /// If `true`, budget exhaustion or non-conjunctive shape triggers deterministic fallback
    /// to [`canonical_sort_merge_oracle`] with an explicit [`FallbackReason`].
    /// If `false`, returns [`GraphError::BudgetExhausted`] / [`GraphError::PreconditionFailed`].
    pub allow_oracle_fallback: bool,
}

impl Default for LeapfrogBudget {
    fn default() -> Self {
        Self {
            max_seeks: 10_000_000,
            max_trie_bytes: 256 * 1024 * 1024,
            max_output_rows: 1_000_000,
            allow_oracle_fallback: true,
        }
    }
}

/// Explicit reason why a Leapfrog Triejoin fell back to the canonical sort-merge reference oracle.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FallbackReason {
    /// Trie seeks exceeded `LeapfrogBudget::max_seeks`.
    SeekBudgetExceeded {
        /// Configured trie seek cap.
        limit: u64,
    },
    /// Total trie bytes exceeded `LeapfrogBudget::max_trie_bytes`.
    TrieBytesExceeded {
        /// Observed total input trie bytes.
        observed: u64,
        /// Configured trie byte cap.
        limit: u64,
    },
    /// Output rows exceeded `LeapfrogBudget::max_output_rows`.
    OutputRowsExceeded {
        /// Configured output row cap.
        limit: u64,
    },
    /// Query shape is not a valid full conjunctive join over `0..num_vars`.
    NonConjunctiveShape {
        /// Deterministic structural explanation.
        reason: String,
    },
    /// Caller explicitly requested the brute-force / sort-merge oracle execution path.
    ExplicitOracleRequested,
}

impl FallbackReason {
    /// Deterministic string tag for telemetry and transparency cards.
    #[must_use]
    pub fn as_tag(&self) -> &'static str {
        match self {
            Self::SeekBudgetExceeded { .. } => "seek_budget_exceeded",
            Self::TrieBytesExceeded { .. } => "trie_bytes_exceeded",
            Self::OutputRowsExceeded { .. } => "output_rows_exceeded",
            Self::NonConjunctiveShape { .. } => "non_conjunctive_shape",
            Self::ExplicitOracleRequested => "explicit_oracle_requested",
        }
    }
}

/// Anchor-pinned conjunctive query problem over `0..num_vars` global variables.
#[derive(Clone, Debug, PartialEq)]
pub struct LeapfrogJoinProblem {
    /// Number of global join variables (`0..num_vars`).
    pub num_vars: u16,
    /// Relations to conjunctively join.
    pub relations: Vec<TrieRelation>,
    /// Whether coverage was explicitly verified for the queried domain.
    pub coverage_verified: bool,
    /// Recorded coverage gaps overlapping the queried domain.
    pub coverage_gaps: Vec<CoverageGapRecord>,
}

impl LeapfrogJoinProblem {
    /// Computes the canonical domain-separated input digest for this join problem.
    #[must_use]
    pub fn input_digest(&self) -> ContentDigest {
        let mut encoder = CanonicalEncoder::new();
        encoder.text(LEAPFROG_INPUT_DOMAIN);
        encoder.u32(u32::from(self.num_vars));
        encoder.u64(self.relations.len() as u64);
        for rel in &self.relations {
            encoder.digest(rel.digest());
        }
        encoder.bool(self.coverage_verified);
        let cov = CoverageGapWitness::build(self.coverage_verified, self.coverage_gaps.clone());
        encoder.digest(cov.witness_digest);
        ContentDigest::sha256(&encoder.finish())
    }

    /// Total memory footprint of all input tries and Roaring masks.
    #[must_use]
    pub fn total_trie_bytes(&self) -> u64 {
        self.relations
            .iter()
            .fold(0_u64, |acc, r| acc.saturating_add(r.memory_bytes()))
    }
}

/// Complete certified witness emitted by [`execute_leapfrog_join`].
#[derive(Clone, Debug, PartialEq)]
pub struct LeapfrogJoinWitness {
    /// Input problem digest.
    pub input_digest: ContentDigest,
    /// Canonical output rows digest (exact CGSE lexicographic order).
    pub output_digest: ContentDigest,
    /// Decision-path digest binding execution mode, seeks, roaring ops, and fallback reason.
    pub decision_path_digest: ContentDigest,
    /// Number of join variables.
    pub num_vars: u16,
    /// Number of input relations.
    pub relation_count: usize,
    /// Total input rows summed across all relations.
    pub total_input_rows: u64,
    /// Trie seeks executed by Leapfrog (before any fallback).
    pub trie_seeks: u64,
    /// Roaring container operations executed during domain pre-intersection.
    pub roaring_ops: u64,
    /// Peak accounted working bytes (trie footprint + output buffer).
    pub peak_working_bytes: u64,
    /// Computed AGM fractional edge-cover bound.
    pub agm_bound: AgmBound,
    /// Galaxy-Brain Transparency Card.
    pub transparency_card: AgmTransparencyCard,
    /// Explicit fallback reason if the sort-merge oracle produced the final result.
    pub fallback_reason: Option<FallbackReason>,
    /// Epistemic coverage-gap anti-laundering witness.
    pub coverage_witness: CoverageGapWitness,
}

impl LeapfrogJoinWitness {
    /// Emits a registered [`GraphAlgorithmWitness`] pinned to `projection_id` and `anchor`.
    pub fn to_graph_algorithm_witness(
        &self,
        projection_id: &str,
        anchor: LedgerAnchor,
        output_entries: u64,
    ) -> Result<GraphAlgorithmWitness, ContractError> {
        let mut dominant_operation_counts = BTreeMap::new();
        dominant_operation_counts.insert("trie_seeks".to_owned(), self.trie_seeks);
        dominant_operation_counts.insert("roaring_ops".to_owned(), self.roaring_ops);
        dominant_operation_counts
            .insert("agm_bound_rows".to_owned(), self.agm_bound.agm_bound_rows);
        dominant_operation_counts.insert(
            "fallback_used".to_owned(),
            u64::from(self.fallback_reason.is_some()),
        );
        let mut budget_consumed = BTreeMap::new();
        budget_consumed.insert(
            "operations".to_owned(),
            self.trie_seeks.saturating_add(self.roaring_ops),
        );
        budget_consumed.insert(OUTPUT_ENTRIES.to_owned(), output_entries);

        GraphAlgorithmWitness::new(GraphAlgorithmWitnessParams {
            algorithm_id: IDENTITY.algorithm_id.to_owned(),
            implementation_id: IDENTITY.implementation_id.to_owned(),
            projection_id: projection_id.to_owned(),
            anchor,
            node_count: u64::from(self.num_vars),
            edge_count: self.total_input_rows,
            input_digest: self.input_digest,
            policy_id: IDENTITY.policy_id.to_owned(),
            dominant_operation_counts,
            peak_working_bytes: self.peak_working_bytes,
            budget_consumed,
            exactness: IDENTITY.exactness.to_owned(),
            error_bound: None,
            stop_reason: GraphAlgorithmWitness::STOP_COMPLETED.to_owned(),
            decision_path_digest: self.decision_path_digest,
            output_digest: self.output_digest,
        })
    }
}

/// Result of one Leapfrog Triejoin (or oracle) execution.
#[derive(Clone, Debug, PartialEq)]
pub struct LeapfrogJoinResult {
    /// Canonically sorted `(binding, signed_zset_multiplicity)` tuples in CGSE lexicographic order.
    pub rows: Vec<(Vec<u32>, i64)>,
    /// Certified complexity, AGM transparency, and coverage-gap witness.
    pub witness: LeapfrogJoinWitness,
}

/// Computes the canonical output digest over CGSE-sorted `(binding, weight)` tuples.
#[must_use]
pub fn digest_join_rows(num_vars: u16, rows: &[(Vec<u32>, i64)]) -> ContentDigest {
    let mut encoder = CanonicalEncoder::new();
    encoder.text(LEAPFROG_OUTPUT_DOMAIN);
    encoder.u32(u32::from(num_vars));
    encoder.u64(rows.len() as u64);
    for (tuple, weight) in rows {
        encoder.u64(tuple.len() as u64);
        for &v in tuple {
            encoder.u32(v);
        }
        encoder.i128(i128::from(*weight));
    }
    ContentDigest::sha256(&encoder.finish())
}

/// Executes a worst-case optimal Leapfrog Triejoin with Roaring Bitmap domain pre-intersection,
/// explicit resource caps, cooperative `Cx` cancellation, and deterministic oracle fallback.
///
/// # Errors
///
/// - [`GraphError::Cancelled`] if `cancelled()` returns `true` at any checkpoint (zero partial output).
/// - [`GraphError::BudgetExhausted`] if a budget cap is exceeded and `budget.allow_oracle_fallback == false`.
/// - [`GraphError::PreconditionFailed`] if the query shape is invalid and `budget.allow_oracle_fallback == false`.
/// - [`GraphError::ArithmeticOverflow`] if signed `i64` multiplicity multiplication overflows.
pub fn execute_leapfrog_join(
    problem: &LeapfrogJoinProblem,
    budget: LeapfrogBudget,
    cancelled: &dyn Fn() -> bool,
) -> Result<LeapfrogJoinResult, GraphError> {
    if cancelled() {
        return Err(GraphError::Cancelled);
    }
    let input_digest = problem.input_digest();
    let coverage_witness =
        CoverageGapWitness::build(problem.coverage_verified, problem.coverage_gaps.clone());
    let agm_bound = compute_agm_bound(problem.num_vars, &problem.relations);
    let total_input_rows: u64 = problem
        .relations
        .iter()
        .fold(0_u64, |acc, r| acc.saturating_add(r.len() as u64));
    let trie_bytes = problem.total_trie_bytes();

    // Validate conjunctive shape: num_vars > 0, at least one relation, every variable covered,
    // and every relation variable < num_vars.
    if let Some(reason) = validate_conjunctive_shape(problem) {
        if budget.allow_oracle_fallback && problem.num_vars > 0 && !problem.relations.is_empty() {
            let (rows, _intermediate) = canonical_sort_merge_oracle(problem, cancelled)?;
            return Ok(finalize_result(
                problem,
                rows,
                input_digest,
                coverage_witness,
                agm_bound,
                total_input_rows,
                0,
                0,
                trie_bytes,
                Some(FallbackReason::NonConjunctiveShape { reason }),
            ));
        }
        return Err(GraphError::PreconditionFailed(reason));
    }

    // O(1) empty-relation short-circuit (zero seeks, zero scans of sibling relations).
    if problem.relations.iter().any(TrieRelation::is_empty) {
        return Ok(finalize_result(
            problem,
            Vec::new(),
            input_digest,
            coverage_witness,
            agm_bound,
            total_input_rows,
            0,
            0,
            trie_bytes,
            None,
        ));
    }

    // Check trie memory budget before descending.
    if trie_bytes > budget.max_trie_bytes {
        if budget.allow_oracle_fallback {
            let (rows, _) = canonical_sort_merge_oracle(problem, cancelled)?;
            return Ok(finalize_result(
                problem,
                rows,
                input_digest,
                coverage_witness,
                agm_bound,
                total_input_rows,
                0,
                0,
                trie_bytes,
                Some(FallbackReason::TrieBytesExceeded {
                    observed: trie_bytes,
                    limit: budget.max_trie_bytes,
                }),
            ));
        }
        return Err(GraphError::BudgetExhausted {
            dimension: "trie_bytes",
            limit: budget.max_trie_bytes,
        });
    }

    // Roaring Bitmap per-variable domain pre-intersection ahead of trie descent.
    let num_vars = usize::from(problem.num_vars);
    let mut roaring_ops = 0_u64;
    let mut var_masks: Vec<RoaringMask> = Vec::with_capacity(num_vars);
    let mut var_relations: Vec<Vec<usize>> = vec![Vec::new(); num_vars];
    for (rel_idx, rel) in problem.relations.iter().enumerate() {
        for &v in rel.variables() {
            var_relations[usize::from(v)].push(rel_idx);
        }
    }
    for (v, rel_indices) in var_relations.iter().enumerate() {
        if cancelled() {
            return Err(GraphError::Cancelled);
        }
        let masks: Vec<&RoaringMask> = rel_indices
            .iter()
            .filter_map(|&ri| problem.relations[ri].variable_mask(v as u16))
            .collect();
        let intersected = RoaringMask::intersect_many(&masks, &mut roaring_ops);
        if intersected.is_empty() {
            // Domain intersection proved empty at Roaring layer — zero trie descents needed!
            return Ok(finalize_result(
                problem,
                Vec::new(),
                input_digest,
                coverage_witness,
                agm_bound,
                total_input_rows,
                0,
                roaring_ops,
                trie_bytes,
                None,
            ));
        }
        var_masks.push(intersected);
    }

    // Execute variable-at-a-time Leapfrog Triejoin.
    let mut cursors: Vec<TrieCursor<'_>> = problem.relations.iter().map(TrieCursor::new).collect();
    let mut binding = vec![0_u32; num_vars];
    let mut rows: Vec<(Vec<u32>, i64)> = Vec::new();
    let mut seeks = 0_u64;

    let mut ctx = LeapfrogExecCtx {
        num_vars,
        var_relations: &var_relations,
        var_masks: &var_masks,
        budget,
        cancelled,
        seeks: &mut seeks,
        binding: &mut binding,
        rows: &mut rows,
    };

    match leapfrog_search(0, &mut cursors, &mut ctx) {
        Ok(()) => Ok(finalize_result(
            problem,
            rows,
            input_digest,
            coverage_witness,
            agm_bound,
            total_input_rows,
            seeks,
            roaring_ops,
            trie_bytes,
            None,
        )),
        Err(LeapfrogAbort::Cancelled) => Err(GraphError::Cancelled),
        Err(LeapfrogAbort::Overflow) => {
            Err(GraphError::ArithmeticOverflow("leapfrog_zset_product"))
        }
        Err(LeapfrogAbort::Budget(reason)) => {
            if budget.allow_oracle_fallback {
                let (oracle_rows, _) = canonical_sort_merge_oracle(problem, cancelled)?;
                Ok(finalize_result(
                    problem,
                    oracle_rows,
                    input_digest,
                    coverage_witness,
                    agm_bound,
                    total_input_rows,
                    seeks,
                    roaring_ops,
                    trie_bytes,
                    Some(reason),
                ))
            } else {
                match reason {
                    FallbackReason::SeekBudgetExceeded { limit } => {
                        Err(GraphError::BudgetExhausted {
                            dimension: "trie_seeks",
                            limit,
                        })
                    }
                    FallbackReason::OutputRowsExceeded { limit } => {
                        Err(GraphError::BudgetExhausted {
                            dimension: OUTPUT_ENTRIES,
                            limit,
                        })
                    }
                    FallbackReason::TrieBytesExceeded { limit, .. } => {
                        Err(GraphError::BudgetExhausted {
                            dimension: "trie_bytes",
                            limit,
                        })
                    }
                    FallbackReason::NonConjunctiveShape { reason } => {
                        Err(GraphError::PreconditionFailed(reason))
                    }
                    FallbackReason::ExplicitOracleRequested => Err(GraphError::PreconditionFailed(
                        "oracle requested without fallback permission".to_owned(),
                    )),
                }
            }
        }
    }
}

/// Runs the independent canonical sort-merge oracle directly and wraps the output in the exact
/// same [`LeapfrogJoinResult`] envelope with `FallbackReason::ExplicitOracleRequested`.
pub fn execute_oracle_join(
    problem: &LeapfrogJoinProblem,
    cancelled: &dyn Fn() -> bool,
) -> Result<LeapfrogJoinResult, GraphError> {
    if cancelled() {
        return Err(GraphError::Cancelled);
    }
    let input_digest = problem.input_digest();
    let coverage_witness =
        CoverageGapWitness::build(problem.coverage_verified, problem.coverage_gaps.clone());
    let agm_bound = compute_agm_bound(problem.num_vars, &problem.relations);
    let total_input_rows: u64 = problem
        .relations
        .iter()
        .fold(0_u64, |acc, r| acc.saturating_add(r.len() as u64));
    let trie_bytes = problem.total_trie_bytes();
    let (rows, _) = canonical_sort_merge_oracle(problem, cancelled)?;
    Ok(finalize_result(
        problem,
        rows,
        input_digest,
        coverage_witness,
        agm_bound,
        total_input_rows,
        0,
        0,
        trie_bytes,
        Some(FallbackReason::ExplicitOracleRequested),
    ))
}

fn validate_conjunctive_shape(problem: &LeapfrogJoinProblem) -> Option<String> {
    if problem.num_vars == 0 {
        return Some("num_vars must be > 0".to_owned());
    }
    if problem.relations.is_empty() {
        return Some("relations must be non-empty".to_owned());
    }
    let mut covered = vec![false; usize::from(problem.num_vars)];
    for rel in &problem.relations {
        for &v in rel.variables() {
            if v >= problem.num_vars {
                return Some(format!(
                    "relation {:?} references variable {v} >= num_vars {}",
                    rel.relation_id(),
                    problem.num_vars
                ));
            }
            covered[usize::from(v)] = true;
        }
    }
    for (v, &is_covered) in covered.iter().enumerate() {
        if !is_covered {
            return Some(format!("variable {v} is not bound by any relation"));
        }
    }
    None
}

enum LeapfrogAbort {
    Cancelled,
    Overflow,
    Budget(FallbackReason),
}

struct LeapfrogExecCtx<'a> {
    num_vars: usize,
    var_relations: &'a [Vec<usize>],
    var_masks: &'a [RoaringMask],
    budget: LeapfrogBudget,
    cancelled: &'a dyn Fn() -> bool,
    seeks: &'a mut u64,
    binding: &'a mut [u32],
    rows: &'a mut Vec<(Vec<u32>, i64)>,
}

fn leapfrog_search(
    depth: usize,
    cursors: &mut [TrieCursor<'_>],
    ctx: &mut LeapfrogExecCtx<'_>,
) -> Result<(), LeapfrogAbort> {
    if (ctx.cancelled)() {
        return Err(LeapfrogAbort::Cancelled);
    }
    let rels = &ctx.var_relations[depth];
    let mut opened: Vec<usize> = Vec::with_capacity(rels.len());

    // Open all participating cursors at `depth`.
    let mut all_non_empty = true;
    for &ri in rels {
        if cursors[ri].open() {
            opened.push(ri);
        } else {
            all_non_empty = false;
            break;
        }
    }
    if !all_non_empty {
        for &ri in &opened {
            cursors[ri].up();
        }
        return Ok(());
    }

    let result = leapfrog_intersect_level(depth, &opened, cursors, ctx);

    // Always unwind opened cursor levels cleanly before returning.
    for &ri in &opened {
        cursors[ri].up();
    }
    result
}

fn leapfrog_intersect_level(
    depth: usize,
    participating: &[usize],
    cursors: &mut [TrieCursor<'_>],
    ctx: &mut LeapfrogExecCtx<'_>,
) -> Result<(), LeapfrogAbort> {
    let k = participating.len();
    if k == 0 {
        return Ok(());
    }
    let mask = &ctx.var_masks[depth];

    // Special fast path when only one relation mentions variable `depth`.
    if k == 1 {
        let ri = participating[0];
        while let Some(cur_key) = cursors[ri].key() {
            if (ctx.cancelled)() {
                return Err(LeapfrogAbort::Cancelled);
            }
            if *ctx.seeks > ctx.budget.max_seeks {
                return Err(LeapfrogAbort::Budget(FallbackReason::SeekBudgetExceeded {
                    limit: ctx.budget.max_seeks,
                }));
            }
            let Some(masked_key) = mask.seek(cur_key) else {
                break;
            };
            if masked_key > cur_key {
                if !cursors[ri].seek(masked_key, ctx.seeks) {
                    break;
                }
                continue;
            }
            emit_or_descend(depth, cur_key, cursors, ctx)?;
            if !cursors[ri].next(ctx.seeks) {
                break;
            }
        }
        return Ok(());
    }

    // Standard multi-way Leapfrog intersection across `participating` cursors.
    // Sort local cursor order by current key so `order[0]` has min key and `order[k-1]` has max key.
    let mut order: Vec<usize> = participating.to_vec();
    order.sort_by_key(|&ri| cursors[ri].key().unwrap_or(u32::MAX));
    let mut p = 0_usize;
    let Some(mut max_key) = cursors[order[k - 1]].key() else {
        return Ok(());
    };

    loop {
        if (ctx.cancelled)() {
            return Err(LeapfrogAbort::Cancelled);
        }
        if *ctx.seeks > ctx.budget.max_seeks {
            return Err(LeapfrogAbort::Budget(FallbackReason::SeekBudgetExceeded {
                limit: ctx.budget.max_seeks,
            }));
        }

        // Advance `max_key` through the pre-intersected Roaring domain mask first.
        let Some(target_key) = mask.seek(max_key) else {
            break;
        };
        if target_key > max_key {
            max_key = target_key;
        }

        let Some(cur_key) = cursors[order[p]].key() else {
            break;
        };

        if cur_key == max_key {
            // Verify all cursors are aligned on `max_key` (because `order` is circularly sorted
            // after every seek; when we reach `cur_key == max_key` after advancing `max_key`
            // via the mask, ensure every cursor sits at `max_key`).
            let mut all_equal = true;
            for &ri in &order {
                if cursors[ri].key() != Some(max_key) {
                    all_equal = false;
                    break;
                }
            }
            if all_equal {
                emit_or_descend(depth, max_key, cursors, ctx)?;
                // Advance cursor `order[p]` past `max_key`.
                if !cursors[order[p]].next(ctx.seeks) {
                    break;
                }
                let Some(next_max) = cursors[order[p]].key() else {
                    break;
                };
                max_key = next_max;
                p = (p + 1) % k;
                continue;
            }
        }

        // Seek cursor `order[p]` to at least `max_key`.
        if !cursors[order[p]].seek(max_key, ctx.seeks) {
            break;
        }
        let Some(after_seek) = cursors[order[p]].key() else {
            break;
        };
        if after_seek > max_key {
            max_key = after_seek;
        }
        p = (p + 1) % k;
    }

    Ok(())
}

fn emit_or_descend(
    depth: usize,
    value: u32,
    cursors: &mut [TrieCursor<'_>],
    ctx: &mut LeapfrogExecCtx<'_>,
) -> Result<(), LeapfrogAbort> {
    ctx.binding[depth] = value;
    if depth + 1 == ctx.num_vars {
        let mut weight = 1_i64;
        for cursor in cursors.iter() {
            let rel_w = cursor.leaf_weight().unwrap_or(1);
            weight = weight.checked_mul(rel_w).ok_or(LeapfrogAbort::Overflow)?;
        }
        if weight != 0 {
            if (ctx.rows.len() as u64) >= ctx.budget.max_output_rows {
                return Err(LeapfrogAbort::Budget(FallbackReason::OutputRowsExceeded {
                    limit: ctx.budget.max_output_rows,
                }));
            }
            ctx.rows.push((ctx.binding.to_vec(), weight));
        }
        Ok(())
    } else {
        leapfrog_search(depth + 1, cursors, ctx)
    }
}

#[allow(clippy::too_many_arguments)]
fn finalize_result(
    problem: &LeapfrogJoinProblem,
    rows: Vec<(Vec<u32>, i64)>,
    input_digest: ContentDigest,
    coverage_witness: CoverageGapWitness,
    agm_bound: AgmBound,
    total_input_rows: u64,
    trie_seeks: u64,
    roaring_ops: u64,
    trie_bytes: u64,
    fallback_reason: Option<FallbackReason>,
) -> LeapfrogJoinResult {
    let output_digest = digest_join_rows(problem.num_vars, &rows);
    let output_bytes =
        (rows.len() as u64).saturating_mul((u64::from(problem.num_vars) * 4).saturating_add(8));
    let peak_working_bytes = trie_bytes.saturating_add(output_bytes);

    let mut path = CanonicalEncoder::new();
    path.text(IDENTITY.decision_path_domain);
    path.text(IDENTITY.tie_break_policy_id);
    path.digest(input_digest);
    path.u64(trie_seeks);
    path.u64(roaring_ops);
    path.bool(fallback_reason.is_some());
    if let Some(reason) = &fallback_reason {
        path.text(reason.as_tag());
    }
    path.digest(coverage_witness.witness_digest);
    let decision_path_digest = ContentDigest::sha256(&path.finish());

    let naive_intermediate_estimate = estimate_naive_pairwise_intermediate(&problem.relations);
    let relation_cover: Vec<(String, u64, f64)> = problem
        .relations
        .iter()
        .zip(agm_bound.fractional_weights.iter())
        .map(|(r, &w)| (r.relation_id().to_owned(), r.len() as u64, w))
        .collect();

    let transparency_card = AgmTransparencyCard {
        equation: format!(
            "|Join(R_1..R_{})| <= prod_j |R_j|^(x_j*) = {} (sum x_j* = {:.4})",
            problem.relations.len(),
            agm_bound.agm_bound_rows,
            agm_bound.cover_exponent_sum
        ),
        relation_cover,
        agm_bound_rows: agm_bound.agm_bound_rows,
        cover_exponent_sum: agm_bound.cover_exponent_sum,
        observed_leapfrog_seeks: trie_seeks,
        observed_roaring_ops: roaring_ops,
        observed_output_rows: rows.len() as u64,
        naive_intermediate_estimate,
        assumptions: vec![
            "all input relations are immutable, anchor-pinned sorted tries in ascending global variable order".to_owned(),
            "duplicate keys are consolidated under signed i64 Z-set multiplicities with zero retraction".to_owned(),
            "empty joins never certify physical absence without verified, gap-free CoverageGapWitness".to_owned(),
        ],
        fallback_trigger: fallback_reason.as_ref().map(|r| r.as_tag().to_owned()),
    };

    let witness = LeapfrogJoinWitness {
        input_digest,
        output_digest,
        decision_path_digest,
        num_vars: problem.num_vars,
        relation_count: problem.relations.len(),
        total_input_rows,
        trie_seeks,
        roaring_ops,
        peak_working_bytes,
        agm_bound,
        transparency_card,
        fallback_reason,
        coverage_witness,
    };

    LeapfrogJoinResult { rows, witness }
}

fn estimate_naive_pairwise_intermediate(relations: &[TrieRelation]) -> u64 {
    if relations.len() < 2 {
        return relations.first().map_or(0, |r| r.len() as u64);
    }
    let mut best_pair = 0_u64;
    for i in 0..relations.len() {
        for j in (i + 1)..relations.len() {
            let prod = (relations[i].len() as u64).saturating_mul(relations[j].len() as u64);
            if prod > best_pair {
                best_pair = prod;
            }
        }
    }
    best_pair
}

// ============================================================================
// Independent Reference Oracle & Binary Hash-Join Comparator
// ============================================================================

/// One canonically ordered weighted tuple emitted by a join `(binding, signed_i64_weight)`.
pub type WeightedJoinRow = (Vec<u32>, i64);

/// Independent pairwise sort-merge / hash-join reference oracle.
///
/// Produces byte-identical CGSE-sorted `(binding, signed_i64_weight)` output to
/// [`execute_leapfrog_join`] plus the exact count of intermediate tuples materialized across
/// pairwise join stages (used as the baseline comparator in `RC-T93`).
pub fn canonical_sort_merge_oracle(
    problem: &LeapfrogJoinProblem,
    cancelled: &dyn Fn() -> bool,
) -> Result<(Vec<WeightedJoinRow>, u64), GraphError> {
    if cancelled() {
        return Err(GraphError::Cancelled);
    }
    let num_vars = usize::from(problem.num_vars);
    if num_vars == 0 || problem.relations.is_empty() {
        return Ok((Vec::new(), 0));
    }
    if problem.relations.iter().any(TrieRelation::is_empty) {
        return Ok((Vec::new(), 0));
    }

    // Start from relation 0's partial bindings.
    let mut current: Vec<(Vec<Option<u32>>, i64)> = Vec::with_capacity(problem.relations[0].len());
    let mut bound_vars = vec![false; num_vars];
    for &v in problem.relations[0].variables() {
        if usize::from(v) < num_vars {
            bound_vars[usize::from(v)] = true;
        }
    }
    for (tuple, weight) in problem.relations[0].iter_rows() {
        if cancelled() {
            return Err(GraphError::Cancelled);
        }
        let mut binding = vec![None; num_vars];
        for (col, &var) in problem.relations[0].variables().iter().enumerate() {
            if usize::from(var) < num_vars {
                binding[usize::from(var)] = Some(tuple[col]);
            }
        }
        current.push((binding, weight));
    }

    let mut intermediate_tuples: u64 = current.len() as u64;

    // Pairwise hash-join each subsequent relation onto `current`.
    for rel in &problem.relations[1..] {
        if cancelled() {
            return Err(GraphError::Cancelled);
        }
        if current.is_empty() {
            break;
        }
        let shared_cols: Vec<(usize, usize)> = rel
            .variables()
            .iter()
            .enumerate()
            .filter_map(|(col, &v)| {
                let vi = usize::from(v);
                if vi < num_vars && bound_vars[vi] {
                    Some((col, vi))
                } else {
                    None
                }
            })
            .collect();
        let new_cols: Vec<(usize, usize)> = rel
            .variables()
            .iter()
            .enumerate()
            .filter_map(|(col, &v)| {
                let vi = usize::from(v);
                if vi < num_vars && !bound_vars[vi] {
                    Some((col, vi))
                } else {
                    None
                }
            })
            .collect();

        // Build exact BTreeMap hash-index over `rel` keyed by shared variable values.
        let mut rel_index: BTreeMap<Vec<u32>, Vec<(&[u32], i64)>> = BTreeMap::new();
        for (tuple, weight) in rel.iter_rows() {
            let key: Vec<u32> = shared_cols.iter().map(|&(col, _)| tuple[col]).collect();
            rel_index.entry(key).or_default().push((tuple, weight));
        }

        let mut next: Vec<(Vec<Option<u32>>, i64)> = Vec::new();
        for (binding, cur_w) in &current {
            if cancelled() {
                return Err(GraphError::Cancelled);
            }
            let probe_key: Vec<u32> = shared_cols
                .iter()
                .map(|&(_, vi)| binding[vi].unwrap_or(0))
                .collect();
            if let Some(matches) = rel_index.get(&probe_key) {
                for &(rel_tuple, rel_w) in matches {
                    let combined_w = cur_w
                        .checked_mul(rel_w)
                        .ok_or(GraphError::ArithmeticOverflow("oracle_zset_product"))?;
                    if combined_w == 0 {
                        continue;
                    }
                    let mut extended = binding.clone();
                    for &(col, vi) in &new_cols {
                        extended[vi] = Some(rel_tuple[col]);
                    }
                    next.push((extended, combined_w));
                }
            }
        }
        for &(_, vi) in &new_cols {
            bound_vars[vi] = true;
        }
        intermediate_tuples = intermediate_tuples.saturating_add(next.len() as u64);
        current = next;
    }

    // Consolidate into canonical CGSE lexicographic order (drops any partial or zero-weight rows).
    let mut final_map: BTreeMap<Vec<u32>, i64> = BTreeMap::new();
    for (binding, weight) in current {
        if binding.iter().all(Option::is_some) {
            let full: Vec<u32> = binding.into_iter().flatten().collect();
            let entry = final_map.entry(full).or_insert(0);
            *entry = entry
                .checked_add(weight)
                .ok_or(GraphError::ArithmeticOverflow("oracle_zset_sum"))?;
        }
    }
    final_map.retain(|_, w| *w != 0);
    let rows: Vec<(Vec<u32>, i64)> = final_map.into_iter().collect();
    Ok((rows, intermediate_tuples))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn never_cancelled() -> bool {
        false
    }

    #[test]
    fn roaring_array_bitset_runs_parity_and_seek() {
        // Sparse array (< 4096)
        let sparse_vals: Vec<u32> = (0..500).map(|i| i * 7).collect();
        let sparse = RoaringMask::from_sorted_unique(&sparse_vals);
        assert_eq!(sparse.stats().array_containers, 1);
        assert_eq!(sparse.len(), 500);
        assert_eq!(sparse.seek(15), Some(21));
        assert!(sparse.contains(21));
        assert!(!sparse.contains(22));

        // Dense bitset (> 4096, non-contiguous so it stays Bitset even before optimize_runs)
        let dense_vals: Vec<u32> = (0..12_000).map(|i| i * 2).collect();
        let dense = RoaringMask::from_sorted_unique(&dense_vals);
        assert_eq!(dense.stats().bitset_containers, 1);
        assert_eq!(dense.len(), 12_000);
        assert_eq!(dense.seek(1001), Some(1002));

        // Contiguous run -> optimize_runs compresses to Runs
        let run_vals: Vec<u32> = (1000..9000).collect();
        let runs = RoaringMask::from_sorted_unique(&run_vals).optimize_runs();
        assert_eq!(runs.stats().run_containers, 1);
        assert_eq!(runs.len(), 8000);
        assert_eq!(runs.seek(500), Some(1000));
        assert_eq!(runs.seek(4500), Some(4500));
        assert_eq!(runs.seek(9000), None);

        // Intersections across Array ∩ Bitset ∩ Runs match exact BTreeSet
        let mut ops = 0;
        let inter = RoaringMask::intersect_many(&[&sparse, &dense, &runs], &mut ops);
        let expected: Vec<u32> = (1000..9000)
            .filter(|&v| v % 7 == 0 && v < 500 * 7 && v % 2 == 0)
            .collect();
        assert_eq!(inter.to_vec(), expected);
        assert!(ops > 0);
    }

    #[test]
    fn triangle_join_matches_oracle_and_preserves_signed_zset_weights() {
        // Triangle query: R0(0,1), R1(1,2), R2(0,2) with signed Z-set weights and duplicates.
        let r0 = TrieRelation::from_weighted_tuples(
            "r0",
            &[0, 1],
            vec![
                (vec![1, 2], 2),
                (vec![1, 2], 1), // consolidates to +3
                (vec![2, 3], -2),
                (vec![5, 6], 4),
                (vec![5, 6], -4), // retracts to 0 -> dropped
            ],
        )
        .expect("r0");
        let r1 = TrieRelation::from_weighted_tuples(
            "r1",
            &[1, 2],
            vec![(vec![2, 3], 5), (vec![3, 1], -3)],
        )
        .expect("r1");
        let r2 = TrieRelation::from_weighted_tuples(
            "r2",
            &[2, 0], // deliberately unsorted variable order -> permuted to [0, 2]
            vec![(vec![3, 1], 7), (vec![1, 2], 11)],
        )
        .expect("r2");

        let problem = LeapfrogJoinProblem {
            num_vars: 3,
            relations: vec![r0, r1, r2],
            coverage_verified: true,
            coverage_gaps: Vec::new(),
        };

        let lf = execute_leapfrog_join(&problem, LeapfrogBudget::default(), &never_cancelled)
            .expect("leapfrog");
        let (oracle_rows, _) =
            canonical_sort_merge_oracle(&problem, &never_cancelled).expect("oracle");
        assert_eq!(lf.rows, oracle_rows);
        assert_eq!(
            lf.rows,
            vec![
                (vec![1, 2, 3], 3 * 5 * 7),
                (vec![2, 3, 1], (-2) * (-3) * 11)
            ]
        );
        assert!(lf.witness.fallback_reason.is_none());
        assert!(lf.witness.coverage_witness.absence_certifiable);
        // AGM exponent sum for a triangle is 3 * (1/2) = 1.5
        assert!((lf.witness.agm_bound.cover_exponent_sum - 1.5).abs() < 1e-9);
    }

    #[test]
    fn empty_relation_short_circuits_with_zero_seeks_and_coverage_gap_honesty() {
        let r0 = TrieRelation::from_tuples("r0", &[0, 1], Vec::<Vec<u32>>::new()).expect("empty");
        let r1 = TrieRelation::from_tuples("r1", &[1, 2], (0..1000).map(|i| vec![i, i + 1]))
            .expect("r1");
        let gap = CoverageGapRecord {
            sensor_id: "cam-north".to_owned(),
            zone_id: "entry".to_owned(),
            time_bucket_start: 10,
            time_bucket_end: 20,
            witness_digest: ContentDigest::sha256(b"gap-witness-1"),
            reason: "not_observable".to_owned(),
        };
        let problem = LeapfrogJoinProblem {
            num_vars: 3,
            relations: vec![r0, r1],
            coverage_verified: true,
            coverage_gaps: vec![gap.clone()],
        };
        let res = execute_leapfrog_join(&problem, LeapfrogBudget::default(), &never_cancelled)
            .expect("short circuit");
        assert!(res.rows.is_empty());
        assert_eq!(res.witness.trie_seeks, 0);
        assert!(!res.witness.coverage_witness.absence_certifiable);
        assert_eq!(res.witness.coverage_witness.overlapping_gaps, vec![gap]);
    }
}
