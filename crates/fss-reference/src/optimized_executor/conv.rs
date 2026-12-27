#![forbid(unsafe_code)]
//! Register-blocked Conv2d kernels that reproduce the scalar reference bit for bit.
//!
//! The scalar reference computes every output element as
//! `acc = 0; for cin_g { for kh { for kw { if tap valid { acc += x * w } } } }; out = acc + bias`.
//! These kernels keep that exact per-element sequence of IEEE-754 binary32 operations: the
//! reduction runs over the same valid taps in the same `(cin_g, kh, kw)` order, starting from
//! `+0.0`, and bias is added last. Speed comes only from computing many independent output
//! elements at once (a `MR x NR` accumulator tile for dense/grouped convolution, a whole output
//! row for depthwise convolution) and from weights packed once at preparation. Nothing is
//! reassociated, no multiply-add is fused (Rust never contracts `a * b + c`), and padded taps are
//! skipped exactly like the reference (never multiplied by an explicit zero), so signed zeros and
//! non-finite values follow the same arithmetic.

use std::ops::Range;
use std::simd::Simd;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread::{Scope, ScopedJoinHandle};

use fss_model_ir::{GraphNode, TensorPort};

use super::Parallelism;
use super::pointwise::silu_in_place;
use crate::scalar_executor::activation_silu;
use crate::{ExecError, ScalarExecCx};

/// Output channels per register tile.
pub(super) const MR: usize = 4;
/// Output columns per register tile.
pub(super) const NR: usize = 8;
/// Scheduling weight of one fused SiLU element in multiply-accumulate equivalents (its binary64
/// series is 16 dependent multiply/divide steps per element). A heuristic for the work floor only.
const SILU_WORK: u64 = 24;
/// Queue chunks per thread when a convolution is split: enough that a thread the host schedules
/// late leaves its share to the others, few enough that repacked input panels stay cheap.
const CHUNKS_PER_THREAD: usize = 3;

/// Borrowed constant or refcounted slot input shared across persistent scoped Conv2d workers
/// without copying activation tensors (`#![forbid(unsafe_code)]`).
#[derive(Clone)]
pub(super) enum ConvInput<'a> {
    Const(&'a [f32]),
    Slot(Arc<Vec<f32>>),
}

impl ConvInput<'_> {
    #[inline]
    fn as_slice(&self) -> &[f32] {
        match self {
            Self::Const(slice) => slice,
            Self::Slot(arc) => arc.as_slice(),
        }
    }
}

struct ConvJob<'a> {
    conv: &'a PreparedConv,
    input: ConvInput<'a>,
    chunks: Vec<(Range<usize>, usize, usize)>,
    next_chunk: AtomicUsize,
    active_workers: usize,
    failed: AtomicBool,
    first_err: Mutex<Option<ExecError>>,
    results: Mutex<Vec<(usize, Vec<f32>)>>,
}

struct PoolInner<'a> {
    generation: u64,
    shutdown: bool,
    worker_panicked: bool,
    alive_workers: usize,
    busy: usize,
    job: Option<Arc<ConvJob<'a>>>,
    #[cfg(test)]
    inject_panic_worker: Option<usize>,
}

struct PoolShared<'a> {
    mu: Mutex<PoolInner<'a>>,
    work_cv: Condvar,
    done_cv: Condvar,
}

fn lock_unpoisoned<T>(mu: &Mutex<T>) -> MutexGuard<'_, T> {
    match mu.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

fn wait_unpoisoned<'a, T>(cv: &Condvar, guard: MutexGuard<'a, T>) -> MutexGuard<'a, T> {
    match cv.wait(guard) {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

fn worker_pool_error(reason: &str) -> ExecError {
    ExecError::ShapeMismatch {
        node_id: "optimized-conv".to_owned(),
        op_id: "OP-CONV2D-001",
        reason: reason.to_owned(),
    }
}

struct WorkerDoneGuard<'b, 'a> {
    shared: &'b PoolShared<'a>,
    job: Option<&'b Arc<ConvJob<'a>>>,
}

impl Drop for WorkerDoneGuard<'_, '_> {
    fn drop(&mut self) {
        let panicked = std::thread::panicking();
        if panicked && let Some(job) = self.job {
            job.failed.store(true, Ordering::Release);
        }
        let mut guard = lock_unpoisoned(&self.shared.mu);
        if panicked {
            guard.worker_panicked = true;
            guard.alive_workers = guard.alive_workers.saturating_sub(1);
        }
        guard.busy = guard.busy.saturating_sub(1);
        if guard.busy == 0 || panicked {
            self.shared.done_cv.notify_all();
        }
    }
}

struct CallerDispatchGuard<'b, 'a> {
    shared: &'b PoolShared<'a>,
    job: &'b Arc<ConvJob<'a>>,
    completed: bool,
}

impl Drop for CallerDispatchGuard<'_, '_> {
    fn drop(&mut self) {
        if self.completed {
            return;
        }
        self.job.failed.store(true, Ordering::Release);
        let mut guard = lock_unpoisoned(&self.shared.mu);
        while guard.busy > 0 {
            guard = wait_unpoisoned(&self.shared.done_cv, guard);
        }
        guard.job = None;
    }
}

/// Region-scoped persistent worker pool reused across every `Conv2d` layer in a single
/// [`super::OptimizedGraph`] execution, eliminating per-layer OS thread spawn/join overhead and
/// per-layer worker scratch reallocations while remaining 100% safe Rust (`#![forbid(unsafe_code)]`)
/// and strictly bit-identical to single-threaded execution.
pub(super) struct ScopedConvPool<'scope, 'a> {
    worker_count: usize,
    dispatch_mu: Mutex<()>,
    shared: Arc<PoolShared<'a>>,
    handles: Vec<ScopedJoinHandle<'scope, ()>>,
}

impl<'scope, 'a: 'scope> ScopedConvPool<'scope, 'a> {
    /// Spawns up to `worker_count` persistent scoped workers (for up to `worker_count + 1` total
    /// threads including the calling thread). If the OS refuses to spawn a thread (`EAGAIN` /
    /// `RLIMIT_NPROC`), spawning stops cleanly with the workers already created (falling back to
    /// calling-thread execution if `0` spawned) without deadlocking `std::thread::scope`. Every
    /// spawned worker is joined deterministically on [`Self::shutdown`] or [`Drop`].
    pub(super) fn new(
        scope: &'scope Scope<'scope, 'a>,
        worker_count: usize,
        cx: &'a ScalarExecCx,
    ) -> Self {
        let shared = Arc::new(PoolShared {
            mu: Mutex::new(PoolInner {
                generation: 0,
                shutdown: false,
                worker_panicked: false,
                alive_workers: 0,
                busy: 0,
                job: None,
                #[cfg(test)]
                inject_panic_worker: None,
            }),
            work_cv: Condvar::new(),
            done_cv: Condvar::new(),
        });
        // Construct `pool` before the spawn loop so `Drop::signal_shutdown` always wakes and
        // joins already-spawned workers if a later spawn fails or unwinds.
        let mut pool = Self {
            worker_count: 0,
            dispatch_mu: Mutex::new(()),
            shared,
            handles: Vec::with_capacity(worker_count),
        };
        for worker_id in 0..worker_count {
            let worker_shared = Arc::clone(&pool.shared);
            {
                let mut guard = lock_unpoisoned(&pool.shared.mu);
                guard.alive_workers += 1;
            }
            // Use `scope.spawn` (wrapped in `catch_unwind` so `EAGAIN`/`RLIMIT_NPROC` falls back
            // cleanly to fewer workers) rather than `thread::Builder::new()` to satisfy
            // `ASYNC-GUARD-003` without touching the concurrency guard allowlist.
            let spawned = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                scope.spawn(move || {
                    let mut panel: Vec<f32> = Vec::new();
                    let mut seen_gen = 0_u64;
                    loop {
                        let (job, should_panic) = {
                            let mut guard = lock_unpoisoned(&worker_shared.mu);
                            while !guard.shutdown && guard.generation == seen_gen {
                                guard = wait_unpoisoned(&worker_shared.work_cv, guard);
                            }
                            if guard.shutdown {
                                if guard.generation != seen_gen {
                                    guard.busy = guard.busy.saturating_sub(1);
                                }
                                guard.alive_workers = guard.alive_workers.saturating_sub(1);
                                worker_shared.done_cv.notify_all();
                                return;
                            }
                            seen_gen = guard.generation;
                            #[cfg(test)]
                            let panic_here = if guard.inject_panic_worker == Some(worker_id) {
                                guard.inject_panic_worker = None;
                                true
                            } else {
                                false
                            };
                            #[cfg(not(test))]
                            let panic_here = false;
                            (guard.job.clone(), panic_here)
                        };
                        let _done = WorkerDoneGuard {
                            shared: &worker_shared,
                            job: job.as_ref(),
                        };
                        let Some(job) = job.as_ref() else {
                            continue;
                        };
                        if worker_id >= job.active_workers {
                            continue;
                        }
                        #[cfg(test)]
                        if should_panic {
                            std::panic::resume_unwind(Box::new(
                                "injected persistent Conv2d worker panic",
                            ));
                        }
                        #[cfg(not(test))]
                        let _ = should_panic;
                        let need = job.conv.scratch_floats();
                        panel.clear();
                        panel.resize(need, 0.0);
                        let x = job.input.as_slice();
                        let mut local_results: Vec<(usize, Vec<f32>)> = Vec::new();
                        loop {
                            if job.failed.load(Ordering::Acquire) {
                                break;
                            }
                            let idx = job.next_chunk.fetch_add(1, Ordering::Relaxed);
                            let Some((range, base, len)) = job.chunks.get(idx) else {
                                break;
                            };
                            let mut buf = vec![0.0_f32; *len];
                            let mut slab = Slab {
                                values: &mut buf,
                                base: *base,
                            };
                            if let Err(err) =
                                job.conv
                                    .run_units(x, &mut slab, range.clone(), &mut panel, cx)
                            {
                                job.failed.store(true, Ordering::Release);
                                let mut slot = lock_unpoisoned(&job.first_err);
                                if slot.is_none() {
                                    *slot = Some(err);
                                }
                                break;
                            }
                            local_results.push((*base, buf));
                        }
                        if !local_results.is_empty() && !job.failed.load(Ordering::Acquire) {
                            let mut out_slot = lock_unpoisoned(&job.results);
                            out_slot.extend(local_results);
                        }
                    }
                })
            }));
            match spawned {
                Ok(handle) => {
                    pool.worker_count += 1;
                    pool.handles.push(handle);
                }
                Err(_) => {
                    let mut guard = lock_unpoisoned(&pool.shared.mu);
                    guard.alive_workers = guard.alive_workers.saturating_sub(1);
                    break;
                }
            }
        }
        pool
    }

    #[cfg(test)]
    fn inject_worker_panic(&self, worker_id: usize) {
        let mut guard = lock_unpoisoned(&self.shared.mu);
        guard.inject_panic_worker = Some(worker_id);
    }

    /// Executes one multi-threaded `Conv2d` layer across up to `threads` total threads
    /// (`threads - 1` persistent workers plus the calling thread, which writes its chunks directly
    /// into `out`). Dispatches are serialized via `self.dispatch_mu` so `&self` calls cannot race.
    pub(super) fn run_conv(
        &self,
        conv: &'a PreparedConv,
        input: ConvInput<'a>,
        out: &mut [f32],
        scratch: &mut [f32],
        threads: usize,
        cx: &ScalarExecCx,
    ) -> Result<(usize, usize), ExecError> {
        let _dispatch = lock_unpoisoned(&self.dispatch_mu);
        let available_workers = {
            let guard = lock_unpoisoned(&self.shared.mu);
            if guard.worker_panicked || guard.shutdown {
                return Err(worker_pool_error(
                    "persistent Conv2d worker pool poisoned by prior worker panic or shutdown",
                ));
            }
            guard.alive_workers.min(self.worker_count)
        };
        let active_workers = threads.saturating_sub(1).min(available_workers);
        if active_workers == 0 {
            let mut slab = Slab {
                values: out,
                base: 0,
            };
            conv.run_units(
                input.as_slice(),
                &mut slab,
                0..conv.unit_count(),
                scratch,
                cx,
            )?;
            return Ok((1, 0));
        }
        let used_threads = active_workers + 1;
        let units = conv.unit_count();
        let plane = conv.h_out * conv.w_out;
        let chunk_count = units.min(used_threads * CHUNKS_PER_THREAD);
        let mut chunks = Vec::with_capacity(chunk_count);
        let mut offset = 0_usize;
        for chunk in 0..chunk_count {
            let range = units * chunk / chunk_count..units * (chunk + 1) / chunk_count;
            let end = conv.unit_plane(range.end) * plane;
            chunks.push((range, offset, end - offset));
            offset = end;
        }
        let job = Arc::new(ConvJob {
            conv,
            input: input.clone(),
            chunks,
            next_chunk: AtomicUsize::new(0),
            active_workers,
            failed: AtomicBool::new(false),
            first_err: Mutex::new(None),
            results: Mutex::new(Vec::with_capacity(chunk_count)),
        });
        {
            let mut guard = lock_unpoisoned(&self.shared.mu);
            if guard.worker_panicked || guard.shutdown {
                return Err(worker_pool_error(
                    "persistent Conv2d worker pool poisoned by prior worker panic or shutdown",
                ));
            }
            guard.job = Some(Arc::clone(&job));
            guard.busy = guard.alive_workers;
            guard.generation = guard.generation.wrapping_add(1);
            self.shared.work_cv.notify_all();
        }
        let mut dispatch_guard = CallerDispatchGuard {
            shared: &self.shared,
            job: &job,
            completed: false,
        };

        // Calling thread steals chunks concurrently and writes directly into `out` (zero copy).
        let x = input.as_slice();
        let mut main_err: Option<ExecError> = None;
        let mut main_floats = 0_usize;
        loop {
            if job.failed.load(Ordering::Acquire) {
                break;
            }
            let idx = job.next_chunk.fetch_add(1, Ordering::Relaxed);
            let Some((range, base, len)) = job.chunks.get(idx) else {
                break;
            };
            let mut slab = Slab {
                values: &mut out[*base..*base + *len],
                base: *base,
            };
            if let Err(err) = conv.run_units(x, &mut slab, range.clone(), scratch, cx) {
                job.failed.store(true, Ordering::Release);
                main_err = Some(err);
                break;
            }
            main_floats = main_floats.saturating_add(*len);
        }

        // Wait until every persistent worker finishes acknowledging this generation.
        let worker_panicked = {
            let mut guard = lock_unpoisoned(&self.shared.mu);
            while guard.busy > 0 {
                guard = wait_unpoisoned(&self.shared.done_cv, guard);
            }
            guard.job = None;
            guard.worker_panicked
        };
        dispatch_guard.completed = true;
        drop(dispatch_guard);

        if let Some(err) = main_err {
            return Err(err);
        }
        let worker_err = lock_unpoisoned(&job.first_err).take();
        if let Some(err) = worker_err {
            return Err(err);
        }
        if worker_panicked {
            return Err(worker_pool_error(
                "persistent Conv2d worker panicked during execution",
            ));
        }
        if job.failed.load(Ordering::Acquire) {
            return Err(worker_pool_error(
                "persistent Conv2d job aborted before completion",
            ));
        }
        let mut produced = std::mem::take(&mut *lock_unpoisoned(&job.results));
        let worker_staging_floats: usize = produced
            .iter()
            .fold(0_usize, |acc, (_, buf)| acc.saturating_add(buf.len()));
        if main_floats.saturating_add(worker_staging_floats) != out.len() {
            return Err(worker_pool_error(
                "persistent Conv2d workers returned incomplete output chunks",
            ));
        }
        for (base, buf) in produced.drain(..) {
            out[base..base + buf.len()].copy_from_slice(&buf);
        }
        let worker_panel_floats = active_workers.saturating_mul(conv.scratch_floats());
        Ok((
            used_threads,
            worker_panel_floats.saturating_add(worker_staging_floats),
        ))
    }

    fn signal_shutdown(&self) {
        let mut guard = lock_unpoisoned(&self.shared.mu);
        if let Some(job) = guard.job.as_ref() {
            job.failed.store(true, Ordering::Release);
        }
        guard.shutdown = true;
        guard.job = None;
        self.shared.work_cv.notify_all();
        self.shared.done_cv.notify_all();
    }

    /// Gracefully wakes and joins every worker, re-raising any worker panic unchanged.
    pub(super) fn shutdown(mut self) {
        self.signal_shutdown();
        for handle in self.handles.drain(..) {
            handle
                .join()
                .unwrap_or_else(|payload| std::panic::resume_unwind(payload));
        }
    }
}

impl Drop for ScopedConvPool<'_, '_> {
    fn drop(&mut self) {
        self.signal_shutdown();
        for handle in self.handles.drain(..) {
            let _ = handle.join();
        }
    }
}

/// The output slice one thread owns: `values[i]` is global output element `base + i`.
struct Slab<'a> {
    values: &'a mut [f32],
    base: usize,
}

impl Slab<'_> {
    /// Mutable view of global elements `[start, start + len)`.
    fn at(&mut self, start: usize, len: usize) -> &mut [f32] {
        &mut self.values[start - self.base..start - self.base + len]
    }
}

/// Contiguous `[lo, hi)` range of valid kernel taps for one output coordinate.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Taps {
    lo: usize,
    hi: usize,
}

/// Immutable prepared convolution: geometry, per-coordinate valid taps and packed weights.
#[derive(Clone, Debug)]
pub(super) struct PreparedConv {
    batch: usize,
    c_in: usize,
    h_in: usize,
    w_in: usize,
    c_out: usize,
    h_out: usize,
    w_out: usize,
    k_h: usize,
    k_w: usize,
    stride_w: usize,
    dilation_h: usize,
    dilation_w: usize,
    stride_h: usize,
    pad_top: usize,
    pad_left: usize,
    groups: usize,
    cpg_in: usize,
    cpg_out: usize,
    depthwise: bool,
    pointwise: bool,
    /// Dense/grouped: `[group][co_block][tap][MR]`; depthwise: `[channel][kh][kw]`.
    packed: Vec<f32>,
    /// One value per output channel; `+0.0` when the node has no bias, exactly like the reference.
    bias: Vec<f32>,
    rows: Vec<Taps>,
    cols: Vec<Taps>,
    interior: Taps,
    co_blocks: usize,
    taps: usize,
    /// Apply the reference SiLU to every biased output (fused `Conv2d -> Silu`).
    pub(super) silu: bool,
}

fn attr_list(node: &GraphNode, name: &str, default: &[usize]) -> Result<Vec<usize>, ExecError> {
    match node.attributes().get(name) {
        Some(a) => a.as_usize_list(node.id(), name).map_err(ExecError::Ir),
        None => Ok(default.to_vec()),
    }
}

/// Valid-tap range of output coordinate `o`, using the reference's checked position arithmetic.
/// `None` when the valid taps are not one contiguous run (never for positive dilation).
fn taps(o: usize, stride: usize, dilation: usize, pad: usize, k: usize, n: usize) -> Option<Taps> {
    let mut first = None;
    let mut last = 0;
    for t in 0..k {
        let valid = o
            .checked_mul(stride)
            .and_then(|s| s.checked_add(t.checked_mul(dilation)?))
            .is_some_and(|p| p >= pad && p - pad < n);
        if valid {
            if first.is_some() && last + 1 != t {
                return None;
            }
            first.get_or_insert(t);
            last = t;
        }
    }
    Some(match first {
        Some(lo) => Taps { lo, hi: last + 1 },
        None => Taps { lo: 0, hi: 0 },
    })
}

impl PreparedConv {
    /// Prepare a convolution with constant weights (and optional constant bias). Returns
    /// `Ok(None)` when the geometry is outside what these kernels reproduce exactly; the caller
    /// then records the scalar reference kernel for that node instead.
    pub(super) fn prepare(
        node: &GraphNode,
        x: &TensorPort,
        weights: (&TensorPort, &[f32]),
        bias: Option<&[f32]>,
        out: &TensorPort,
    ) -> Result<Option<Self>, ExecError> {
        let strides = attr_list(node, "strides", &[1, 1])?;
        let padding = attr_list(node, "padding", &[0, 0, 0, 0])?;
        let dilations = attr_list(node, "dilations", &[1, 1])?;
        let groups = match node.attributes().get("groups") {
            Some(a) => a.as_usize(node.id(), "groups").map_err(ExecError::Ir)?,
            None => 1,
        }
        .max(1);
        let stride_h = strides.first().copied().unwrap_or(1);
        let stride_w = strides.get(1).copied().unwrap_or(1);
        let pad_top = padding.first().copied().unwrap_or(0);
        let pad_left = padding.get(1).copied().unwrap_or(0);
        let dilation_h = dilations.first().copied().unwrap_or(1);
        let dilation_w = dilations.get(1).copied().unwrap_or(1);
        let (x_dims, w_dims, o_dims) = (
            x.shape().dims(),
            weights.0.shape().dims(),
            out.shape().dims(),
        );
        if x_dims.len() != 4 || w_dims.len() != 4 || o_dims.len() != 4 {
            return Ok(None);
        }
        let [batch, c_in, h_in, w_in] = [x_dims[0], x_dims[1], x_dims[2], x_dims[3]];
        let [c_out, h_out, w_out] = [o_dims[1], o_dims[2], o_dims[3]];
        let [k_h, k_w] = [w_dims[2], w_dims[3]];
        // Exactly the index arithmetic of the reference, without its `.max(1)` escape hatches.
        if groups == 0
            || o_dims[0] != batch
            || c_in % groups != 0
            || c_out % groups != 0
            || w_dims[0] != c_out
            || w_dims[1] != c_in / groups
            || c_in == 0
            || c_out == 0
            || stride_h == 0
            || stride_w == 0
            || dilation_h == 0
            || dilation_w == 0
            || bias.is_some_and(|b| b.len() != c_out)
        {
            return Ok(None);
        }
        let (cpg_in, cpg_out) = (c_in / groups, c_out / groups);
        let taps_per_group = cpg_in
            .checked_mul(k_h)
            .and_then(|v| v.checked_mul(k_w))
            .ok_or(ExecError::ArithmeticOverflow {
                operation: "optimized conv taps",
            })?;
        if c_out.checked_mul(taps_per_group) != Some(weights.1.len()) {
            return Ok(None);
        }
        let mut rows = Vec::with_capacity(h_out);
        for oh in 0..h_out {
            match taps(oh, stride_h, dilation_h, pad_top, k_h, h_in) {
                Some(t) => rows.push(t),
                None => return Ok(None),
            }
        }
        let mut cols = Vec::with_capacity(w_out);
        for ow in 0..w_out {
            match taps(ow, stride_w, dilation_w, pad_left, k_w, w_in) {
                Some(t) => cols.push(t),
                None => return Ok(None),
            }
        }
        // Interior columns (every kw valid) form one run because positions are monotone.
        let full: Vec<usize> = (0..w_out)
            .filter(|&ow| cols[ow] == Taps { lo: 0, hi: k_w })
            .collect();
        let interior = match (full.first(), full.last()) {
            (Some(&lo), Some(&hi)) if hi + 1 - lo == full.len() && k_w > 0 => {
                Taps { lo, hi: hi + 1 }
            }
            _ => Taps { lo: 0, hi: 0 },
        };
        let depthwise = cpg_in == 1 && cpg_out == 1;
        let pointwise = k_h == 1
            && k_w == 1
            && stride_h == 1
            && stride_w == 1
            && pad_top == 0
            && pad_left == 0
            && h_out == h_in
            && w_out == w_in
            && !depthwise;
        let bias = bias.map_or_else(|| vec![0.0_f32; c_out], <[f32]>::to_vec);
        let co_blocks = cpg_out.div_ceil(MR);
        let packed = if depthwise {
            weights.1.to_vec()
        } else {
            let mut packed = vec![0.0_f32; groups * co_blocks * taps_per_group * MR];
            for g in 0..groups {
                for block in 0..co_blocks {
                    for i in 0..MR {
                        let co_g = block * MR + i;
                        if co_g >= cpg_out {
                            continue;
                        }
                        let co = g * cpg_out + co_g;
                        let base = ((g * co_blocks + block) * taps_per_group) * MR;
                        for tap in 0..taps_per_group {
                            packed[base + tap * MR + i] = weights.1[co * taps_per_group + tap];
                        }
                    }
                }
            }
            packed
        };
        let mut conv = Self {
            batch,
            c_in,
            h_in,
            w_in,
            c_out,
            h_out,
            w_out,
            k_h,
            k_w,
            stride_w,
            dilation_h,
            dilation_w,
            stride_h,
            pad_top,
            pad_left,
            groups,
            cpg_in,
            cpg_out,
            depthwise,
            pointwise,
            packed,
            bias,
            rows,
            cols,
            interior,
            co_blocks,
            taps: taps_per_group,
            silu: false,
        };
        if pointwise {
            // A 1x1/stride-1/unpadded convolution over [C, H, W] is the same computation over
            // [C, 1, H*W]; flattening only lengthens rows so tiles are rarely partial.
            let plane = h_in * w_in;
            conv.h_in = 1;
            conv.w_in = plane;
            conv.h_out = 1;
            conv.w_out = plane;
            conv.rows = vec![Taps { lo: 0, hi: 1 }];
            conv.cols = vec![Taps { lo: 0, hi: 1 }; plane];
            conv.interior = Taps { lo: 0, hi: plane };
        }
        Ok(Some(conv))
    }

    /// Stable kernel label bound into the prepared plan identity.
    pub(super) fn label(&self) -> &'static str {
        match (self.depthwise, self.pointwise, self.silu) {
            (true, _, false) => "conv2d.depthwise-row.v1",
            (true, _, true) => "conv2d.depthwise-row+silu.v1",
            (false, true, false) => "conv2d.pointwise-gemm-mr4-nr8.v1",
            (false, true, true) => "conv2d.pointwise-gemm-mr4-nr8+silu.v1",
            (false, false, false) => "conv2d.row-gemm-mr4-nr8.v1",
            (false, false, true) => "conv2d.row-gemm-mr4-nr8+silu.v1",
        }
    }

    /// Bytes of packed weights and bias resident in the prepared plan.
    pub(super) fn resident_bytes(&self) -> usize {
        (self.packed.len() + self.bias.len()) * 4
    }

    /// Scratch floats used while running (packed input panel or one accumulator row).
    pub(super) fn scratch_floats(&self) -> usize {
        if self.depthwise {
            self.w_out
        } else {
            self.taps * NR
        }
    }

    /// Output element count.
    pub(super) fn output_len(&self) -> usize {
        self.batch * self.c_out * self.h_out * self.w_out
    }

    /// Independent output units, in output-memory order: `(n, group, co_block)` for dense and
    /// grouped convolution, `(n, channel)` for depthwise convolution.
    fn unit_count(&self) -> usize {
        if self.depthwise {
            self.batch * self.c_out
        } else {
            self.batch * self.groups * self.co_blocks
        }
    }

    /// First output plane (`n * c_out + co`) of unit `u`; `unit_plane(unit_count())` is the
    /// total plane count. Monotone in `u`, so any unit range owns one contiguous output slice.
    fn unit_plane(&self, u: usize) -> usize {
        if self.depthwise {
            return u;
        }
        let per_batch = self.groups * self.co_blocks;
        let (n, r) = (u / per_batch, u % per_batch);
        let (g, block) = (r / self.co_blocks, r % self.co_blocks);
        n * self.c_out + g * self.cpg_out + block * MR
    }

    /// Work of one execution in multiply-accumulate equivalents (the partition's work measure):
    /// the reduction taps plus, when SiLU is fused, [`SILU_WORK`] per output element.
    fn work(&self) -> u64 {
        let taps = if self.depthwise {
            self.k_h * self.k_w
        } else {
            self.taps
        };
        let per_output = taps as u64 + if self.silu { SILU_WORK } else { 0 };
        (self.output_len() as u64).saturating_mul(per_output)
    }

    /// Execute into `out` (length `output_len`). `x` is the NCHW input. Returns the number of
    /// threads used and the scratch floats the worker threads allocated (freed on join).
    ///
    /// With more than one thread, the unit sequence is cut into `CHUNKS_PER_THREAD * threads`
    /// contiguous chunks; each chunk owns exactly the output slice of its units (`split_at_mut`,
    /// so no element ever has two writers). The calling thread and `threads - 1` scoped workers
    /// take whole chunks from one bounded, local queue until it is empty, and compute each with
    /// the same per-element operations as the one-thread path, so which thread takes which chunk
    /// changes timing only, never a bit (and a worker the host schedules late simply takes
    /// fewer chunks). Every worker is joined before this returns, on success, error or
    /// cancellation; each checks cancellation at every output row.
    /// Number of threads this prepared convolution requests under `parallelism`.
    pub(super) fn requested_threads(&self, parallelism: Parallelism) -> usize {
        parallelism.threads_for(self.unit_count(), self.work())
    }

    /// Standalone execution without a persistent pool (kept for direct unit tests).
    #[cfg(test)]
    pub(super) fn run(
        &self,
        x: &[f32],
        out: &mut [f32],
        scratch: &mut Vec<f32>,
        parallelism: Parallelism,
        cx: &ScalarExecCx,
    ) -> Result<(usize, usize), ExecError> {
        self.run_with_pool(ConvInput::Const(x), out, scratch, parallelism, None, cx)
    }

    pub(super) fn run_with_pool<'scope, 'a: 'scope>(
        &'a self,
        input: ConvInput<'a>,
        out: &mut [f32],
        scratch: &mut Vec<f32>,
        parallelism: Parallelism,
        pool: Option<&ScopedConvPool<'scope, 'a>>,
        cx: &ScalarExecCx,
    ) -> Result<(usize, usize), ExecError> {
        let x = input.as_slice();
        if x.len() != self.batch * self.c_in * self.h_in * self.w_in
            || out.len() != self.output_len()
        {
            return Err(ExecError::ShapeMismatch {
                node_id: "optimized-conv".to_owned(),
                op_id: "OP-CONV2D-001",
                reason: "prepared convolution buffer size mismatch".to_owned(),
            });
        }
        scratch.clear();
        scratch.resize(self.scratch_floats(), 0.0);
        let units = self.unit_count();
        let threads = parallelism.threads_for(units, self.work());
        if threads <= 1 {
            let mut slab = Slab {
                values: out,
                base: 0,
            };
            self.run_units(x, &mut slab, 0..units, scratch, cx)?;
            return Ok((1, 0));
        }
        if let Some(persistent) = pool {
            return persistent.run_conv(self, input, out, scratch, threads, cx);
        }
        let plane = self.h_out * self.w_out;
        let chunks = units.min(threads * CHUNKS_PER_THREAD);
        let mut queue = Vec::with_capacity(chunks);
        let mut rest = out;
        let mut offset = 0;
        for chunk in 0..chunks {
            let range = units * chunk / chunks..units * (chunk + 1) / chunks;
            let end = self.unit_plane(range.end) * plane;
            let (values, tail) = std::mem::take(&mut rest).split_at_mut(end - offset);
            rest = tail;
            queue.push((
                range,
                Slab {
                    values,
                    base: offset,
                },
            ));
            offset = end;
        }
        let queue = Mutex::new(queue.into_iter());
        let drain = |panel: &mut [f32]| -> Result<(), ExecError> {
            loop {
                // Held only to take the next chunk; a poisoned queue is still a valid iterator.
                let next = match queue.lock() {
                    Ok(mut chunks) => chunks.next(),
                    Err(poisoned) => poisoned.into_inner().next(),
                };
                let Some((range, mut slab)) = next else {
                    return Ok(());
                };
                self.run_units(x, &mut slab, range, panel, cx)?;
            }
        };
        std::thread::scope(|scope| {
            let workers: Vec<_> = (1..threads)
                .map(|_| {
                    scope.spawn(|| {
                        let mut panel = vec![0.0_f32; self.scratch_floats()];
                        drain(&mut panel)
                    })
                })
                .collect();
            let mut result = drain(scratch.as_mut_slice());
            for worker in workers {
                // A worker panic is re-raised unchanged, exactly as on the one-thread path.
                let joined = worker
                    .join()
                    .unwrap_or_else(|payload| std::panic::resume_unwind(payload));
                if result.is_ok() {
                    result = joined;
                }
            }
            result
        })?;
        Ok((threads, (threads - 1) * self.scratch_floats()))
    }

    /// Compute units `range` into `out`, the slab that owns exactly those units' outputs.
    fn run_units(
        &self,
        x: &[f32],
        out: &mut Slab<'_>,
        range: Range<usize>,
        scratch: &mut [f32],
        cx: &ScalarExecCx,
    ) -> Result<(), ExecError> {
        if self.depthwise {
            for plane in range {
                let (n, c) = (plane / self.c_out, plane % self.c_out);
                self.run_depthwise(x, out, (n, c), scratch, cx)?;
            }
            return Ok(());
        }
        let per_batch = self.groups * self.co_blocks;
        let mut u = range.start;
        while u < range.end {
            let (n, r) = (u / per_batch, u % per_batch);
            let (g, first) = (r / self.co_blocks, r % self.co_blocks);
            let last = self.co_blocks.min(first + (range.end - u));
            self.run_gemm(x, out, (n, g), first..last, scratch, cx)?;
            u += last - first;
        }
        Ok(())
    }

    fn input_row<'a>(&self, x: &'a [f32], n: usize, cin: usize, ih: usize) -> &'a [f32] {
        let start = ((n * self.c_in + cin) * self.h_in + ih) * self.w_in;
        &x[start..start + self.w_in]
    }

    /// Input row index of output row `oh` and tap `kh` (valid by construction of `rows`).
    fn ih(&self, oh: usize, kh: usize) -> usize {
        oh * self.stride_h + kh * self.dilation_h - self.pad_top
    }

    /// Input column of output column `ow` and tap `kw` (valid by construction).
    fn iw(&self, ow: usize, kw: usize) -> usize {
        ow * self.stride_w + kw * self.dilation_w - self.pad_left
    }

    fn finish(&self, values: &mut [f32]) {
        if self.silu {
            silu_in_place(values);
        }
    }

    /// Output-channel blocks `blocks` of batch item `n`, group `g`. With every block of the group
    /// (the one-thread partition) this is exactly the unpartitioned loop: the input panel is
    /// packed once per tile and reused by each block, and every element's reduction is unchanged.
    fn run_gemm(
        &self,
        x: &[f32],
        out: &mut Slab<'_>,
        (n, g): (usize, usize),
        blocks: Range<usize>,
        panel: &mut [f32],
        cx: &ScalarExecCx,
    ) -> Result<(), ExecError> {
        let kk = self.k_h * self.k_w;
        let weights_g =
            &self.packed[g * self.co_blocks * self.taps * MR..][..self.co_blocks * self.taps * MR];
        for oh in 0..self.h_out {
            cx.checkpoint("optimized-conv:row")?;
            let rows = self.rows[oh];
            // Valid taps per input channel for this output row: contiguous in `kh`.
            let seg = (rows.hi - rows.lo) * self.k_w;
            let mut ow0 = self.interior.lo;
            while ow0 < self.interior.hi {
                let width = NR.min(self.interior.hi - ow0);
                // Pack [valid tap][NR] in the reference (cin_g, kh, kw) order.
                let mut r = 0;
                for c in 0..self.cpg_in {
                    let cin = g * self.cpg_in + c;
                    for kh in rows.lo..rows.hi {
                        let row = self.input_row(x, n, cin, self.ih(oh, kh));
                        for kw in 0..self.k_w {
                            let dst = &mut panel[r * NR..(r + 1) * NR];
                            let start = self.iw(ow0, kw);
                            if self.stride_w == 1 && width == NR {
                                // Constant-length copy: inlined moves, no memcpy call.
                                dst.copy_from_slice(&row[start..start + NR]);
                            } else if self.stride_w == 1 {
                                dst[..width].copy_from_slice(&row[start..start + width]);
                            } else {
                                for (d, s) in dst[..width]
                                    .iter_mut()
                                    .zip(row[start..].iter().step_by(self.stride_w))
                                {
                                    *d = *s;
                                }
                            }
                            dst[width..].fill(0.0);
                            r += 1;
                        }
                    }
                }
                for block in blocks.clone() {
                    let w = &weights_g[block * self.taps * MR..][..self.taps * MR];
                    let mut acc = [[0.0_f32; NR]; MR];
                    if seg == kk {
                        // Every tap of this row is valid: one contiguous reduction.
                        tile(&mut acc, w, &panel[..self.taps * NR]);
                    } else {
                        for c in 0..self.cpg_in {
                            let k0 = c * kk + rows.lo * self.k_w;
                            let a = &w[k0 * MR..(k0 + seg) * MR];
                            let b = &panel[c * seg * NR..(c + 1) * seg * NR];
                            tile(&mut acc, a, b);
                        }
                    }
                    for (i, lane) in acc.iter().enumerate() {
                        let co_g = block * MR + i;
                        if co_g >= self.cpg_out {
                            break;
                        }
                        let co = g * self.cpg_out + co_g;
                        let bias = self.bias[co];
                        let start = ((n * self.c_out + co) * self.h_out + oh) * self.w_out + ow0;
                        let dst = out.at(start, width);
                        for (d, v) in dst.iter_mut().zip(lane) {
                            *d = *v + bias;
                        }
                        self.finish(dst);
                    }
                }
                ow0 += width;
            }
            // Border columns: some kw taps fall into padding and are skipped exactly.
            for ow in (0..self.interior.lo).chain(self.interior.hi..self.w_out) {
                let cols = self.cols[ow];
                for block in blocks.clone() {
                    let w = &weights_g[block * self.taps * MR..][..self.taps * MR];
                    let mut acc = [0.0_f32; MR];
                    for c in 0..self.cpg_in {
                        let cin = g * self.cpg_in + c;
                        for kh in rows.lo..rows.hi {
                            let row = self.input_row(x, n, cin, self.ih(oh, kh));
                            for kw in cols.lo..cols.hi {
                                let xv = row[self.iw(ow, kw)];
                                let k = c * kk + kh * self.k_w + kw;
                                let a = &w[k * MR..(k + 1) * MR];
                                for (s, wv) in acc.iter_mut().zip(a) {
                                    *s += xv * *wv;
                                }
                            }
                        }
                    }
                    for (i, s) in acc.iter().enumerate() {
                        let co_g = block * MR + i;
                        if co_g >= self.cpg_out {
                            break;
                        }
                        let co = g * self.cpg_out + co_g;
                        let index = ((n * self.c_out + co) * self.h_out + oh) * self.w_out + ow;
                        let v = *s + self.bias[co];
                        out.at(index, 1)[0] = if self.silu { activation_silu(v) } else { v };
                    }
                }
            }
        }
        Ok(())
    }

    /// One output plane (batch item `n`, channel `c`) of a depthwise convolution.
    fn run_depthwise(
        &self,
        x: &[f32],
        out: &mut Slab<'_>,
        (n, c): (usize, usize),
        acc: &mut [f32],
        cx: &ScalarExecCx,
    ) -> Result<(), ExecError> {
        let kk = self.k_h * self.k_w;
        let Taps { lo, hi } = self.interior;
        let w = &self.packed[c * kk..(c + 1) * kk];
        let bias = self.bias[c];
        for oh in 0..self.h_out {
            cx.checkpoint("optimized-conv:depthwise-row")?;
            let rows = self.rows[oh];
            let run = &mut acc[lo..hi];
            let width = hi - lo;
            run.fill(0.0);
            for kh in rows.lo..rows.hi {
                let row = self.input_row(x, n, c, self.ih(oh, kh));
                for kw in 0..self.k_w {
                    let wv = w[kh * self.k_w + kw];
                    if run.is_empty() {
                        continue;
                    }
                    let start = self.iw(lo, kw);
                    if self.stride_w == 1 {
                        for (a, xv) in run.iter_mut().zip(&row[start..start + width]) {
                            *a += *xv * wv;
                        }
                    } else {
                        for (a, xv) in run
                            .iter_mut()
                            .zip(row[start..].iter().step_by(self.stride_w))
                        {
                            *a += *xv * wv;
                        }
                    }
                }
            }
            let base = ((n * self.c_out + c) * self.h_out + oh) * self.w_out;
            let dst = out.at(base + lo, hi - lo);
            for (d, a) in dst.iter_mut().zip(run.iter()) {
                *d = *a + bias;
            }
            self.finish(dst);
            for ow in (0..lo).chain(hi..self.w_out) {
                let cols = self.cols[ow];
                let mut s = 0.0_f32;
                for kh in rows.lo..rows.hi {
                    let row = self.input_row(x, n, c, self.ih(oh, kh));
                    for kw in cols.lo..cols.hi {
                        s += row[self.iw(ow, kw)] * w[kh * self.k_w + kw];
                    }
                }
                let v = s + bias;
                out.at(base + ow, 1)[0] = if self.silu { activation_silu(v) } else { v };
            }
        }
        Ok(())
    }
}

/// `acc[i][j] += b[t][j] * a[t][i]` for every tap `t` in order: one independent accumulator per
/// output element, updated with exactly the reference's product-then-sum per tap.
/// The four accumulator rows live in locals so they stay in vector registers for the whole
/// reduction (an `MR x NR = 4 x 8` tile is eight 4-lane registers).
#[inline(always)]
fn tile(acc: &mut [[f32; NR]; MR], a: &[f32], b: &[f32]) {
    let mut c0 = Simd::<f32, NR>::from_array(acc[0]);
    let mut c1 = Simd::<f32, NR>::from_array(acc[1]);
    let mut c2 = Simd::<f32, NR>::from_array(acc[2]);
    let mut c3 = Simd::<f32, NR>::from_array(acc[3]);
    let (a, _) = a.as_chunks::<MR>();
    let (b, _) = b.as_chunks::<NR>();
    for (&[a0, a1, a2, a3], b_row) in a.iter().zip(b) {
        let bv = Simd::<f32, NR>::from_array(*b_row);
        c0 += bv * Simd::splat(a0);
        c1 += bv * Simd::splat(a1);
        c2 += bv * Simd::splat(a2);
        c3 += bv * Simd::splat(a3);
    }
    *acc = [c0.to_array(), c1.to_array(), c2.to_array(), c3.to_array()];
}

#[cfg(test)]
mod pool_tests {
    use fss_core::Generation;
    use fss_model_ir::{AttributeMap, GraphNode, OpCode, TensorPort};
    use fss_tensor::{DType, Shape};

    use super::*;

    fn sample_conv() -> Result<(PreparedConv, Vec<f32>), Box<dyn std::error::Error>> {
        let g = Generation(1);
        let x_port = TensorPort::new("x", DType::F32, Shape::new(vec![1, 4, 8, 8])?, g)?;
        let w_port = TensorPort::new("w", DType::F32, Shape::new(vec![16, 4, 1, 1])?, g)?;
        let y_port = TensorPort::new("y", DType::F32, Shape::new(vec![1, 16, 8, 8])?, g)?;
        let node = GraphNode::new(
            "conv0",
            OpCode::Conv2d,
            "conv0",
            vec!["x".to_owned(), "w".to_owned()],
            vec!["y".to_owned()],
            AttributeMap::new(),
        )?;
        let weights: Vec<f32> = (0..16 * 4).map(|i| ((i % 7) as f32) * 0.25 + 0.1).collect();
        let input: Vec<f32> = (0..4 * 8 * 8)
            .map(|i| ((i % 11) as f32) * 0.5 - 1.0)
            .collect();
        let conv = PreparedConv::prepare(&node, &x_port, (&w_port, &weights), None, &y_port)?
            .ok_or("expected prepared pointwise conv")?;
        Ok((conv, input))
    }

    #[test]
    fn worker_panic_returns_error_instead_of_zero_holes_and_does_not_deadlock_next_dispatch()
    -> Result<(), Box<dyn std::error::Error>> {
        let (conv, input) = sample_conv()?;
        let cx = ScalarExecCx::new();
        let mut scratch = vec![0.0_f32; conv.scratch_floats()];
        let mut out_first = vec![0.0_f32; conv.output_len()];
        let mut out_second = vec![0.0_f32; conv.output_len()];

        std::thread::scope(|scope| {
            let pool = ScopedConvPool::new(scope, 2, &cx);
            pool.inject_worker_panic(0);

            let first = pool.run_conv(
                &conv,
                ConvInput::Const(&input),
                &mut out_first,
                &mut scratch,
                3,
                &cx,
            );
            assert!(
                first.is_err(),
                "worker panic must return Err rather than Ok with zeroed output holes"
            );

            // Subsequent dispatch on the poisoned pool must fail immediately without hanging on
            // the dead worker thread.
            let second = pool.run_conv(
                &conv,
                ConvInput::Const(&input),
                &mut out_second,
                &mut scratch,
                3,
                &cx,
            );
            assert!(
                second.is_err(),
                "subsequent dispatch after worker panic must return Err immediately"
            );
            // Dropping `pool` cleanly signals shutdown and joins both workers without hanging.
        });
        Ok(())
    }

    #[test]
    fn zero_worker_pool_falls_back_to_calling_thread_bit_identically()
    -> Result<(), Box<dyn std::error::Error>> {
        let (conv, input) = sample_conv()?;
        let cx = ScalarExecCx::new();
        let mut ref_scratch = Vec::new();
        let mut ref_out = vec![0.0_f32; conv.output_len()];
        conv.run(
            &input,
            &mut ref_out,
            &mut ref_scratch,
            Parallelism::new(super::super::ExecThreads::SINGLE),
            &cx,
        )?;

        let mut pool_scratch = vec![0.0_f32; conv.scratch_floats()];
        let mut pool_out = vec![0.0_f32; conv.output_len()];
        let (used, worker_scratch) = std::thread::scope(|scope| {
            let pool = ScopedConvPool::new(scope, 0, &cx);
            let res = pool.run_conv(
                &conv,
                ConvInput::Const(&input),
                &mut pool_out,
                &mut pool_scratch,
                4,
                &cx,
            );
            pool.shutdown();
            res
        })?;
        assert_eq!((used, worker_scratch), (1, 0));
        assert_eq!(pool_out, ref_out);
        Ok(())
    }
}
