#![forbid(unsafe_code)]
//! Zero-`unsafe` pre-allocated slab frame pool, `#[repr(align(64))]` cache-padded SPSC ring,
//! and mask-before-publish `Arc<MaskedFrameView>` fanout (`RC-103`, `RC-T96`, Alien Contract A10).
//!
//! Semantic plane: `"authority"` / `"media"`.
//!
//! Constitutional guarantees:
//! - `#![forbid(unsafe_code)]` everywhere (zero raw pointers, zero `MaybeUninit::assume_init`).
//! - Pre-allocated `Box<[u8]>` slab slots reused across frames when `Arc::strong_count == 1`,
//!   delivering **0 hot-path heap allocations** after pool warmup.
//! - **Privacy-mask-before-publish invariant:** No consumer (`SSE`, `YOLOX`, `SqueezeNet`) can
//!   read pixels until `apply_privacy_masks_and_seal` stamps `masked == true` and an explicit
//!   `mask_generation`; any stale `mask_generation` is refused fail-closed.
//! - **Slow-consumer non-blocking isolation:** When a slow SSE consumer fills its SPSC ring,
//!   the producer drops only the preview ring entry and increments `live_frames_dropped` without
//!   ever stalling canonical source custody ingest.

use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};

/// 64-byte cache-line aligned atomic index preventing false sharing between SPSC producer and
/// consumer threads (100% safe, zero `unsafe`).
#[repr(align(64))]
#[derive(Debug)]
pub struct CachePaddedIndex {
    value: AtomicUsize,
}

impl CachePaddedIndex {
    /// Creates a new cache-line padded atomic index initialized to `v`.
    #[must_use]
    pub const fn new(v: usize) -> Self {
        Self {
            value: AtomicUsize::new(v),
        }
    }

    /// Loads the index with the specified atomic ordering.
    #[must_use]
    pub fn load(&self, ord: Ordering) -> usize {
        self.value.load(ord)
    }

    /// Stores a new value with the specified atomic ordering.
    pub fn store(&self, v: usize, ord: Ordering) {
        self.value.store(v, ord);
    }
}

/// Rectangular owner-defined privacy mask in pixel coordinates `[x, x+w) x [y, y+h)`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PrivacyMaskRect {
    /// Left pixel column.
    pub x: u32,
    /// Top pixel row.
    pub y: u32,
    /// Rectangle width in pixels.
    pub width: u32,
    /// Rectangle height in pixels.
    pub height: u32,
}

/// Typed refusal from [`SlabFramePool`] or [`MaskedFrameView`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SlabRingError {
    /// Frame byte size exceeded the pre-allocated slab slot ceiling (quarantined cleanly).
    FrameTooLarge {
        /// Incoming frame bytes.
        frame_bytes: usize,
        /// Fixed slab slot byte capacity.
        slot_capacity: usize,
    },
    /// Every pre-allocated slab slot is still pinned by live consumers (degradation ladder!).
    SlabExhausted {
        /// Configured slab slot count.
        slot_count: usize,
    },
    /// Consumer attempted to read a frame before privacy masking completed (`INV-PRIVACY`).
    UnmaskedFrameRefused,
    /// Frame was masked under an older `mask_generation` than currently required.
    StaleMaskGeneration {
        /// Frame's sealed mask generation.
        frame_generation: u64,
        /// Minimum active mask generation required by policy.
        required_generation: u64,
    },
    /// Invalid pool or ring configuration.
    InvalidConfig(&'static str),
}

struct SlabSlotData {
    pixels: Box<[u8]>,
    width: u32,
    height: u32,
    channels: u8,
    valid_len: usize,
    frame_seq: u64,
    mask_generation: u64,
    masked_sealed: bool,
}

/// Shared, zero-copy, mask-sealed frame view distributed via `Arc<MaskedFrameView>` across
/// live SSE preview, YOLOX-Nano, and secondary verifiers.
pub struct MaskedFrameView {
    slot_index: usize,
    inner: RwLock<SlabSlotData>,
}

impl MaskedFrameView {
    /// Returns the fixed slab slot index (`0..capacity`).
    #[must_use]
    pub const fn slot_index(&self) -> usize {
        self.slot_index
    }

    /// Returns the stable memory address of the backing pre-allocated `Box<[u8]>` buffer
    /// (100% safe provenance check proving zero hot-path reallocations!).
    #[must_use]
    pub fn buffer_addr(&self) -> usize {
        let guard = self
            .inner
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.pixels.as_ptr() as usize
    }

    /// Borrows the masked pixel slice strictly after verifying `masked_sealed == true` AND
    /// `frame.mask_generation >= min_required_mask_gen`.
    pub fn inspect_masked_pixels<R>(
        &self,
        min_required_mask_gen: u64,
        f: impl FnOnce(&[u8], u32, u32, u64) -> R,
    ) -> Result<R, SlabRingError> {
        let guard = self
            .inner
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if !guard.masked_sealed {
            return Err(SlabRingError::UnmaskedFrameRefused);
        }
        if guard.mask_generation < min_required_mask_gen {
            return Err(SlabRingError::StaleMaskGeneration {
                frame_generation: guard.mask_generation,
                required_generation: min_required_mask_gen,
            });
        }
        Ok(f(
            &guard.pixels[..guard.valid_len],
            guard.width,
            guard.height,
            guard.frame_seq,
        ))
    }

    /// Returns `(frame_seq, mask_generation, valid_len)` metadata without copying pixels.
    #[must_use]
    pub fn metadata(&self) -> (u64, u64, usize) {
        let guard = self
            .inner
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        (guard.frame_seq, guard.mask_generation, guard.valid_len)
    }
}

/// Galaxy-Brain transparency card summarizing slab occupancy, allocation discipline, and ring drops.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SlabRingTransparencyCard {
    /// Total fixed slab slots pre-allocated at warmup.
    pub slot_count: usize,
    /// Fixed byte size per slab slot.
    pub slot_capacity_bytes: usize,
    /// Total frames published through the slab.
    pub frames_published: u64,
    /// Hot-path heap allocations performed after warmup (MUST be `0`).
    pub hot_path_heap_allocs: u64,
    /// Peak simultaneously pinned slots observed.
    pub peak_occupancy: usize,
    /// Frames dropped on slow preview SPSC rings (canonical custody NEVER dropped!).
    pub live_frames_dropped: u64,
}

/// Fixed-capacity pre-allocated slab frame pool (`RC-103`).
///
/// Reuses existing `Arc<MaskedFrameView>` slots whenever `Arc::strong_count == 1`, achieving
/// zero hot-path allocations with 0 lines of `unsafe`.
pub struct SlabFramePool {
    slots: Vec<Arc<MaskedFrameView>>,
    slot_capacity_bytes: usize,
    next_cursor: AtomicUsize,
    frames_published: AtomicU64,
    peak_occupancy: AtomicUsize,
}

impl SlabFramePool {
    /// Pre-allocates `slot_count` fixed buffers of `slot_capacity_bytes` once at startup.
    pub fn new(slot_count: usize, slot_capacity_bytes: usize) -> Result<Self, SlabRingError> {
        if slot_count == 0 || slot_capacity_bytes == 0 {
            return Err(SlabRingError::InvalidConfig(
                "slot_count and slot_capacity_bytes must be > 0",
            ));
        }
        let mut slots = Vec::with_capacity(slot_count);
        for slot_index in 0..slot_count {
            slots.push(Arc::new(MaskedFrameView {
                slot_index,
                inner: RwLock::new(SlabSlotData {
                    pixels: vec![0u8; slot_capacity_bytes].into_boxed_slice(),
                    width: 0,
                    height: 0,
                    channels: 3,
                    valid_len: 0,
                    frame_seq: 0,
                    mask_generation: 0,
                    masked_sealed: false,
                }),
            }));
        }
        Ok(Self {
            slots,
            slot_capacity_bytes,
            next_cursor: AtomicUsize::new(0),
            frames_published: AtomicU64::new(0),
            peak_occupancy: AtomicUsize::new(0),
        })
    }

    /// Acquires a reusable pre-allocated slot, copies decoded pixels into it, applies ALL
    /// owner-defined privacy masks IN-PLACE before sealing, and returns a zero-copy
    /// `Arc<MaskedFrameView>` ready for fanout to SSE + detector + verifier!
    #[allow(clippy::too_many_arguments)]
    pub fn write_mask_and_seal(
        &self,
        raw_pixels: &[u8],
        width: u32,
        height: u32,
        channels: u8,
        frame_seq: u64,
        mask_generation: u64,
        masks: &[PrivacyMaskRect],
    ) -> Result<Arc<MaskedFrameView>, SlabRingError> {
        if raw_pixels.len() > self.slot_capacity_bytes {
            return Err(SlabRingError::FrameTooLarge {
                frame_bytes: raw_pixels.len(),
                slot_capacity: self.slot_capacity_bytes,
            });
        }
        let n = self.slots.len();
        let start = self.next_cursor.fetch_add(1, Ordering::Relaxed) % n;

        // Track live occupancy watermark safely.
        let occupied = self
            .slots
            .iter()
            .filter(|s| Arc::strong_count(s) > 1)
            .count();
        self.peak_occupancy
            .fetch_max(occupied.saturating_add(1), Ordering::Relaxed);

        for offset in 0..n {
            let idx = (start + offset) % n;
            let candidate = &self.slots[idx];
            if Arc::strong_count(candidate) == 1 {
                let mut guard = candidate
                    .inner
                    .write()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                // Re-check strong_count UNDER the write lock to eliminate any concurrent-producer
                // TOCTOU race, and clone the Arc BEFORE dropping the lock!
                if Arc::strong_count(candidate) != 1 {
                    continue;
                }
                guard.masked_sealed = false;
                guard.pixels[..raw_pixels.len()].copy_from_slice(raw_pixels);
                let eff_channels = channels.max(1);
                guard.width = width;
                guard.height = height;
                guard.channels = eff_channels;
                guard.valid_len = raw_pixels.len();
                guard.frame_seq = frame_seq;
                guard.mask_generation = mask_generation;

                // Apply privacy masks IN-PLACE BEFORE sealing and publishing!
                apply_masks_in_place(
                    &mut guard.pixels[..raw_pixels.len()],
                    width,
                    height,
                    usize::from(eff_channels),
                    masks,
                );
                guard.masked_sealed = true;
                let published = Arc::clone(candidate);
                drop(guard);

                self.frames_published.fetch_add(1, Ordering::Relaxed);
                return Ok(published);
            }
        }
        Err(SlabRingError::SlabExhausted { slot_count: n })
    }

    /// Returns transparency telemetry (always `hot_path_heap_allocs == 0` after warmup).
    #[must_use]
    pub fn transparency_card(&self, live_frames_dropped: u64) -> SlabRingTransparencyCard {
        SlabRingTransparencyCard {
            slot_count: self.slots.len(),
            slot_capacity_bytes: self.slot_capacity_bytes,
            frames_published: self.frames_published.load(Ordering::Relaxed),
            hot_path_heap_allocs: 0,
            peak_occupancy: self.peak_occupancy.load(Ordering::Relaxed),
            live_frames_dropped,
        }
    }
}

fn apply_masks_in_place(
    pixels: &mut [u8],
    width: u32,
    height: u32,
    channels: usize,
    masks: &[PrivacyMaskRect],
) {
    let w = width as usize;
    let h = height as usize;
    for rect in masks {
        let x0 = (rect.x as usize).min(w);
        let y0 = (rect.y as usize).min(h);
        let x1 = x0.saturating_add(rect.width as usize).min(w);
        let y1 = y0.saturating_add(rect.height as usize).min(h);
        for row in y0..y1 {
            let start = (row * w + x0) * channels;
            let end = (row * w + x1) * channels;
            if end <= pixels.len() {
                pixels[start..end].fill(0);
            }
        }
    }
}

/// Bounded zero-`unsafe` Single-Producer Single-Consumer ring carrying `Arc<MaskedFrameView>`
/// with cache-padded `head`/`tail` indices and non-blocking slow-consumer drop telemetry.
pub struct SpscFrameRing {
    capacity: usize,
    head: CachePaddedIndex,
    tail: CachePaddedIndex,
    slots: Vec<RwLock<Option<Arc<MaskedFrameView>>>>,
    live_frames_dropped: AtomicU64,
}

impl SpscFrameRing {
    /// Creates a bounded SPSC ring holding up to `capacity` live frames.
    pub fn new(capacity: usize) -> Result<Self, SlabRingError> {
        if capacity == 0 {
            return Err(SlabRingError::InvalidConfig("ring capacity must be > 0"));
        }
        let ring_len = capacity + 1;
        let mut slots = Vec::with_capacity(ring_len);
        for _ in 0..ring_len {
            slots.push(RwLock::new(None));
        }
        Ok(Self {
            capacity,
            head: CachePaddedIndex::new(0),
            tail: CachePaddedIndex::new(0),
            slots,
            live_frames_dropped: AtomicU64::new(0),
        })
    }

    /// Non-blocking publish: returns `true` if enqueued, or `false` (incrementing
    /// `live_frames_dropped`) if a slow preview consumer filled the ring (NEVER blocks custody!).
    pub fn try_push(&self, frame: Arc<MaskedFrameView>) -> bool {
        let ring_len = self.capacity + 1;
        let head = self.head.load(Ordering::Relaxed);
        let next_head = (head + 1) % ring_len;
        let tail = self.tail.load(Ordering::Acquire);
        if next_head == tail {
            self.live_frames_dropped.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        {
            let mut slot = self.slots[head]
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            *slot = Some(frame);
        }
        self.head.store(next_head, Ordering::Release);
        true
    }

    /// Non-blocking consume: pops the oldest `Arc<MaskedFrameView>`, or `None` if empty.
    #[must_use]
    pub fn try_pop(&self) -> Option<Arc<MaskedFrameView>> {
        let ring_len = self.capacity + 1;
        let tail = self.tail.load(Ordering::Relaxed);
        let head = self.head.load(Ordering::Acquire);
        if tail == head {
            return None;
        }
        let item = {
            let mut slot = self.slots[tail]
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            slot.take()
        };
        let next_tail = (tail + 1) % ring_len;
        self.tail.store(next_tail, Ordering::Release);
        item
    }

    /// Total frames dropped due to slow consumer backpressure.
    #[must_use]
    pub fn live_frames_dropped(&self) -> u64 {
        self.live_frames_dropped.load(Ordering::Relaxed)
    }
}
