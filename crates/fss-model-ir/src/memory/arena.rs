#![forbid(unsafe_code)]
//! Deterministic buffer-slot and arena reuse planning over a validated [`MemoryPlan`].
//!
//! Separates persistent caller inputs, pinned graph outputs, ephemeral activations, and per-node
//! kernel scratch into distinct classes (`docs/PURE_RUST_MODEL_RUNTIME.md` §5.2). Ephemeral
//! activations are assigned to deterministic, alignment- and dtype-compatible reusable slots over
//! strictly disjoint inclusive liveness intervals (honoring output-before-last-use-retirement
//! overlap). Every compiled plan runs an independent anti-aliasing verification pass before
//! sealing its canonical digest.

use std::collections::BTreeMap;
use std::fmt;

use fss_core::{CanonicalEncoder, ContentDigest};
use fss_tensor::DType;

use super::{MAX_MEMORY_PLAN_VALUES, MemoryPlan};

/// Registered digest domain for deterministic model arena slot plans (`SCHEMA-DOMAIN-MODEL-ARENA-PLAN-001`).
pub const ARENA_SLOT_PLAN_DOMAIN: &str = "fss.model_arena_slot_plan.v1";
/// Default byte alignment for reusable activation slots (cache-line / portable SIMD alignment).
pub const DEFAULT_ARENA_ALIGNMENT_BYTES: usize = 64;
/// Maximum admitted byte alignment for reusable activation slots.
pub const MAX_ARENA_ALIGNMENT_BYTES: usize = 4096;
/// Maximum basis-point ceiling (100.00%).
pub const MAX_FRAGMENTATION_BPS: u32 = 10_000;

/// Size-class binning policy for reusable ephemeral activation slots.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SizeBinningPolicy {
    /// Round each non-zero payload up only to the configured byte alignment.
    ExactAligned,
    /// Round aligned non-zero payloads up to the next power of two at least `min_bucket_bytes`.
    PowerOfTwo {
        /// Smallest power-of-two bucket size (must be a power of two >= `alignment_bytes`).
        min_bucket_bytes: usize,
    },
}

/// Caller-supplied deterministic arena-planning configuration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ArenaPlanConfig {
    /// Power-of-two byte alignment in `1..=MAX_ARENA_ALIGNMENT_BYTES`.
    pub alignment_bytes: usize,
    /// Size-class binning policy for ephemeral activation slots.
    pub binning: SizeBinningPolicy,
    /// Optional hard byte ceiling on total ephemeral activation arena capacity.
    pub max_arena_bytes: Option<usize>,
    /// Maximum allowed internal + slot-oversize fragmentation in basis points (`0..=10_000`).
    pub max_fragmentation_bps: u32,
    /// Maximum number of distinct activation slots (`<= MAX_MEMORY_PLAN_VALUES`).
    pub max_slots: usize,
}

impl Default for ArenaPlanConfig {
    fn default() -> Self {
        Self {
            alignment_bytes: DEFAULT_ARENA_ALIGNMENT_BYTES,
            binning: SizeBinningPolicy::ExactAligned,
            max_arena_bytes: None,
            max_fragmentation_bps: MAX_FRAGMENTATION_BPS,
            max_slots: MAX_MEMORY_PLAN_VALUES,
        }
    }
}

/// Distinct memory residency class assigned to each graph value or temporary buffer.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum BufferClass {
    /// Caller-owned graph input or weight tensor resident for the whole invocation.
    PersistentInput,
    /// Node-produced graph output pinned until invocation completion (never overwritten by reuse).
    PinnedOutput,
    /// Intermediate node activation eligible for deterministic non-overlapping slot reuse.
    EphemeralActivation,
    /// Per-node backend temporary scratch reserved separately from tensor payload slots.
    KernelScratch,
}

/// Fail-closed refusal during arena slot planning or anti-aliasing verification.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ArenaPlanError {
    /// Configuration alignment, binning, fragmentation cap, or slot cap was invalid.
    InvalidConfig(&'static str),
    /// Per-node scratch slice length did not match `MemoryPlan::steps().len()`.
    ScratchLength,
    /// Required ephemeral activation arena capacity exceeded `ArenaPlanConfig::max_arena_bytes`.
    ArenaBytesExceeded {
        /// Deterministic arena capacity required by the schedule.
        required_bytes: usize,
        /// Caller-configured maximum arena bytes.
        max_bytes: usize,
    },
    /// Arena fragmentation exceeded `ArenaPlanConfig::max_fragmentation_bps`.
    FragmentationExceeded {
        /// Observed fragmentation in basis points (`0..=10_000`).
        observed_bps: u32,
        /// Caller-configured maximum fragmentation in basis points.
        max_bps: u32,
    },
    /// Required slot count exceeded `ArenaPlanConfig::max_slots`.
    SlotLimitExceeded {
        /// Required slot count.
        required_slots: usize,
        /// Caller-configured maximum slot count.
        max_slots: usize,
    },
    /// Cooperative cancellation was requested at a planning checkpoint.
    Cancelled,
    /// Checked byte or index arithmetic overflowed.
    Overflow,
    /// Internal or post-plan anti-aliasing verification detected a schedule violation.
    Inconsistent(&'static str),
}

impl fmt::Display for ArenaPlanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(reason) => write!(f, "invalid arena plan configuration: {reason}"),
            Self::ScratchLength => {
                f.write_str("arena plan scratch schedule length does not match step count")
            }
            Self::ArenaBytesExceeded {
                required_bytes,
                max_bytes,
            } => write!(
                f,
                "arena activation capacity {required_bytes} bytes exceeds cap {max_bytes} bytes"
            ),
            Self::FragmentationExceeded {
                observed_bps,
                max_bps,
            } => write!(
                f,
                "arena fragmentation {observed_bps} bps exceeds cap {max_bps} bps"
            ),
            Self::SlotLimitExceeded {
                required_slots,
                max_slots,
            } => write!(
                f,
                "arena slot count {required_slots} exceeds cap {max_slots}"
            ),
            Self::Cancelled => f.write_str("arena plan compilation cancelled"),
            Self::Overflow => f.write_str("arena plan byte arithmetic overflow"),
            Self::Inconsistent(reason) => write!(f, "arena plan invariant violated: {reason}"),
        }
    }
}

impl std::error::Error for ArenaPlanError {}

/// Reason `compile_with_fallback` switched to a tighter alignment/binning policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ArenaFallbackReason {
    /// Primary policy exceeded `max_arena_bytes`.
    ArenaBytesExceeded {
        /// Bytes required by the primary policy.
        primary_bytes: usize,
        /// Caller-configured maximum arena bytes.
        max_bytes: usize,
    },
    /// Primary policy exceeded `max_fragmentation_bps`.
    FragmentationExceeded {
        /// Fragmentation observed under the primary policy.
        primary_bps: u32,
        /// Caller-configured maximum fragmentation in basis points.
        max_bps: u32,
    },
}

/// One ephemeral activation bound to a reusable arena slot for its inclusive lifetime.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SlotAssignment {
    value_name: String,
    dtype: DType,
    birth_step: usize,
    release_after_step: usize,
    logical_bytes: usize,
    aligned_bytes: usize,
    binned_bytes: usize,
}

impl SlotAssignment {
    /// Graph value name from `MemoryPlan::values()`.
    #[must_use]
    pub fn value_name(&self) -> &str {
        &self.value_name
    }

    /// Exact tensor element dtype pinned for this slot.
    #[must_use]
    pub const fn dtype(&self) -> DType {
        self.dtype
    }

    /// Step index at which this activation is materialized (inclusive).
    #[must_use]
    pub const fn birth_step(&self) -> usize {
        self.birth_step
    }

    /// Step index after which this activation retires (inclusive).
    #[must_use]
    pub const fn release_after_step(&self) -> usize {
        self.release_after_step
    }

    /// Exact logical contiguous tensor payload bytes.
    #[must_use]
    pub const fn logical_bytes(&self) -> usize {
        self.logical_bytes
    }

    /// Payload bytes rounded up to the plan's byte alignment.
    #[must_use]
    pub const fn aligned_bytes(&self) -> usize {
        self.aligned_bytes
    }

    /// Size-class bytes under the plan's binning policy.
    #[must_use]
    pub const fn binned_bytes(&self) -> usize {
        self.binned_bytes
    }
}

/// One typed, alignment-bounded reusable buffer slot in the ephemeral activation arena.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ArenaSlot {
    slot_id: u32,
    dtype: DType,
    alignment_bytes: usize,
    capacity_bytes: usize,
    assignments: Vec<SlotAssignment>,
}

impl ArenaSlot {
    /// Stable canonical zero-based slot identifier.
    #[must_use]
    pub const fn slot_id(&self) -> u32 {
        self.slot_id
    }

    /// Exact dtype shared by every activation assigned to this slot.
    #[must_use]
    pub const fn dtype(&self) -> DType {
        self.dtype
    }

    /// Alignment contract guaranteed for this slot's backing storage.
    #[must_use]
    pub const fn alignment_bytes(&self) -> usize {
        self.alignment_bytes
    }

    /// Reserved aligned byte capacity of this slot.
    #[must_use]
    pub const fn capacity_bytes(&self) -> usize {
        self.capacity_bytes
    }

    /// Strictly non-overlapping assignments ordered by increasing `birth_step`.
    #[must_use]
    pub fn assignments(&self) -> &[SlotAssignment] {
        &self.assignments
    }

    /// Peak logical-payload utilization of this slot in basis points (`0..=10_000`).
    #[must_use]
    pub fn peak_utilization_bps(&self) -> u32 {
        if self.capacity_bytes == 0 {
            return MAX_FRAGMENTATION_BPS;
        }
        let max_logical = self
            .assignments
            .iter()
            .map(SlotAssignment::logical_bytes)
            .max()
            .unwrap_or(0);
        ((max_logical as u128 * u128::from(MAX_FRAGMENTATION_BPS)) / self.capacity_bytes as u128)
            as u32
    }
}

/// Peak memory breakdown reported cleanly by memory class (no mixed-class collapse).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MemoryClassBreakdown {
    /// Caller-owned graph inputs and weights resident for the whole invocation.
    pub persistent_input_bytes: usize,
    /// Total declared graph output bytes (including any pass-through inputs).
    pub declared_output_bytes: usize,
    /// Node-produced graph outputs excluding pass-through inputs (avoids double-counting).
    pub distinct_pinned_output_bytes: usize,
    /// Sum of aligned reusable slot capacities for ephemeral activations.
    pub activation_arena_bytes: usize,
    /// Exact maximum simultaneously live logical ephemeral activation bytes across all steps.
    pub peak_live_activation_bytes: usize,
    /// Cumulative logical ephemeral activation bytes without reuse.
    pub cumulative_ephemeral_bytes: usize,
    /// Logical ephemeral bytes saved by deterministic slot reuse (`cumulative - arena`).
    pub reuse_savings_bytes: usize,
    /// Overhead of alignment/binning/slot-sizing above `peak_live_activation_bytes`.
    pub fragmentation_bytes: usize,
    /// Fragmentation ratio in basis points (`fragmentation_bytes / activation_arena_bytes`).
    pub fragmentation_bps: u32,
    /// Maximum per-node additional backend kernel scratch reservation.
    pub kernel_scratch_peak_bytes: usize,
    /// Complete worst-case reservation across persistent inputs, pinned outputs, activation arena,
    /// and peak per-node kernel scratch.
    pub total_reserved_bytes: usize,
}

/// Result of `ArenaSlotPlan::compile_with_fallback`, preserving honest fallback provenance.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ArenaPlanResolution {
    plan: ArenaSlotPlan,
    used_fallback: bool,
    fallback_reason: Option<ArenaFallbackReason>,
}

impl ArenaPlanResolution {
    /// Compiled and anti-aliasing-verified arena slot plan.
    #[must_use]
    pub fn plan(&self) -> &ArenaSlotPlan {
        &self.plan
    }

    /// Consume the resolution and return the verified arena plan.
    #[must_use]
    pub fn into_plan(self) -> ArenaSlotPlan {
        self.plan
    }

    /// Whether compilation fell back from the primary binning/alignment configuration.
    #[must_use]
    pub const fn used_fallback(&self) -> bool {
        self.used_fallback
    }

    /// Explicit reason the fallback path was chosen, if any.
    #[must_use]
    pub const fn fallback_reason(&self) -> Option<ArenaFallbackReason> {
        self.fallback_reason
    }
}

/// Immutable, anti-aliasing-verified deterministic buffer-slot plan over a [`MemoryPlan`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ArenaSlotPlan {
    memory_plan_digest: ContentDigest,
    config: ArenaPlanConfig,
    digest: ContentDigest,
    slots: Vec<ArenaSlot>,
    value_to_slot: BTreeMap<String, u32>,
    value_classes: BTreeMap<String, BufferClass>,
    breakdown: MemoryClassBreakdown,
}

impl ArenaSlotPlan {
    /// Compile a strict deterministic arena plan without automatic fallback.
    pub fn compile(
        plan: &MemoryPlan,
        scratch: &[usize],
        config: ArenaPlanConfig,
    ) -> Result<Self, ArenaPlanError> {
        Self::compile_cancellable(plan, scratch, config, || false)
    }

    /// Compile a strict deterministic arena plan with caller-owned cooperative cancellation.
    pub fn compile_cancellable(
        plan: &MemoryPlan,
        scratch: &[usize],
        config: ArenaPlanConfig,
        mut cancelled: impl FnMut() -> bool,
    ) -> Result<Self, ArenaPlanError> {
        checkpoint(&mut cancelled)?;
        validate_config(config)?;
        if scratch.len() != plan.steps().len() {
            return Err(ArenaPlanError::ScratchLength);
        }

        let mut value_classes = BTreeMap::new();
        let mut distinct_pinned_output_bytes = 0_usize;
        let mut cumulative_ephemeral_bytes = 0_usize;

        for (name, lifetime) in plan.values() {
            checkpoint(&mut cancelled)?;
            let class = match (lifetime.producer(), lifetime.release_after()) {
                (None, _) => BufferClass::PersistentInput,
                (Some(_), None) => {
                    distinct_pinned_output_bytes =
                        checked_add(distinct_pinned_output_bytes, lifetime.bytes())?;
                    BufferClass::PinnedOutput
                }
                (Some(_), Some(_)) => {
                    cumulative_ephemeral_bytes =
                        checked_add(cumulative_ephemeral_bytes, lifetime.bytes())?;
                    BufferClass::EphemeralActivation
                }
            };
            value_classes.insert(name.clone(), class);
        }

        struct WorkingSlot {
            slot_id: u32,
            dtype: DType,
            alignment_bytes: usize,
            capacity_bytes: usize,
            free_from_step: usize,
            assignments: Vec<SlotAssignment>,
        }

        let mut working_slots: Vec<WorkingSlot> = Vec::new();
        let mut value_to_slot = BTreeMap::new();
        let mut live_ephemeral_bytes = 0_usize;
        let mut peak_live_activation_bytes = 0_usize;

        for (step_idx, step) in plan.steps().iter().enumerate() {
            checkpoint(&mut cancelled)?;
            for name in step.produced() {
                let lifetime = plan
                    .values()
                    .get(name)
                    .ok_or(ArenaPlanError::Inconsistent("produced value missing"))?;
                let Some(birth_step) = lifetime.producer() else {
                    return Err(ArenaPlanError::Inconsistent(
                        "produced value lacks producer",
                    ));
                };
                if birth_step != step_idx {
                    return Err(ArenaPlanError::Inconsistent(
                        "produced value step disagrees with producer",
                    ));
                }
                let Some(release_after_step) = lifetime.release_after() else {
                    // Pinned graph output: kept out of ephemeral activation reuse slots.
                    continue;
                };
                if release_after_step < birth_step {
                    return Err(ArenaPlanError::Inconsistent(
                        "activation retired before birth",
                    ));
                }

                let logical_bytes = lifetime.bytes();
                let aligned_bytes = align_up(logical_bytes, config.alignment_bytes)?;
                let binned_bytes = bin_size(aligned_bytes, config.binning)?;
                let dtype = lifetime.port().dtype();
                let next_free = release_after_step
                    .checked_add(1)
                    .ok_or(ArenaPlanError::Overflow)?;

                live_ephemeral_bytes = checked_add(live_ephemeral_bytes, logical_bytes)?;
                peak_live_activation_bytes = peak_live_activation_bytes.max(live_ephemeral_bytes);

                let assignment = SlotAssignment {
                    value_name: name.clone(),
                    dtype,
                    birth_step,
                    release_after_step,
                    logical_bytes,
                    aligned_bytes,
                    binned_bytes,
                };

                // Pass 1: best-fit already-large-enough free slot with matching dtype.
                let best_fit = working_slots
                    .iter()
                    .enumerate()
                    .filter(|(_, slot)| {
                        slot.dtype == dtype
                            && slot.free_from_step <= birth_step
                            && if binned_bytes == 0 {
                                slot.capacity_bytes == 0
                            } else {
                                slot.capacity_bytes >= binned_bytes
                            }
                    })
                    .min_by_key(|(_, slot)| {
                        (
                            slot.capacity_bytes - binned_bytes,
                            slot.capacity_bytes,
                            slot.slot_id,
                        )
                    })
                    .map(|(idx, _)| idx);

                // Pass 2: bounded growth (up to 2x) of the largest smaller free slot of same dtype.
                let chosen = match best_fit {
                    Some(idx) => Some((idx, false)),
                    None if binned_bytes > 0 => working_slots
                        .iter()
                        .enumerate()
                        .filter(|(_, slot)| {
                            slot.dtype == dtype
                                && slot.free_from_step <= birth_step
                                && slot.capacity_bytes > 0
                                && slot.capacity_bytes < binned_bytes
                                && binned_bytes <= slot.capacity_bytes.saturating_mul(2)
                        })
                        .min_by_key(|(_, slot)| (binned_bytes - slot.capacity_bytes, slot.slot_id))
                        .map(|(idx, _)| (idx, true)),
                    None => None,
                };

                let assigned_slot_id = if let Some((idx, grow)) = chosen {
                    let slot = &mut working_slots[idx];
                    if grow {
                        slot.capacity_bytes = binned_bytes;
                    }
                    slot.free_from_step = next_free;
                    slot.assignments.push(assignment);
                    slot.slot_id
                } else {
                    if working_slots.len() >= config.max_slots {
                        return Err(ArenaPlanError::SlotLimitExceeded {
                            required_slots: working_slots.len() + 1,
                            max_slots: config.max_slots,
                        });
                    }
                    let slot_id =
                        u32::try_from(working_slots.len()).map_err(|_| ArenaPlanError::Overflow)?;
                    working_slots.push(WorkingSlot {
                        slot_id,
                        dtype,
                        alignment_bytes: config.alignment_bytes,
                        capacity_bytes: binned_bytes,
                        free_from_step: next_free,
                        assignments: vec![assignment],
                    });
                    slot_id
                };

                if value_to_slot
                    .insert(name.clone(), assigned_slot_id)
                    .is_some()
                {
                    return Err(ArenaPlanError::Inconsistent("duplicate value assignment"));
                }
            }

            for name in step.release_after() {
                let lifetime = plan
                    .values()
                    .get(name)
                    .ok_or(ArenaPlanError::Inconsistent("released value missing"))?;
                if lifetime.producer().is_some() && lifetime.release_after().is_some() {
                    live_ephemeral_bytes = live_ephemeral_bytes
                        .checked_sub(lifetime.bytes())
                        .ok_or(ArenaPlanError::Inconsistent("live ephemeral underflow"))?;
                }
            }
        }

        if live_ephemeral_bytes != 0 {
            return Err(ArenaPlanError::Inconsistent(
                "unreleased ephemeral activation after final step",
            ));
        }

        let mut slots = Vec::with_capacity(working_slots.len());
        let mut activation_arena_bytes = 0_usize;
        for slot in working_slots {
            activation_arena_bytes = checked_add(activation_arena_bytes, slot.capacity_bytes)?;
            slots.push(ArenaSlot {
                slot_id: slot.slot_id,
                dtype: slot.dtype,
                alignment_bytes: slot.alignment_bytes,
                capacity_bytes: slot.capacity_bytes,
                assignments: slot.assignments,
            });
        }

        let fragmentation_bytes = activation_arena_bytes.saturating_sub(peak_live_activation_bytes);
        let fragmentation_bps = if activation_arena_bytes == 0 {
            0
        } else {
            ((fragmentation_bytes as u128 * u128::from(MAX_FRAGMENTATION_BPS))
                / activation_arena_bytes as u128) as u32
        };

        if let Some(max_bytes) = config.max_arena_bytes
            && activation_arena_bytes > max_bytes
        {
            return Err(ArenaPlanError::ArenaBytesExceeded {
                required_bytes: activation_arena_bytes,
                max_bytes,
            });
        }
        if fragmentation_bps > config.max_fragmentation_bps {
            return Err(ArenaPlanError::FragmentationExceeded {
                observed_bps: fragmentation_bps,
                max_bps: config.max_fragmentation_bps,
            });
        }

        let kernel_scratch_peak_bytes = scratch.iter().copied().max().unwrap_or(0);
        let persistent_input_bytes = plan.input_bytes();
        let declared_output_bytes = plan.output_bytes();
        let reuse_savings_bytes = cumulative_ephemeral_bytes.saturating_sub(activation_arena_bytes);
        let total_reserved_bytes = checked_add(
            checked_add(persistent_input_bytes, distinct_pinned_output_bytes)?,
            checked_add(activation_arena_bytes, kernel_scratch_peak_bytes)?,
        )?;

        let breakdown = MemoryClassBreakdown {
            persistent_input_bytes,
            declared_output_bytes,
            distinct_pinned_output_bytes,
            activation_arena_bytes,
            peak_live_activation_bytes,
            cumulative_ephemeral_bytes,
            reuse_savings_bytes,
            fragmentation_bytes,
            fragmentation_bps,
            kernel_scratch_peak_bytes,
            total_reserved_bytes,
        };

        checkpoint(&mut cancelled)?;
        let digest = compute_digest(plan.digest(), config, &slots, &breakdown);
        let compiled = Self {
            memory_plan_digest: plan.digest(),
            config,
            digest,
            slots,
            value_to_slot,
            value_classes,
            breakdown,
        };
        compiled.verify_anti_aliasing(plan)?;
        checkpoint(&mut cancelled)?;
        Ok(compiled)
    }

    /// Compile with deterministic fallback from power-of-two binning or alignment padding to
    /// tighter exact-aligned packing if `max_arena_bytes` or `max_fragmentation_bps` is breached.
    /// Hard caps (`max_arena_bytes`, `max_fragmentation_bps`, `max_slots`) are never weakened.
    pub fn compile_with_fallback(
        plan: &MemoryPlan,
        scratch: &[usize],
        config: ArenaPlanConfig,
        mut cancelled: impl FnMut() -> bool,
    ) -> Result<ArenaPlanResolution, ArenaPlanError> {
        match Self::compile_cancellable(plan, scratch, config, &mut cancelled) {
            Ok(compiled) => Ok(ArenaPlanResolution {
                plan: compiled,
                used_fallback: false,
                fallback_reason: None,
            }),
            Err(ArenaPlanError::ArenaBytesExceeded {
                required_bytes,
                max_bytes,
            }) => {
                let reason = ArenaFallbackReason::ArenaBytesExceeded {
                    primary_bytes: required_bytes,
                    max_bytes,
                };
                try_fallback_candidates(plan, scratch, config, reason, &mut cancelled)
            }
            Err(ArenaPlanError::FragmentationExceeded {
                observed_bps,
                max_bps,
            }) => {
                let reason = ArenaFallbackReason::FragmentationExceeded {
                    primary_bps: observed_bps,
                    max_bps,
                };
                try_fallback_candidates(plan, scratch, config, reason, &mut cancelled)
            }
            Err(err) => Err(err),
        }
    }

    /// Independent post-compile proof verifying zero aliasing, exact alignment, dtype purity,
    /// class separation, and memory accounting against `plan`.
    pub fn verify_anti_aliasing(&self, plan: &MemoryPlan) -> Result<(), ArenaPlanError> {
        if self.memory_plan_digest != plan.digest() {
            return Err(ArenaPlanError::Inconsistent("memory plan digest mismatch"));
        }
        let mut seen = BTreeMap::new();
        let mut capacity_sum = 0_usize;
        for (expected_idx, slot) in self.slots.iter().enumerate() {
            if slot.slot_id as usize != expected_idx {
                return Err(ArenaPlanError::Inconsistent("non-canonical slot id"));
            }
            if slot.alignment_bytes != self.config.alignment_bytes {
                return Err(ArenaPlanError::Inconsistent("slot alignment mismatch"));
            }
            if slot.capacity_bytes % slot.alignment_bytes != 0
                || slot.capacity_bytes % slot.dtype.alignment() != 0
            {
                return Err(ArenaPlanError::Inconsistent("unaligned slot capacity"));
            }
            capacity_sum = checked_add(capacity_sum, slot.capacity_bytes)?;
            for (i, a) in slot.assignments.iter().enumerate() {
                if a.dtype != slot.dtype {
                    return Err(ArenaPlanError::Inconsistent("cross-dtype slot aliasing"));
                }
                if a.logical_bytes > a.aligned_bytes
                    || a.aligned_bytes > a.binned_bytes
                    || a.binned_bytes > slot.capacity_bytes
                {
                    return Err(ArenaPlanError::Inconsistent("slot capacity underflow"));
                }
                if a.release_after_step < a.birth_step {
                    return Err(ArenaPlanError::Inconsistent("inverted lifetime interval"));
                }
                if self.value_to_slot.get(&a.value_name) != Some(&slot.slot_id) {
                    return Err(ArenaPlanError::Inconsistent("slot index mismatch"));
                }
                if seen.insert(a.value_name.as_str(), slot.slot_id).is_some() {
                    return Err(ArenaPlanError::Inconsistent("duplicate slot assignment"));
                }
                for b in &slot.assignments[i + 1..] {
                    let disjoint =
                        a.release_after_step < b.birth_step || b.release_after_step < a.birth_step;
                    if !disjoint {
                        return Err(ArenaPlanError::Inconsistent(
                            "overlapping liveness intervals assigned to same slot",
                        ));
                    }
                }
            }
        }
        if capacity_sum != self.breakdown.activation_arena_bytes {
            return Err(ArenaPlanError::Inconsistent("arena capacity sum mismatch"));
        }
        if self.breakdown.activation_arena_bytes < self.breakdown.peak_live_activation_bytes {
            return Err(ArenaPlanError::Inconsistent(
                "arena smaller than simultaneous live activations",
            ));
        }
        for (name, lifetime) in plan.values() {
            let is_ephemeral = lifetime.producer().is_some() && lifetime.release_after().is_some();
            if is_ephemeral {
                if !seen.contains_key(name.as_str()) {
                    return Err(ArenaPlanError::Inconsistent(
                        "ephemeral activation omitted from arena",
                    ));
                }
            } else if seen.contains_key(name.as_str()) {
                return Err(ArenaPlanError::Inconsistent(
                    "persistent input or pinned output placed in ephemeral arena",
                ));
            }
        }
        if seen.len() != self.value_to_slot.len() {
            return Err(ArenaPlanError::Inconsistent(
                "extra value present in slot map",
            ));
        }
        Ok(())
    }

    /// Exact [`MemoryPlan`] digest this arena schedule binds.
    #[must_use]
    pub const fn memory_plan_digest(&self) -> ContentDigest {
        self.memory_plan_digest
    }

    /// Effective configuration used to compile this plan (reflects fallback if used).
    #[must_use]
    pub const fn config(&self) -> ArenaPlanConfig {
        self.config
    }

    /// Domain-separated canonical digest over the complete arena slot schedule and breakdown.
    #[must_use]
    pub const fn digest(&self) -> ContentDigest {
        self.digest
    }

    /// Ordered reusable ephemeral activation slots.
    #[must_use]
    pub fn slots(&self) -> &[ArenaSlot] {
        &self.slots
    }

    /// Assigned reusable slot ID for an ephemeral activation, or `None` for persistent/pinned/unknown.
    #[must_use]
    pub fn slot_for(&self, value_name: &str) -> Option<u32> {
        self.value_to_slot.get(value_name).copied()
    }

    /// Memory residency class for any declared or produced graph value.
    #[must_use]
    pub fn class_for(&self, value_name: &str) -> Option<BufferClass> {
        self.value_classes.get(value_name).copied()
    }

    /// Peak byte accounting separated by memory class.
    #[must_use]
    pub const fn breakdown(&self) -> MemoryClassBreakdown {
        self.breakdown
    }
}

fn try_fallback_candidates(
    plan: &MemoryPlan,
    scratch: &[usize],
    primary: ArenaPlanConfig,
    reason: ArenaFallbackReason,
    cancelled: &mut impl FnMut() -> bool,
) -> Result<ArenaPlanResolution, ArenaPlanError> {
    let mut candidates = Vec::new();
    if primary.binning != SizeBinningPolicy::ExactAligned {
        candidates.push(ArenaPlanConfig {
            binning: SizeBinningPolicy::ExactAligned,
            ..primary
        });
    }
    if primary.alignment_bytes > 1 {
        candidates.push(ArenaPlanConfig {
            alignment_bytes: 1,
            binning: SizeBinningPolicy::ExactAligned,
            ..primary
        });
    }
    let mut last_err = match reason {
        ArenaFallbackReason::ArenaBytesExceeded {
            primary_bytes,
            max_bytes,
        } => ArenaPlanError::ArenaBytesExceeded {
            required_bytes: primary_bytes,
            max_bytes,
        },
        ArenaFallbackReason::FragmentationExceeded {
            primary_bps,
            max_bps,
        } => ArenaPlanError::FragmentationExceeded {
            observed_bps: primary_bps,
            max_bps,
        },
    };
    for candidate in candidates {
        match ArenaSlotPlan::compile_cancellable(plan, scratch, candidate, &mut *cancelled) {
            Ok(compiled) => {
                return Ok(ArenaPlanResolution {
                    plan: compiled,
                    used_fallback: true,
                    fallback_reason: Some(reason),
                });
            }
            Err(ArenaPlanError::Cancelled) => return Err(ArenaPlanError::Cancelled),
            Err(err) => last_err = err,
        }
    }
    Err(last_err)
}

fn validate_config(config: ArenaPlanConfig) -> Result<(), ArenaPlanError> {
    if config.alignment_bytes == 0
        || !config.alignment_bytes.is_power_of_two()
        || config.alignment_bytes > MAX_ARENA_ALIGNMENT_BYTES
    {
        return Err(ArenaPlanError::InvalidConfig(
            "alignment_bytes must be a power of two in 1..=4096",
        ));
    }
    if let SizeBinningPolicy::PowerOfTwo { min_bucket_bytes } = config.binning
        && (min_bucket_bytes == 0
            || !min_bucket_bytes.is_power_of_two()
            || min_bucket_bytes < config.alignment_bytes)
    {
        return Err(ArenaPlanError::InvalidConfig(
            "min_bucket_bytes must be a power of two >= alignment_bytes",
        ));
    }
    if config.max_fragmentation_bps > MAX_FRAGMENTATION_BPS {
        return Err(ArenaPlanError::InvalidConfig(
            "max_fragmentation_bps must be <= 10000",
        ));
    }
    if config.max_slots > MAX_MEMORY_PLAN_VALUES {
        return Err(ArenaPlanError::InvalidConfig(
            "max_slots exceeds MAX_MEMORY_PLAN_VALUES",
        ));
    }
    Ok(())
}

fn align_up(bytes: usize, alignment: usize) -> Result<usize, ArenaPlanError> {
    if bytes == 0 {
        return Ok(0);
    }
    let mask = alignment - 1;
    bytes
        .checked_add(mask)
        .map(|sum| sum & !mask)
        .ok_or(ArenaPlanError::Overflow)
}

fn bin_size(aligned_bytes: usize, policy: SizeBinningPolicy) -> Result<usize, ArenaPlanError> {
    if aligned_bytes == 0 {
        return Ok(0);
    }
    match policy {
        SizeBinningPolicy::ExactAligned => Ok(aligned_bytes),
        SizeBinningPolicy::PowerOfTwo { min_bucket_bytes } => {
            if aligned_bytes <= min_bucket_bytes {
                Ok(min_bucket_bytes)
            } else {
                aligned_bytes
                    .checked_next_power_of_two()
                    .ok_or(ArenaPlanError::Overflow)
            }
        }
    }
}

fn checked_add(a: usize, b: usize) -> Result<usize, ArenaPlanError> {
    a.checked_add(b).ok_or(ArenaPlanError::Overflow)
}

fn checkpoint(cancelled: &mut impl FnMut() -> bool) -> Result<(), ArenaPlanError> {
    if cancelled() {
        Err(ArenaPlanError::Cancelled)
    } else {
        Ok(())
    }
}

fn dtype_tag(dtype: DType) -> u8 {
    dtype.type_tag()
}

fn compute_digest(
    memory_plan_digest: ContentDigest,
    config: ArenaPlanConfig,
    slots: &[ArenaSlot],
    breakdown: &MemoryClassBreakdown,
) -> ContentDigest {
    let mut e = CanonicalEncoder::new();
    e.text(ARENA_SLOT_PLAN_DOMAIN);
    e.digest(memory_plan_digest);
    e.u64(config.alignment_bytes as u64);
    match config.binning {
        SizeBinningPolicy::ExactAligned => {
            e.u8(1);
            e.u64(0);
        }
        SizeBinningPolicy::PowerOfTwo { min_bucket_bytes } => {
            e.u8(2);
            e.u64(min_bucket_bytes as u64);
        }
    }
    for count in [
        breakdown.persistent_input_bytes,
        breakdown.declared_output_bytes,
        breakdown.distinct_pinned_output_bytes,
        breakdown.activation_arena_bytes,
        breakdown.peak_live_activation_bytes,
        breakdown.cumulative_ephemeral_bytes,
        breakdown.reuse_savings_bytes,
        breakdown.fragmentation_bytes,
        breakdown.kernel_scratch_peak_bytes,
        breakdown.total_reserved_bytes,
    ] {
        e.u64(count as u64);
    }
    e.u32(breakdown.fragmentation_bps);
    e.u64(slots.len() as u64);
    for slot in slots {
        e.u32(slot.slot_id);
        e.u8(dtype_tag(slot.dtype));
        e.u64(slot.alignment_bytes as u64);
        e.u64(slot.capacity_bytes as u64);
        e.u64(slot.assignments.len() as u64);
        for a in &slot.assignments {
            e.text(&a.value_name);
            e.u8(dtype_tag(a.dtype));
            e.u64(a.birth_step as u64);
            e.u64(a.release_after_step as u64);
            e.u64(a.logical_bytes as u64);
            e.u64(a.aligned_bytes as u64);
            e.u64(a.binned_bytes as u64);
        }
    }
    ContentDigest::sha256(&e.finish())
}
