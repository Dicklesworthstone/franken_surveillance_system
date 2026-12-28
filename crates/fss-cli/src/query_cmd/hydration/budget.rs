#![forbid(unsafe_code)]
//! Deterministic payload-proportional token, byte, and storage/decode-work pricing for H0..=H3.
//!
//! Legacy H0/H1 fixed quotes (`5_000` / `16_000` tokens) remain intact under [`PricingProfile::LegacyV1`]
//! so existing pinned H0/H1 contracts stay byte-compatible. Live H2 and H3 measure the
//! completed payload, including this report, and the complete retained read allowance
//! debited through revalidation. The v2 calculator remains available for historical inputs.

use fss_core::{BudgetVector, HydrationLevel};
use fss_reference::agent_event_hydration::{
    EVENT_HYDRATION_H0_TOKENS, EVENT_HYDRATION_H1_TOKENS, MAX_EVENT_HYDRATION_READ_BYTES,
    MAX_EVENT_HYDRATION_READ_OBJECTS,
};

use fss_reference::ReplayCx;
use fss_reference::agent_orient::MetadataReadBudget;

use super::{
    HydrationError, MAX_H2_OUTPUT_BYTES, MAX_H3_OUTPUT_BYTES, MAX_HYDRATION_READ_BYTES, read_limits,
};
use crate::agent_json;
use crate::json_output::{object, string};

const COMPLETE_PAYLOAD: &str = "payload_and_retained_bytes_v3";

/// Pricing strategy applied to compute a hydration [`BudgetVector`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PricingProfile {
    /// Existing pinned H0/H1 fixed-quote model (falls back to v2 for H2/H3).
    LegacyV1,
    /// Deterministic payload-proportional token pricing (`ceil(serialized_bytes / 4)`).
    PayloadProportionalV2,
}

impl PricingProfile {
    /// Stable non-localized identifier for receipts and budget reports.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LegacyV1 => "legacy_v1",
            Self::PayloadProportionalV2 => "payload_proportional_v2",
        }
    }
}

/// Measured inputs feeding deterministic hydration cost accounting.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HydrationCostInputs {
    /// Delivered hydration level.
    pub level: HydrationLevel,
    /// Serialized UTF-8 JSON payload size in bytes.
    pub serialized_bytes: usize,
    /// Bounded retained-source storage read attempts performed.
    pub storage_reads: u64,
    /// Retained source/media bytes read during hydration.
    pub media_bytes_read: u64,
    /// Deterministic codec decode work units charged (0 for H0/H1/H2).
    pub decode_work_units: u64,
    /// Deterministic codec encode work units charged (0 for H0/H1/H2).
    pub encode_work_units: u64,
    /// Number of visual frames returned (0 for H0/H1/H2).
    pub frame_count: usize,
}

/// Complete deterministic hydration cost report bound into H2/H3 outputs.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct HydrationBudgetReport {
    /// Active pricing profile label.
    pub pricing_profile: &'static str,
    /// Serialized payload byte length used for token pricing.
    pub serialized_bytes: usize,
    /// Deterministic token charge (`ceil(serialized_bytes / 4)` under v2).
    pub payload_tokens: u64,
    /// Source media bytes read from retained custody.
    pub media_bytes_read: u64,
    /// Storage read operations performed.
    pub storage_operations: u64,
    /// Deterministic codec decode work units consumed.
    pub decode_work_units: u64,
    /// Deterministic codec encode work units consumed.
    pub encode_work_units: u64,
    /// Canonical `fss-core` budget vector.
    pub vector: BudgetVector,
}

impl HydrationBudgetReport {
    /// Renders this budget report as deterministic JSON.
    #[must_use]
    pub fn to_json(&self) -> String {
        let mut fields = vec![
            ("pricingProfile", string(self.pricing_profile)),
            ("serializedBytes", self.serialized_bytes.to_string()),
            ("payloadTokens", self.payload_tokens.to_string()),
            ("mediaBytesRead", self.media_bytes_read.to_string()),
            ("storageOperations", self.storage_operations.to_string()),
            ("decodeWorkUnits", self.decode_work_units.to_string()),
            ("encodeWorkUnits", self.encode_work_units.to_string()),
            ("budgetVector", agent_json::budget(&self.vector)),
        ];
        if self.pricing_profile == COMPLETE_PAYLOAD {
            fields.push((
                "retainedReadBytes",
                self.vector
                    .bytes
                    .saturating_sub(self.serialized_bytes as u64)
                    .to_string(),
            ));
        }
        object(&fields)
    }
}

/// Computes deterministic token cost as `ceil(serialized_bytes / 4)` (0 for empty payload).
#[must_use]
pub const fn estimate_payload_tokens(serialized_bytes: usize) -> u64 {
    (serialized_bytes as u64).div_ceil(4)
}

/// Computes the canonical [`HydrationBudgetReport`] for H0, H1, H2, or H3.
pub fn compute_budget(
    profile: PricingProfile,
    inputs: &HydrationCostInputs,
) -> Result<HydrationBudgetReport, HydrationError> {
    priced(profile, inputs, inputs.media_bytes_read)
}

fn priced(
    profile: PricingProfile,
    inputs: &HydrationCostInputs,
    read_bytes: u64,
) -> Result<HydrationBudgetReport, HydrationError> {
    let effective_profile = match (profile, inputs.level) {
        (PricingProfile::LegacyV1, HydrationLevel::H0 | HydrationLevel::H1) => {
            PricingProfile::LegacyV1
        }
        _ => PricingProfile::PayloadProportionalV2,
    };

    let (tokens, bytes, storage_ops, privacy_exposure) = match effective_profile {
        PricingProfile::LegacyV1 => {
            let fixed_tokens = match inputs.level {
                HydrationLevel::H0 => EVENT_HYDRATION_H0_TOKENS,
                HydrationLevel::H1 => EVENT_HYDRATION_H1_TOKENS,
                _ => estimate_payload_tokens(inputs.serialized_bytes),
            };
            (
                fixed_tokens,
                MAX_EVENT_HYDRATION_READ_BYTES as u64,
                MAX_EVENT_HYDRATION_READ_OBJECTS as u64,
                0.0,
            )
        }
        PricingProfile::PayloadProportionalV2 => {
            let payload_tokens = estimate_payload_tokens(inputs.serialized_bytes);
            let total_bytes = (inputs.serialized_bytes as u64)
                .checked_add(read_bytes)
                .ok_or_else(|| {
                    HydrationError::BoundsExceeded("hydration byte cost overflow".into())
                })?;
            let privacy = match inputs.level {
                HydrationLevel::H0 | HydrationLevel::H1 => 0.0,
                HydrationLevel::H2 => 0.25,
                HydrationLevel::H3 => 0.50,
                HydrationLevel::H4 => 1.0,
            };
            (payload_tokens, total_bytes, inputs.storage_reads, privacy)
        }
    };

    let vector = BudgetVector::builder()
        .tokens(tokens)
        .bytes(bytes)
        .storage_operations(storage_ops)
        .privacy_exposure(privacy_exposure)
        .build()
        .map_err(|_| {
            HydrationError::BoundsExceeded("hydration budget vector failed contract bounds".into())
        })?;

    Ok(HydrationBudgetReport {
        pricing_profile: effective_profile.as_str(),
        serialized_bytes: inputs.serialized_bytes,
        payload_tokens: tokens,
        media_bytes_read: inputs.media_bytes_read,
        storage_operations: storage_ops,
        decode_work_units: inputs.decode_work_units,
        encode_work_units: inputs.encode_work_units,
        vector,
    })
}

/// One retained allowance from open through final publication checks, including refusals.
/// A clone of the allowance shares its counters and cannot replenish them.
pub(super) struct Meter {
    pub(super) reads: MetadataReadBudget,
    pub(super) pins: Option<super::ReadPins>,
    level: HydrationLevel,
    token_limit: Option<u64>,
    output_limit: usize,
}

impl Meter {
    pub(super) fn h2(token_limit: Option<u64>) -> Self {
        Self {
            reads: read_limits().metadata_budget(),
            level: HydrationLevel::H2,
            token_limit,
            output_limit: MAX_H2_OUTPUT_BYTES,
            pins: None,
        }
    }

    pub(super) fn h3(token_limit: Option<u64>) -> Self {
        Self {
            reads: read_limits().metadata_budget(),
            level: HydrationLevel::H3,
            token_limit,
            output_limit: MAX_H3_OUTPUT_BYTES,
            pins: None,
        }
    }

    /// Applied once by the command owner, before admission or any retained read.
    pub(super) fn constrained(mut self, pins: Option<&super::ReadPins>) -> Self {
        self.pins = pins.cloned();
        self.reads = self.limits().metadata_budget();
        self
    }

    pub(super) fn limits(&self) -> fss_reference::retained_source::ImmutableRetainedReadLimits {
        let mut limits = read_limits();
        if let Some(pins) = &self.pins {
            limits.max_read_objects = limits.max_read_objects.min(pins.max_reads);
            if let Some(bytes) = pins.max_total_bytes {
                limits.max_read_bytes = limits
                    .max_read_bytes
                    .min(usize::try_from(bytes).unwrap_or(usize::MAX));
            }
        }
        limits
    }

    // Keep the individual read and wire limits. A caller may also
    // constrain the sum of retained debits and the delivered payload.
    fn total_bytes(&self) -> u64 {
        let maximum = (MAX_HYDRATION_READ_BYTES + self.output_limit) as u64;
        self.pins
            .as_ref()
            .and_then(|pins| pins.max_total_bytes)
            .map_or(maximum, |bytes| bytes.min(maximum))
    }

    /// Renderers include exactly one unescaped budget object. Hold the other bytes
    /// constant and iterate only the small object. Starting at zero gives the least
    /// fixed point even when adding a digit would yield another valid larger quote.
    pub(super) fn finish(
        &self,
        preliminary_bytes: usize,
        placeholder: &HydrationBudgetReport,
        cx: &ReplayCx,
    ) -> Result<HydrationBudgetReport, HydrationError> {
        let fixed = preliminary_bytes
            .checked_sub(placeholder.to_json().len())
            .ok_or_else(|| {
                HydrationError::BoundsExceeded("hydration budget missing from payload".into())
            })?;
        let (read_bytes, storage_reads) = self.reads.consumed();
        let mut inputs = HydrationCostInputs {
            level: self.level,
            serialized_bytes: 0,
            storage_reads,
            media_bytes_read: placeholder.media_bytes_read,
            decode_work_units: placeholder.decode_work_units,
            encode_work_units: placeholder.encode_work_units,
            frame_count: 0,
        };
        // Four counters depend on length. Under the 1 MiB ceiling they have at
        // most 7, 6, 6 and 9 digits. Every nonfinal step after the first must
        // increase at least one width. Fail closed if a future renderer diverges.
        for _ in 0..30 {
            if cx.is_cancelled() {
                return Err(HydrationError::Cancelled);
            }
            let mut report = priced(PricingProfile::PayloadProportionalV2, &inputs, read_bytes)?;
            report.pricing_profile = COMPLETE_PAYLOAD;
            let next = fixed
                .checked_add(report.to_json().len())
                .filter(|&bytes| bytes <= self.output_limit)
                .ok_or_else(|| {
                    HydrationError::BoundsExceeded(
                        "complete hydration payload exceeds output ceiling".into(),
                    )
                })?;
            if next == inputs.serialized_bytes {
                if report.vector.bytes > self.total_bytes() {
                    return Err(HydrationError::BoundsExceeded(
                        "retained reads and complete payload exceed the requested byte ceiling"
                            .into(),
                    ));
                }
                if let Some(limit) = self.token_limit
                    && report.payload_tokens > limit
                {
                    return Err(HydrationError::BoundsExceeded(format!(
                        "{:?} payload requires {} tokens, exceeding requested ceiling {limit}",
                        self.level, report.payload_tokens
                    )));
                }
                return Ok(report);
            }
            inputs.serialized_bytes = next;
        }
        Err(HydrationError::BoundsExceeded(
            "hydration budget did not converge".into(),
        ))
    }

    /// Only a delivered payload spends output tokens and disclosure allowance.
    /// Retained reads stay charged even if a subsequent limit prevents delivery.
    pub(super) fn summary(
        &self,
        delivered: Option<&HydrationBudgetReport>,
    ) -> Result<String, HydrationError> {
        let (bytes, attempts) = self.reads.consumed();
        let invalid = |_| HydrationError::BoundsExceeded("invalid hydration cost vector".into());
        let consumed = match delivered {
            Some(report) => report.vector,
            None => BudgetVector::builder()
                .bytes(bytes)
                .storage_operations(attempts)
                .build()
                .map_err(invalid)?,
        };
        let requested = BudgetVector::builder()
            .tokens(self.token_limit.unwrap_or(consumed.tokens))
            .bytes(self.total_bytes())
            .storage_operations(self.limits().max_read_objects as u64)
            .privacy_exposure(consumed.privacy_exposure())
            .build()
            .map_err(invalid)?;
        Ok(agent_json::budget_summary(&requested, &consumed))
    }
}
