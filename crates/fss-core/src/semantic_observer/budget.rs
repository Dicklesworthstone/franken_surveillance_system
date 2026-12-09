#![forbid(unsafe_code)]
//! Tagged observer pricing rate cards and standalone monetary budgets (`SSO-02`).
//!
//! Semantic plane: `"cognition"`.
//!
//! [`ObserverMonetaryBudget`] is intentionally a **sibling** to the frozen 11-dimension
//! [`crate::BudgetVector`] so the frozen 84-byte canonical encoding of `BudgetVector` never drifts.
//! All monetary values are exact unsigned integer **micro-USD** (`1 USD = 1_000_000 micro-USD`).

use crate::{CanonicalDecode, CanonicalDecoder, CanonicalEncode, CanonicalEncoder, ContractError};

use super::ObserverContractError;

const ONE_MILLION_U128: u128 = 1_000_000;
const SECS_PER_HOUR_U128: u128 = 3_600;

/// Tagged pricing model for a semantic observer backend.
///
/// # Unbilled Reasoning Tokens
/// [`RateCard::PerToken`] **never** bills `reasoning_tokens`. Only `input_tokens` and visible
/// `output_tokens` contribute to [`Self::estimate_call_micro_usd`].
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum RateCard {
    /// Zero marginal API cost (in-process local `.fmpk` or owner-operated hardware).
    FreeLocal,
    /// Token-based pricing in micro-USD per 1,000,000 tokens (`reasoning_tokens` are unbilled!).
    PerToken {
        /// Cost in micro-USD per 1,000,000 input tokens.
        input_micro_usd_per_1m: u64,
        /// Cost in micro-USD per 1,000,000 visible output tokens (never bills `reasoning_tokens`).
        output_micro_usd_per_1m: u64,
    },
    /// Streaming duration pricing in micro-USD per stream-hour at a reference frame rate.
    PerStreamHour {
        /// Cost in micro-USD per 3,600 billable seconds at `reference_fps_milli`.
        micro_usd_per_hour: u64,
        /// Reference frame rate in milli-FPS (e.g., `1_000` = 1.0 fps; must be `> 0`).
        reference_fps_milli: u32,
        /// Minimum billable session duration in seconds applied to non-empty sessions.
        min_billable_session_secs: u32,
    },
    /// Per-frame pricing in micro-USD with an explicit minimum billable session floor.
    PerFrame {
        /// Cost in micro-USD per submitted egress frame.
        micro_usd_per_frame: u64,
        /// Minimum billable session duration in seconds recorded alongside the contract.
        min_billable_session_secs: u32,
    },
}

impl RateCard {
    /// Validates structural invariants of this rate card.
    ///
    /// # Errors
    /// Returns [`ObserverContractError::BoundViolation`] if `reference_fps_milli == 0`.
    pub const fn validate(&self) -> Result<(), ObserverContractError> {
        if let Self::PerStreamHour {
            reference_fps_milli: 0,
            ..
        } = self
        {
            return Err(ObserverContractError::BoundViolation {
                detail: "RateCard::PerStreamHour reference_fps_milli must be > 0",
            });
        }
        Ok(())
    }

    /// Conservatively estimates call cost in micro-USD using checked ceiling integer arithmetic.
    ///
    /// `reasoning_tokens` is accepted explicitly for call-site clarity and is **never billed**
    /// under any rate card variant.
    ///
    /// # Errors
    /// Returns [`ObserverContractError::BoundViolation`] on invalid rate card or
    /// [`ObserverContractError::ArithmeticOverflow`] if the computed micro-USD overflows `u64`.
    pub fn estimate_call_micro_usd(
        &self,
        input_tokens: u64,
        output_tokens: u64,
        _reasoning_tokens: Option<u64>,
        frames: u64,
        duration_secs: u64,
    ) -> Result<u64, ObserverContractError> {
        self.validate()?;
        match *self {
            Self::FreeLocal => Ok(0),
            Self::PerToken {
                input_micro_usd_per_1m,
                output_micro_usd_per_1m,
            } => {
                let in_num = u128::from(input_tokens) * u128::from(input_micro_usd_per_1m);
                let out_num = u128::from(output_tokens) * u128::from(output_micro_usd_per_1m);
                let in_cost = in_num.div_ceil(ONE_MILLION_U128);
                let out_cost = out_num.div_ceil(ONE_MILLION_U128);
                let total = in_cost
                    .checked_add(out_cost)
                    .ok_or(ObserverContractError::ArithmeticOverflow)?;
                u64::try_from(total).map_err(|_| ObserverContractError::ArithmeticOverflow)
            }
            Self::PerStreamHour {
                micro_usd_per_hour,
                min_billable_session_secs,
                ..
            } => {
                if duration_secs == 0 && frames == 0 {
                    return Ok(0);
                }
                let billable_secs = duration_secs.max(u64::from(min_billable_session_secs));
                let num = u128::from(billable_secs) * u128::from(micro_usd_per_hour);
                let total = num.div_ceil(SECS_PER_HOUR_U128);
                u64::try_from(total).map_err(|_| ObserverContractError::ArithmeticOverflow)
            }
            Self::PerFrame {
                micro_usd_per_frame,
                ..
            } => frames
                .checked_mul(micro_usd_per_frame)
                .ok_or(ObserverContractError::ArithmeticOverflow),
        }
    }
}

impl CanonicalEncode for RateCard {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        match *self {
            Self::FreeLocal => encoder.tag(1),
            Self::PerToken {
                input_micro_usd_per_1m,
                output_micro_usd_per_1m,
            } => {
                encoder.tag(2);
                encoder.u64(input_micro_usd_per_1m);
                encoder.u64(output_micro_usd_per_1m);
            }
            Self::PerStreamHour {
                micro_usd_per_hour,
                reference_fps_milli,
                min_billable_session_secs,
            } => {
                encoder.tag(3);
                encoder.u64(micro_usd_per_hour);
                encoder.u32(reference_fps_milli);
                encoder.u32(min_billable_session_secs);
            }
            Self::PerFrame {
                micro_usd_per_frame,
                min_billable_session_secs,
            } => {
                encoder.tag(4);
                encoder.u64(micro_usd_per_frame);
                encoder.u32(min_billable_session_secs);
            }
        }
    }
}

impl CanonicalDecode for RateCard {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        let card = match decoder.tag()? {
            1 => Self::FreeLocal,
            2 => Self::PerToken {
                input_micro_usd_per_1m: decoder.u64()?,
                output_micro_usd_per_1m: decoder.u64()?,
            },
            3 => Self::PerStreamHour {
                micro_usd_per_hour: decoder.u64()?,
                reference_fps_milli: decoder.u32()?,
                min_billable_session_secs: decoder.u32()?,
            },
            4 => Self::PerFrame {
                micro_usd_per_frame: decoder.u64()?,
                min_billable_session_secs: decoder.u32()?,
            },
            other => return Err(ContractError::UnknownEntryTag(other)),
        };
        card.validate().map_err(ContractError::from)?;
        Ok(card)
    }
}

/// Standalone monetary budget ledger for observer API spend (sibling to frozen `BudgetVector`).
///
/// Tracks per-session, daily, monthly, and per-camera daily caps in exact micro-USD, reserving
/// `high_loss_reserve_pct` (`0..=100`) of each pool exclusively for high-loss possible-world or
/// incident-critical traffic (`INV-040`).
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct ObserverMonetaryBudget {
    /// Maximum spend permitted in a single observer session (micro-USD).
    pub per_session_cap_micro_usd: u64,
    /// Maximum site-wide spend permitted per rolling/calendar day (micro-USD).
    pub daily_cap_micro_usd: u64,
    /// Maximum site-wide spend permitted per month (micro-USD).
    pub monthly_cap_micro_usd: u64,
    /// Maximum daily spend permitted for any single camera (micro-USD).
    pub per_camera_daily_cap_micro_usd: u64,
    /// Percentage (`0..=100`) of each cap reserved solely for high-loss/incident-critical calls.
    pub high_loss_reserve_pct: u8,
    /// Cumulative micro-USD spent in the current session.
    pub session_spent_micro_usd: u64,
    /// Cumulative micro-USD spent in the current day.
    pub daily_spent_micro_usd: u64,
    /// Cumulative micro-USD spent in the current month.
    pub monthly_spent_micro_usd: u64,
}

const fn general_pool_ceiling(cap: u64, reserve_pct: u8) -> u64 {
    let pct = if reserve_pct > 100 { 100 } else { reserve_pct };
    let prod = (cap as u128) * (pct as u128);
    let reserve = if prod == 0 {
        0
    } else {
        ((prod - 1) / 100 + 1) as u64
    };
    cap.saturating_sub(reserve)
}

impl ObserverMonetaryBudget {
    /// Validates structural bounds (`high_loss_reserve_pct <= 100`).
    ///
    /// # Errors
    /// Returns [`ObserverContractError::BoundViolation`] if `high_loss_reserve_pct > 100`.
    pub const fn validate(&self) -> Result<(), ObserverContractError> {
        if self.high_loss_reserve_pct > 100 {
            return Err(ObserverContractError::BoundViolation {
                detail: "high_loss_reserve_pct must be in 0..=100",
            });
        }
        Ok(())
    }

    /// Returns `true` when the configured daily cap exceeds the monthly cap (operator config
    /// warning; `try_debit` still enforces the stricter monthly cap fail-closed).
    #[must_use]
    pub const fn daily_exceeds_monthly_warning(&self) -> bool {
        self.daily_cap_micro_usd > self.monthly_cap_micro_usd
    }

    /// Returns `true` when `high_loss_reserve_pct > 0` and at least one of the session, daily, or
    /// monthly pools has reached or entered its high-loss-only reserve band.
    #[must_use]
    pub const fn is_in_high_loss_reserve(&self) -> bool {
        if self.high_loss_reserve_pct == 0 {
            return false;
        }
        let pct = self.high_loss_reserve_pct;
        self.session_spent_micro_usd >= general_pool_ceiling(self.per_session_cap_micro_usd, pct)
            || self.daily_spent_micro_usd >= general_pool_ceiling(self.daily_cap_micro_usd, pct)
            || self.monthly_spent_micro_usd >= general_pool_ceiling(self.monthly_cap_micro_usd, pct)
    }

    /// Atomically checks and debits `cost_micro_usd` from session, daily, and monthly counters.
    ///
    /// - Non-high-loss debits (`is_high_loss == false`, `cost_micro_usd > 0`) cannot spend into
    ///   the `high_loss_reserve_pct` reserve band of any pool.
    /// - High-loss debits (`is_high_loss == true`) may draw down to the full hard cap of each pool.
    /// - On any refusal or overflow, **no** counter is mutated.
    ///
    /// # Errors
    /// Returns [`ObserverContractError::BoundViolation`],
    /// [`ObserverContractError::ArithmeticOverflow`], or [`ObserverContractError::BudgetExceeded`].
    pub fn try_debit(
        &mut self,
        cost_micro_usd: u64,
        is_high_loss: bool,
    ) -> Result<(), ObserverContractError> {
        self.validate()?;
        let next_session = self
            .session_spent_micro_usd
            .checked_add(cost_micro_usd)
            .ok_or(ObserverContractError::ArithmeticOverflow)?;
        let next_daily = self
            .daily_spent_micro_usd
            .checked_add(cost_micro_usd)
            .ok_or(ObserverContractError::ArithmeticOverflow)?;
        let next_monthly = self
            .monthly_spent_micro_usd
            .checked_add(cost_micro_usd)
            .ok_or(ObserverContractError::ArithmeticOverflow)?;

        if next_session > self.per_session_cap_micro_usd {
            return Err(ObserverContractError::BudgetExceeded {
                cap: "per_session_cap_micro_usd",
            });
        }
        if next_daily > self.daily_cap_micro_usd {
            return Err(ObserverContractError::BudgetExceeded {
                cap: "daily_cap_micro_usd",
            });
        }
        if next_monthly > self.monthly_cap_micro_usd {
            return Err(ObserverContractError::BudgetExceeded {
                cap: "monthly_cap_micro_usd",
            });
        }

        if !is_high_loss && self.high_loss_reserve_pct > 0 && cost_micro_usd > 0 {
            let pct = self.high_loss_reserve_pct;
            if next_session > general_pool_ceiling(self.per_session_cap_micro_usd, pct) {
                return Err(ObserverContractError::BudgetExceeded {
                    cap: "session_high_loss_reserve",
                });
            }
            if next_daily > general_pool_ceiling(self.daily_cap_micro_usd, pct) {
                return Err(ObserverContractError::BudgetExceeded {
                    cap: "daily_high_loss_reserve",
                });
            }
            if next_monthly > general_pool_ceiling(self.monthly_cap_micro_usd, pct) {
                return Err(ObserverContractError::BudgetExceeded {
                    cap: "monthly_high_loss_reserve",
                });
            }
        }

        self.session_spent_micro_usd = next_session;
        self.daily_spent_micro_usd = next_daily;
        self.monthly_spent_micro_usd = next_monthly;
        Ok(())
    }
}

impl CanonicalEncode for ObserverMonetaryBudget {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        encoder.u64(self.per_session_cap_micro_usd);
        encoder.u64(self.daily_cap_micro_usd);
        encoder.u64(self.monthly_cap_micro_usd);
        encoder.u64(self.per_camera_daily_cap_micro_usd);
        encoder.u8(self.high_loss_reserve_pct);
        encoder.u64(self.session_spent_micro_usd);
        encoder.u64(self.daily_spent_micro_usd);
        encoder.u64(self.monthly_spent_micro_usd);
    }
}

impl CanonicalDecode for ObserverMonetaryBudget {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        let budget = Self {
            per_session_cap_micro_usd: decoder.u64()?,
            daily_cap_micro_usd: decoder.u64()?,
            monthly_cap_micro_usd: decoder.u64()?,
            per_camera_daily_cap_micro_usd: decoder.u64()?,
            high_loss_reserve_pct: decoder.u8()?,
            session_spent_micro_usd: decoder.u64()?,
            daily_spent_micro_usd: decoder.u64()?,
            monthly_spent_micro_usd: decoder.u64()?,
        };
        budget.validate().map_err(ContractError::from)?;
        Ok(budget)
    }
}
