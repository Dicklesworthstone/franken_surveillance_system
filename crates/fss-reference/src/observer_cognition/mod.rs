#![forbid(unsafe_code)]
//! Derived semantic-observer cognition modules (`SSO-11`).
//!
//! Semantic plane: `"cognition"`. Modules under `observer_cognition` produce strictly derived or
//! vendor-claimed (`PROV-006`) advisory records only — they never attach unredacted pixels, never
//! import effect-plane dispatchers, never grant effect execution authority, never delete protected
//! high-loss possible worlds (`INV-116`), never override calibrated `fss-fusion` lower bounds, and
//! never suppress urgent operator obligations (`ADR-0001`, `NEG-003`).
//!
//! All data representations are pure Rust, zero-Serde (`DEP-AUD-023` / `ADR-0015`), and strictly
//! free of floating-point arithmetic (`f32`/`f64`).

/// Tier-0 pure-Rust local `.fmpk` detector wrapped as a deterministic `PROV-002` observer (`SSO-08`).
pub mod local_fmpk;
/// Deterministic RFC 8446 TLS 1.3 + RFC 6455 WebSocket `span-03` laboratory simulator (`SSO-08`).
pub mod loopback;
/// Canonical bounded observer outcomes retained in the existing evidence ledger (RC26).
pub mod retained;
/// Pixel-free dual-tier `span-02` anytime `budget_ms` adjudicator and hard `INV-116`
/// `WorldEnvelope` invariant guard (`SSO-11`).
pub mod span02_adjudicator;

pub use span02_adjudicator::{
    AdjudicationCallContext, AdjudicationError, AdjudicationMode, AdjudicationOutcome,
    AdjudicationPolicy, AdjudicationState, AnnotatedWorldEnvelope, BudgetOverflowPolicy,
    CoverageWitnessFlag, DEFAULT_ADJUDICATION_CONTRACT_ID, DEFAULT_DEEP_REVIEW_BUDGET_MS,
    DEFAULT_REALTIME_BUDGET_MS, DriftVerdictFlag, INCONCLUSIVE_ABSTAIN_KEY, KnownSafeSignals,
    MAX_ADJUDICATION_BEATS, MAX_ADJUDICATION_HYPOTHESES, MAX_ADJUDICATION_STATE_JSON_BYTES,
    MAX_ADJUDICATION_TRACKS, MAX_ADJUDICATION_ZONES, MAX_AUDIT_JSONL_BYTES, MAX_DAEMON_BUDGET_MS,
    MAX_OPAQUE_TOKEN_LEN, ObserverBeatSummary, OpticalHealthFlag, QUESTION_ID_LEADING_HYPOTHESIS,
    QUESTION_ID_LIKELY_BENIGN_FALSE_ALARM, QUESTION_ID_RECOMMENDED_WAIT_BUCKET,
    QUESTION_ID_URGENCY_TIER, ResolvedAdjudicationBudget, Span02Adjudicator, Span02AdvisoryReport,
    TimeOfDayBucket, TrackKinematicsSummary, URGENCY_TIER_LEVELS, WAIT_BUCKET_KEYS,
    annotate_world_envelope_invariantly, build_adjudication_question_contract, resolve_budget_ms,
    span02_default_capabilities, validate_opaque_token,
};
