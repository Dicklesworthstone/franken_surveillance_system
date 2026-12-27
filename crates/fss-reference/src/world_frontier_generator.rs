#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unreachable))]
//! Material-alternative and adversarial-residual world frontier generator with protected
//! high-loss retention and causal shared-failure-domain accounting (`FSS-245`, `INV-083..116`).
//!
//! Composes directly over:
//! - [`crate::world_envelope_builder::WorldEnvelopeBuilder`] (`FSS-243`) for canonical envelope
//!   construction, validation, and selection witnesses;
//! - [`crate::certified_absence::CertifiedAbsenceObject`] (`FSS-244`) for non-laundered
//!   certified/bounded/uncertified absence preservation; and
//! - [`fss_graph_algorithms::d_separation::CausalDag`] (`FSS-161`) for exact `O(|V| + |E|)`
//!   Bayes-Ball d-separation and multi-sensor shared-failure-domain corroboration accounting.
//!
//! Constitutional guarantees:
//! - Protected high-loss adversarial residuals (`protected == true`, `consequence_severity > 0`)
//!   can NEVER disappear through ranking, model reranking, plausibility sorting, compression, or
//!   `max_material_alternatives` truncation (even when `max_material_alternatives == 0`).
//! - Omission-counterfactual non-domination: a non-protected material alternative that appears in
//!   any active affordance's `unsafe_worlds` is promoted to decision-critical retention so pruning
//!   can NEVER launder an unsafe action into appearing `Robust`.
//! - Shared-failure-domain false corroboration detected via `CausalDag::assess_corroboration_independence`
//!   (either `ConfoundedBySharedDomains` or `UncertifiedPartialView`) automatically injects a
//!   protected high-loss adversarial residual bound to the exact `DSeparationReceipt` digests.
//! - Uncertified absence (`FSS-244`), non-observable/redacted/stale/indeterminate knowledge cells,
//!   conflicted claims, and model-abstention signals automatically generate explicit worlds/residuals
//!   so epistemic gaps never vanish.
//! - Strictly derived cognition (`grants_effect_authority() == false`): generating a world frontier
//!   never grants effect execution authority.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use fss_core::durable::{DurableError, DurableFormat};
use fss_core::{
    ActionAffordance, CanonicalDecode, CanonicalDecoder, CanonicalEncode, CanonicalEncoder,
    ContentDigest, CoverageWitness, KnowledgeCell, KnowledgeState, LedgerAnchor, PossibleWorld,
};
use fss_graph_algorithms::d_separation::{
    CausalDag, CorroborationIndependenceStatus, DSeparationBudget, DSeparationError,
};

use crate::certified_absence::{AbsenceCompleteness, CertifiedAbsenceObject};
use crate::world_envelope_builder::{
    BuiltWorldEnvelope, MAX_MATERIAL_ALTERNATIVES, MAX_PROTECTED_RESIDUALS, WorldCandidate,
    WorldEnvelopeBuilder, WorldEnvelopeBuilderError,
};

/// Durable wire format magic for serialized [`FrontierGenerationReceipt`] snapshots (`FSS-109`).
pub const WORLD_FRONTIER_WIRE_MAGIC: [u8; 8] = *b"FSSFGR01";
/// Wire format version for [`WORLD_FRONTIER_WIRE_MAGIC`].
pub const WORLD_FRONTIER_WIRE_VERSION: u32 = 1;
/// Hard ceiling on serialized wire bytes for one [`FrontierGenerationReceipt`].
pub const MAX_WORLD_FRONTIER_WIRE_BYTES: usize = 1024 * 1024;
/// Hard ceiling on corroboration groups evaluated in a single frontier generation call.
pub const MAX_CORROBORATION_GROUPS: usize = 64;
/// Hard ceiling on model-abstention signals admitted in a single frontier generation call.
pub const MAX_ABSTENTION_SIGNALS: usize = 64;
/// Hard ceiling on candidate worlds inspected in a single frontier generation call.
pub const MAX_CANDIDATE_EVALUATIONS: usize = 512;

/// Internal canonical digest domain for [`FrontierGenerationReceipt`].
const WORLD_FRONTIER_RECEIPT_DOMAIN: &str = "world_frontier_generator.receipt.v1";

/// Typed reason why a possible world or adversarial residual was synthesized or retained.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum WorldSynthesisKind {
    /// Caller-supplied material alternative world.
    CallerMaterialAlternative,
    /// Caller-supplied protected high-loss adversarial residual.
    CallerAdversarialResidual,
    /// Synthesized protected residual for a `CausalDag`-proven confounded shared failure domain.
    SharedFailureDomainConfounded,
    /// Synthesized protected residual for an uncertified partial causal view (`DSeparatedOnPartialView`).
    SharedFailureDomainPartialView,
    /// Synthesized protected residual for an uncertified `FSS-244` absence object.
    UncertifiedAbsenceResidual,
    /// Synthesized protected residual for a `NotObservable`, `Redacted`, `Stale`, or `Indeterminate` cell.
    EpistemicGapResidual,
    /// Synthesized material alternative preserving a `Conflicted` claim branch.
    ConflictAlternative,
    /// Synthesized protected residual for model abstention or recall/optical floor degradation.
    ModelAbstentionResidual,
    /// Caller non-protected alternative promoted because omitting it would alter action safety.
    DecisionCriticalActionSafetyPromotion,
}

impl WorldSynthesisKind {
    /// Stable lowercase identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CallerMaterialAlternative => "caller_material_alternative",
            Self::CallerAdversarialResidual => "caller_adversarial_residual",
            Self::SharedFailureDomainConfounded => "shared_failure_domain_confounded",
            Self::SharedFailureDomainPartialView => "shared_failure_domain_partial_view",
            Self::UncertifiedAbsenceResidual => "uncertified_absence_residual",
            Self::EpistemicGapResidual => "epistemic_gap_residual",
            Self::ConflictAlternative => "conflict_alternative",
            Self::ModelAbstentionResidual => "model_abstention_residual",
            Self::DecisionCriticalActionSafetyPromotion => {
                "decision_critical_action_safety_promotion"
            }
        }
    }

    const fn wire_tag(self) -> u8 {
        match self {
            Self::CallerMaterialAlternative => 1,
            Self::CallerAdversarialResidual => 2,
            Self::SharedFailureDomainConfounded => 3,
            Self::SharedFailureDomainPartialView => 4,
            Self::UncertifiedAbsenceResidual => 5,
            Self::EpistemicGapResidual => 6,
            Self::ConflictAlternative => 7,
            Self::ModelAbstentionResidual => 8,
            Self::DecisionCriticalActionSafetyPromotion => 9,
        }
    }

    fn from_wire_tag(tag: u8) -> Result<Self, WorldFrontierError> {
        match tag {
            1 => Ok(Self::CallerMaterialAlternative),
            2 => Ok(Self::CallerAdversarialResidual),
            3 => Ok(Self::SharedFailureDomainConfounded),
            4 => Ok(Self::SharedFailureDomainPartialView),
            5 => Ok(Self::UncertifiedAbsenceResidual),
            6 => Ok(Self::EpistemicGapResidual),
            7 => Ok(Self::ConflictAlternative),
            8 => Ok(Self::ModelAbstentionResidual),
            9 => Ok(Self::DecisionCriticalActionSafetyPromotion),
            other => Err(WorldFrontierError::Durable(format!(
                "invalid WorldSynthesisKind wire tag: {other}"
            ))),
        }
    }
}

/// Multi-sensor corroboration claim group checked against a pinned `FSS-161` [`CausalDag`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CorroborationGroup {
    /// Stable group identifier (e.g. `corrob:north-perimeter`).
    pub group_id: String,
    /// Claim IDs asserted as corroborated by `sensor_node_ids`.
    pub claim_ids: BTreeSet<String>,
    /// Distinct causal DAG sensor nodes (`sensor/<id>`) asserted as independent evidence.
    pub sensor_node_ids: Vec<String>,
    /// Conditioned DAG nodes (e.g. observed telemetry or collider nodes).
    pub conditioned_node_ids: Vec<String>,
    /// Consequence severity (`1..=5`) if false corroboration is ignored.
    pub consequence_severity: u8,
    /// Safety/verification clamp IDs required while shared-mode risk remains unresolved.
    pub required_clamp_ids: BTreeSet<String>,
}

/// Explicit model-abstention, recall-floor, or optical-degradation signal requiring a protected
/// adversarial residual so low-confidence/abstained perception is never treated as benign.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ModelAbstentionSignal {
    /// Stable signal or model execution identifier.
    pub signal_id: String,
    /// Model generation digest pinning the abstaining model.
    pub model_generation_digest: ContentDigest,
    /// Affected spatial/logical scope identifiers.
    pub affected_scopes: BTreeSet<String>,
    /// Human- and machine-readable reason for abstention or floor breach.
    pub reason: String,
    /// Consequence severity (`1..=5`, coerced to at least `3` for protected retention).
    pub consequence_severity: u8,
    /// Safety clamp IDs required until independent corroboration or inspection resolves the signal.
    pub required_clamp_ids: BTreeSet<String>,
}

/// Accounting record produced by running `FSS-161` [`CausalDag::assess_corroboration_independence`]
/// over one [`CorroborationGroup`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SharedFailureDomainAccount {
    /// Corroboration group identifier.
    pub group_id: String,
    /// Non-collapsed corroboration independence verdict (`independent`, `partial_view`, `confounded`).
    pub independence_status: String,
    /// Common-cause failure-domain fork nodes discovered by Bayes-Ball d-separation.
    pub shared_fork_causes: BTreeSet<String>,
    /// Sealed `FSS-161` `DSeparationReceipt` digests backing every pairwise sensor check.
    pub d_separation_receipt_digests: Vec<ContentDigest>,
    /// Total dominant graph operations charged for this group.
    pub operations_used: u64,
    /// Synthesized protected residual world ID if independence was NOT certified (`None` iff certified).
    pub synthesized_residual_id: Option<String>,
}

/// Record of one non-protected, non-decision-critical alternative omitted under cardinality bounds.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OmittedAlternativeRecord {
    /// Omitted world identity.
    pub world_id: String,
    /// Plausibility score in basis points (`0..=10_000`).
    pub plausibility_bps: u16,
    /// Consequence severity (`0..=5`).
    pub consequence_severity: u8,
    /// Deterministic stop/pruning explanation.
    pub reason: String,
    /// Confirmed true: no active affordance listed `world_id` in `unsafe_worlds`.
    pub verified_action_safety_invariant: bool,
}

/// Bounded resource and cancellation envelope governing frontier generation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FrontierGenerationBudget {
    /// Maximum non-protected material alternatives retained (protected residuals are NEVER pruned).
    pub max_material_alternatives: usize,
    /// Maximum total candidate evaluations permitted before failing closed.
    pub max_candidate_evaluations: usize,
    /// Dominant graph operations budget for `FSS-161` causal d-separation checks.
    pub d_separation_budget: DSeparationBudget,
    /// Cooperative cancellation flag checked before and during every generation phase.
    pub cancelled: bool,
}

impl Default for FrontierGenerationBudget {
    fn default() -> Self {
        Self {
            max_material_alternatives: MAX_MATERIAL_ALTERNATIVES,
            max_candidate_evaluations: MAX_CANDIDATE_EVALUATIONS,
            d_separation_budget: DSeparationBudget::ceiling(),
            cancelled: false,
        }
    }
}

/// Fail-closed errors returned by [`WorldFrontierGenerator`] and durable receipt codecs.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum WorldFrontierError {
    /// Cooperative cancellation observed cleanly; zero partial frontier emitted.
    Cancelled,
    /// Invalid or empty identifier or malformed input parameter.
    InvalidInput(String),
    /// Configured candidate, corroboration-group, abstention-signal, or protected-residual ceiling exceeded.
    BudgetExceeded {
        /// Dimension name whose ceiling was breached.
        dimension: String,
        /// Observed count or operations.
        observed: usize,
        /// Hard maximum allowed.
        maximum: usize,
    },
    /// Underlying `FSS-161` causal d-separation refusal (cycle, budget, unauthorized, cancel).
    CausalAnalysis(DSeparationError),
    /// Underlying `FSS-243` `WorldEnvelopeBuilder` refusal.
    EnvelopeBuilder(WorldEnvelopeBuilderError),
    /// Durable wire encoding/decoding or digest verification failure (`FSS-109`).
    Durable(String),
    /// Independent scalar oracle detected an invariant violation (defensive fail-closed guard).
    OracleInvariantViolation(String),
}

impl fmt::Display for WorldFrontierError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cancelled => write!(f, "world frontier generation cancelled cleanly"),
            Self::InvalidInput(msg) => write!(f, "invalid world frontier input: {msg}"),
            Self::BudgetExceeded {
                dimension,
                observed,
                maximum,
            } => write!(
                f,
                "world frontier budget exceeded for {dimension}: {observed} > {maximum}"
            ),
            Self::CausalAnalysis(err) => write!(f, "causal d-separation analysis error: {err}"),
            Self::EnvelopeBuilder(err) => write!(f, "world envelope builder error: {err}"),
            Self::Durable(msg) => write!(f, "world frontier durable codec error: {msg}"),
            Self::OracleInvariantViolation(msg) => {
                write!(f, "world frontier scalar oracle invariant violation: {msg}")
            }
        }
    }
}

impl std::error::Error for WorldFrontierError {}

impl From<DSeparationError> for WorldFrontierError {
    fn from(value: DSeparationError) -> Self {
        match value {
            DSeparationError::Cancelled => Self::Cancelled,
            other => Self::CausalAnalysis(other),
        }
    }
}

impl From<WorldEnvelopeBuilderError> for WorldFrontierError {
    fn from(value: WorldEnvelopeBuilderError) -> Self {
        Self::EnvelopeBuilder(value)
    }
}

impl From<DurableError> for WorldFrontierError {
    fn from(value: DurableError) -> Self {
        Self::Durable(value.to_string())
    }
}

/// Sealed, deterministic receipt summarizing frontier generation, shared-failure-domain
/// accounting, protected-residual retention, and omission-counterfactual checks (`FSS-245`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FrontierGenerationReceipt {
    /// Wire format version (`WORLD_FRONTIER_WIRE_VERSION`).
    pub format_version: u32,
    /// Objective identity.
    pub objective_id: String,
    /// Exact evidence anchor pinned to the generated frontier.
    pub anchor: LedgerAnchor,
    /// Exact validated `WorldEnvelope::envelope_digest()`.
    pub envelope_digest: ContentDigest,
    /// Exact `WorldEnvelopeSelectionWitness::witness_digest`.
    pub selection_witness_digest: ContentDigest,
    /// Provenance classification for every retained world ID (`world_id -> WorldSynthesisKind`).
    pub world_provenance: BTreeMap<String, WorldSynthesisKind>,
    /// Required clamp IDs attached to protected adversarial residuals (`world_id -> clamps`).
    pub residual_required_clamps: BTreeMap<String, BTreeSet<String>>,
    /// Explicit shared-failure-domain causal accounting entries in canonical `group_id` order.
    pub shared_failure_accounts: Vec<SharedFailureDomainAccount>,
    /// Non-protected, non-decision-critical alternatives omitted under cardinality bounds.
    pub omitted_alternatives: Vec<OmittedAlternativeRecord>,
    /// Total protected adversarial residuals retained (guaranteed zero dropped).
    pub protected_residual_count: usize,
    /// Total decision-critical action-safety promotions applied to protect affordance soundness.
    pub action_safety_promotion_count: usize,
    /// Canonical SHA-256 receipt digest sealing every field above.
    pub receipt_digest: ContentDigest,
}

impl FrontierGenerationReceipt {
    /// Frontier generation is strictly derived cognition and NEVER grants effect authority.
    #[must_use]
    pub const fn grants_effect_authority(&self) -> bool {
        false
    }

    /// Recomputes the canonical SHA-256 receipt digest from all substantive fields.
    #[must_use]
    pub fn recompute_digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text(WORLD_FRONTIER_RECEIPT_DOMAIN);
        enc.u32(self.format_version);
        enc.text(&self.objective_id);
        self.anchor.encode_canonical(&mut enc);
        enc.digest(self.envelope_digest);
        enc.digest(self.selection_witness_digest);
        enc.u64(self.world_provenance.len() as u64);
        for (wid, kind) in &self.world_provenance {
            enc.text(wid);
            enc.u8(kind.wire_tag());
        }
        enc.u64(self.residual_required_clamps.len() as u64);
        for (wid, clamps) in &self.residual_required_clamps {
            enc.text(wid);
            enc.u64(clamps.len() as u64);
            for clamp in clamps {
                enc.text(clamp);
            }
        }
        enc.u64(self.shared_failure_accounts.len() as u64);
        for acc in &self.shared_failure_accounts {
            enc.text(&acc.group_id);
            enc.text(&acc.independence_status);
            enc.u64(acc.shared_fork_causes.len() as u64);
            for cause in &acc.shared_fork_causes {
                enc.text(cause);
            }
            enc.u64(acc.d_separation_receipt_digests.len() as u64);
            for d in &acc.d_separation_receipt_digests {
                enc.digest(*d);
            }
            enc.u64(acc.operations_used);
            match &acc.synthesized_residual_id {
                Some(id) => {
                    enc.u8(1);
                    enc.text(id);
                }
                None => enc.u8(0),
            }
        }
        enc.u64(self.omitted_alternatives.len() as u64);
        for om in &self.omitted_alternatives {
            enc.text(&om.world_id);
            enc.u32(u32::from(om.plausibility_bps));
            enc.u8(om.consequence_severity);
            enc.text(&om.reason);
            enc.bool(om.verified_action_safety_invariant);
        }
        enc.u64(self.protected_residual_count as u64);
        enc.u64(self.action_safety_promotion_count as u64);
        ContentDigest::sha256(&enc.finish())
    }

    /// Serializes this receipt into bounded, checksummed `FSSFGR01` v1 wire bytes (`FSS-109`).
    pub fn to_wire_bytes(&self) -> Result<Vec<u8>, WorldFrontierError> {
        let mut enc = CanonicalEncoder::new();
        enc.u32(self.format_version);
        enc.text(&self.objective_id);
        self.anchor.encode_canonical(&mut enc);
        enc.digest(self.envelope_digest);
        enc.digest(self.selection_witness_digest);
        enc.u64(self.world_provenance.len() as u64);
        for (wid, kind) in &self.world_provenance {
            enc.text(wid);
            enc.u8(kind.wire_tag());
        }
        enc.u64(self.residual_required_clamps.len() as u64);
        for (wid, clamps) in &self.residual_required_clamps {
            enc.text(wid);
            enc.u64(clamps.len() as u64);
            for clamp in clamps {
                enc.text(clamp);
            }
        }
        enc.u64(self.shared_failure_accounts.len() as u64);
        for acc in &self.shared_failure_accounts {
            enc.text(&acc.group_id);
            enc.text(&acc.independence_status);
            enc.u64(acc.shared_fork_causes.len() as u64);
            for cause in &acc.shared_fork_causes {
                enc.text(cause);
            }
            enc.u64(acc.d_separation_receipt_digests.len() as u64);
            for d in &acc.d_separation_receipt_digests {
                enc.digest(*d);
            }
            enc.u64(acc.operations_used);
            match &acc.synthesized_residual_id {
                Some(id) => {
                    enc.u8(1);
                    enc.text(id);
                }
                None => enc.u8(0),
            }
        }
        enc.u64(self.omitted_alternatives.len() as u64);
        for om in &self.omitted_alternatives {
            enc.text(&om.world_id);
            enc.u32(u32::from(om.plausibility_bps));
            enc.u8(om.consequence_severity);
            enc.text(&om.reason);
            enc.bool(om.verified_action_safety_invariant);
        }
        enc.u64(self.protected_residual_count as u64);
        enc.u64(self.action_safety_promotion_count as u64);
        enc.digest(self.receipt_digest);

        let payload = enc.finish();
        if payload.len() > MAX_WORLD_FRONTIER_WIRE_BYTES {
            return Err(WorldFrontierError::BudgetExceeded {
                dimension: "wire_bytes".to_owned(),
                observed: payload.len(),
                maximum: MAX_WORLD_FRONTIER_WIRE_BYTES,
            });
        }
        let fmt = DurableFormat::canonical(
            &WORLD_FRONTIER_WIRE_MAGIC,
            WORLD_FRONTIER_WIRE_VERSION,
            MAX_WORLD_FRONTIER_WIRE_BYTES,
        );
        Ok(fmt.encode(&payload)?)
    }

    /// Decodes and verifies a bounded `FSSFGR01` v1 receipt, failing closed on corruption or tamper.
    pub fn from_wire_bytes(bytes: &[u8]) -> Result<Self, WorldFrontierError> {
        if bytes.len() > MAX_WORLD_FRONTIER_WIRE_BYTES + 64 {
            return Err(WorldFrontierError::BudgetExceeded {
                dimension: "wire_bytes".to_owned(),
                observed: bytes.len(),
                maximum: MAX_WORLD_FRONTIER_WIRE_BYTES,
            });
        }
        let fmt = DurableFormat::canonical(
            &WORLD_FRONTIER_WIRE_MAGIC,
            WORLD_FRONTIER_WIRE_VERSION,
            MAX_WORLD_FRONTIER_WIRE_BYTES,
        );
        let frame = fmt.decode(bytes)?;
        let mut dec = CanonicalDecoder::new(frame.payload());
        let format_version = dec
            .u32()
            .map_err(|e| WorldFrontierError::Durable(e.to_string()))?;
        if format_version != WORLD_FRONTIER_WIRE_VERSION {
            return Err(WorldFrontierError::Durable(format!(
                "unsupported FrontierGenerationReceipt wire version: {format_version}"
            )));
        }
        let objective_id = dec
            .text()
            .map_err(|e| WorldFrontierError::Durable(e.to_string()))?
            .to_owned();
        let anchor = LedgerAnchor::decode_canonical(&mut dec)
            .map_err(|e| WorldFrontierError::Durable(e.to_string()))?;
        let envelope_digest = dec
            .digest()
            .map_err(|e| WorldFrontierError::Durable(e.to_string()))?;
        let selection_witness_digest = dec
            .digest()
            .map_err(|e| WorldFrontierError::Durable(e.to_string()))?;

        let prov_len = usize::try_from(
            dec.u64()
                .map_err(|e| WorldFrontierError::Durable(e.to_string()))?,
        )
        .map_err(|_| WorldFrontierError::Durable("world_provenance count overflow".to_owned()))?;
        if prov_len > MAX_CANDIDATE_EVALUATIONS {
            return Err(WorldFrontierError::BudgetExceeded {
                dimension: "world_provenance".to_owned(),
                observed: prov_len,
                maximum: MAX_CANDIDATE_EVALUATIONS,
            });
        }
        let mut world_provenance = BTreeMap::new();
        for _ in 0..prov_len {
            let wid = dec
                .text()
                .map_err(|e| WorldFrontierError::Durable(e.to_string()))?
                .to_owned();
            let tag = dec
                .u8()
                .map_err(|e| WorldFrontierError::Durable(e.to_string()))?;
            world_provenance.insert(wid, WorldSynthesisKind::from_wire_tag(tag)?);
        }

        let clamps_len = usize::try_from(
            dec.u64()
                .map_err(|e| WorldFrontierError::Durable(e.to_string()))?,
        )
        .map_err(|_| WorldFrontierError::Durable("clamps count overflow".to_owned()))?;
        if clamps_len > MAX_PROTECTED_RESIDUALS {
            return Err(WorldFrontierError::BudgetExceeded {
                dimension: "residual_required_clamps".to_owned(),
                observed: clamps_len,
                maximum: MAX_PROTECTED_RESIDUALS,
            });
        }
        let mut residual_required_clamps = BTreeMap::new();
        for _ in 0..clamps_len {
            let wid = dec
                .text()
                .map_err(|e| WorldFrontierError::Durable(e.to_string()))?
                .to_owned();
            let n = usize::try_from(
                dec.u64()
                    .map_err(|e| WorldFrontierError::Durable(e.to_string()))?,
            )
            .map_err(|_| WorldFrontierError::Durable("clamp set overflow".to_owned()))?;
            if n > 256 {
                return Err(WorldFrontierError::BudgetExceeded {
                    dimension: "clamp_set".to_owned(),
                    observed: n,
                    maximum: 256,
                });
            }
            let mut set = BTreeSet::new();
            for _ in 0..n {
                set.insert(
                    dec.text()
                        .map_err(|e| WorldFrontierError::Durable(e.to_string()))?
                        .to_owned(),
                );
            }
            residual_required_clamps.insert(wid, set);
        }

        let acc_len = usize::try_from(
            dec.u64()
                .map_err(|e| WorldFrontierError::Durable(e.to_string()))?,
        )
        .map_err(|_| WorldFrontierError::Durable("accounts count overflow".to_owned()))?;
        if acc_len > MAX_CORROBORATION_GROUPS {
            return Err(WorldFrontierError::BudgetExceeded {
                dimension: "shared_failure_accounts".to_owned(),
                observed: acc_len,
                maximum: MAX_CORROBORATION_GROUPS,
            });
        }
        let mut shared_failure_accounts = Vec::with_capacity(acc_len);
        for _ in 0..acc_len {
            let group_id = dec
                .text()
                .map_err(|e| WorldFrontierError::Durable(e.to_string()))?
                .to_owned();
            let independence_status = dec
                .text()
                .map_err(|e| WorldFrontierError::Durable(e.to_string()))?
                .to_owned();
            let fc_len = usize::try_from(
                dec.u64()
                    .map_err(|e| WorldFrontierError::Durable(e.to_string()))?,
            )
            .map_err(|_| WorldFrontierError::Durable("fork_causes overflow".to_owned()))?;
            if fc_len > 256 {
                return Err(WorldFrontierError::BudgetExceeded {
                    dimension: "shared_fork_causes".to_owned(),
                    observed: fc_len,
                    maximum: 256,
                });
            }
            let mut shared_fork_causes = BTreeSet::new();
            for _ in 0..fc_len {
                shared_fork_causes.insert(
                    dec.text()
                        .map_err(|e| WorldFrontierError::Durable(e.to_string()))?
                        .to_owned(),
                );
            }
            let dig_len = usize::try_from(
                dec.u64()
                    .map_err(|e| WorldFrontierError::Durable(e.to_string()))?,
            )
            .map_err(|_| WorldFrontierError::Durable("receipt digests overflow".to_owned()))?;
            if dig_len > 1024 {
                return Err(WorldFrontierError::BudgetExceeded {
                    dimension: "d_separation_receipt_digests".to_owned(),
                    observed: dig_len,
                    maximum: 1024,
                });
            }
            let mut d_separation_receipt_digests = Vec::with_capacity(dig_len);
            for _ in 0..dig_len {
                d_separation_receipt_digests.push(
                    dec.digest()
                        .map_err(|e| WorldFrontierError::Durable(e.to_string()))?,
                );
            }
            let operations_used = dec
                .u64()
                .map_err(|e| WorldFrontierError::Durable(e.to_string()))?;
            let synthesized_residual_id = match dec
                .u8()
                .map_err(|e| WorldFrontierError::Durable(e.to_string()))?
            {
                0 => None,
                1 => Some(
                    dec.text()
                        .map_err(|e| WorldFrontierError::Durable(e.to_string()))?
                        .to_owned(),
                ),
                other => {
                    return Err(WorldFrontierError::Durable(format!(
                        "invalid option tag for synthesized_residual_id: {other}"
                    )));
                }
            };
            shared_failure_accounts.push(SharedFailureDomainAccount {
                group_id,
                independence_status,
                shared_fork_causes,
                d_separation_receipt_digests,
                operations_used,
                synthesized_residual_id,
            });
        }

        let om_len = usize::try_from(
            dec.u64()
                .map_err(|e| WorldFrontierError::Durable(e.to_string()))?,
        )
        .map_err(|_| WorldFrontierError::Durable("omitted count overflow".to_owned()))?;
        if om_len > MAX_CANDIDATE_EVALUATIONS {
            return Err(WorldFrontierError::BudgetExceeded {
                dimension: "omitted_alternatives".to_owned(),
                observed: om_len,
                maximum: MAX_CANDIDATE_EVALUATIONS,
            });
        }
        let mut omitted_alternatives = Vec::with_capacity(om_len);
        for _ in 0..om_len {
            let world_id = dec
                .text()
                .map_err(|e| WorldFrontierError::Durable(e.to_string()))?
                .to_owned();
            let plausibility_bps = u16::try_from(
                dec.u32()
                    .map_err(|e| WorldFrontierError::Durable(e.to_string()))?,
            )
            .map_err(|_| {
                WorldFrontierError::Durable("plausibility_bps out of u16 range".to_owned())
            })?;
            let consequence_severity = dec
                .u8()
                .map_err(|e| WorldFrontierError::Durable(e.to_string()))?;
            let reason = dec
                .text()
                .map_err(|e| WorldFrontierError::Durable(e.to_string()))?
                .to_owned();
            let verified_action_safety_invariant = dec
                .bool()
                .map_err(|e| WorldFrontierError::Durable(e.to_string()))?;
            omitted_alternatives.push(OmittedAlternativeRecord {
                world_id,
                plausibility_bps,
                consequence_severity,
                reason,
                verified_action_safety_invariant,
            });
        }

        let protected_residual_count = usize::try_from(
            dec.u64()
                .map_err(|e| WorldFrontierError::Durable(e.to_string()))?,
        )
        .map_err(|_| WorldFrontierError::Durable("protected_residual_count overflow".to_owned()))?;
        let action_safety_promotion_count = usize::try_from(
            dec.u64()
                .map_err(|e| WorldFrontierError::Durable(e.to_string()))?,
        )
        .map_err(|_| {
            WorldFrontierError::Durable("action_safety_promotion_count overflow".to_owned())
        })?;
        let receipt_digest = dec
            .digest()
            .map_err(|e| WorldFrontierError::Durable(e.to_string()))?;
        dec.ensure_finished()
            .map_err(|e| WorldFrontierError::Durable(e.to_string()))?;

        let receipt = Self {
            format_version,
            objective_id,
            anchor,
            envelope_digest,
            selection_witness_digest,
            world_provenance,
            residual_required_clamps,
            shared_failure_accounts,
            omitted_alternatives,
            protected_residual_count,
            action_safety_promotion_count,
            receipt_digest,
        };
        if receipt.recompute_digest() != receipt.receipt_digest {
            return Err(WorldFrontierError::Durable(
                "FrontierGenerationReceipt canonical digest mismatch".to_owned(),
            ));
        }
        Ok(receipt)
    }
}

/// Complete generated world frontier combining the validated `FSS-243` [`BuiltWorldEnvelope`]
/// and the `FSS-245` [`FrontierGenerationReceipt`].
#[derive(Clone, Debug, PartialEq)]
pub struct GeneratedWorldFrontier {
    /// Validated `FSS-243` envelope with certified absences, shared-failure alerts, and witnesses.
    pub built: BuiltWorldEnvelope,
    /// Sealed `FSS-245` frontier generation receipt with provenance, clamps, causal accounting,
    /// and omission records.
    pub receipt: FrontierGenerationReceipt,
}

impl GeneratedWorldFrontier {
    /// Derived cognition only; never grants effect execution authority.
    #[must_use]
    pub const fn grants_effect_authority(&self) -> bool {
        false
    }

    /// Exports this generated frontier as canonical JSON string conforming to
    /// `schemas/agent_world_envelope.v1.json`.
    #[must_use]
    pub fn to_world_envelope_schema_json(&self) -> String {
        fn esc(s: &str) -> String {
            let mut out = String::with_capacity(s.len() + 2);
            out.push('"');
            for ch in s.chars() {
                match ch {
                    '"' => out.push_str("\\\""),
                    '\\' => out.push_str("\\\\"),
                    '\n' => out.push_str("\\n"),
                    '\r' => out.push_str("\\r"),
                    '\t' => out.push_str("\\t"),
                    c if c.is_control() => out.push_str(&format!("\\u{:04x}", c as u32)),
                    c => out.push(c),
                }
            }
            out.push('"');
            out
        }
        fn str_arr<'a>(items: impl IntoIterator<Item = &'a str>) -> String {
            let parts: Vec<String> = items.into_iter().map(esc).collect();
            format!("[{}]", parts.join(","))
        }
        fn consequence_label(sev: u8) -> &'static str {
            match sev {
                0 => "negligible",
                1 => "low",
                2 => "moderate",
                3..=4 => "high",
                _ => "critical",
            }
        }
        fn residual_loss_label(sev: u8) -> &'static str {
            match sev {
                0..=1 => "low",
                2 => "moderate",
                3..=4 => "high",
                _ => "critical",
            }
        }

        let env = &self.built.envelope;
        let anchor_json = format!(
            "{{\"schema\":\"fss.evidence_anchor.v1\",\"deploymentId\":{},\"observationEpoch\":{},\"capsuleSequence\":{},\"authorityRoot\":{},\"deviceGeneration\":\"gen:device:anchor\",\"streamGeneration\":\"gen:stream:anchor\",\"schemaEpoch\":{},\"policyEpoch\":{},\"adapterEpoch\":{},\"modelGeneration\":null,\"calibrationGeneration\":null,\"graphGeneration\":null,\"searchGeneration\":null,\"privacyEpoch\":{}}}",
            esc(&env.anchor.site_lineage),
            env.anchor.ledger_epoch,
            env.anchor.commit_sequence,
            esc(&env.anchor.state_root.to_string()),
            env.anchor.schema_epoch,
            env.anchor.policy_epoch,
            env.anchor.adapter_registry_epoch,
            env.anchor.privacy_epoch,
        );

        let abs_items: Vec<String> = self
            .built
            .certified_absences
            .iter()
            .map(|a| {
                let valid_until = match a.validity.valid_until_ns {
                    Some(v) => v.to_string(),
                    None => "null".to_owned(),
                };
                format!(
                    "{{\"absenceId\":{},\"predicate\":{},\"domain\":{},\"interval\":{{\"startNs\":{},\"endNs\":{}}},\"coverageWitnessIds\":{},\"validUntilNs\":{},\"completeness\":{}}}",
                    esc(&a.domain_spec.absence_id),
                    esc(&a.domain_spec.predicate),
                    esc(&a.domain_spec.domain),
                    a.domain_spec.interval_start_ns,
                    a.domain_spec.interval_end_ns,
                    str_arr(a.coverage_witness_ids.iter().map(String::as_str)),
                    valid_until,
                    esc(a.completeness.as_str()),
                )
            })
            .collect();

        let alt_items: Vec<String> = env
            .alternatives
            .iter()
            .map(|w| {
                let handles: Vec<String> =
                    w.evidence.iter().map(|d| format!("ev:{d}")).collect();
                let disc_ids: Vec<&str> = self
                    .built
                    .discriminator_affordance_ids
                    .iter()
                    .map(String::as_str)
                    .collect();
                format!(
                    "{{\"worldId\":{},\"summary\":{},\"plausibility\":\"possible\",\"consequenceClass\":{},\"compatibleClaimIds\":{},\"contradictionIds\":[],\"assumptionIds\":[],\"evidenceHandles\":{},\"discriminatorAffordanceIds\":{},\"invalidators\":[\"new_evidence_at_next_anchor\"]}}",
                    esc(&w.world_id),
                    esc(&w.description),
                    esc(consequence_label(w.consequence_severity)),
                    str_arr(w.claim_ids.iter().map(String::as_str)),
                    str_arr(handles.iter().map(String::as_str)),
                    str_arr(disc_ids),
                )
            })
            .collect();

        let res_items: Vec<String> = env
            .adversarial_residuals
            .iter()
            .map(|w| {
                let clamps: Vec<&str> = self
                    .receipt
                    .residual_required_clamps
                    .get(&w.world_id)
                    .map(|s| s.iter().map(String::as_str).collect())
                    .unwrap_or_default();
                let scopes: Vec<&str> = if w.claim_ids.is_empty() {
                    vec![env.anchor.site_lineage.as_str()]
                } else {
                    w.claim_ids.iter().map(String::as_str).collect()
                };
                format!(
                    "{{\"residualId\":{},\"summary\":{},\"protectedLossClass\":{},\"whyNotRuledOut\":[{}],\"affectedScopes\":{},\"bestAvailableDiscriminatorIds\":{},\"requiredClampIds\":{}}}",
                    esc(&w.world_id),
                    esc(&w.description),
                    esc(residual_loss_label(w.consequence_severity)),
                    esc(&w.description),
                    str_arr(scopes),
                    str_arr(self.built.discriminator_affordance_ids.iter().map(String::as_str)),
                    str_arr(clamps),
                )
            })
            .collect();

        let unres_items: Vec<String> = self
            .built
            .unresolved_dimensions
            .iter()
            .enumerate()
            .map(|(idx, dim)| {
                let kstate = if dim.starts_with("conflicted:") {
                    "conflicted"
                } else if dim.starts_with("stale:") {
                    "stale"
                } else if dim.starts_with("redacted:") {
                    "redacted"
                } else if dim.starts_with("indeterminate:") {
                    "indeterminate"
                } else if dim.starts_with("estimated:") {
                    "estimated"
                } else if dim.starts_with("not_observable:") {
                    "not_observable"
                } else {
                    "unknown"
                };
                format!(
                    "{{\"dimensionId\":{},\"question\":{},\"knowledgeState\":{},\"decisionImpact\":\"high\",\"evidenceHandles\":[],\"discriminatorAffordanceIds\":{}}}",
                    esc(&format!("dim:{idx:03}")),
                    esc(dim),
                    esc(kstate),
                    str_arr(self.built.discriminator_affordance_ids.iter().map(String::as_str)),
                )
            })
            .collect();

        let sw = &self.built.selection_witness;
        let sel_json = format!(
            "{{\"candidateWorldCount\":{},\"retainedWorldCount\":{},\"dominatedWorldCount\":{},\"protectedResidualCount\":{},\"stopReason\":{},\"decisionPathDigest\":{}}}",
            sw.candidate_world_count,
            sw.retained_world_count,
            sw.dominated_world_count,
            sw.protected_residual_count,
            esc(&sw.stop_reason),
            esc(&sw.witness_digest.to_string()),
        );

        let cov_handles: Vec<String> = env
            .coverage_boundary_handles
            .iter()
            .map(|h| h.replace("fss://", "cov:"))
            .collect();

        format!(
            "{{\"schema\":\"fss.agent_world_envelope.v1\",\"envelopeId\":{},\"objectiveId\":{},\"anchor\":{},\"nominalClaimIds\":{},\"certifiedCoreClaimIds\":{},\"certifiedAbsences\":[{}],\"materialAlternativeWorlds\":[{}],\"adversarialResiduals\":[{}],\"commonInvariants\":{},\"unresolvedDimensions\":[{}],\"collapseAffordanceIds\":{},\"coverageBoundaryHandles\":{},\"selectionWitness\":{},\"digest\":{}}}",
            esc(&env.envelope_id),
            esc(&env.objective_id),
            anchor_json,
            str_arr(env.nominal_claim_ids.iter().map(String::as_str)),
            str_arr(env.certified_core_claim_ids.iter().map(String::as_str)),
            abs_items.join(","),
            alt_items.join(","),
            res_items.join(","),
            str_arr(env.common_invariants.iter().map(String::as_str)),
            unres_items.join(","),
            str_arr(
                self.built
                    .discriminator_affordance_ids
                    .iter()
                    .map(String::as_str)
            ),
            str_arr(cov_handles.iter().map(String::as_str)),
            sel_json,
            esc(&self.built.envelope_digest.to_string()),
        )
    }
}

/// Deterministic builder for `FSS-245` material-alternative and adversarial-residual generation.
#[derive(Clone, Debug)]
pub struct WorldFrontierGenerator<'a> {
    objective_id: String,
    anchor: LedgerAnchor,
    budget: FrontierGenerationBudget,
    causal_dag: Option<&'a CausalDag>,
    cells: Vec<KnowledgeCell>,
    coverage_witnesses: Vec<CoverageWitness>,
    certified_absences: Vec<CertifiedAbsenceObject>,
    declared_absence_domains: BTreeSet<String>,
    corroboration_groups: Vec<CorroborationGroup>,
    abstention_signals: Vec<ModelAbstentionSignal>,
    candidates: Vec<WorldCandidate>,
    affordances: Vec<ActionAffordance>,
    common_invariants: BTreeSet<String>,
}

impl<'a> WorldFrontierGenerator<'a> {
    /// Creates a new frontier generator pinned to one `objective_id` and exact `anchor`.
    pub fn new(
        objective_id: impl Into<String>,
        anchor: LedgerAnchor,
    ) -> Result<Self, WorldFrontierError> {
        let objective_id = objective_id.into();
        if objective_id.trim().is_empty()
            || objective_id.len() > 256
            || objective_id.bytes().any(|b| b.is_ascii_control())
        {
            return Err(WorldFrontierError::InvalidInput(format!(
                "invalid objective_id: {objective_id:?}"
            )));
        }
        if anchor.site_lineage.trim().is_empty() {
            return Err(WorldFrontierError::InvalidInput(
                "anchor.site_lineage must not be empty".to_owned(),
            ));
        }
        Ok(Self {
            objective_id,
            anchor,
            budget: FrontierGenerationBudget::default(),
            causal_dag: None,
            cells: Vec::new(),
            coverage_witnesses: Vec::new(),
            certified_absences: Vec::new(),
            declared_absence_domains: BTreeSet::new(),
            corroboration_groups: Vec::new(),
            abstention_signals: Vec::new(),
            candidates: Vec::new(),
            affordances: Vec::new(),
            common_invariants: BTreeSet::from([
                "invariant:protected-high-loss-residuals-retained".to_owned(),
                "invariant:shared-failure-domains-accounted".to_owned(),
            ]),
        })
    }

    /// Configures resource bounds and cooperative cancellation state.
    #[must_use]
    pub const fn with_budget(mut self, budget: FrontierGenerationBudget) -> Self {
        self.budget = budget;
        self
    }

    /// Attaches a pinned `FSS-161` [`CausalDag`] used for multi-sensor corroboration independence.
    #[must_use]
    pub const fn with_causal_dag(mut self, dag: &'a CausalDag) -> Self {
        self.causal_dag = Some(dag);
        self
    }

    /// Adds typed [`KnowledgeCell`]s.
    #[must_use]
    pub fn with_knowledge_cells(mut self, cells: impl IntoIterator<Item = KnowledgeCell>) -> Self {
        self.cells.extend(cells);
        self
    }

    /// Adds retained [`CoverageWitness`]es.
    #[must_use]
    pub fn with_coverage_witnesses(
        mut self,
        witnesses: impl IntoIterator<Item = CoverageWitness>,
    ) -> Self {
        self.coverage_witnesses.extend(witnesses);
        self
    }

    /// Adds typed `FSS-244` [`CertifiedAbsenceObject`]s.
    #[must_use]
    pub fn with_certified_absences(
        mut self,
        absences: impl IntoIterator<Item = CertifiedAbsenceObject>,
    ) -> Self {
        self.certified_absences.extend(absences);
        self
    }

    /// Adds declared spatial/temporal absence domains.
    #[must_use]
    pub fn with_declared_absence_domains(
        mut self,
        domains: impl IntoIterator<Item = String>,
    ) -> Self {
        self.declared_absence_domains.extend(domains);
        self
    }

    /// Adds multi-sensor corroboration groups checked against the attached [`CausalDag`].
    #[must_use]
    pub fn with_corroboration_groups(
        mut self,
        groups: impl IntoIterator<Item = CorroborationGroup>,
    ) -> Self {
        self.corroboration_groups.extend(groups);
        self
    }

    /// Adds explicit model-abstention or recall/optical degradation signals.
    #[must_use]
    pub fn with_abstention_signals(
        mut self,
        signals: impl IntoIterator<Item = ModelAbstentionSignal>,
    ) -> Self {
        self.abstention_signals.extend(signals);
        self
    }

    /// Adds caller-supplied candidate worlds (material alternatives and/or protected residuals).
    #[must_use]
    pub fn with_candidates(mut self, candidates: impl IntoIterator<Item = WorldCandidate>) -> Self {
        self.candidates.extend(candidates);
        self
    }

    /// Adds candidate [`ActionAffordance`]s used for omission-counterfactual safety protection
    /// and envelope classification.
    #[must_use]
    pub fn with_affordances(
        mut self,
        affordances: impl IntoIterator<Item = ActionAffordance>,
    ) -> Self {
        self.affordances.extend(affordances);
        self
    }

    /// Generates the deterministic [`GeneratedWorldFrontier`] and self-verifies it against the
    /// independent scalar invariant oracle before returning.
    pub fn generate(self) -> Result<GeneratedWorldFrontier, WorldFrontierError> {
        if self.budget.cancelled {
            return Err(WorldFrontierError::Cancelled);
        }
        if self.corroboration_groups.len() > MAX_CORROBORATION_GROUPS {
            return Err(WorldFrontierError::BudgetExceeded {
                dimension: "corroboration_groups".to_owned(),
                observed: self.corroboration_groups.len(),
                maximum: MAX_CORROBORATION_GROUPS,
            });
        }
        if self.abstention_signals.len() > MAX_ABSTENTION_SIGNALS {
            return Err(WorldFrontierError::BudgetExceeded {
                dimension: "abstention_signals".to_owned(),
                observed: self.abstention_signals.len(),
                maximum: MAX_ABSTENTION_SIGNALS,
            });
        }

        // Canonical sort of all inputs for strict order invariance.
        let mut cells = self.cells;
        cells.sort_by(|a, b| a.claim_id().cmp(b.claim_id()));

        let mut certified_absences = self.certified_absences;
        certified_absences.sort_by(|a, b| {
            a.domain_spec
                .absence_id
                .cmp(&b.domain_spec.absence_id)
                .then_with(|| a.absence_digest.cmp(&b.absence_digest))
        });

        let mut corroboration_groups = self.corroboration_groups;
        corroboration_groups.sort_by(|a, b| a.group_id.cmp(&b.group_id));

        let mut abstention_signals = self.abstention_signals;
        abstention_signals.sort_by(|a, b| a.signal_id.cmp(&b.signal_id));

        let mut caller_candidates = self.candidates;
        caller_candidates.sort_by(|a, b| a.world.world_id.cmp(&b.world.world_id));

        let mut affordances = self.affordances;
        affordances.sort_by(|a, b| a.affordance_id.cmp(&b.affordance_id));

        let mut seen_ids: BTreeSet<String> = BTreeSet::new();
        let mut world_provenance: BTreeMap<String, WorldSynthesisKind> = BTreeMap::new();
        let mut residual_required_clamps: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut protected_candidates: Vec<WorldCandidate> = Vec::new();
        let mut non_protected_candidates: Vec<WorldCandidate> = Vec::new();

        // Collect every world ID appearing in any affordance's `unsafe_worlds` so omission
        // counterfactuals NEVER prune a world that makes an action unsafe!
        let mut action_unsafe_world_ids: BTreeSet<String> = BTreeSet::new();
        for aff in &affordances {
            for wid in &aff.unsafe_worlds {
                action_unsafe_world_ids.insert(wid.clone());
            }
        }

        // 1. Ingest caller-supplied candidates cleanly, enforcing uniqueness and residual severity.
        let mut action_safety_promotion_count = 0_usize;
        for mut cand in caller_candidates {
            if self.budget.cancelled {
                return Err(WorldFrontierError::Cancelled);
            }
            if !seen_ids.insert(cand.world.world_id.clone()) {
                return Err(WorldFrontierError::EnvelopeBuilder(
                    WorldEnvelopeBuilderError::DuplicateWorldId(cand.world.world_id),
                ));
            }
            if cand.is_adversarial_residual {
                if !cand.world.protected || cand.world.consequence_severity == 0 {
                    return Err(WorldFrontierError::EnvelopeBuilder(
                        WorldEnvelopeBuilderError::UnprotectedAdversarialResidual(
                            cand.world.world_id,
                        ),
                    ));
                }
                world_provenance.insert(
                    cand.world.world_id.clone(),
                    WorldSynthesisKind::CallerAdversarialResidual,
                );
                residual_required_clamps
                    .entry(cand.world.world_id.clone())
                    .or_default()
                    .insert("clamp:protected-residual-review".to_owned());
                protected_candidates.push(cand);
            } else if cand.world.protected {
                world_provenance.insert(
                    cand.world.world_id.clone(),
                    WorldSynthesisKind::CallerMaterialAlternative,
                );
                protected_candidates.push(cand);
            } else if action_unsafe_world_ids.contains(&cand.world.world_id) {
                // Omission-counterfactual protection: omitting this world would hide an unsafe
                // action branch and could falsely make an action appear Robust!
                cand.world.protected = true;
                action_safety_promotion_count += 1;
                world_provenance.insert(
                    cand.world.world_id.clone(),
                    WorldSynthesisKind::DecisionCriticalActionSafetyPromotion,
                );
                protected_candidates.push(cand);
            } else {
                world_provenance.insert(
                    cand.world.world_id.clone(),
                    WorldSynthesisKind::CallerMaterialAlternative,
                );
                non_protected_candidates.push(cand);
            }
        }

        // 2. Shared-failure-domain causal accounting via real `FSS-161` `CausalDag`.
        let mut shared_failure_accounts = Vec::with_capacity(corroboration_groups.len());
        let mut remaining_dsep_ops = self.budget.d_separation_budget.max_operations;
        for group in &corroboration_groups {
            if self.budget.cancelled {
                return Err(WorldFrontierError::Cancelled);
            }
            if group.group_id.trim().is_empty() {
                return Err(WorldFrontierError::InvalidInput(
                    "corroboration group_id must not be empty".to_owned(),
                ));
            }
            let Some(dag) = self.causal_dag else {
                return Err(WorldFrontierError::InvalidInput(format!(
                    "corroboration group {} requires an attached CausalDag",
                    group.group_id
                )));
            };
            let report = dag.assess_corroboration_independence(
                &format!("fss245:{}", group.group_id),
                &group.sensor_node_ids,
                &group.conditioned_node_ids,
                DSeparationBudget::new(remaining_dsep_ops),
                self.budget.cancelled,
            )?;
            remaining_dsep_ops = remaining_dsep_ops.saturating_sub(report.total_operations);

            let mut shared_fork_causes = BTreeSet::new();
            let mut receipt_digests = Vec::with_capacity(report.pair_findings.len());
            for finding in &report.pair_findings {
                receipt_digests.push(finding.receipt.receipt_digest);
                for cause in &finding.shared_fork_causes {
                    shared_fork_causes.insert(cause.clone());
                }
            }

            let (status_str, synth_opt) = match report.status {
                CorroborationIndependenceStatus::IndependentOnCertifiedProjection => {
                    ("independent_on_certified_projection".to_owned(), None)
                }
                CorroborationIndependenceStatus::ConfoundedBySharedDomains => {
                    let wid = format!("world:residual:shared-failure:{}", group.group_id);
                    let sev = group.consequence_severity.max(4);
                    let mut clamps = group.required_clamp_ids.clone();
                    clamps.insert("clamp:no-single-domain-corroboration".to_owned());
                    let desc = format!(
                        "Shared failure domain confound across {:?} prevents independent corroboration for {}",
                        shared_fork_causes, group.group_id
                    );
                    if seen_ids.insert(wid.clone()) {
                        world_provenance.insert(
                            wid.clone(),
                            WorldSynthesisKind::SharedFailureDomainConfounded,
                        );
                        residual_required_clamps.insert(wid.clone(), clamps);
                        let mut evidence = receipt_digests.clone();
                        if evidence.is_empty() {
                            evidence.push(self.anchor.state_root);
                        }
                        protected_candidates.push(WorldCandidate {
                            world: PossibleWorld {
                                world_id: wid.clone(),
                                description: desc,
                                claim_ids: group.claim_ids.clone(),
                                evidence,
                                consequence_severity: sev,
                                protected: true,
                            },
                            is_adversarial_residual: true,
                            shared_failure_domains: shared_fork_causes.clone(),
                            plausibility_bps: 9_500,
                        });
                    }
                    ("confounded_by_shared_domains".to_owned(), Some(wid))
                }
                CorroborationIndependenceStatus::UncertifiedPartialView => {
                    let wid = format!("world:residual:partial-corroboration:{}", group.group_id);
                    let sev = group.consequence_severity.max(3);
                    let mut clamps = group.required_clamp_ids.clone();
                    clamps.insert("clamp:partial-causal-view-uncertified".to_owned());
                    let desc = format!(
                        "Causal view for {} is partial/redacted; independence cannot be certified",
                        group.group_id
                    );
                    if seen_ids.insert(wid.clone()) {
                        world_provenance.insert(
                            wid.clone(),
                            WorldSynthesisKind::SharedFailureDomainPartialView,
                        );
                        residual_required_clamps.insert(wid.clone(), clamps);
                        let mut evidence = receipt_digests.clone();
                        if evidence.is_empty() {
                            evidence.push(self.anchor.state_root);
                        }
                        protected_candidates.push(WorldCandidate {
                            world: PossibleWorld {
                                world_id: wid.clone(),
                                description: desc,
                                claim_ids: group.claim_ids.clone(),
                                evidence,
                                consequence_severity: sev,
                                protected: true,
                            },
                            is_adversarial_residual: true,
                            shared_failure_domains: shared_fork_causes.clone(),
                            plausibility_bps: 8_500,
                        });
                    }
                    ("uncertified_partial_view".to_owned(), Some(wid))
                }
            };

            shared_failure_accounts.push(SharedFailureDomainAccount {
                group_id: group.group_id.clone(),
                independence_status: status_str,
                shared_fork_causes,
                d_separation_receipt_digests: receipt_digests,
                operations_used: report.total_operations,
                synthesized_residual_id: synth_opt,
            });
        }

        // 3. Synthesize protected residuals for every uncertified `FSS-244` absence object.
        for abs in &certified_absences {
            if self.budget.cancelled {
                return Err(WorldFrontierError::Cancelled);
            }
            if abs.completeness == AbsenceCompleteness::Uncertified {
                let wid = format!(
                    "world:residual:uncertified-absence:{}",
                    abs.domain_spec.absence_id
                );
                if seen_ids.insert(wid.clone()) {
                    world_provenance
                        .insert(wid.clone(), WorldSynthesisKind::UncertifiedAbsenceResidual);
                    residual_required_clamps.insert(
                        wid.clone(),
                        BTreeSet::from(["clamp:absence-uncertified".to_owned()]),
                    );
                    let mut claim_ids = BTreeSet::new();
                    claim_ids.insert(format!("claim:absence:{}", abs.domain_spec.absence_id));
                    protected_candidates.push(WorldCandidate {
                        world: PossibleWorld {
                            world_id: wid,
                            description: format!(
                                "Uncertified absence on domain {} ({}): activity cannot be ruled out",
                                abs.domain_spec.domain,
                                abs.refusal_reasons.join("; ")
                            ),
                            claim_ids,
                            evidence: vec![abs.absence_digest],
                            consequence_severity: 4,
                            protected: true,
                        },
                        is_adversarial_residual: true,
                        shared_failure_domains: BTreeSet::new(),
                        plausibility_bps: 9_000,
                    });
                }
            }
        }

        // 4. Synthesize protected residuals / conflict branches from epistemic cells.
        for cell in &cells {
            if self.budget.cancelled {
                return Err(WorldFrontierError::Cancelled);
            }
            match cell.knowledge_state() {
                KnowledgeState::NotObservable
                | KnowledgeState::Redacted
                | KnowledgeState::Stale
                | KnowledgeState::Indeterminate => {
                    let wid = format!("world:residual:epistemic-gap:{}", cell.claim_id());
                    if seen_ids.insert(wid.clone()) {
                        world_provenance
                            .insert(wid.clone(), WorldSynthesisKind::EpistemicGapResidual);
                        residual_required_clamps.insert(
                            wid.clone(),
                            BTreeSet::from([format!(
                                "clamp:epistemic-{}",
                                cell.knowledge_state().as_str()
                            )]),
                        );
                        let mut claim_ids = BTreeSet::new();
                        claim_ids.insert(cell.claim_id().to_owned());
                        let evidence = {
                            let digests = cell.evidence_digests();
                            if digests.is_empty() {
                                vec![self.anchor.state_root]
                            } else {
                                digests
                            }
                        };
                        protected_candidates.push(WorldCandidate {
                            world: PossibleWorld {
                                world_id: wid,
                                description: format!(
                                    "Claim {} is {}; high-loss alternate state remains live",
                                    cell.claim_id(),
                                    cell.knowledge_state().as_str()
                                ),
                                claim_ids,
                                evidence,
                                consequence_severity: 4,
                                protected: true,
                            },
                            is_adversarial_residual: true,
                            shared_failure_domains: BTreeSet::new(),
                            plausibility_bps: 8_500,
                        });
                    }
                }
                KnowledgeState::Conflicted => {
                    let wid = format!("world:alt:conflict:{}", cell.claim_id());
                    if seen_ids.insert(wid.clone()) {
                        world_provenance
                            .insert(wid.clone(), WorldSynthesisKind::ConflictAlternative);
                        let mut claim_ids = BTreeSet::new();
                        claim_ids.insert(cell.claim_id().to_owned());
                        let evidence = {
                            let digests = cell.evidence_digests();
                            if digests.is_empty() {
                                vec![self.anchor.state_root]
                            } else {
                                digests
                            }
                        };
                        non_protected_candidates.push(WorldCandidate {
                            world: PossibleWorld {
                                world_id: wid,
                                description: format!(
                                    "Competing hypothesis branch for conflicted claim {}",
                                    cell.claim_id()
                                ),
                                claim_ids,
                                evidence,
                                consequence_severity: 3,
                                protected: false,
                            },
                            is_adversarial_residual: false,
                            shared_failure_domains: BTreeSet::new(),
                            plausibility_bps: 7_500,
                        });
                    }
                }
                KnowledgeState::Known
                | KnowledgeState::Estimated
                | KnowledgeState::Unknown
                | KnowledgeState::NotApplicable => {}
            }
        }

        // 5. Synthesize protected residuals for every model-abstention / recall-floor breach signal.
        for sig in &abstention_signals {
            if self.budget.cancelled {
                return Err(WorldFrontierError::Cancelled);
            }
            if sig.signal_id.trim().is_empty() || sig.reason.trim().is_empty() {
                return Err(WorldFrontierError::InvalidInput(
                    "ModelAbstentionSignal signal_id and reason must not be empty".to_owned(),
                ));
            }
            let wid = format!("world:residual:model-abstention:{}", sig.signal_id);
            if seen_ids.insert(wid.clone()) {
                world_provenance.insert(wid.clone(), WorldSynthesisKind::ModelAbstentionResidual);
                let mut clamps = sig.required_clamp_ids.clone();
                clamps.insert("clamp:model-abstention-no-benign-collapse".to_owned());
                residual_required_clamps.insert(wid.clone(), clamps);
                let claim_ids = if sig.affected_scopes.is_empty() {
                    BTreeSet::from([format!("claim:abstention:{}", sig.signal_id)])
                } else {
                    sig.affected_scopes.clone()
                };
                protected_candidates.push(WorldCandidate {
                    world: PossibleWorld {
                        world_id: wid,
                        description: format!(
                            "Model abstention/floor breach ({}): {}",
                            sig.signal_id, sig.reason
                        ),
                        claim_ids,
                        evidence: vec![sig.model_generation_digest],
                        consequence_severity: sig.consequence_severity.max(3),
                        protected: true,
                    },
                    is_adversarial_residual: true,
                    shared_failure_domains: BTreeSet::new(),
                    plausibility_bps: 9_000,
                });
            }
        }

        let total_candidates = protected_candidates.len() + non_protected_candidates.len();
        if total_candidates > self.budget.max_candidate_evaluations {
            return Err(WorldFrontierError::BudgetExceeded {
                dimension: "candidate_evaluations".to_owned(),
                observed: total_candidates,
                maximum: self.budget.max_candidate_evaluations,
            });
        }

        // Count protected adversarial residuals vs protected alternatives.
        let protected_res_count = protected_candidates
            .iter()
            .filter(|c| c.is_adversarial_residual)
            .count();
        if protected_res_count > MAX_PROTECTED_RESIDUALS {
            return Err(WorldFrontierError::BudgetExceeded {
                dimension: "protected_residuals".to_owned(),
                observed: protected_res_count,
                maximum: MAX_PROTECTED_RESIDUALS,
            });
        }
        let protected_alt_count = protected_candidates.len() - protected_res_count;
        let effective_max_alts = self
            .budget
            .max_material_alternatives
            .min(MAX_MATERIAL_ALTERNATIVES);
        if protected_alt_count > effective_max_alts {
            return Err(WorldFrontierError::BudgetExceeded {
                dimension: "protected_material_alternatives".to_owned(),
                observed: protected_alt_count,
                maximum: effective_max_alts,
            });
        }

        // Deterministically rank non-protected alternatives and record omitted tail explicitly.
        non_protected_candidates.sort_by(|a, b| {
            b.world
                .consequence_severity
                .cmp(&a.world.consequence_severity)
                .then_with(|| b.plausibility_bps.cmp(&a.plausibility_bps))
                .then_with(|| a.world.world_id.cmp(&b.world.world_id))
        });
        let remaining_alt_slots = effective_max_alts.saturating_sub(protected_alt_count);
        let mut omitted_alternatives = Vec::new();
        for omitted in non_protected_candidates.iter().skip(remaining_alt_slots) {
            world_provenance.remove(&omitted.world.world_id);
            omitted_alternatives.push(OmittedAlternativeRecord {
                world_id: omitted.world.world_id.clone(),
                plausibility_bps: omitted.plausibility_bps,
                consequence_severity: omitted.world.consequence_severity,
                reason: "bounded_non_critical_alternative".to_owned(),
                verified_action_safety_invariant: !action_unsafe_world_ids
                    .contains(&omitted.world.world_id),
            });
        }

        let mut all_candidates = Vec::with_capacity(total_candidates);
        all_candidates.extend(protected_candidates);
        all_candidates.extend(non_protected_candidates);

        // Compile validated `WorldEnvelope` through `FSS-243` `WorldEnvelopeBuilder`.
        let built = WorldEnvelopeBuilder::new(self.objective_id.clone(), self.anchor.clone())?
            .with_max_material_alternatives(effective_max_alts)
            .with_knowledge_cells(cells)
            .with_coverage_witnesses(self.coverage_witnesses)
            .with_certified_absences(certified_absences)
            .with_declared_absence_domains(self.declared_absence_domains)
            .with_world_candidates(all_candidates)
            .with_affordances(affordances)
            .with_common_invariants(self.common_invariants)
            .build()?;

        // Ensure provenance map contains any builder-synthesized uncertified-absence residual.
        for residual in &built.envelope.adversarial_residuals {
            world_provenance
                .entry(residual.world_id.clone())
                .or_insert(WorldSynthesisKind::UncertifiedAbsenceResidual);
            residual_required_clamps
                .entry(residual.world_id.clone())
                .or_insert_with(|| BTreeSet::from(["clamp:absence-uncertified".to_owned()]));
        }

        let mut receipt = FrontierGenerationReceipt {
            format_version: WORLD_FRONTIER_WIRE_VERSION,
            objective_id: self.objective_id,
            anchor: self.anchor,
            envelope_digest: built.envelope_digest,
            selection_witness_digest: built.selection_witness.witness_digest,
            world_provenance,
            residual_required_clamps,
            shared_failure_accounts,
            omitted_alternatives,
            protected_residual_count: built.envelope.adversarial_residuals.len(),
            action_safety_promotion_count,
            receipt_digest: ContentDigest::sha256(b"pending"),
        };
        receipt.receipt_digest = receipt.recompute_digest();

        let generated = GeneratedWorldFrontier { built, receipt };
        verify_frontier_invariants_oracle(&generated, &action_unsafe_world_ids)?;
        Ok(generated)
    }
}

/// Independent brute-force scalar oracle checking every `FSS-245` constitutional invariant
/// without sharing generation logic with [`WorldFrontierGenerator`].
pub fn verify_frontier_invariants_oracle(
    frontier: &GeneratedWorldFrontier,
    action_unsafe_world_ids: &BTreeSet<String>,
) -> Result<(), WorldFrontierError> {
    if frontier.grants_effect_authority() || frontier.receipt.grants_effect_authority() {
        return Err(WorldFrontierError::OracleInvariantViolation(
            "world frontier must never grant effect authority".to_owned(),
        ));
    }
    if frontier.receipt.recompute_digest() != frontier.receipt.receipt_digest {
        return Err(WorldFrontierError::OracleInvariantViolation(
            "receipt digest does not match recomputed canonical digest".to_owned(),
        ));
    }
    if frontier.receipt.envelope_digest != frontier.built.envelope_digest {
        return Err(WorldFrontierError::OracleInvariantViolation(
            "receipt envelope_digest disagrees with BuiltWorldEnvelope".to_owned(),
        ));
    }
    let retained = frontier.built.envelope.world_ids();
    // 1. Every protected adversarial residual must have `protected == true` and `severity > 0`.
    for res in &frontier.built.envelope.adversarial_residuals {
        if !res.protected || res.consequence_severity == 0 {
            return Err(WorldFrontierError::OracleInvariantViolation(format!(
                "adversarial residual {} missing protected flag or severity",
                res.world_id
            )));
        }
        if !frontier
            .receipt
            .world_provenance
            .contains_key(&res.world_id)
        {
            return Err(WorldFrontierError::OracleInvariantViolation(format!(
                "adversarial residual {} missing provenance record",
                res.world_id
            )));
        }
    }
    // 2. Every confounded or partial-view shared-failure account MUST have its synthesized residual retained.
    for acc in &frontier.receipt.shared_failure_accounts {
        if acc.independence_status != "independent_on_certified_projection" {
            let Some(ref rid) = acc.synthesized_residual_id else {
                return Err(WorldFrontierError::OracleInvariantViolation(format!(
                    "non-independent corroboration group {} missing synthesized residual",
                    acc.group_id
                )));
            };
            if !retained.contains(rid) {
                return Err(WorldFrontierError::OracleInvariantViolation(format!(
                    "synthesized shared-failure residual {rid} was dropped from envelope"
                )));
            }
        }
    }
    // 3. Omission-counterfactual safety guard: ZERO omitted alternatives may be action-unsafe!
    for om in &frontier.receipt.omitted_alternatives {
        if !om.verified_action_safety_invariant || action_unsafe_world_ids.contains(&om.world_id) {
            return Err(WorldFrontierError::OracleInvariantViolation(format!(
                "action-unsafe world {} was illegally omitted by cardinality truncation",
                om.world_id
            )));
        }
        if retained.contains(&om.world_id) {
            return Err(WorldFrontierError::OracleInvariantViolation(format!(
                "world {} listed in both retained envelope and omitted_alternatives",
                om.world_id
            )));
        }
    }
    // 4. Uncertified `FSS-244` absences MUST have an adversarial residual retained.
    for abs in &frontier.built.certified_absences {
        if abs.completeness == AbsenceCompleteness::Uncertified
            && frontier.built.envelope.adversarial_residuals.is_empty()
        {
            return Err(WorldFrontierError::OracleInvariantViolation(format!(
                "uncertified absence {} retained zero adversarial residuals",
                abs.domain_spec.absence_id
            )));
        }
    }
    Ok(())
}
