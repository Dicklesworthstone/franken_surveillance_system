#![forbid(unsafe_code)]
//! Live `RC-101` / `RC-T94` submodular Value-of-Information (VOI) probe planner integration for
//! installed `orient` and `investigate` surfaces (CLI + stdio MCP).
//!
//! Semantic plane: `"cognition"` (strictly advisory; NEVER grants effect authority and NEVER
//! removes or alters any protected world in `WorldEnvelope`).

use std::collections::{BTreeMap, BTreeSet};

use fss_core::{ActionAffordance, AffordanceClass, AgentView, ContentDigest, LedgerAnchor};

use crate::voi_submodular::{
    CandidateProbe, MatroidPartition, ProbeCost, VoiSelectionCertificate, VoiStopReason,
    select_voi_probes,
};

use super::types::{
    AFFORDANCE_CLAIM_PREFIX, AFFORDANCE_DOCTOR, AFFORDANCE_EXPLAIN_PREFIX,
    AFFORDANCE_FINDING_PREFIX, AFFORDANCE_INVESTIGATE_PREFIX, AFFORDANCE_PLAN_PREFIX,
    CAPABILITY_CASE_WRITE, CAPABILITY_DOCTOR, CAPABILITY_EXPLAIN, CAPABILITY_PLAN_PREPARE,
    CAPABILITY_SITUATION_READ, CAPABILITY_WORK_CLAIM, EventHydration, OrientCaseBrief,
    OrientFindingBrief,
};

/// Canonical identifier for the wired submodular matroid primal-dual probe planner.
pub const VOI_PLANNER_ID: &str = "submodular_matroid_primal_dual_v1";

/// Partition matroid buckets for orientation probe affordances.
pub const PARTITION_EXPLAIN: &str = "partition:explain";
/// Partition matroid bucket for investigation case probes.
pub const PARTITION_INVESTIGATE: &str = "partition:investigate";
/// Partition matroid bucket for disputed-finding probes.
pub const PARTITION_FINDING: &str = "partition:finding";
/// Partition matroid bucket for coordination-claim probes.
pub const PARTITION_CLAIM: &str = "partition:claim";
/// Partition matroid bucket for terminal-plan closure probes.
pub const PARTITION_PLAN: &str = "partition:plan";
/// Partition matroid bucket for retained supervision probes.
pub const PARTITION_SUPERVISION: &str = "partition:supervision";
/// Partition matroid bucket for read-only deployment doctor probes.
pub const PARTITION_DOCTOR: &str = "partition:doctor";
/// Partition matroid bucket for any other registered probe affordance.
pub const PARTITION_OTHER: &str = "partition:other";

/// Finite non-binding latency ceiling when a session constrains token allowance only.
pub const DEFAULT_LATENCY_BUDGET_MS: u64 = 60_000;
/// Finite non-binding energy ceiling when a session constrains token allowance only.
pub const DEFAULT_ENERGY_BUDGET_MJ: u64 = 60_000;
/// Finite privacy exposure ceiling in basis points (`10_000` = 1.0).
pub const DEFAULT_PRIVACY_EXPOSURE_BUDGET_BPS: u64 = 10_000;

/// Explicit planner activation mode.
///
/// Production `orient` and `investigate` paths always run [`Self::Enabled`]. Tests may construct
/// [`Self::DisabledUncertified`] to prove that removing the planner changes or degrades the
/// returned choice while leaving every protected world intact (`RC-101`).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum VoiPlannerMode {
    /// Active certified submodular VOI + Lagrangian primal-dual planner (default).
    #[default]
    Enabled,
    /// Ablation control: skips VOI optimization and leaves probes uncertified/unranked.
    DisabledUncertified,
}

/// Inputs required to construct a deterministic, independently checkable VOI probe plan at one
/// committed ledger anchor.
pub struct VoiPlanInput<'a> {
    /// Exact ledger anchor binding the orientation and all candidate probes.
    pub anchor: &'a LedgerAnchor,
    /// Complete sorted affordances compiled for this situation capsule.
    pub affordances: &'a [ActionAffordance],
    /// Priced event hydration slots in consequence order.
    pub hydration: &'a [EventHydration],
    /// Open investigation cases visible to the caller.
    pub cases: &'a [OrientCaseBrief],
    /// Active findings visible to the caller.
    pub findings: &'a [OrientFindingBrief],
    /// Available token budget (verified `SessionTokenLedger::available()` when session-bound).
    pub available_tokens: u64,
    /// Cumulative session tokens already spent (`0` when stateless).
    pub session_spent_tokens: u64,
    /// Granted capabilities for hard pre-selection clamping.
    pub granted_capabilities: BTreeSet<String>,
    /// Planner activation mode (`Enabled` in production).
    pub mode: VoiPlannerMode,
}

/// Complete anchor-pinned VOI selection plan carried on [`super::DeploymentOrientation`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OrientationVoiPlan {
    /// Whether the certified planner ran or was explicitly ablated.
    pub mode: VoiPlannerMode,
    /// Commit sequence of the anchor this plan is pinned to.
    pub anchor_commit_sequence: u64,
    /// State root of the anchor this plan is pinned to.
    pub anchor_state_root: ContentDigest,
    /// Exact 4D budget ceiling supplied to `select_voi_probes`.
    pub budget: ProbeCost,
    /// Available session/view token allowance at admission.
    pub session_available_tokens: u64,
    /// Cumulative session token spend recorded at admission (`0` for stateless orient).
    pub session_spent_tokens: u64,
    /// Granted capabilities enforced as hard pre-selection clamps.
    pub granted_capabilities: BTreeSet<String>,
    /// Active partition matroid constraints.
    pub partitions: Vec<MatroidPartition>,
    /// Exact candidate probes supplied to `select_voi_probes` (canonical ID order).
    pub candidates: Vec<CandidateProbe>,
    /// Certified primal/dual output of `select_voi_probes`.
    pub certificate: VoiSelectionCertificate,
}

/// Per-affordance VOI projection surfaced through `fss.agent_affordance.v1`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AffordanceVoiMetadata {
    /// True iff the certified planner selected this probe.
    pub selected: bool,
    /// Zero-based Pareto/greedy selection rank (`Some(0)` = top-ranked probe), or `None` if unselected.
    pub pareto_rank: Option<u64>,
    /// Exact marginal VOI gain contributed by this probe (`0` when unselected).
    pub marginal_gain: u64,
    /// Exact priced token cost used by the planner.
    pub probe_cost_tokens: u64,
    /// Affordance IDs selected ahead of this unselected probe (capped to schema limit 32).
    pub dominated_by: Vec<String>,
    /// Structured, independently checkable witness strings for `affordance.sensitivity`.
    pub sensitivity: Vec<String>,
    /// Exact stop condition string for `affordance.stopCondition`.
    pub stop_condition: String,
}

/// Deterministic registered token cost of one probe affordance.
///
/// Uses the affordance's explicit `cost.tokens` when non-zero; otherwise uses the registered
/// `AgentView` token budget of the target operation so any external verifier can recompute the
/// exact cost from the public view registry alone.
#[must_use]
pub fn probe_token_cost(affordance: &ActionAffordance) -> u64 {
    if affordance.cost.tokens > 0 {
        return affordance.cost.tokens;
    }
    let id = affordance.affordance_id.as_str();
    if id.starts_with(AFFORDANCE_EXPLAIN_PREFIX) {
        u64::from(AgentView::DecisionDiff.target_tokens())
    } else if id.starts_with(AFFORDANCE_INVESTIGATE_PREFIX)
        || id.starts_with(AFFORDANCE_FINDING_PREFIX)
        || id.starts_with(AFFORDANCE_PLAN_PREFIX)
        || id.starts_with("affordance:supervision:")
    {
        u64::from(AgentView::Pulse.maximum_tokens())
    } else {
        u64::from(AgentView::Pulse.target_tokens())
    }
}

/// Deterministic partition bucket and cardinality cap `(partition_id, max_probes)` for a probe.
#[must_use]
pub fn probe_partition(affordance_id: &str) -> (&'static str, usize) {
    if affordance_id.starts_with(AFFORDANCE_EXPLAIN_PREFIX) {
        (PARTITION_EXPLAIN, 4)
    } else if affordance_id.starts_with(AFFORDANCE_INVESTIGATE_PREFIX) {
        (PARTITION_INVESTIGATE, 2)
    } else if affordance_id.starts_with(AFFORDANCE_FINDING_PREFIX) {
        (PARTITION_FINDING, 2)
    } else if affordance_id.starts_with(AFFORDANCE_CLAIM_PREFIX) {
        (PARTITION_CLAIM, 2)
    } else if affordance_id.starts_with(AFFORDANCE_PLAN_PREFIX) {
        (PARTITION_PLAN, 2)
    } else if affordance_id.starts_with("affordance:supervision:") {
        (PARTITION_SUPERVISION, 2)
    } else if affordance_id == AFFORDANCE_DOCTOR {
        (PARTITION_DOCTOR, 1)
    } else {
        (PARTITION_OTHER, 2)
    }
}

/// Default granted capabilities when no explicit session capability set was supplied.
#[must_use]
pub fn default_granted_capabilities(session_bound: bool) -> BTreeSet<String> {
    let mut caps = BTreeSet::from([
        CAPABILITY_SITUATION_READ.to_owned(),
        CAPABILITY_EXPLAIN.to_owned(),
        CAPABILITY_DOCTOR.to_owned(),
    ]);
    if session_bound {
        caps.insert(CAPABILITY_CASE_WRITE.to_owned());
        caps.insert(CAPABILITY_WORK_CLAIM.to_owned());
        caps.insert(CAPABILITY_PLAN_PREPARE.to_owned());
        caps.insert("CAP-AGENT-INVESTIGATE-001".to_owned());
    }
    caps
}

fn privacy_exposure_bps(exposure: f64) -> u64 {
    if !exposure.is_finite() || exposure <= 0.0 {
        return 0;
    }
    (exposure * 10_000.0).round().clamp(0.0, 10_000.0) as u64
}

fn build_information_atoms(
    affordance: &ActionAffordance,
    hydration_by_event: &BTreeMap<&str, &EventHydration>,
    cases_by_id: &BTreeMap<&str, &OrientCaseBrief>,
    findings_by_id: &BTreeMap<&str, &OrientFindingBrief>,
) -> BTreeMap<String, u64> {
    let mut atoms = BTreeMap::new();
    let id = affordance.affordance_id.as_str();
    if let Some(event_id) = id.strip_prefix(AFFORDANCE_EXPLAIN_PREFIX) {
        if let Some(slot) = hydration_by_event.get(event_id) {
            let sev = u64::from(slot.consequence_severity).max(1);
            atoms.insert(format!("event:{event_id}"), sev.saturating_mul(20));
            for world_id in &slot.world_ids {
                let weight = if slot.protected_world_ids.contains(world_id) {
                    sev.saturating_mul(25)
                } else {
                    sev.saturating_mul(10)
                };
                atoms.insert(format!("world:{world_id}"), weight);
            }
        } else {
            atoms.insert(format!("event:{event_id}"), 40);
        }
    } else if let Some(case_id) = id.strip_prefix(AFFORDANCE_INVESTIGATE_PREFIX) {
        atoms.insert(format!("case:{case_id}:discriminate"), 50);
        if let Some(case) = cases_by_id.get(case_id) {
            for hyp in &case.live_hypotheses {
                atoms.insert(format!("case:{case_id}:hyp:{hyp}"), 40);
            }
            if case.rebase_required {
                atoms.insert(format!("case:{case_id}:rebase"), 60);
            }
        }
    } else if let Some(finding_id) = id.strip_prefix(AFFORDANCE_FINDING_PREFIX) {
        atoms.insert(format!("finding:{finding_id}"), 35);
        if let Some(finding) = findings_by_id.get(finding_id) {
            for disputer in &finding.disputed_by {
                atoms.insert(format!("dispute:{finding_id}:{disputer}"), 45);
            }
        }
    } else if let Some(claim_id) = id.strip_prefix(AFFORDANCE_CLAIM_PREFIX) {
        atoms.insert(format!("claim:{claim_id}"), 30);
    } else if let Some(plan_id) = id.strip_prefix(AFFORDANCE_PLAN_PREFIX) {
        atoms.insert(format!("plan_close:{plan_id}"), 40);
    } else if let Some(sub_id) = id.strip_prefix("affordance:supervision:") {
        atoms.insert(format!("supervision:{sub_id}"), 55);
    } else if id == AFFORDANCE_DOCTOR {
        atoms.insert("deployment:doctor_health".to_owned(), 25);
    } else {
        atoms.insert(format!("probe:{id}"), 20);
    }
    atoms
}

/// Runs the certified submodular VOI + Lagrangian primal-dual probe planner over the orientation's
/// `AffordanceClass::Probe` affordances at one immutable ledger anchor.
#[must_use]
pub fn plan_orientation_probes(input: VoiPlanInput<'_>) -> OrientationVoiPlan {
    let hydration_by_event: BTreeMap<&str, &EventHydration> = input
        .hydration
        .iter()
        .map(|slot| (slot.event_id.as_str(), slot))
        .collect();
    let cases_by_id: BTreeMap<&str, &OrientCaseBrief> = input
        .cases
        .iter()
        .map(|case| (case.case_id.as_str(), case))
        .collect();
    let findings_by_id: BTreeMap<&str, &OrientFindingBrief> = input
        .findings
        .iter()
        .map(|finding| (finding.finding_id.as_str(), finding))
        .collect();

    let mut partition_caps: BTreeMap<&'static str, usize> = BTreeMap::new();
    let mut candidates = Vec::new();
    for aff in input.affordances {
        if aff.class != AffordanceClass::Probe {
            continue;
        }
        let (part_id, max_probes) = probe_partition(&aff.affordance_id);
        partition_caps.entry(part_id).or_insert(max_probes);
        let cost = ProbeCost {
            tokens: probe_token_cost(aff),
            latency_ms: aff.cost.latency_ms,
            energy_mj: aff.cost.energy_millijoules,
            privacy_exposure_bps: privacy_exposure_bps(aff.cost.privacy_exposure()),
        };
        let information_atoms =
            build_information_atoms(aff, &hydration_by_event, &cases_by_id, &findings_by_id);
        candidates.push(CandidateProbe {
            probe_id: aff.affordance_id.clone(),
            partition_id: part_id.to_owned(),
            required_capabilities: aff.required_capabilities.clone(),
            safety_clamped: false,
            cost,
            information_atoms,
            adversarial_synergy_atoms: BTreeMap::new(),
        });
    }
    candidates.sort_by(|a, b| a.probe_id.cmp(&b.probe_id));

    let partitions: Vec<MatroidPartition> = partition_caps
        .into_iter()
        .map(|(partition_id, max_probes)| MatroidPartition {
            partition_id: partition_id.to_owned(),
            max_probes,
        })
        .collect();

    let budget = ProbeCost {
        tokens: input.available_tokens,
        latency_ms: DEFAULT_LATENCY_BUDGET_MS,
        energy_mj: DEFAULT_ENERGY_BUDGET_MJ,
        privacy_exposure_bps: DEFAULT_PRIVACY_EXPOSURE_BUDGET_BPS,
    };

    let certificate = match input.mode {
        VoiPlannerMode::Enabled => select_voi_probes(
            &candidates,
            &partitions,
            budget,
            &input.granted_capabilities,
        ),
        VoiPlannerMode::DisabledUncertified => {
            // Honest uncertified baseline: zero budget/empty selection proof when planner ablated.
            let mut ablated =
                select_voi_probes(&[], &[], ProbeCost::default(), &input.granted_capabilities);
            ablated.input_probe_count = candidates.len();
            ablated.dual_gap_unknown = true;
            ablated.dual_upper_bound = None;
            ablated.duality_gap = None;
            ablated.approx_guarantee_bps = 0;
            ablated.flip_sensitivity =
                "VOI planner disabled (uncertified baseline; no primal/dual bound proved)."
                    .to_owned();
            ablated
        }
    };

    OrientationVoiPlan {
        mode: input.mode,
        anchor_commit_sequence: input.anchor.commit_sequence,
        anchor_state_root: input.anchor.state_root,
        budget,
        session_available_tokens: input.available_tokens,
        session_spent_tokens: input.session_spent_tokens,
        granted_capabilities: input.granted_capabilities,
        partitions,
        candidates,
        certificate,
    }
}

impl OrientationVoiPlan {
    /// Stable `proofPointers`-compatible digest reference for this VOI selection certificate.
    #[must_use]
    pub fn witness_pointer(&self) -> String {
        format!("voi:cert:{}", self.certificate.certificate_digest.to_text())
    }

    /// Reorders and filters `raw_next` according to the certified VOI probe selection.
    ///
    /// - In `Pulse` heartbeat mode, preserves all mandatory recovery steps untouched.
    /// - When [`VoiPlannerMode::DisabledUncertified`], leaves `raw_next` unchanged so ablation
    ///   provably alters/degrades probe selection while keeping all protected worlds intact.
    /// - When [`VoiPlannerMode::Enabled`] in non-heartbeat views, places VOI-selected probes
    ///   first in greedy marginal-gain rank order, excludes unaffordable/clamped/saturated probes
    ///   from `frame.next` (they remain visible in `capsule.affordances` with `voi_selected=false`),
    ///   and preserves every non-probe actionable affordance (`Robust`, `Conditional`, `Wait`).
    #[must_use]
    pub fn select_next_affordances(
        &self,
        affordances: &[ActionAffordance],
        raw_next: Vec<String>,
        heartbeat: bool,
    ) -> Vec<String> {
        if heartbeat || self.mode == VoiPlannerMode::DisabledUncertified {
            return raw_next;
        }
        let raw_set: BTreeSet<&str> = raw_next.iter().map(String::as_str).collect();
        let probe_ids: BTreeSet<&str> = affordances
            .iter()
            .filter(|aff| aff.class == AffordanceClass::Probe)
            .map(|aff| aff.affordance_id.as_str())
            .collect();

        let mut ordered = Vec::with_capacity(raw_next.len());
        let mut emitted = BTreeSet::new();
        for selected_id in &self.certificate.selected_probe_ids {
            if raw_set.contains(selected_id.as_str())
                && probe_ids.contains(selected_id.as_str())
                && emitted.insert(selected_id.as_str())
            {
                ordered.push(selected_id.clone());
            }
        }
        for id in &raw_next {
            if !probe_ids.contains(id.as_str()) && emitted.insert(id.as_str()) {
                ordered.push(id.clone());
            }
        }
        ordered
    }

    /// Builds schema-valid `fss.agent_affordance.v1` VOI metadata for one candidate probe.
    ///
    /// Returns `None` for non-probe affordances so non-probe affordances retain their standard
    /// reference rendering.
    #[must_use]
    pub fn metadata_for(&self, affordance_id: &str) -> Option<AffordanceVoiMetadata> {
        let candidate = self
            .candidates
            .iter()
            .find(|probe| probe.probe_id == affordance_id)?;
        let part_cap = self
            .partitions
            .iter()
            .find(|p| p.partition_id == candidate.partition_id)
            .map_or(0, |p| p.max_probes);

        if self.mode == VoiPlannerMode::DisabledUncertified {
            return Some(AffordanceVoiMetadata {
                selected: false,
                pareto_rank: None,
                marginal_gain: 0,
                probe_cost_tokens: candidate.cost.tokens,
                dominated_by: Vec::new(),
                sensitivity: vec![
                    "voi_planner=disabled_uncertified".to_owned(),
                    "voi_selected=false".to_owned(),
                    format!("voi_budget_tokens={}", self.budget.tokens),
                    format!("voi_probe_cost_tokens={}", candidate.cost.tokens),
                    format!("voi_partition={}:{}", candidate.partition_id, part_cap),
                ],
                stop_condition: "VOI planner disabled (uncertified baseline).".to_owned(),
            });
        }

        let cert = &self.certificate;
        let step = cert
            .trace
            .iter()
            .find(|entry| entry.probe_id == affordance_id);
        let selected = step.is_some();
        let pareto_rank =
            step.map(|entry| u64::try_from(entry.rank.saturating_sub(1)).unwrap_or(0));
        let marginal_gain = step.map_or(0, |entry| entry.marginal_gain);
        let dominated_by = if selected {
            Vec::new()
        } else {
            cert.selected_probe_ids.iter().take(32).cloned().collect()
        };

        let dual_text = cert
            .dual_upper_bound
            .map_or_else(|| "unknown".to_owned(), |v| v.to_string());
        let gap_text = cert
            .duality_gap
            .map_or_else(|| "unknown".to_owned(), |v| v.to_string());
        let atom_total: u64 = candidate
            .information_atoms
            .values()
            .copied()
            .fold(0u64, u64::saturating_add);
        let selected_csv = if cert.selected_probe_ids.is_empty() {
            "none".to_owned()
        } else {
            cert.selected_probe_ids.join(",")
        };
        let flip: String = cert.flip_sensitivity.chars().take(900).collect();

        let mut sensitivity = vec![
            format!("voi_planner={VOI_PLANNER_ID}"),
            format!("voi_selected={selected}"),
            format!("voi_marginal_gain={marginal_gain}"),
            format!("voi_candidate_atom_weight={atom_total}"),
            format!("voi_primal={}", cert.primal_voi),
            format!("voi_dual_upper_bound={dual_text}"),
            format!("voi_duality_gap={gap_text}"),
            format!("voi_guarantee_bps={}", cert.approx_guarantee_bps),
            format!("voi_curvature_fp={}", cert.curvature_fp),
            format!(
                "voi_shadow_prices=tokens_fp:{},latency_ms_fp:{},energy_mj_fp:{},privacy_bps_fp:{}",
                cert.shadow_prices.tokens_fp,
                cert.shadow_prices.latency_ms_fp,
                cert.shadow_prices.energy_mj_fp,
                cert.shadow_prices.privacy_exposure_bps_fp
            ),
            format!("voi_budget_tokens={}", self.budget.tokens),
            format!(
                "voi_session_available_tokens={}",
                self.session_available_tokens
            ),
            format!("voi_session_spent_tokens={}", self.session_spent_tokens),
            format!("voi_probe_cost_tokens={}", candidate.cost.tokens),
            format!("voi_total_cost_tokens={}", cert.total_cost.tokens),
            format!("voi_partition={}:{}", candidate.partition_id, part_cap),
            format!("voi_selected_probes={selected_csv}"),
            format!("voi_stop_reason={}", cert.stop_reason.as_str()),
            format!(
                "voi_anchor=commit:{},root:{}",
                self.anchor_commit_sequence,
                self.anchor_state_root.to_text()
            ),
            format!(
                "voi_certificate_digest={}",
                cert.certificate_digest.to_text()
            ),
            format!(
                "voi_grants_effect_authority={}",
                cert.grants_effect_authority
            ),
            format!("voi_flip_sensitivity={flip}"),
        ];
        if let Some(entry) = step {
            sensitivity.insert(2, format!("voi_rank={}", entry.rank));
        }

        let stop_condition = if selected {
            format!(
                "One answer is returned; voi_selected=true; voi_stop={}.",
                cert.stop_reason.as_str()
            )
        } else {
            let reason_label = if cert.stop_reason == VoiStopReason::ZeroBudget {
                "zero_budget_abstain"
            } else if candidate.cost.tokens > self.budget.tokens {
                "probe_cost_exceeds_budget"
            } else {
                cert.stop_reason.as_str()
            };
            format!(
                "Not selected under active VOI budget/constraints ({reason_label}); voi_selected=false; voi_stop={}.",
                cert.stop_reason.as_str()
            )
        };

        Some(AffordanceVoiMetadata {
            selected,
            pareto_rank,
            marginal_gain,
            probe_cost_tokens: candidate.cost.tokens,
            dominated_by,
            sensitivity,
            stop_condition,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fss_core::{BudgetVector, EventId, KnowledgeState};

    fn sample_anchor() -> LedgerAnchor {
        LedgerAnchor {
            site_lineage: "site:voi-unit".to_owned(),
            ledger_epoch: 1,
            commit_sequence: 7,
            adapter_registry_epoch: 1,
            schema_epoch: 1,
            policy_epoch: 1,
            privacy_epoch: 1,
            state_root: ContentDigest::sha256(b"voi-unit-state-root"),
        }
    }

    fn probe(id: &str, op: &str, cap: &str) -> ActionAffordance {
        ActionAffordance {
            affordance_id: id.to_owned(),
            operation: op.to_owned(),
            target: format!("fss://target/{id}"),
            rationale: format!("Probe {id}"),
            class: AffordanceClass::Probe,
            supported_worlds: BTreeSet::from(["world:activity".to_owned()]),
            unsafe_worlds: BTreeSet::new(),
            required_capabilities: BTreeSet::from([cap.to_owned()]),
            cost: BudgetVector::ZERO,
            reversible: true,
            branch_predicate: None,
        }
    }

    #[test]
    fn probe_prices_use_the_registered_view_unless_tokens_are_explicit() {
        for (id, tokens) in [
            (AFFORDANCE_DOCTOR, 120),
            (AFFORDANCE_CLAIM_PREFIX, 120),
            ("affordance:other:", 120),
            (AFFORDANCE_EXPLAIN_PREFIX, 900),
            (AFFORDANCE_INVESTIGATE_PREFIX, 300),
            (AFFORDANCE_FINDING_PREFIX, 300),
            (AFFORDANCE_PLAN_PREFIX, 300),
            ("affordance:supervision:", 300),
        ] {
            let mut action = probe(id, "read", CAPABILITY_SITUATION_READ);
            if id.ends_with(':') {
                action.affordance_id.push_str("sample");
            }
            assert_eq!(probe_token_cost(&action), tokens, "{id}");
            action.cost.tokens = 17;
            assert_eq!(probe_token_cost(&action), 17, "{id}");
        }
    }

    fn wait_reorient() -> ActionAffordance {
        ActionAffordance {
            affordance_id: "affordance:reorient".to_owned(),
            operation: "session.orient".to_owned(),
            target: "fss://deployment/site".to_owned(),
            rationale: "Re-orient".to_owned(),
            class: AffordanceClass::Wait,
            supported_worlds: BTreeSet::from(["world:activity".to_owned()]),
            unsafe_worlds: BTreeSet::new(),
            required_capabilities: BTreeSet::from([CAPABILITY_SITUATION_READ.to_owned()]),
            cost: BudgetVector::ZERO,
            reversible: true,
            branch_predicate: None,
        }
    }

    fn sample_hydration(event_id: &str, severity: u8) -> EventHydration {
        EventHydration {
            event_id: EventId::parse(event_id).expect("event id"),
            event_root: ContentDigest::sha256(event_id.as_bytes()),
            handle: format!("fss://event/{event_id}/revision/1"),
            revision_digest: ContentDigest::sha256(format!("rev:{event_id}").as_bytes()),
            world_ids: vec![
                "world:protected-intrusion".to_owned(),
                "world:benign-wildlife".to_owned(),
            ],
            protected_world_ids: vec!["world:protected-intrusion".to_owned()],
            cells_inline: true,
            cell_count: 3,
            physical_state: KnowledgeState::Unknown,
            consequence_severity: severity,
            summary: "test".to_owned(),
            synopsis_cost: BudgetVector::ZERO,
            source_cost: BudgetVector::ZERO,
        }
    }

    #[test]
    fn funded_vs_one_token_short_flips_selection_and_reconstructs_identically() {
        let anchor = sample_anchor();
        let affordances = vec![
            probe(AFFORDANCE_DOCTOR, "doctor", CAPABILITY_DOCTOR),
            probe("affordance:explain:evt:1", "explain", CAPABILITY_EXPLAIN),
            probe(
                "affordance:investigate:case:1",
                "investigate",
                CAPABILITY_CASE_WRITE,
            ),
            wait_reorient(),
        ];
        let hydration = vec![sample_hydration("evt:1", 4)];
        let cases = vec![OrientCaseBrief {
            case_id: "case:1".to_owned(),
            state: "active".to_owned(),
            revision: 1,
            live_hypotheses: vec!["hyp:intruder".to_owned(), "hyp:animal".to_owned()],
            rebase_required: false,
        }];
        let caps = default_granted_capabilities(true);
        let raw_next: Vec<String> = affordances
            .iter()
            .map(|a| a.affordance_id.clone())
            .collect();

        // Funded for explain (900) + investigate (300) = 1_200 tokens.
        let funded = plan_orientation_probes(VoiPlanInput {
            anchor: &anchor,
            affordances: &affordances,
            hydration: &hydration,
            cases: &cases,
            findings: &[],
            available_tokens: 1_200,
            session_spent_tokens: 400,
            granted_capabilities: caps.clone(),
            mode: VoiPlannerMode::Enabled,
        });
        assert!(
            funded
                .certificate
                .selected_probe_ids
                .contains(&"affordance:explain:evt:1".to_owned())
        );
        assert!(
            funded
                .certificate
                .selected_probe_ids
                .contains(&"affordance:investigate:case:1".to_owned())
        );
        assert_eq!(funded.certificate.total_cost.tokens, 1_200);
        assert!(!funded.certificate.grants_effect_authority);
        let recomputed = select_voi_probes(
            &funded.candidates,
            &funded.partitions,
            funded.budget,
            &funded.granted_capabilities,
        );
        assert_eq!(recomputed, funded.certificate);
        let funded_next = funded.select_next_affordances(&affordances, raw_next.clone(), false);
        assert!(funded_next.contains(&"affordance:explain:evt:1".to_owned()));
        assert!(funded_next.contains(&"affordance:investigate:case:1".to_owned()));
        assert!(funded_next.contains(&"affordance:reorient".to_owned()));

        // One-token-short (1_199 < 900 + 300): cannot afford both explain + investigate!
        let short = plan_orientation_probes(VoiPlanInput {
            anchor: &anchor,
            affordances: &affordances,
            hydration: &hydration,
            cases: &cases,
            findings: &[],
            available_tokens: 1_199,
            session_spent_tokens: 401,
            granted_capabilities: caps.clone(),
            mode: VoiPlannerMode::Enabled,
        });
        assert!(short.certificate.total_cost.tokens <= 1_199);
        assert_ne!(
            short.certificate.selected_probe_ids,
            funded.certificate.selected_probe_ids
        );
        assert_eq!(
            short.certificate.stop_reason,
            VoiStopReason::BudgetOrMatroidSaturated
        );
        let short_next = short.select_next_affordances(&affordances, raw_next.clone(), false);
        assert_ne!(short_next, funded_next);

        // Removing/disabling the planner explicitly degrades metadata and restores unranked next.
        let ablated = plan_orientation_probes(VoiPlanInput {
            anchor: &anchor,
            affordances: &affordances,
            hydration: &hydration,
            cases: &cases,
            findings: &[],
            available_tokens: 1_199,
            session_spent_tokens: 401,
            granted_capabilities: caps,
            mode: VoiPlannerMode::DisabledUncertified,
        });
        assert!(ablated.certificate.dual_gap_unknown);
        assert_eq!(ablated.certificate.approx_guarantee_bps, 0);
        let ablated_next = ablated.select_next_affordances(&affordances, raw_next.clone(), false);
        assert_eq!(ablated_next, raw_next);
        assert_ne!(ablated_next, short_next);
        let meta = ablated
            .metadata_for("affordance:explain:evt:1")
            .expect("metadata");
        assert!(
            meta.sensitivity
                .iter()
                .any(|line| line == "voi_planner=disabled_uncertified")
        );
    }

    #[test]
    fn capability_revocation_clamps_probe_without_dropping_wait_actions() {
        let anchor = sample_anchor();
        let affordances = vec![
            probe(AFFORDANCE_DOCTOR, "doctor", CAPABILITY_DOCTOR),
            probe("affordance:explain:evt:1", "explain", CAPABILITY_EXPLAIN),
            wait_reorient(),
        ];
        let hydration = vec![sample_hydration("evt:1", 5)];
        // Revoke CAPABILITY_EXPLAIN, keeping only doctor + situation read.
        let caps = BTreeSet::from([
            CAPABILITY_SITUATION_READ.to_owned(),
            CAPABILITY_DOCTOR.to_owned(),
        ]);
        let plan = plan_orientation_probes(VoiPlanInput {
            anchor: &anchor,
            affordances: &affordances,
            hydration: &hydration,
            cases: &[],
            findings: &[],
            available_tokens: 2_000,
            session_spent_tokens: 0,
            granted_capabilities: caps,
            mode: VoiPlannerMode::Enabled,
        });
        assert_eq!(plan.certificate.clamped_probe_count, 1);
        assert_eq!(
            plan.certificate.selected_probe_ids,
            vec![AFFORDANCE_DOCTOR.to_owned()]
        );
        let explain_meta = plan
            .metadata_for("affordance:explain:evt:1")
            .expect("explain meta");
        assert!(!explain_meta.selected);
        assert_eq!(explain_meta.pareto_rank, None);
    }
}
