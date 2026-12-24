#![forbid(unsafe_code)]
//! Live `WorldEnvelope` Wasserstein-$W_1$ DRO + $\text{CVaR}_\alpha$ tail-risk guard bridge for
//! deployed `orient`, `plan`, `compact`, and `handoff`/`resume` paths (`RC-102`, `RC-T95`).
//!
//! Semantic plane: `"cognition"` (strictly derived, deterministic integer arithmetic, zero floats,
//! zero effect authority). Enforces the constitutional invariant that NO `Robust` affordance may
//! survive when $R_{\text{DRO}}(a) > L_{\text{budget}}$, $\text{CVaR}_\alpha > \tau_{\text{tail}}$,
//! or any protected high-loss world violates a hard safety clamp.

use std::collections::BTreeSet;

use fss_core::{
    ActionAffordance, AffordanceClass, CanonicalEncode, CanonicalEncoder, ContentDigest,
    PossibleWorld, WorldEnvelope,
};

use super::coverage::CoverageAssessment;
use super::events::PlannedEvent;
use super::types::OrientError;
use crate::dro_scm_guard::{
    DroGuardConfig, DroTailCertificate, DroWorldPoint, PROB_BPS_SCALE, evaluate_dro_cvar_guard,
};

/// Default tail confidence level $\alpha = 0.95$ (`9_500` basis points).
pub const DEFAULT_DRO_CVAR_ALPHA_BPS: u64 = 9_500;
/// Default ambiguity radius $\varepsilon = 0.05$ (`500` basis points) under epistemic/coverage shift.
pub const SHIFTED_DRO_RADIUS_BPS: u64 = 500;
/// Default worst-case DRO loss ceiling for `Robust` classification.
pub const DEFAULT_DRO_LOSS_BUDGET: u64 = 100;
/// Default $\text{CVaR}_{0.95}$ tail risk ceiling for `Robust` classification.
pub const DEFAULT_CVAR_TAIL_BUDGET: u64 = 250;

const DRO_GUARD_DIGEST_DOMAIN: &str = "fss.agent_orient.dro_guard.v1";

/// Anchor-pinned `RC-102` Wasserstein-$W_1$ DRO + $\text{CVaR}_\alpha$ guard summary bound to one
/// compiled [`WorldEnvelope`] and its listed [`ActionAffordance`]s.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OrientationDroGuard {
    /// Exact validated `WorldEnvelope::envelope_digest()` evaluated by this guard.
    pub world_envelope_digest: ContentDigest,
    /// Calibrated ambiguity radius, tail confidence, and loss budgets used.
    pub config: DroGuardConfig,
    /// Canonical finite-support empirical distribution derived from the retained worlds.
    pub input_worlds: Vec<DroWorldPoint>,
    /// Per-affordance exact DRO + CVaR classification certificates in canonical affordance order.
    pub certificates: Vec<DroTailCertificate>,
    /// Affordances downgraded from `Robust` or left with no eligible conditional branch.
    pub downgraded_affordance_ids: Vec<String>,
    /// Sorted protected world IDs preserved by the `WorldEnvelope` (never pruned).
    pub protected_world_ids: Vec<String>,
    /// Sorted union of unsafe world IDs identified across all certificates.
    pub unsafe_world_ids: Vec<String>,
    /// Canonical SHA-256 digest binding anchor, `world_envelope_digest`, `config`, input worlds,
    /// and every action certificate.
    pub guard_digest: ContentDigest,
}

impl OrientationDroGuard {
    /// Schema-valid `proofPointers` token referencing this exact DRO/CVaR guard certificate.
    #[must_use]
    pub fn proof_pointer(&self) -> String {
        format!("dro:w1-cvar:{}", self.guard_digest)
    }
}

/// Calibrates the finite-support Wasserstein-$W_1$ ambiguity radius deterministically from
/// committed coverage completeness and event corroboration/contradiction status.
#[must_use]
pub(super) fn calibrated_dro_config(
    coverage: Option<&CoverageAssessment>,
    planned: &[PlannedEvent<'_>],
) -> DroGuardConfig {
    let coverage_complete = coverage.is_some_and(CoverageAssessment::complete);
    let any_uncertain_event = planned.iter().any(|ev| {
        !ev.retained.corroborated()
            || ev.retained.tamper.has_open_tamper()
            || ev
                .retained
                .event
                .evidence
                .iter()
                .any(|edge| edge.relation == fss_core::EvidenceEdgeRelation::Contradicts)
    });
    let ambiguity_radius_bps = if coverage_complete && !any_uncertain_event {
        0
    } else {
        SHIFTED_DRO_RADIUS_BPS
    };
    DroGuardConfig {
        ambiguity_radius_bps,
        cvar_alpha_bps: DEFAULT_DRO_CVAR_ALPHA_BPS,
        dro_loss_budget: DEFAULT_DRO_LOSS_BUDGET,
        cvar_tail_budget: DEFAULT_CVAR_TAIL_BUDGET,
    }
}

/// Converts a compiled [`WorldEnvelope`]'s retained worlds into a canonical, normalized
/// (`sum(prob_bps) == 10_000`) finite-support distribution with explicit metric coordinates and
/// loss units (`consequence_severity * 200`, capped at `1_000`).
///
/// Order-invariant: sorted strictly by `world_id`. Protected residuals keep their exact
/// `protected = true` flag and nonzero mass (minimum `200` bp = 2% residual mass when paired with
/// alternatives, matching the rare high-loss residual floor so protected worlds can never hide
/// behind point-estimate rounding).
#[must_use]
pub fn derive_world_points(
    world_envelope: &WorldEnvelope,
    hard_clamp_worlds: &BTreeSet<String>,
) -> Vec<DroWorldPoint> {
    let mut entries: Vec<(&PossibleWorld, bool)> = Vec::with_capacity(
        world_envelope.alternatives.len() + world_envelope.adversarial_residuals.len(),
    );
    for w in &world_envelope.alternatives {
        entries.push((w, false));
    }
    for w in &world_envelope.adversarial_residuals {
        entries.push((w, true));
    }
    entries.sort_by(|a, b| a.0.world_id.cmp(&b.0.world_id));
    if entries.is_empty() {
        return Vec::new();
    }

    let n = entries.len();
    let mut weights: Vec<u64> = Vec::with_capacity(n);
    if n == 1 {
        weights.push(PROB_BPS_SCALE);
    } else {
        // Assign protected adversarial residuals a conservative 200 bp (2%) tail mass floor each
        // (scaled down proportionally only if >25 protected residuals exist) and distribute the
        // remaining mass evenly across non-residual alternatives with remainder on the first slot.
        let residual_count = entries.iter().filter(|(_, is_res)| *is_res).count();
        let alt_count = n - residual_count;
        if alt_count == 0 {
            let base = PROB_BPS_SCALE / (n as u64);
            let rem = PROB_BPS_SCALE % (n as u64);
            for idx in 0..n {
                weights.push(base + u64::from(idx == 0) * rem);
            }
        } else {
            let per_res = if residual_count == 0 {
                0
            } else {
                200u64.min(5_000 / (residual_count as u64)).max(1)
            };
            let res_total = per_res * (residual_count as u64);
            let alt_pool = PROB_BPS_SCALE - res_total;
            let alt_base = alt_pool / (alt_count as u64);
            let alt_rem = alt_pool % (alt_count as u64);
            let mut first_alt_used = false;
            for (_, is_res) in &entries {
                if *is_res {
                    weights.push(per_res);
                } else {
                    let bonus = if !first_alt_used {
                        first_alt_used = true;
                        alt_rem
                    } else {
                        0
                    };
                    weights.push(alt_base + bonus);
                }
            }
        }
    }

    entries
        .into_iter()
        .zip(weights)
        .map(|((world, is_res), prob_bps)| {
            let sev = u64::from(world.consequence_severity).min(5);
            let loss = sev * 200;
            // The severity cap makes the residual coordinate exactly 5,000 bp.
            // A severity-five alternative shares it, so transport between them
            // costs zero even when the losses differ.
            let metric_coord_bps = if is_res { 5_000 } else { sev * 1_000 };
            DroWorldPoint {
                world_id: world.world_id.clone(),
                prob_bps,
                loss,
                protected: world.protected,
                fails_hard_safety_clamp: hard_clamp_worlds.contains(&world.world_id),
                metric_coord_bps,
            }
        })
        .collect()
}

/// Evaluates and enforces the Wasserstein-$W_1$ DRO + $\text{CVaR}_\alpha$ guard over a compiled
/// [`WorldEnvelope`] and its [`ActionAffordance`]s using calibrated uncertainty radius.
pub(super) fn apply_world_envelope_dro_guard(
    world_envelope: &WorldEnvelope,
    coverage: Option<&CoverageAssessment>,
    planned: &[PlannedEvent<'_>],
    affordances: &mut [ActionAffordance],
) -> Result<OrientationDroGuard, OrientError> {
    let config = calibrated_dro_config(coverage, planned);
    evaluate_world_envelope_with_config(world_envelope, config, affordances)
}

/// Evaluates and enforces the Wasserstein-$W_1$ DRO + $\text{CVaR}_\alpha$ guard over a compiled
/// [`WorldEnvelope`] and mutable [`ActionAffordance`] list with an explicit [`DroGuardConfig`].
///
/// Any affordance initially classified [`AffordanceClass::Robust`] whose DRO/CVaR certificate fails
/// (`classified_as != Robust`) is downgraded fail-closed to `cert.classified_as` (`Blocked` or
/// `Probe`), with its unsafe retained worlds recorded in `unsafe_worlds` and removed from
/// `supported_worlds` so `validate_against(world_envelope)` stays sound.
/// Conditional actions can only lose support. Their predicate still applies
/// to the remaining named worlds. If none survive there is no branch to offer.
pub fn evaluate_world_envelope_with_config(
    world_envelope: &WorldEnvelope,
    config: DroGuardConfig,
    affordances: &mut [ActionAffordance],
) -> Result<OrientationDroGuard, OrientError> {
    let world_envelope_digest = world_envelope.envelope_digest()?;
    let retained_ids = world_envelope.world_ids();
    let baseline_worlds = derive_world_points(world_envelope, &BTreeSet::new());

    let mut protected_world_ids: Vec<String> = world_envelope
        .alternatives
        .iter()
        .chain(world_envelope.adversarial_residuals.iter())
        .filter(|w| w.protected)
        .map(|w| w.world_id.clone())
        .collect();
    protected_world_ids.sort();
    protected_world_ids.dedup();

    // Evaluate certificates in deterministic affordance_id order.
    let mut order: Vec<usize> = (0..affordances.len()).collect();
    order.sort_by(|&a, &b| {
        affordances[a]
            .affordance_id
            .cmp(&affordances[b].affordance_id)
    });

    let mut certificates = Vec::with_capacity(affordances.len());
    let mut downgraded_affordance_ids = Vec::new();
    let mut all_unsafe: BTreeSet<String> = BTreeSet::new();

    for idx in order {
        let aff = &mut affordances[idx];
        let worlds = if aff.unsafe_worlds.is_empty() {
            baseline_worlds.clone()
        } else {
            derive_world_points(world_envelope, &aff.unsafe_worlds)
        };
        let cert = evaluate_dro_cvar_guard(&aff.affordance_id, &worlds, config);
        for wid in &cert.unsafe_world_ids {
            all_unsafe.insert(wid.clone());
        }
        let initial = aff.class;
        let robust_refused =
            initial == AffordanceClass::Robust && cert.classified_as != AffordanceClass::Robust;
        if robust_refused || initial == AffordanceClass::Conditional {
            for wid in &cert.unsafe_world_ids {
                if retained_ids.contains(wid) {
                    aff.supported_worlds.remove(wid);
                    aff.unsafe_worlds.insert(wid.clone());
                }
            }
            if robust_refused {
                aff.class = cert.classified_as;
            } else if aff.supported_worlds.is_empty() {
                aff.class = AffordanceClass::Blocked;
                aff.branch_predicate = None;
                aff.rationale = "Blocked. No supporting world cleared the risk check. \
                                 This assessment never grants effect authority."
                    .to_owned();
            }
        }
        if aff.class != initial {
            downgraded_affordance_ids.push(aff.affordance_id.clone());
        }
        certificates.push(cert);
    }

    let unsafe_world_ids: Vec<String> = all_unsafe.into_iter().collect();
    let guard_digest = compute_guard_digest(
        &world_envelope.anchor,
        world_envelope_digest,
        config,
        &baseline_worlds,
        &certificates,
    );

    Ok(OrientationDroGuard {
        world_envelope_digest,
        config,
        input_worlds: baseline_worlds,
        certificates,
        downgraded_affordance_ids,
        protected_world_ids,
        unsafe_world_ids,
        guard_digest,
    })
}

fn compute_guard_digest(
    anchor: &fss_core::LedgerAnchor,
    world_envelope_digest: ContentDigest,
    config: DroGuardConfig,
    worlds: &[DroWorldPoint],
    certificates: &[DroTailCertificate],
) -> ContentDigest {
    let mut enc = CanonicalEncoder::new();
    enc.text(DRO_GUARD_DIGEST_DOMAIN);
    anchor.encode_canonical(&mut enc);
    enc.digest(world_envelope_digest);
    enc.u64(config.ambiguity_radius_bps);
    enc.u64(config.cvar_alpha_bps);
    enc.u64(config.dro_loss_budget);
    enc.u64(config.cvar_tail_budget);
    enc.u64(worlds.len() as u64);
    for w in worlds {
        enc.text(&w.world_id);
        enc.u64(w.prob_bps);
        enc.u64(w.loss);
        enc.bool(w.protected);
        enc.u64(w.metric_coord_bps);
    }
    enc.u64(certificates.len() as u64);
    for cert in certificates {
        enc.text(&cert.action_id);
        enc.digest(cert.certificate_digest);
    }
    ContentDigest::sha256(&enc.finish())
}

#[cfg(test)]
mod tests {
    use super::*;
    use fss_core::{BudgetVector, LedgerAnchor};

    fn test_envelope() -> WorldEnvelope {
        let anchor = LedgerAnchor {
            site_lineage: "site:dro-guard-unit".to_owned(),
            ledger_epoch: 1,
            commit_sequence: 1,
            state_root: ContentDigest::sha256(b"dro-unit-state"),
            policy_epoch: 1,
            privacy_epoch: 1,
            adapter_registry_epoch: 1,
            schema_epoch: 1,
        };
        WorldEnvelope {
            envelope_id: "worlds:dro-unit".to_owned(),
            objective_id: "objective:dro-unit".to_owned(),
            anchor: anchor.clone(),
            nominal_claim_ids: BTreeSet::from(["claim:nominal".to_owned()]),
            certified_core_claim_ids: BTreeSet::from(["claim:nominal".to_owned()]),
            alternatives: vec![PossibleWorld {
                world_id: "world:benign_wildlife".to_owned(),
                description: "Benign wildlife trigger".to_owned(),
                claim_ids: BTreeSet::from(["claim:nominal".to_owned()]),
                evidence: vec![anchor.state_root],
                consequence_severity: 0,
                protected: false,
            }],
            adversarial_residuals: vec![PossibleWorld {
                world_id: "world:crawling_intruder".to_owned(),
                description: "Protected rare crawling intruder".to_owned(),
                claim_ids: BTreeSet::from(["claim:nominal".to_owned()]),
                evidence: vec![anchor.state_root],
                consequence_severity: 5,
                protected: true,
            }],
            common_invariants: BTreeSet::from(["invariant:protected".to_owned()]),
            coverage_boundary_handles: BTreeSet::new(),
        }
    }

    #[test]
    fn conditional_guard_removes_only_unsafe_branches_and_does_not_grant_new_support()
    -> Result<(), Box<dyn std::error::Error>> {
        let env = test_envelope();
        let low = "world:benign_wildlife".to_owned();
        let high = "world:crawling_intruder".to_owned();
        let branch = "observe:independent-source".to_owned();
        let proposal = |name: &str, support| ActionAffordance {
            affordance_id: name.to_owned(),
            operation: "inspect".to_owned(),
            target: "event:1".to_owned(),
            rationale: "Review the independent source.".to_owned(),
            class: AffordanceClass::Conditional,
            supported_worlds: support,
            unsafe_worlds: BTreeSet::new(),
            required_capabilities: BTreeSet::from(["CAP-TEST".to_owned()]),
            cost: BudgetVector::ZERO,
            reversible: true,
            branch_predicate: Some(branch.clone()),
        };
        let proposals = [
            proposal("aff:some", BTreeSet::from([low.clone(), high.clone()])),
            proposal("aff:none", BTreeSet::from([high.clone()])),
        ];
        let config = DroGuardConfig {
            ambiguity_radius_bps: 500,
            cvar_alpha_bps: 9_500,
            dro_loss_budget: 50,
            cvar_tail_budget: 100,
        };
        let mut actions = proposals.clone();
        let proof = evaluate_world_envelope_with_config(&env, config, &mut actions)?;
        assert_eq!(proof.downgraded_affordance_ids, ["aff:none"]);
        for action in &actions {
            action.validate_against(&env)?;
            assert_eq!(action.unsafe_worlds, BTreeSet::from([high.clone()]));
        }
        assert_eq!(actions[0].class, AffordanceClass::Conditional);
        assert_eq!(actions[0].supported_worlds, BTreeSet::from([low]));
        assert_eq!(actions[0].branch_predicate.as_ref(), Some(&branch));
        assert_eq!(actions[1].class, AffordanceClass::Blocked);
        assert!(actions[1].supported_worlds.is_empty());
        assert!(actions[1].branch_predicate.is_none());
        let mut reversed = proposals;
        reversed.reverse();
        let replay = evaluate_world_envelope_with_config(&env, config, &mut reversed)?;
        assert_eq!(proof, replay);
        reversed.reverse();
        assert_eq!(actions, reversed);
        Ok(())
    }

    #[test]
    fn robust_dismissal_downgrades_under_protected_high_loss_residual_and_radius_shift_changes_digest()
    -> Result<(), Box<dyn std::error::Error>> {
        let env = test_envelope();
        let make_aff = || {
            vec![ActionAffordance {
                affordance_id: "aff:dismiss".to_owned(),
                operation: "dismiss".to_owned(),
                target: "event:1".to_owned(),
                rationale: "Proposed robust dismissal".to_owned(),
                class: AffordanceClass::Robust,
                supported_worlds: BTreeSet::from([
                    "world:benign_wildlife".to_owned(),
                    "world:crawling_intruder".to_owned(),
                ]),
                unsafe_worlds: BTreeSet::new(),
                required_capabilities: BTreeSet::from(["CAP-TEST".to_owned()]),
                cost: BudgetVector::ZERO,
                reversible: true,
                branch_predicate: None,
            }]
        };

        let mut affs_shifted = make_aff();
        let g_shifted = evaluate_world_envelope_with_config(
            &env,
            DroGuardConfig {
                ambiguity_radius_bps: 500,
                cvar_alpha_bps: 9_500,
                dro_loss_budget: 50,
                cvar_tail_budget: 100,
            },
            &mut affs_shifted,
        )?;
        assert_eq!(affs_shifted[0].class, AffordanceClass::Probe);
        assert!(
            affs_shifted[0]
                .unsafe_worlds
                .contains("world:crawling_intruder")
        );
        assert_eq!(
            g_shifted.downgraded_affordance_ids,
            vec!["aff:dismiss".to_owned()]
        );
        assert_eq!(g_shifted.certificates[0].dro_worst_case_loss_bps, 1_200_000);
        assert_eq!(g_shifted.certificates[0].cvar_alpha_loss_bps, 4_000_000);

        let mut affs_zero = make_aff();
        let g_zero = evaluate_world_envelope_with_config(
            &env,
            DroGuardConfig {
                ambiguity_radius_bps: 0,
                cvar_alpha_bps: 9_500,
                dro_loss_budget: 50,
                cvar_tail_budget: 500,
            },
            &mut affs_zero,
        )?;
        assert_eq!(affs_zero[0].class, AffordanceClass::Robust);
        assert_ne!(g_zero.guard_digest, g_shifted.guard_digest);
        Ok(())
    }
}
