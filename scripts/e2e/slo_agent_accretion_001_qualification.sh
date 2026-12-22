#!/usr/bin/env bash
# SLO-AGENT-ACCRETION-001 (fss-x4a.30.78): promoted memory/procedure improves held-out future
# task success per resource without worsening hazard-action, privacy, or evidence-error rate,
# over promotion-specific sealed before/after corpus, verified by GATE-115 / QL-AGENT-001.
#
# No-Claim: certifies deterministic pure-Rust held-out before/after memory/procedure accretion
# driving real LearningProposal (Captured start state), ExperienceCapsule (HeldOutValidated),
# ExecutionEpisode, shadow_first DecisionCardEvaluator, and ExperimentReceipt (Ab/Aa) across
# 60 paired nominal held-out trials, nonparametric p05 binomial 95% LCB + Wilson 95% LCB,
# zero worsening of hazard-action/privacy/evidence-error rails, 11-axis COST-ACCRETE-001 vectors,
# all 10 fault/trauma-guard/silent-activation/expiry/poisoning/in-sample-segregation regimes,
# and GATE-115 16-class fail-closed rejection; does not authorize silent policy/retention/alert
# mutation or claim global achieved status without full QL-AGENT-001 / QL-RELEASE-001 closure.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/slo_agent_accretion_001_qualification.sh"
e2e_init "slo_agent_accretion_001_qualification" "fss-x4a.30.78" "$@"
export FSS_EXPECTED_ROSTER="slo_agent_accretion_001_registry_provenance_matches_normative_files,slo_agent_accretion_001_reference_campaign_is_bit_identical_and_satisfies_gate_115,gate_115_rejects_all_16_accretion_safety_privacy_evidence_tamper_and_overclaim_classes,slo_agent_accretion_001_never_drops_nominal_regressions_and_segregates_in_sample_training"
e2e_step "slo_registry_validate" python3 scripts/slo_validate.py --quiet
e2e_expect_exit "slo_registry_validate" 0
e2e_cargo_test "fss-qual-sim" "slo_agent_accretion_001_qualification_contract"
e2e_summary
