#!/usr/bin/env bash
# SLO-AGENT-DECISION-001 (fss-x4a.30.79): agent task success/calibration is non-inferior to
# full-context baseline while total cognitive cost is lower, over sealed decision corpus and
# declared cost vector with safety/coverage clamps fixed first, verified by GATE-115 / QL-AGENT-001.
#
# No-Claim: certifies deterministic pure-Rust paired full-context vs bounded-agent decision
# qualification driving real DecisionCardEvaluator, SemanticContextPack, SemanticCompressionReceipt,
# and ExperimentReceipt (60 paired nominal sealed scenarios across perimeter triage, coverage-gap
# abstention, and contradiction investigation, 11-axis CognitiveDecisionCostVector, hard safety &
# coverage clamps fixed first, nonparametric p95 + binomial 95% UCB + Wilson 95% LCB, all 10
# clamp/fault/compression/determinism/adversarial/unsealed-segregation regimes, and GATE-115
# 16-class tamper/overclaim/regression rejection); does not claim live deployment calibration or
# global achieved status without full QL-AGENT-001 / QL-RELEASE-001 closure.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/slo_agent_decision_001_qualification.sh"
e2e_init "slo_agent_decision_001_qualification" "fss-x4a.30.79" "$@"
export FSS_EXPECTED_ROSTER="slo_agent_decision_001_registry_provenance_matches_normative_files,slo_agent_decision_001_reference_campaign_is_bit_identical_and_satisfies_gate_115,gate_115_rejects_all_16_clamp_noninferiority_cost_tamper_and_overclaim_classes,slo_agent_decision_001_never_drops_nominal_regressions_and_segregates_unsealed_workloads"
e2e_step "slo_registry_validate" python3 scripts/slo_validate.py --quiet
e2e_expect_exit "slo_registry_validate" 0
e2e_cargo_test "fss-qual-sim" "slo_agent_decision_001_qualification_contract"
e2e_summary
