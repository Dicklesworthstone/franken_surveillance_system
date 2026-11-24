#!/usr/bin/env bash
# SLO-AGENT-ORIENT-001 (fss-x4a.30.73): p95 cold mission orientation reaches a useful
# SituationCapsule in <= 2 semantic calls and <= 1,600 output tokens (warm local
# authority/projections; exclusions and degraded dimensions remain explicit), verified by
# standalone GATE-115.
#
# No-Claim: proves deterministic pure-Rust fss-reference orient_deployment, read_deployment,
# open_session, orient_session, exact nonparametric binomial 95% UCB on p95 calls and output
# tokens (n=60), 12 mandatory fault/exclusion/adversarial regimes, full COST-ORIENT-001
# accounting, and standalone GATE-115 verification; does not certify remote LLM latency or
# unbounded WAN deployments.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/slo_agent_orient_001_qualification.sh"
e2e_init "slo_agent_orient_001_qualification" "fss-x4a.30.73" "$@"
export FSS_EXPECTED_ROSTER="slo_agent_orient_001_registry_provenance_and_statistical_math_boundaries,slo_agent_orient_001_reference_campaign_is_bit_identical_and_qualifies_gate_115,gate_115_orient_rejects_breaches_tamper_expiry_drift_regressions_and_overclaims,slo_agent_orient_001_never_drops_nominal_failures_from_denominator_or_percentiles"
e2e_step "slo_registry_validate" python3 scripts/slo_validate.py --quiet
e2e_expect_exit "slo_registry_validate" 0
e2e_cargo_test "fss-reference" "slo_agent_orient_001_qualification_contract"
e2e_summary
