#!/usr/bin/env bash
# SLO-COST-001 (fss-x4a.30.66): cognition cost/camera-month stays within deployment budget,
# derived from exact routing and hardware manifest, verified by GATE-120 / QL-MODEL-001.
#
# No-Claim: certifies deterministic pure-Rust cognition cost/camera-month accounting over exact
# routing policies, pinned hardware power/amortization manifests, and dated ProviderPricingManifest
# tariffs (60 nominal camera-month workloads across Edge-GPU Local, Hybrid Local+Rare-VLM, and
# CPU Tiered Cascade profiles, exact u128 pico-USD arithmetic, nonparametric p95 + binomial 95%
# UCB + Wilson 95% LCB, all 10 fault/pressure/storm/stale-hardware/vlm-escalation/unproven-tariff
# regimes, and GATE-120 tamper/budget-breach/overclaim rejection); does not claim live utility
# meter reconciliation or global achieved status without full QL-MODEL-001 / QL-RELEASE-001 closure.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/slo_cost_001_qualification.sh"
e2e_init "slo_cost_001_qualification" "fss-x4a.30.66" "$@"
export FSS_EXPECTED_ROSTER="slo_cost_001_registry_provenance_matches_normative_files,slo_cost_001_reference_campaign_is_bit_identical_and_satisfies_gate_120,gate_120_rejects_all_15_cognition_budget_drift_tamper_and_overclaim_classes,slo_cost_001_never_drops_budget_breaches_and_segregates_unbounded_vlm_escalation"
e2e_step "slo_registry_validate" python3 scripts/slo_validate.py --quiet
e2e_expect_exit "slo_registry_validate" 0
e2e_cargo_test "fss-qual-sim" "slo_cost_001_qualification_contract"
e2e_summary
