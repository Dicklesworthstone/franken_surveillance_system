#!/usr/bin/env bash
# SLO-QUERY-001 (fss-x4a.30.61): p95 bounded event-status query <= 100 ms without model refinement
# under warm local ledger/index reference scale, verified by GATE-110 / QL-AGENT-001.
#
# No-Claim: certifies deterministic pure-Rust bounded event-status queries over EventRevisionStore
# (200-event warm local ledger/index reference scale, 60 nominal queries across latest-status,
# pinned-revision, and certified-absence slices with zero model refinement, nonparametric p95 +
# binomial 95% UCB + Wilson 95% LCB statistics, all 10 fault/epistemic/rotation/replay/cold
# segregation regimes, and GATE-110 tamper/breach/leakage/overclaim rejection); does not claim
# distributed/GPU query scale or global achieved status.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/slo_query_001_qualification.sh"
e2e_init "slo_query_001_qualification" "fss-x4a.30.61" "$@"
export FSS_EXPECTED_ROSTER="slo_query_001_registry_provenance_matches_normative_files,slo_query_001_reference_campaign_is_bit_identical_and_satisfies_gate_110,gate_110_rejects_all_15_query_breach_leakage_tamper_and_overclaim_classes,slo_query_001_never_drops_failures_and_segregates_cold_rebuilds"
e2e_step "slo_registry_validate" python3 scripts/slo_validate.py --quiet
e2e_expect_exit "slo_registry_validate" 0
e2e_cargo_test "fss-qual-sim" "slo_query_001_qualification_contract"
e2e_summary
