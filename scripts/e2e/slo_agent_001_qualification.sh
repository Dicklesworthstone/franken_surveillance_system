#!/usr/bin/env bash
# SLO-AGENT-001 (fss-x4a.30.62): initial agent answer <= 800 tokens and <= 250 ms, refinement
# resumable over declared query classes and warm local projections, verified by GATE-110 / QL-AGENT-001.
#
# No-Claim: certifies deterministic pure-Rust initial-answer sizing (<= 800 reference tokens),
# warm local projection latency (p95 <= 250 ms with exact binomial 95% UCB), resumable cursor and
# hydration refinement with zero hidden conversational prerequisites, full agent quality/calibration/
# safety metrics, all 10 fault/cold/adversarial regimes, and GATE-110 tamper/breach/overclaim
# rejection; does not claim external LLM provider latency or global achieved status without full
# QL-AGENT-001 / QL-RELEASE-001 closure.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/slo_agent_001_qualification.sh"
e2e_init "slo_agent_001_qualification" "fss-x4a.30.62" "$@"
export FSS_EXPECTED_ROSTER="slo_agent_001_registry_provenance_matches_normative_files,slo_agent_001_reference_campaign_is_bit_identical_and_satisfies_gate_110,gate_110_rejects_all_16_breach_tamper_expiry_drift_and_overclaim_classes,slo_agent_001_never_drops_nominal_failures_and_segregates_cold_disk_reads"
e2e_step "slo_registry_validate" python3 scripts/slo_validate.py --quiet
e2e_expect_exit "slo_registry_validate" 0
e2e_cargo_test "fss-reference" "slo_agent_001_qualification_contract"
e2e_summary
