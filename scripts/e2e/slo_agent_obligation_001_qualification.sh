#!/usr/bin/env bash
# SLO-AGENT-OBLIGATION-001 (fss-x4a.30.77): every agent-started durable task/effect is owned and
# reaches terminal, delegated, or explicitly indeterminate reconciliation state under qualified
# cancellation/crash/lost-ACK schedules, verified by standalone GATE-115.
#
# No-Claim: proves deterministic pure-Rust fss-runtime DurableTaskLedger, EffectCoordinator,
# AuthorityCx, RegionTree, LeaseRegistry, CancellationLifecycle, and GATE-115 verifier contracts
# under declared software schedules; does not certify live external webhook/device network delivery
# or OS power-cut kernel behavior.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/slo_agent_obligation_001_qualification.sh"
e2e_init "slo_agent_obligation_001_qualification" "fss-x4a.30.77" "$@"
export FSS_EXPECTED_ROSTER="slo_agent_obligation_001_registry_provenance_matches_normative_files,slo_agent_obligation_001_reference_campaign_is_bit_identical_and_qualifies_gate_115,gate_115_rejects_all_15_leak_unowned_inv006_tamper_expiry_drift_and_overclaim_classes,slo_agent_obligation_001_never_drops_nominal_failures_from_denominator"
e2e_step "slo_registry_validate" python3 scripts/slo_validate.py --quiet
e2e_expect_exit "slo_registry_validate" 0
e2e_cargo_test "fss-qual-sim" "slo_agent_obligation_001_qualification_contract"
e2e_summary
