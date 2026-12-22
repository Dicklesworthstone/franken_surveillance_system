#!/usr/bin/env bash
# SLO-QUIESCENCE-001 (fss-x4a.30.71): Zero owned tasks/processes/descriptors after bounded
# drain/close across pure-Rust model and codec hosts, verified by GATE-010.
#
# No-Claim: verifies pure-Rust fss-tensor buffer accounting, generation frame-pool, and
# 8-axis model resource-envelope host quiescence, leak-refusal, cancel-drain, and GATE-010
# verification; does not perform OS kernel /proc FD/PID sweeps on physical camera daemons.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/slo_quiescence_001_qualification.sh"
e2e_init "slo_quiescence_001_qualification" "fss-x4a.30.71" "$@"
export FSS_EXPECTED_ROSTER="slo_quiescence_001_registry_provenance_matches_normative_files,slo_quiescence_001_reference_campaign_is_bit_identical_and_passes_gate_010,gate_010_rejects_all_12_leak_tamper_expiry_drift_and_overclaim_classes,slo_quiescence_001_never_drops_nominal_failures_from_denominator"
e2e_step "slo_registry_validate" python3 scripts/slo_validate.py --quiet
e2e_expect_exit "slo_registry_validate" 0
e2e_cargo_test "fss-qual-sim" "slo_quiescence_001_qualification_contract"
e2e_summary
