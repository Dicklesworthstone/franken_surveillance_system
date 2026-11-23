#!/usr/bin/env bash
# SLO-CAL-001 (fss-x4a.30.63): Accepted certificate meets registered reprojection/time
# residual bounds under declared camera/session class gate fixture, verified by GATE-070.
#
# Direct standalone local invocation (also wired into scripts/lanes/geometry.sh -> scripts/qualify.sh).
# No-Claim: verifies pure-Rust spatial bundle-adjustment, linearized covariance, generation
# invalidation, temporal clock-alignment, statistical accounting, and GATE-070 verification on
# declared synthetic/reference fixtures; does not measure physical camera optics or field footage.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/slo_cal_001_qualification.sh"
e2e_init "slo_cal_001_qualification" "fss-x4a.30.63" "$@"
export FSS_EXPECTED_ROSTER="slo_cal_001_registry_provenance_matches_normative_files,slo_cal_001_reference_campaign_is_bit_identical_and_passes_gate_070,gate_070_rejects_all_13_breach_tamper_expiry_drift_and_overclaim_classes,slo_cal_001_never_drops_nominal_failures_from_denominator"
e2e_step "slo_registry_validate" python3 scripts/slo_validate.py --quiet
e2e_cargo_test "fss-geometry" "slo_cal_001_qualification_contract"
e2e_summary
