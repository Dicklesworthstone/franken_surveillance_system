#!/usr/bin/env bash
# SLO-CONTINUITY-001 (fss-x4a.30.64): >= 99.9% qualified observation-window continuity for
# wired/reference sensors (excluding bounded configured maintenance; battery/vendor sensors
# separately classified), verified by GATE-030.
#
# No-Claim: verifies pure-Rust certain-boundary coverage-timeline continuity accounting,
# exact nanosecond gap detection, separate battery/vendor classification, maintenance capping,
# and GATE-030 verification in fss-graph-algorithms; does not certify physical multi-day
# camera hardware soak uptime.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/slo_continuity_001_qualification.sh"
e2e_init "slo_continuity_001_qualification" "fss-x4a.30.64" "$@"
export FSS_EXPECTED_ROSTER="slo_continuity_001_registry_provenance_matches_normative_files,slo_continuity_001_reference_campaign_is_bit_identical_and_passes_gate_030,gate_030_rejects_all_13_breach_tamper_expiry_drift_and_overclaim_classes,slo_continuity_001_never_drops_nominal_failures_from_denominator"
e2e_step "slo_registry_validate" python3 scripts/slo_validate.py --quiet
e2e_expect_exit "slo_registry_validate" 0
e2e_cargo_test "fss-graph-algorithms" "slo_continuity_001_qualification_contract"
e2e_summary
