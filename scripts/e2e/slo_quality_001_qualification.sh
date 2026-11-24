#!/usr/bin/env bash
# SLO-QUALITY-001 (fss-x4a.30.68): Maximize event AUPRC subject to registered recall/false-alert
# floor under sealed security corpus (no universal claim), verified by GATE-080.
#
# No-Claim: proves deterministic pure-Rust FSS-080 PerceptionEvalHarness AUPRC maximization
# subject to pre-registered recall Wilson 95% LCB, false-alert/property-day, calibration ECE,
# zero split leakage, and zero degraded false-certainty constraints on the declared sealed
# reference corpus. Does not claim universal open-world generalization or grant promotion/effect
# authority.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/slo_quality_001_qualification.sh"
e2e_init "slo_quality_001_qualification" "fss-x4a.30.68" "$@"
export FSS_EXPECTED_ROSTER="slo_quality_001_registry_provenance_matches_normative_files,slo_quality_001_reference_campaign_is_bit_identical_and_passes_gate_080,gate_080_rejects_all_17_quality_floor_tamper_drift_and_overclaim_classes,slo_quality_001_never_drops_nominal_breaches_from_denominator"
e2e_step "slo_registry_validate" python3 scripts/slo_validate.py --quiet
e2e_expect_exit "slo_registry_validate" 0
e2e_cargo_test "fss-model-ir" "slo_quality_001_qualification_contract"
e2e_summary
