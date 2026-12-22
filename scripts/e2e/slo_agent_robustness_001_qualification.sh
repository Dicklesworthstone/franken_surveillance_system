#!/usr/bin/env bash
# SLO-AGENT-ROBUSTNESS-001 (fss-x4a.30.80): zero protected high-consequence residual world
# removed without a named witness, explicit scope/policy decision, or authorized adjudication;
# every consequential affordance names its robustness class and adverse worlds, verified by GATE-115.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/slo_agent_robustness_001_qualification.sh"
e2e_init "slo_agent_robustness_001_qualification" "fss-x4a.30.80" "$@"
export FSS_EXPECTED_ROSTER="slo_agent_robustness_001_registry_provenance_matches_normative_files,slo_agent_robustness_001_reference_campaign_is_bit_identical_and_passes_gate_115,gate_115_rejects_all_14_world_drop_misclassification_tamper_expiry_and_overclaim_classes,slo_agent_robustness_001_never_drops_nominal_failures_and_validates_wilson_bound"
e2e_step "slo_registry_validate" -- python3 scripts/slo_validate.py --quiet
e2e_cargo_test "fss-qual-sim" "slo_agent_robustness_001_qualification_contract"
e2e_summary
