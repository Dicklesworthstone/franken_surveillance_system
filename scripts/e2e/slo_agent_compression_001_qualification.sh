#!/usr/bin/env bash
# SLO-AGENT-COMPRESSION-001 (fss-x4a.30.75): zero task-critical contradiction, not-observable
# domain, hard clamp, effect indeterminacy, or urgent obligation omitted in qualified context
# packs under sealed agent scenario corpus and declared view/token budget, verified by GATE-115.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/slo_agent_compression_001_qualification.sh"
e2e_init "slo_agent_compression_001_qualification" "fss-x4a.30.75" "$@"
export FSS_EXPECTED_ROSTER="slo_agent_compression_001_registry_provenance_matches_normative_files,slo_agent_compression_001_reference_campaign_is_bit_identical_and_passes_gate_115,gate_115_rejects_all_14_omission_tamper_expiry_drift_and_overclaim_classes,slo_agent_compression_001_never_drops_nominal_failures_and_validates_wilson_bound"
e2e_step "slo_registry_validate" -- python3 scripts/slo_validate.py --quiet
e2e_cargo_test "fss-qual-sim" "slo_agent_compression_001_qualification_contract"
e2e_summary
