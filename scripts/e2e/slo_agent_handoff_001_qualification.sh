#!/usr/bin/env bash
# SLO-AGENT-HANDOFF-001 (fss-x4a.30.76): resumed agent reconstructs mission-critical state with
# zero hidden conversational prerequisites and explicitly classifies all stale/invalidated items
# across the qualified handoff/resume drift matrix, verified by standalone GATE-115.
#
# No-Claim: proves deterministic pure-Rust fss-reference deployment_session, LocalRootPublisher,
# DurableSessionStore, investigation case drift, fss-core classify_session_resume / admit_handoff,
# and standalone GATE-115 verifier contracts under local software drift matrices; does not certify
# multi-host cluster replication, remote network transfer latency, or OS power-loss disk firmware.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/slo_agent_handoff_001_qualification.sh"
e2e_init "slo_agent_handoff_001_qualification" "fss-x4a.30.76" "$@"
export FSS_EXPECTED_ROSTER="slo_agent_handoff_001_registry_provenance_matches_normative_files,slo_agent_handoff_001_reference_campaign_is_bit_identical_and_qualifies_gate_115,gate_115_handoff_rejects_all_22_prereq_drift_tamper_expiry_upgrade_and_overclaim_classes,slo_agent_handoff_001_never_drops_nominal_failures_from_denominator"
e2e_step "slo_registry_validate" python3 scripts/slo_validate.py --quiet
e2e_expect_exit "slo_registry_validate" 0
e2e_cargo_test "fss-reference" "slo_agent_handoff_001_qualification_contract"
e2e_summary
