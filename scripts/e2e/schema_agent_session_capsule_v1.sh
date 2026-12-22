#!/usr/bin/env bash
# E2E proof driver for SCHEMA-AGENT-WORKSPACE-001 (fss-x4a.30.31): SessionCapsule (`fss.agent_session_capsule.v1`).
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"

SCENARIOS=(
    "session_capsule_v1_roundtrips_binary_json_and_enforces_immutable_supersession"
    "session_capsule_v1_refuses_hostile_json_debt_schema_and_wire"
    "workspace_witness_checks_each_epoch_against_the_immediate_predecessor"
    "workspace_witness_encoders_recheck_mutated_base_and_current_anchors"
    "workspace_witness_cannot_change_owner_objective_or_original_base"
    "workspace_witness_requires_exact_action_identity_and_bounded_invalidations"
)

if [[ "${1:-}" == "--list" ]]; then
    printf '%s\n' "${SCENARIOS[@]}"
    exit 0
fi

_E2E_SCRIPT_PATH="scripts/e2e/schema_agent_session_capsule_v1.sh"
e2e_init "schema_agent_session_capsule_v1" "fss-x4a.30.31" "$@"
# The harness writes --only with the CAPLOG step. Cargo filters by Rust test name.
steps=(
    schema_agent_session_capsule_v1_roundtrip_and_supersession
    schema_agent_session_capsule_v1_faults
    workspace_epoch_order
    workspace_anchor_mutation
    workspace_identity
    workspace_action_witness
)
FSS_EXPECTED_ROSTER=$(IFS=,; echo "${steps[*]}")
export FSS_EXPECTED_ROSTER
filter=""
for i in "${!steps[@]}"; do
    if [[ "${_E2E_ONLY:-}" == "${steps[i]}" ]]; then
        filter="${SCENARIOS[i]}"
    fi
done
e2e_cargo_test "fss-core" "schema_agent_session_capsule_v1_contract" "$filter"
e2e_summary
