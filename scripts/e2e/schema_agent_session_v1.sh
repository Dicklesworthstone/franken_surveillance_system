#!/usr/bin/env bash
# E2E proof driver for SCHEMA-AGENT-SESSION-001 (fss-x4a.30.30): AgentSession (`fss.agent_session.v1`).
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"

SCENARIOS=(
    "agent_session_v1_roundtrips_binary_json_optional_fields_and_refresh_continuity"
    "agent_session_v1_refuses_bounds_duplicates_hostile_json_and_wire"
    "workspace_witness_refresh_rejects_epoch_rollback_and_same_sequence_forks"
    "workspace_witness_refresh_can_narrow_but_cannot_mint_grants"
)

if [[ "${1:-}" == "--list" ]]; then
    printf '%s\n' "${SCENARIOS[@]}"
    exit 0
fi

_E2E_SCRIPT_PATH="scripts/e2e/schema_agent_session_v1.sh"
e2e_init "schema_agent_session_v1" "fss-x4a.30.30" "$@"
# The harness writes --only with the CAPLOG step. Cargo filters by Rust test name.
steps=(
    schema_agent_session_v1_roundtrip_and_continuity
    schema_agent_session_v1_faults
    session_anchor_continuity
    session_refresh_grants
)
FSS_EXPECTED_ROSTER=$(IFS=,; echo "${steps[*]}")
export FSS_EXPECTED_ROSTER
filter=""
for i in "${!steps[@]}"; do
    if [[ "${_E2E_ONLY:-}" == "${steps[i]}" ]]; then
        filter="${SCENARIOS[i]}"
    fi
done
e2e_cargo_test "fss-core" "schema_agent_session_v1_contract" "$filter"
e2e_summary
