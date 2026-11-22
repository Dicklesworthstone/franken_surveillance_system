#!/usr/bin/env bash
# QL-AGENT-001 (`fss-x4a.29.10`) E2E reusable agent_cognitive_control qualification lane & verifier suite.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/ql_agent_001_lane.sh"
e2e_init "ql_agent_001_lane" "fss-x4a.29.10" "$@"

e2e_step "ql_agent_001_unit_fault_and_standalone_verifier_tests" -- python3 -m unittest -v tests/test_ql_agent_001_lane.py
e2e_expect_exit "ql_agent_001_unit_fault_and_standalone_verifier_tests" 0

e2e_step "ql_agent_001_cli_direct_run" -- python3 scripts/ql_agent_lane.py run --seed 20260831
e2e_expect_exit "ql_agent_001_cli_direct_run" 0

e2e_summary
