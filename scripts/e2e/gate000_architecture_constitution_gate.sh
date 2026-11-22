#!/usr/bin/env bash
# GATE-000 — Architecture constitution top-level gate E2E (`fss-x4a.2.1`).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/gate000_architecture_constitution_gate.sh"
e2e_init "gate000_architecture_constitution_gate" "fss-x4a.2.1" "$@"

e2e_step "gate000_unit_fault_and_recursive_verifier_tests" -- python3 -m unittest -v tests/test_gate000_architecture_constitution_gate.py
e2e_expect_exit "gate000_unit_fault_and_recursive_verifier_tests" 0

e2e_step "gate000_direct_cli_run" -- python3 scripts/gate000_architecture_constitution_gate.py run --seed 20260831
e2e_expect_exit "gate000_direct_cli_run" 0

e2e_summary
