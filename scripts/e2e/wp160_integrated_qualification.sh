#!/usr/bin/env bash
# WP-160 integrated qualification and retained proof bundle E2E (`fss-x4a.22.3`, `WPQ-160`).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/wp160_integrated_qualification.sh"
e2e_init "wp160_integrated_qualification" "fss-x4a.22.3" "$@"

e2e_step "wp160_integrated_unit_fault_and_verifier_tests" -- python3 -m unittest -v tests/test_wp160_integrated_qualification.py
e2e_expect_exit "wp160_integrated_unit_fault_and_verifier_tests" 0

e2e_step "wp160_integrated_direct_cli_run" -- python3 scripts/wp160_integrated_qualification.py run --seed 20260831
e2e_expect_exit "wp160_integrated_direct_cli_run" 0

e2e_summary
