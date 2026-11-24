#!/usr/bin/env bash
# WP-060 integrated qualification and retained proof bundle E2E (`fss-x4a.12.25`, `WPQ-060`).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/wp060_integrated_qualification.sh"
e2e_init "wp060_integrated_qualification" "fss-x4a.12.25" "$@"

e2e_step "wp060_integrated_unit_fault_and_verifier_tests" -- python3 -m unittest -v tests/test_wp060_integrated_qualification.py
e2e_expect_exit "wp060_integrated_unit_fault_and_verifier_tests" 0

e2e_step "wp060_integrated_direct_cli_run" -- python3 scripts/wp060_integrated_qualification.py run --seed 20260831
e2e_expect_exit "wp060_integrated_direct_cli_run" 0

e2e_summary
