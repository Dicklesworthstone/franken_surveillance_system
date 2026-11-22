#!/usr/bin/env bash
# GATE-000 declaration-only architecture constitution validator E2E (`fss-x4a.1.25`).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/gate000_declaration_constitution.sh"
e2e_init "gate000_declaration_constitution" "fss-x4a.1.25" "$@"

e2e_step "gate000_declaration_unit_and_negative_fixtures" -- python3 -m unittest -v tests/test_gate000_declaration_constitution.py
e2e_expect_exit "gate000_declaration_unit_and_negative_fixtures" 0

e2e_step "gate000_declaration_direct_cli_run" -- python3 scripts/gate000_declaration_constitution.py run --seed 20260831
e2e_expect_exit "gate000_declaration_direct_cli_run" 0

e2e_summary
