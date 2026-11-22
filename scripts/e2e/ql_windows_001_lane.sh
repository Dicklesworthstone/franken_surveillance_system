#!/usr/bin/env bash
# QL-WINDOWS-001 (`fss-x4a.29.14`) E2E reusable windows-x86_64 native_release lane suite.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/ql_windows_001_lane.sh"
e2e_init "ql_windows_001_lane" "fss-x4a.29.14" "$@"

e2e_step "ql_windows_001_unit_fault_and_standalone_verifier_tests" -- python3 -m unittest -v tests/test_ql_windows_001_lane.py
e2e_expect_exit "ql_windows_001_unit_fault_and_standalone_verifier_tests" 0

e2e_step "ql_windows_001_reusable_harness_entrypoint" -- env FSS_NATIVE_EXECUTION_MODE=harness_self_test bash scripts/lanes/windows_native.sh
e2e_expect_exit "ql_windows_001_reusable_harness_entrypoint" 0

e2e_summary
