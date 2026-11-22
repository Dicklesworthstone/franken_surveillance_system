#!/usr/bin/env bash
# QL-NATIVE-001 (`fss-x4a.29.20`) E2E reusable native target builds lane & verifier suite.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/ql_native_001_lane.sh"
e2e_init "ql_native_001_lane" "fss-x4a.29.20" "$@"

e2e_step "ql_native_001_unit_fault_and_standalone_verifier_tests" -- python3 -m unittest -v tests/test_ql_native_001_lane.py
e2e_expect_exit "ql_native_001_unit_fault_and_standalone_verifier_tests" 0

e2e_step "ql_native_001_direct_lane_entrypoint" -- bash scripts/lanes/native.sh
e2e_expect_exit "ql_native_001_direct_lane_entrypoint" 0

e2e_summary
