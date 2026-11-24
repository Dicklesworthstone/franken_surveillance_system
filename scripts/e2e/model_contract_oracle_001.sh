#!/usr/bin/env bash
# MODEL-ORACLE-001 (fss-x4a.14.23.6, QL-MODEL-001): Foreign model runtimes are pinned differential
# oracles producing tainted-laboratory-output absent from production closure and effect paths.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/model_contract_oracle_001.sh"
e2e_init "model_contract_oracle_001" "fss-x4a.14.23.6" "$@"
e2e_step "foreign_runtime_absence" python3 scripts/foreign_model_runtime_absence.py
e2e_step "verify_sealed_lab_oracle_fixture" python3 scripts/model_differential_oracle.py --engine numpy --verify crates/fss-model-ir/tests/fixtures/model_differential/operator_oracle_v1.txt
e2e_cargo_test "fss-model-ir" "model_runtime_contracts_suite" "model_oracle_001_tainted_laboratory_output_and_production_isolation"
e2e_summary
