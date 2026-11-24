#!/usr/bin/env bash
# MODEL-INV-005 (fss-x4a.14.23.11): Outputs are derived evidence — distinct provenance/epistemic
# planes, qualification/shadowing never grant activation authority, unauthorized activation refused.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/model_inv_005_derived_evidence.sh"
e2e_init "model_inv_005_derived_evidence" "fss-x4a.14.23.11" "$@"
e2e_cargo_test "fss-model-ir" "model_invariants_contract" "model_inv_005_outputs_are_derived_evidence"
e2e_summary
