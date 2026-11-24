#!/usr/bin/env bash
# MODEL-INV-004 (fss-x4a.14.23.10): Deterministic reference execution — order-invariant IR,
# bit-identical scalar/optimized/multi-threaded runs, deterministic arena/dispatch digests,
# and oracle quarantine anti-laundering.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/model_inv_004_deterministic_reference.sh"
e2e_init "model_inv_004_deterministic_reference" "fss-x4a.14.23.10" "$@"
e2e_cargo_test "fss-model-ir" "model_invariants_contract" "model_inv_004_deterministic_reference_execution"
e2e_summary
