#!/usr/bin/env bash
# Evidence-label semantics (FACT/DESIGN/HYPOTHESIS/TARGET/OPEN) E2E (`fss-x4a.1.29`).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/evidence_label_semantics.sh"
e2e_init "evidence_label_semantics" "fss-x4a.1.29" "$@"

e2e_step "evidence_label_unit_and_promotion_tests" -- python3 -m unittest -v tests/test_evidence_label_validator.py
e2e_expect_exit "evidence_label_unit_and_promotion_tests" 0

e2e_step "evidence_label_direct_e2e_cli" -- python3 scripts/evidence_label_validator.py e2e --seed 20260831
e2e_expect_exit "evidence_label_direct_e2e_cli" 0

e2e_summary
