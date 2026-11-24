#!/usr/bin/env bash
# RISK-002 DJI Flip SDK absence risk-control & mitigation E2E gauntlet (`fss-x4a.3.2`).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/risk_002_dji_flip_sdk_risk.sh"
e2e_init "risk_002_dji_flip_sdk_risk" "fss-x4a.3.2" "$@"

e2e_cargo_test "fss-twin" "risk_002_dji_flip_sdk_risk"

e2e_summary
