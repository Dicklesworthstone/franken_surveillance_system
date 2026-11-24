#!/usr/bin/env bash
# FSS-242 universal AgentRequestEnvelope/AgentResponseEnvelope dispatch + 4-surface equivalence E2E (`fss-x4a.24.42`).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/fss_242_universal_envelope_dispatch.sh"
e2e_init "fss_242_universal_envelope_dispatch" "fss-x4a.24.42" "$@"

e2e_cargo_test "fss-cli" "fss_242_universal_envelope_dispatch"

e2e_summary
