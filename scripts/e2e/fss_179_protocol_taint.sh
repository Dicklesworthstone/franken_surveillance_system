#!/usr/bin/env bash
# FSS-179 (fss-x4a.25.4): Protocol taint firewall, credential containment,
# confused-deputy refusal, capability-before-projection noninterference, and
# live fss-mcp redaction conformance E2E suite.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/fss_179_protocol_taint.sh"
e2e_init "fss_179_protocol_taint" "fss-x4a.25.4" "$@"

e2e_cargo_test "fss-cli" "fss_179_protocol_taint_conformance"
e2e_summary
