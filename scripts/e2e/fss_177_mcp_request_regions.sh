#!/usr/bin/env bash
# FSS-177 (fss-x4a.25.2): Request-owned MCP regions, cooperative cancellation, panic quarantine,
# non-truncating output bounds, and live fss-mcp subprocess E2E proof suite.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/fss_177_mcp_request_regions.sh"
e2e_init "fss_177_mcp_request_regions" "fss-x4a.25.2" "$@"
e2e_cargo_test "fss-cli" "fss_177_mcp_request_regions_contract"
e2e_summary
