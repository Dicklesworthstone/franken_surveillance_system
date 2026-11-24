#!/usr/bin/env bash
# DOC-007 (fss-x4a.5.7): Seven-zone network segmentation, capability- and generation-bound
# destination allowlists, anti-DNS-rebinding, SSRF/metadata denial, RISK-026 model isolation,
# RISK-030 compromise containment, and fail-closed audit E2E suite.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/doc_007_network_zones_allowlists.sh"
e2e_init "doc_007_network_zones_allowlists" "fss-x4a.5.7" "$@"

e2e_cargo_test "fss-core" "doc_007_network_zones_contract"
e2e_summary
