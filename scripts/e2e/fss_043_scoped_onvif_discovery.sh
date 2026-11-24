#!/usr/bin/env bash
# FSS-043 (fss-x4a.11.1): Capability-scoped, CIDR-allowlisted, anti-SSRF ONVIF WS-Discovery
# state machine, negative-evidence handling, and live loopback UDP probe E2E suite.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/fss_043_scoped_onvif_discovery.sh"
e2e_init "fss_043_scoped_onvif_discovery" "fss-x4a.11.1" "$@"

e2e_cargo_test "fss-reference" "fss_043_scoped_onvif_discovery"
e2e_summary
