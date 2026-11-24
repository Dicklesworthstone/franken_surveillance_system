#!/usr/bin/env bash
# FSS-044 (fss-x4a.11.2): ONVIF Media1 & Media2 capability negotiation E2E verification
# (loopback SOAP/HTTP negotiation, Digest auth, anti-fallback, scope pinning, redaction).
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/fss_044_onvif_capability_negotiation.sh"
e2e_init "fss_044_onvif_capability_negotiation" "fss-x4a.11.2" "$@"

e2e_cargo_test "fss-reference" "fss_044_onvif_capability_negotiation"
e2e_summary
