#!/usr/bin/env bash
# FSS-049 (fss-x4a.11.7): Transport fallback ladder, deterministic exponential-backoff reconnect,
# monotone generation fencing, coverage-gap witnesses, fail-closed quarantine, and live loopback
# fss-capture-rtsp reconnect E2E suite.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/fss_049_transport_fallback_reconnect.sh"
e2e_init "fss_049_transport_fallback_reconnect" "fss-x4a.11.7" "$@"

e2e_cargo_test "fss-cli" "fss_049_transport_fallback_reconnect"
e2e_summary
