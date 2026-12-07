#!/usr/bin/env bash
# ATP-LIFECYCLE-001 (`fss-x4a.13.31`): Canonical ATP transfer, path, and archive lifecycles
# E2E verification: machine-registry parity, 4-layer crosswalk & legacy spellings, all 6 named
# refusals, root-last publication & non-collapsed counters, multipath request->drain->finalize
# cancellation & staged-child classification, crash-cut framed journal replay/resume parity,
# duplicate/reordering idempotency, indeterminate reconciliation obligations, quarantine,
# authority/version refusals, and RemoteProviderSimulator-integrated archive fault matrix.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/fss_atp_lifecycles.sh"
e2e_init "fss_atp_lifecycles" "fss-x4a.13.31" "$@"
e2e_cargo_test "fss-object" "atp_lifecycle_contract"
e2e_summary
