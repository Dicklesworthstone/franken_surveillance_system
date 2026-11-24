#!/usr/bin/env bash
# ATP-LIFECYCLE-001 (fss-x4a.13.31): Canonical ATP transfer, path, and archive lifecycles e2e.
# Exercises machine-registry parity, legacy crosswalk, all 6 named refusals, crash-cut resume
# equivalence across every journal state, cancellation path draining & staged-child classification,
# duplicate/reordering idempotency, and RemoteProviderSimulator-integrated archive fault matrix.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/fss_atp_lifecycles.sh"
e2e_init "fss_atp_lifecycles" "fss-x4a.13.31" "$@"
e2e_cargo_test "fss-object" "atp_lifecycle_contract"
e2e_summary
