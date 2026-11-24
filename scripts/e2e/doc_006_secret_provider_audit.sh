#!/usr/bin/env bash
# DOC-006 (fss-x4a.5.6): Secret-provider boundary, capability+adapter scoped borrows,
# lease expiry, monotone rotation, permanent tombstoned revocation, fail-closed audit,
# and zero-secret fixture conformance E2E suite.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/doc_006_secret_provider_audit.sh"
e2e_init "doc_006_secret_provider_audit" "fss-x4a.5.6" "$@"

e2e_cargo_test "fss-core" "doc_006_secret_vault_contract"
e2e_summary
