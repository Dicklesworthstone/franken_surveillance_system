#!/usr/bin/env bash
# DOC-018 (fss-x4a.5.18): Versioned configuration generations, dry-run migrations,
# atomic rollback, opaque secret references, owner-verified device enrollment,
# capability grant/revocation, and tombstoned anti-rollback enforcement.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/doc_018_config_enrollment_revocation.sh"
e2e_init "doc_018_config_enrollment_revocation" "fss-x4a.5.18" "$@"
e2e_cargo_test "fss-core" "doc_018_config_enrollment_contract"
e2e_summary
