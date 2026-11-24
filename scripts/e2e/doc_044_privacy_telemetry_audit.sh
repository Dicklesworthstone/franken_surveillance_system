#!/usr/bin/env bash
# DOC-044 (fss-x4a.5.44): Privacy-safe tracing, append-only security audit,
# multidimensional 13-axis health telemetry, and bounded-cardinality registered metrics.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/doc_044_privacy_telemetry_audit.sh"
e2e_init "doc_044_privacy_telemetry_audit" "fss-x4a.5.44" "$@"
e2e_cargo_test "fss-core" "doc_044_telemetry_audit_contract"
e2e_summary
