#!/usr/bin/env bash
# FSS-068 (fss-x4a.13.8): Incident retrieval and verification contract & fault-matrix e2e.
# Exercises nested DAG deduplication, FSS-065 encryption-context rotation & coverage,
# authority/privacy/expiry/generation/fence/secret refusals, corrupt/missing/retired/durability
# root-last preservation, 6-checkpoint cooperative cancellation, bounded retries & budgets,
# standalone tamper verification, and RemoteProviderSimulator eventual-lag convergence.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/fss_068_incident_retrieval.sh"
e2e_init "fss_068_incident_retrieval" "fss-x4a.13.8" "$@"
e2e_cargo_test "fss-object" "incident_retrieval_contract"
e2e_summary
