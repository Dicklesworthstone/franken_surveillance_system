#!/usr/bin/env bash
# DOC-041 (fss-x4a.5.41): MediaDerivativeReceipt lineage, DAG composition, root-last publication,
# mask-before-egress, and graph-complete deletion e2e.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/doc_041_media_derivative_receipt.sh"
e2e_init "doc_041_media_derivative_receipt" "fss-x4a.5.41" "$@"
export FSS_EXPECTED_ROSTER="doc_041_canonical_distinct_roles_dag_composition_and_root_last,doc_041_composition_tamper_dag_cycle_ephemeral_omission_and_graph_deletion"
e2e_cargo_test "fss-core" "doc_041_media_derivative_receipt"
e2e_summary
