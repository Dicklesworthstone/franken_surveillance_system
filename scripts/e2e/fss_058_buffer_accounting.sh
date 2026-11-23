#!/usr/bin/env bash
# FSS-058 (fss-x4a.12.7): Deterministic decoded-frame and tensor buffer accounting e2e.
# Runs the fss-tensor buffer_accounting_contract suite (pre-allocation decoded-frame & tensor
# accounting, quiescence leak enforcement, shared-storage deduplication, integer basis-point
# pressure bands, scoped global/class/owner ceilings, idempotent replay/conflict, stale-generation
# fencing, authority refusal, laboratory-digest quarantine, cancellation, drain, indeterminate, and
# permanent quarantine) through the standard structured JSON-lines E2E harness.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/fss_058_buffer_accounting.sh"
e2e_init "fss_058_buffer_accounting" "fss-x4a.12.7" "$@"
export FSS_EXPECTED_ROSTER="tensor_and_frame_accounting_deterministic_quiescent,shared_storage_deduplication_and_refcount_release,pressure_bands_and_scoped_ceilings,idempotent_replay_conflict_and_rollback,stale_authority_lab_cancel_drain_indeterminate_quarantine"
e2e_cargo_test "fss-tensor" "buffer_accounting_contract"
e2e_summary
