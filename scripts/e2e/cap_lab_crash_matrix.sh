#!/usr/bin/env bash
# CAP- LAB crash-matrix (fss-2h5zq.16):
# Runs the exhaustive crash-matrix and separate-process recovery contract test
# through the standard E2E harness, recording one CAPLOG step per fault row plus
# per-slug recovery verification steps.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/cap_lab_crash_matrix.sh"
e2e_init "lab_crash_matrix" "fss-2h5zq.16" "$@"

_CAP_LAB_CRASH_MATRIX_ROSTER=(
    fault_publish_after_children_verified
    fault_publish_after_manifest_body
    fault_publish_after_root_temp_write
    fault_publish_after_root_rename
    fault_ledger_after_root_durable
    fault_append_body_write
    fault_append_body_sync
    fault_append_commit_write
    fault_append_commit_sync
    fault_append_reconcile_read
    fault_append_reconcile_truncate
    fault_append_reconcile_sync
    fault_append_reconcile_seek
    fault_effect_lost_ack
    fault_effect_after_commit_before_dispatch
    fault_cancel_deployment_open
    fault_cancel_stage_objects
    fault_cancel_stage_manifest
    fault_cancel_publish_root
    fault_cancel_publish_event
    fault_cancel_append_batch
    fault_cancel_evaluate_policy
    fault_cancel_dispatch_alert
    fault_cancel_compile_situation
    fault_cancel_seal_handoff
    fault_cancel_after_children_verified
    fault_cancel_after_manifest_body
    fault_cancel_after_root_temp_write
    fault_cancel_after_root_rename
    recover_effect_lost_ack
    recover_effect_after_commit_before_dispatch
    recover_publish_after_root_temp_write
    recover_append_body_write
    recover_cross_path_plan_mismatch
)
FSS_EXPECTED_ROSTER="$(IFS=,; printf '%s' "${_CAP_LAB_CRASH_MATRIX_ROSTER[*]}")"
export FSS_EXPECTED_ROSTER

e2e_cargo_test "fss-cli" "lab_crash_matrix_cli"
e2e_summary
