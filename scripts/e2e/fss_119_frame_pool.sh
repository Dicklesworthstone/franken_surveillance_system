#!/usr/bin/env bash
# FSS-119 (fss-x4a.12.18): Generation-leased immutable frame pools e2e.
# Runs the fss-tensor frame_pool_contract suite (zero-copy multi-consumer leases backed by FSS-058
# accounting and FSS-054 DecodedFrameLineage, deferred Retiring->Reclaimed tombstoning, packed
# RGB/Gray TensorView derivation, hostile geometry/forged-digest/lab-lineage refusal, idempotent
# publish replay/conflict, slot/lease/byte pressure ceilings, and stale-generation/auth/cancel/
# drain/leak/indeterminate/quarantine fail-closed behavior) via the standard JSON-lines harness.
#
# No-Claim: verifies deterministic pure-Rust reference frame pool semantics in fss-tensor;
# does not benchmark OS/DMA/GPU buffer sharing or certify GATE-040 qualification authority.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/fss_119_frame_pool.sh"
e2e_init "fss_119_frame_pool" "fss-x4a.12.18" "$@"
export FSS_EXPECTED_ROSTER="zero_copy_multi_consumer_reclaim_and_tombstone,packed_rgb_zero_copy_tensor_view,hostile_geometry_digest_and_lab_refusal,idempotent_publish_replay_and_conflict,slot_lease_and_byte_pressure_ceilings,stale_auth_cancel_drain_leak_indeterminate_quarantine"
e2e_cargo_test "fss-tensor" "frame_pool_contract"
e2e_summary
