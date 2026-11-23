#!/usr/bin/env bash
# MODEL-INV-008 (fss-x4a.14.23.14): Resource envelopes are hard — every job reserves bounded
# input bytes, decoded pixels, tokens, activation memory, scratch memory, operator work,
# deadline, and output bytes; a bound violation yields typed failure or abstention, never
# host-wide OOM or unbounded queueing.
#
# Direct standalone local invocation (also wired into scripts/lanes/model.sh -> scripts/qualify.sh).
# No-Claim: verifies pure-Rust 8-axis hard resource envelopes, bounded queue, tile scratch
# binding, mirror provenance, and foreign-runtime absence in fss-tensor; does not measure
# physical host kernel cgroup OOM kills.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/model_inv_008_hard_resource_envelopes.sh"
e2e_init "model_inv_008_hard_resource_envelopes" "fss-x4a.14.23.14" "$@"
export FSS_EXPECTED_ROSTER="authoritative_source_mirrors_and_provenance_digest_are_exact,all_eight_resource_axes_enforce_hard_bounds_atomically_without_leaks,bounded_queue_safety_floor_and_pressure_abstention_never_flatten,tile_scratch_binding_runtime_overrun_quarantine_and_closure_gates"
e2e_step "foreign_runtime_absence" python3 scripts/foreign_model_runtime_absence.py
e2e_cargo_test "fss-tensor" "model_inv_008_hard_resource_envelopes"
e2e_summary
