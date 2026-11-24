#!/usr/bin/env bash
# FSS-077 (fss-x4a.15.2): Integrate first pure-Rust multi-object tracker candidate
# on top of FSS-076 DetectorCandidateReceipt with two-stage ByteTrack-style association,
# exact integer velocity/IoU math, MODEL-INV-006 score-space pinning, coverage-gap
# NotObservable track preservation, FSS-121 pressure shedding, and crash/restart checkpoints.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/fss_077_tracker_candidate.sh"
e2e_init "fss_077_tracker_candidate" "fss-x4a.15.2" "$@"
export FSS_EXPECTED_ROSTER="fss_077_two_stage_tracking_lifecycle_reassociation_and_deterministic_replay,fss_077_rejects_score_space_mixing_latest_alias_faults_and_preserves_incident_under_pressure,fss_077_checkpoint_crash_restart_and_oracle_differential_parity"
e2e_cargo_test "fss-model-ir" "fss_077_tracker_candidate"
e2e_summary
