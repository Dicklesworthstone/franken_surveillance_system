#!/usr/bin/env bash
# WPQ-090 (fss-x4a.15.6): WP-090 integrated perception cascade qualification & retained proof bundle.
# Composes ALL SIX real pure-Rust WP-090 subsystems (ActivitySentinelGate + DetectorSegmenterRunner
# + TrackerCandidateRunner + OpenSetNoveltyEngine + OpenVocabVerifierRunner + PerceptionEvalHarness)
# + canonical EventHypothesis across nominal 9-slice flow, 10 safety-critical fault families, and
# 6-stage cancel->drain->checkpoint parity.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/wpq_090_integrated_qualification.sh"
e2e_init "wpq_090_integrated_qualification" "fss-x4a.15.6" "$@"
export FSS_EXPECTED_ROSTER="wpq_090_end_to_end_six_stage_perception_cascade,wpq_090_all_safety_critical_fault_families_and_plane_locks,wpq_090_cancel_drain_checkpoint_and_replay_parity"
e2e_cargo_test "fss-reference" "wpq_090_integrated_cascade"
e2e_summary
