#!/usr/bin/env bash
# SLO-DETECT-001 (fss-x4a.30.59): p95 first event hypothesis <= 1.5 s after first observable threat evidence.
# Drives real DetectorSegmenterRunner + TrackerCandidateRunner + OpenSetNoveltyEngine + EventHypothesis
# across 60 nominal (20 cold + 40 warm) 8-camera trials + 12 mandatory fault regimes + 15-class GATE-060 verifier.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/slo_detect_001_qualification.sh"
e2e_init "slo_detect_001_qualification" "fss-x4a.30.59" "$@"
export FSS_EXPECTED_ROSTER="slo_detect_001_nominal_and_fault_qualification,slo_detect_001_statistics_math,gate_060_refuses_all_15_invalid_manifest_classes,slo_detect_001_deterministic_replay_parity"
e2e_cargo_test "fss-model-ir" "slo_detect_001_qualification_contract"
e2e_summary
