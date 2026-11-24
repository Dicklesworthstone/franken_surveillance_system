#!/usr/bin/env bash
# SLO-RECALL-001 (fss-x4a.30.69): release-specific lower confidence bound for observable staged threats.
# Drives real WP-090 cascade (DetectorSegmenterRunner + TrackerCandidateRunner + OpenSetNoveltyEngine
# + OpenVocabVerifierRunner + PerceptionEvalHarness) across 60 stratified observable threats + 24 benign
# specificity clips + 8 degraded NotObservable clips + 12 fault regimes + 16-class GATE-080 verifier.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/slo_recall_001_qualification.sh"
e2e_init "slo_recall_001_qualification" "fss-x4a.30.69" "$@"
export FSS_EXPECTED_ROSTER="slo_recall_001_stratified_and_fault_qualification,slo_recall_001_statistics_math,gate_080_refuses_all_16_invalid_recall_manifest_classes,slo_recall_001_deterministic_replay_parity"
e2e_cargo_test "fss-model-ir" "slo_recall_001_qualification_contract"
e2e_summary
