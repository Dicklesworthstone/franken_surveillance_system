#!/usr/bin/env bash
# FSS-079 (fss-x4a.15.4): Bounded evidence-localized open-vocabulary verification lane.
# Proves cross-family independence vs shared failure-domain classification (INV-013),
# prompt-injection quarantine, INV-054 ROI spatial privacy clearance, MODEL-INV-006
# multimodal space pinning, epistemic preservation (LowObs/OOD/Inconclusive/PressureShed),
# anti-effect plane locks, and canonical checkpoint recovery.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/fss_079_open_vocab_verifier.sh"
e2e_init "fss_079_open_vocab_verifier" "fss-x4a.15.4" "$@"
export FSS_EXPECTED_ROSTER="fss_079_localized_verification_independence_and_epistemic_preservation,fss_079_refuses_self_check_prompt_injection_privacy_roi_space_mismatch_and_faults,fss_079_checkpoint_recovery_cancel_drain_and_similarity_properties"
e2e_cargo_test "fss-model-ir" "fss_079_open_vocab_verifier"
e2e_summary
