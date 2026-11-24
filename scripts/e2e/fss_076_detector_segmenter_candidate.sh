#!/usr/bin/env bash
# FSS-076 (fss-x4a.15.1): First pure-Rust detector/segmenter candidate integration e2e.
# Runs the fss-model-ir fss_076_detector_segmenter_candidate suite:
# - Immutable candidate validation against a real ModelIrGraph (refusing "latest", unapproved
#   licenses, non-offline packages, IR digest mismatch, and mixed score spaces MODEL-INV-006);
# - Deterministic pure-Rust dense detection head decode + canonical class-aware NMS + real
#   prototype instance-segmentation mask composition (MOD-YOLOXNANO-001 box & MOD-RFDETR-001
#   box+mask candidates), bit-exact repeatability, and INV-054 pre-emission privacy-mask
#   suppression;
# - FSS-121 pressure ladder integration (Rung 2+ sheds non-incident mask head -> box-only;
#   Rung 5/6 abstains non-incident with certifies_object_absence == false while preserving
#   incident-critical box+mask execution);
# - All 12 fault/recovery classes (NaN/Inf permanent quarantine, unauthorized, missing pre-inference
#   privacy mask, ContractBasis mismatch, INV-032 lab-digest refusal, output & work budget limits,
#   idempotency replay vs conflict, sequence & clock skew, stale generation, cooperative cancel+drain,
#   crash/restart canonical checkpoint round-trip & tamper/version refusal, quarantine/indeterminate,
#   and secret/media-free JSONL receipts).
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/fss_076_detector_segmenter_candidate.sh"
e2e_init "fss_076_detector_segmenter_candidate" "fss-x4a.15.1" "$@"
export FSS_EXPECTED_ROSTER="fss_076_box_and_segmenter_candidates_nms_masks_privacy_screening_and_determinism,fss_076_pressure_degradation_score_space_isolation_and_truncation_bounds,fss_076_faults_nonfinite_quarantine_authority_stale_idempotency_cancel_crash_restart"
e2e_cargo_test "fss-model-ir" "fss_076_detector_segmenter_candidate"
e2e_summary
