#!/usr/bin/env bash
# FSS-055 (fss-x4a.12.4): Bounded pure-Rust encode/rendition kernels e2e.
# Runs the fss-reference fss_055_encode_rendition suite (pure-Rust INV-054 pre-encode privacy
# masking, checked ROI crop, Q16 bilinear resize, BT.601 RGB-to-luma, baseline JPEG encoding via
# fss-codec-jpeg-encode with compile-time source-bound encoder_identity, pure-Rust fss-codec-mjpeg
# decode round-trip verification oracle, bit-exact determinism, metamorphic full-crop identity &
# quality MAE monotonicity, FSS-121 pressure resolution scaling & Incident preservation, INV-008
# audio hard-off, INV-032 lab-digest refusal, idempotency/conflict/reorder/clock/stale/budget/
# cancel/crash-restart/indeterminate/quarantine faults) through the standard structured E2E harness.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/fss_055_encode_rendition.sh"
e2e_init "fss_055_encode_rendition" "fss-x4a.12.4" "$@"
export FSS_EXPECTED_ROSTER="fss_055_pure_rust_rendition_pipeline_and_mjpeg_round_trip,fss_055_pressure_scaling_quality_monotonicity_and_metamorphic,fss_055_faults_audio_off_tamper_stale_budget_cancel_crash_restart_quarantine"
e2e_cargo_test "fss-codec-jpeg-encode" "fss_055_encode_rendition"
e2e_summary
