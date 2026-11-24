#!/usr/bin/env bash
# TEST-MODEL-QUALITY-001 (fss-x4a.28.11, mandatory before GATE-080):
# Registered proof family: held-out event quality, slices, calibration, raw results.
#
# Direct standalone local invocation (also wired into scripts/lanes/threat.sh -> scripts/qualify.sh).
# Runs the fss-model-ir test_model_quality_001_proof_family suite proving:
#   1. Held-out 9-slice AUPRC maximization, floor constraints, and raw per-slice retention (SLO-QUALITY-001);
#   2. Stratified staged-threat recall LCB (Clopper-Pearson & Wilson) and RISK-007 cheap-stage miss visibility (SLO-RECALL-001);
#   3. 60-property-day benign exposure Garwood/Poisson 95% UCB and non-degeneracy recall guard (SLO-FALSE-ALERT-001);
#   4. 10-bin ECE, Brier score, pinned calibration_generation, and miscalibration monotonicity;
#   5. Zero Dev/Calibration -> Held-Out split leakage (clip/session/scene/split) & frozen threshold lock;
#   6. MODEL-INV-006 cross-gen score/multimodal space pinning, INV-032 lab-digest refusal, INV-013 self-check refusal;
#   7. Degraded/occluded camera NotObservable preservation, absence honesty, and missing-slice refusal;
#   8. PRIV-004 non-biometric lock, INV-054 spatial mask denial, prompt-injection quarantine, secret/media-free logs;
#   9. Cooperative cancel/drain zero-orphan cleanup, duplicate idempotency, and binary checkpoint parity;
#  10. FSS-121 Rung2 non-incident shedding vs incident protection, Rung6+Critical degradation, work-budget ceilings, and reruns;
#  11. Fail-closed GATE-080 verifier rejecting all 14 invalid/expired/partial/skipped/tampered/overclaim classes.
#
# No-Claim: verifies pure-Rust contracts and sealed deterministic reference corpora in fss-model-ir;
# makes no claim of universal open-world generalization, "never miss", or "zero false alarm" on
# unmeasured physical customer sites (NONGOAL-005), and grants no effect or deployment authority.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/test_model_quality_001.sh"
e2e_init "test_model_quality_001" "fss-x4a.28.11" "$@"
export FSS_EXPECTED_ROSTER="mq001_held_out_9_slice_auprc_and_raw_results,mq001_stratified_recall_and_cheap_stage_miss,mq001_benign_exposure_false_alert_and_non_degeneracy,mq001_calibration_ece_brier_and_monotonicity,mq001_split_leakage_and_preregistered_threshold_isolation,mq001_cross_gen_score_space_and_lab_digest_refusal,mq001_degraded_camera_not_observable_and_absence_honesty,mq001_privacy_noninterference_prompt_injection_and_redaction,mq001_cancellation_drain_checkpoint_and_replay_idempotency,mq001_pressure_bounded_resources_and_deterministic_rerun,gate080_manifest_verified_and_reproducible,gate080_rejects_invalid_proofs"
e2e_cargo_test "fss-model-ir" "test_model_quality_001_proof_family"
e2e_summary
