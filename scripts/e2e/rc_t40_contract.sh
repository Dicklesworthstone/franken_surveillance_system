#!/usr/bin/env bash
# RC-47 / RC-T40 bounded noninteractive contract runner (`BTI-001..BTI-009` / `GOAL-004`):
# Verifies end-to-end BTI-001..BTI-009 qualification reusing existing fss-geometry + fss-twin
# modules, SE(3) rotation+translation basis invariance, all 6 adversarial perturbations
# (reflected axis, repeated landmark ambiguity, shifted clock, occluded path + masked cell,
# mid-queue pose revocation, label exchange & anti-forecast-promotion), stalled queue budget
# exhaustion, unavailable property honesty (no permission / insufficient exposure), FSBT v1/v2
# migration & rollback, plus fss-geometry + fss-twin + calibration invalidation contracts.
#
# Usage:
#   scripts/e2e/rc_t40_contract.sh [git-ref]     # default: disposable `git archive HEAD`
#   scripts/e2e/rc_t40_contract.sh --working-tree
#
# Environment overrides:
#   FSS_RC_T40_OUT_DIR        Output directory for retained JSONL + summary JSON
#   FSS_E2E_TARGET_DIR        Shared Cargo target directory for disposable archive builds
#   FSS_RC_T40_TIMEOUT_SECS   Hard wall timeout per cargo test invocation (default: 900)
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
MODE="archive"
GIT_REF="HEAD"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --working-tree)
      MODE="working-tree"
      shift
      ;;
    --out-dir)
      FSS_RC_T40_OUT_DIR="$2"
      shift 2
      ;;
    -h|--help)
      sed -n '1,22p' "$0"
      exit 0
      ;;
    *)
      GIT_REF="$1"
      shift
      ;;
  esac
done

TIMEOUT_SECS="${FSS_RC_T40_TIMEOUT_SECS:-900}"
OUT_DIR="${FSS_RC_T40_OUT_DIR:-${REPO_ROOT}/qualification-artifacts/reality-check-2026-12-12/rc-t40}"
mkdir -p "${OUT_DIR}"
OUT_DIR="$(cd "${OUT_DIR}" && pwd)"
RUN_PREFIX="rc_t40_working_tree"
if [[ "${MODE}" == "archive" ]]; then
  RUN_PREFIX="rc_t40_git_archive"
fi
SUMMARY_PATH="${OUT_DIR}/${RUN_PREFIX}_summary.json"
printf '%s\n' '{"status":"INCOMPLETE"}' > "${SUMMARY_PATH}"
[[ "${TIMEOUT_SECS}" =~ ^[1-9][0-9]*$ ]] || { echo "Expected a positive timeout in seconds" >&2; exit 2; }
unset FSS_MULTICALL_ARGV0

WORK_TMP=""
cleanup() {
  if [[ -n "${WORK_TMP}" && -d "${WORK_TMP}" ]]; then
    python3 - "${WORK_TMP}" <<'PY'
import shutil, sys
shutil.rmtree(sys.argv[1], ignore_errors=True)
PY
  fi
}
trap cleanup EXIT

if [[ "${MODE}" == "archive" ]]; then
  WORK_TMP="$(mktemp -d "${TMPDIR:-/tmp}/fss-rc-t40-archive.XXXXXX")"
  RESOLVED_REF="$(git -C "${REPO_ROOT}" rev-parse "${GIT_REF}")"
  git -C "${REPO_ROOT}" archive "${RESOLVED_REF}" | tar -x -C "${WORK_TMP}"
  RUN_ROOT="${WORK_TMP}"
  SOURCE_DIGEST="git:${RESOLVED_REF}"
  TARGET_DIR="${FSS_E2E_TARGET_DIR:-${WORK_TMP}/target}"
else
  RUN_ROOT="${REPO_ROOT}"
  RESOLVED_REF="$(git -C "${REPO_ROOT}" rev-parse HEAD)"
  SOURCE_DIGEST="working-tree:${RESOLVED_REF}"
  TARGET_DIR="${CARGO_TARGET_DIR:-/data/cargo-targets/franken_surveillance_system}"
fi

JSONL_PATH="${OUT_DIR}/${RUN_PREFIX}_stages.jsonl"
LOG_PATH="${OUT_DIR}/${RUN_PREFIX}_run.log"
: > "${JSONL_PATH}"
: > "${LOG_PATH}"

run_bounded_cargo() {
  local label="$1"
  shift
  echo "=== [${RUN_PREFIX}] ${label} ===" | tee -a "${LOG_PATH}"
  (
    cd "${RUN_ROOT}"
    RCH_ENABLED=false \
    CARGO_TARGET_DIR="${TARGET_DIR}" \
    FSS_RC_T40_JSONL="${JSONL_PATH}" \
    FSS_CAMPAIGN_STAGES="${JSONL_PATH}" \
    timeout "${TIMEOUT_SECS}" python3 -B scripts/check_cargo_tests.py "$@"
  ) >> "${LOG_PATH}" 2>&1
}

# 1. Unit tests: FSBT v1/v2 migration/rollback + BTI-001..009 chain campaign.
run_bounded_cargo "fss-twin: bti_chain_qualification unit tests" \
  cargo test -p fss-twin --lib --locked --offline -j 8 -- bti_chain_qualification::tests:: --show-output

# 2. Core fss-geometry contracts (handoff, registration, clock_validation).
run_bounded_cargo "fss-geometry: handoff, registration & clock contracts" \
  cargo test -p fss-geometry \
    --test handoff_contract \
    --test registration_contract \
    --test clock_validation_contract \
    --locked --offline -j 8

# 3. Core fss-twin contracts (validated registration, calibration monitor/gate, observed handoff).
run_bounded_cargo "fss-twin: registration, calibration monitor/gate & observed handoff contracts" \
  cargo test -p fss-twin \
    --test validated_registration_contract \
    --test calibration_monitor_contract \
    --test calibration_gate_contract \
    --test observed_handoff_contract \
    --locked --offline -j 8

# 4. Full BTI-001..009 chain integration & perturbation contract with JSONL emission.
run_bounded_cargo "fss-twin: bti_chain_qualification_contract" \
  cargo test -p fss-twin --test bti_chain_qualification_contract \
    --locked --offline -j 8 -- --show-output

# 5. Strictly validate JSONL completeness, expected == observed dispositions, zero leaked
#    obligations, zero secret canaries, zero raw payload bytes, and write retained summary JSON.
python3 -B - "${JSONL_PATH}" "${SUMMARY_PATH}" "${LOG_PATH}" "${MODE}" "${SOURCE_DIGEST}" "${RUN_ROOT}" <<'PY'
import json
import sys
from pathlib import Path

root = Path(sys.argv[6])
sys.path.insert(0, str(root / "scripts"))
from check_cargo_tests import read_campaign_stages

jsonl_path = Path(sys.argv[1])
summary_path = Path(sys.argv[2])
log_path = Path(sys.argv[3])
mode = sys.argv[4]
source_digest = sys.argv[5]

required_cases = {
    "reflect_one_axis_refused": ("refused", "ERR-BTI-REFLECTED-AXIS-001"),
    "repeat_landmark_ambiguity_refused": ("refused", "ERR-BTI-AMBIGUOUS-LANDMARK-001"),
    "shift_clock_refused": ("refused", "ERR-BTI-CLOCK-SHIFT-001"),
    "occlude_path_and_mask_cell_honored": ("verified", "OK"),
    "revoke_pose_mid_queue_refused": ("refused", "ERR-BTI-POSE-REVOKED-001"),
    "exchange_labels_and_forbid_forecast_promotion": ("refused", "ERR-BTI-FORECAST-PROMOTION-FORBIDDEN-001"),
    "stalled_queue_budget_exhausted_refused": ("refused", "ERR-BTI-STALLED-QUEUE-BUDGET-001"),
    "no_permission_or_insufficient_exposure_unavailable": ("unavailable", "ERR-BTI-PROPERTY-UNAVAILABLE-001"),
    "se3_coordinate_basis_invariance_verified": ("verified", "OK"),
    "full_bti_001_to_009_chain_frozen_before_holdout": ("admitted", "OK"),
    "fsbt_v1_v2_disk_migration_and_rollback": ("migrated_and_verified", "OK"),
}
secret_canaries = [
    "RC_T40_SECRET_CANARY_NEVER_LEAK_7740",
]

log_text = log_path.read_text(encoding="utf-8", errors="replace")
try:
    with jsonl_path.open(encoding="utf-8", newline="") as stages:
        rows = read_campaign_stages(
            stages, log_text, required_cases, 40040, secret_canaries,
            steps=[
                ("fss-twin", ["lib"], "bti_chain_qualification::tests::", ()),
                ("fss-geometry", ["test:handoff_contract", "test:registration_contract",
                                  "test:clock_validation_contract"], "", ()),
                ("fss-twin", ["test:validated_registration_contract", "test:calibration_monitor_contract",
                              "test:calibration_gate_contract", "test:observed_handoff_contract"], "", ()),
                ("fss-twin", ["test:bti_chain_qualification_contract"], "", required_cases),
            ],
        )
except UnicodeDecodeError:
    sys.exit("FAIL: invalid campaign encoding")
except ValueError as error:
    sys.exit(f"FAIL: {error}")

summary = {
    "bead_ids": ["fss-rc-bridge-epic-tzu2o.74", "fss-rc-bridge-epic-tzu2o.75"],
    "goal_id": "GOAL-004",
    "mode": mode,
    "source_digest": source_digest,
    "qualification_scope": "local_contract_pass_not_owning_qualification_lane",
    "seed": 40040,
    "cases_verified": len(rows),
    "required_cases_verified": len(required_cases),
    "cost_scope": "reported_fields_only_no_peak_memory_or_slo_claim",
    "leaked_obligations_total": sum(row["leaked_obligations"] for row in rows),
    "secret_canaries_detected": 0,
    "jsonl_path": str(jsonl_path),
    "status": "PASS",
}
summary_path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
print(json.dumps(summary, indent=2))
PY
