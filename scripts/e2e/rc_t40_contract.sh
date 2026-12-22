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
  RUN_PREFIX="rc_t40_git_archive"
  SOURCE_DIGEST="git:${RESOLVED_REF}"
  TARGET_DIR="${FSS_E2E_TARGET_DIR:-${WORK_TMP}/target}"
else
  RUN_ROOT="${REPO_ROOT}"
  RUN_PREFIX="rc_t40_working_tree"
  RESOLVED_REF="$(git -C "${REPO_ROOT}" rev-parse HEAD)"
  SOURCE_DIGEST="working-tree:${RESOLVED_REF}"
  TARGET_DIR="${CARGO_TARGET_DIR:-/data/cargo-targets/franken_surveillance_system}"
fi

JSONL_PATH="${OUT_DIR}/${RUN_PREFIX}_stages.jsonl"
SUMMARY_PATH="${OUT_DIR}/${RUN_PREFIX}_summary.json"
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
    timeout "${TIMEOUT_SECS}" "$@"
  ) >> "${LOG_PATH}" 2>&1
}

# 1. Unit tests: FSBT v1/v2 migration/rollback + BTI-001..009 chain campaign.
run_bounded_cargo "fss-twin: bti_chain_qualification unit tests" \
  cargo test -p fss-twin --lib bti_chain_qualification --locked --offline -j 8 -- --nocapture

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
    --locked --offline -j 8 -- --nocapture

# 5. Strictly validate JSONL completeness, expected == observed dispositions, zero leaked
#    obligations, zero secret canaries, zero raw payload bytes, and write retained summary JSON.
python3 - "${JSONL_PATH}" "${SUMMARY_PATH}" "${LOG_PATH}" "${MODE}" "${SOURCE_DIGEST}" <<'PY'
import json
import sys
from pathlib import Path

jsonl_path = Path(sys.argv[1])
summary_path = Path(sys.argv[2])
log_path = Path(sys.argv[3])
mode = sys.argv[4]
source_digest = sys.argv[5]

required_cases = [
    "reflect_one_axis_refused",
    "repeat_landmark_ambiguity_refused",
    "shift_clock_refused",
    "occlude_path_and_mask_cell_honored",
    "revoke_pose_mid_queue_refused",
    "exchange_labels_and_forbid_forecast_promotion",
    "stalled_queue_budget_exhausted_refused",
    "no_permission_or_insufficient_exposure_unavailable",
    "se3_coordinate_basis_invariance_verified",
    "full_bti_001_to_009_chain_frozen_before_holdout",
    "fsbt_v1_v2_disk_migration_and_rollback",
]
required_keys = [
    "case",
    "seed",
    "source_digest",
    "fixture_digest",
    "generations",
    "expected_disposition",
    "observed_disposition",
    "wall_time_ms",
    "peak_bytes",
    "leaked_obligations",
    "exit_identity",
    "replay_command",
]
secret_canaries = [
    "RC_T40_SECRET_CANARY_NEVER_LEAK_7740",
]

raw_lines = [ln for ln in jsonl_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
if not raw_lines:
    print("FAIL: empty JSONL output", file=sys.stderr)
    sys.exit(1)

rows = []
seen = set()
total_leaked = 0
for idx, ln in enumerate(raw_lines, start=1):
    for canary in secret_canaries:
        if canary in ln:
            print(f"FAIL: secret canary leaked in JSONL line {idx}", file=sys.stderr)
            sys.exit(1)
    if "\xff\xd8\xff" in ln or "JFIF" in ln:
        print(f"FAIL: raw JPEG payload detected in JSONL line {idx}", file=sys.stderr)
        sys.exit(1)
    row = json.loads(ln)
    for k in required_keys:
        if k not in row:
            print(f"FAIL: line {idx} missing key '{k}'", file=sys.stderr)
            sys.exit(1)
    if row["expected_disposition"] != row["observed_disposition"]:
        print(
            f"FAIL: case '{row['case']}' expected={row['expected_disposition']} observed={row['observed_disposition']}",
            file=sys.stderr,
        )
        sys.exit(1)
    if int(row["leaked_obligations"]) != 0:
        print(f"FAIL: case '{row['case']}' leaked_obligations={row['leaked_obligations']}", file=sys.stderr)
        sys.exit(1)
    total_leaked += int(row["leaked_obligations"])
    seen.add(row["case"])
    rows.append(row)

missing = [c for c in required_cases if c not in seen]
if missing:
    print(f"FAIL: missing required RC-T40 JSONL cases: {missing}", file=sys.stderr)
    sys.exit(1)

log_text = log_path.read_text(encoding="utf-8", errors="replace")
for canary in secret_canaries:
    if canary in log_text:
        print(f"FAIL: secret canary leaked in runner log {log_path}", file=sys.stderr)
        sys.exit(1)

summary = {
    "bead_ids": ["fss-rc-bridge-epic-tzu2o.74", "fss-rc-bridge-epic-tzu2o.75"],
    "goal_id": "GOAL-004",
    "mode": mode,
    "source_digest": source_digest,
    "qualification_scope": "local_contract_pass_not_owning_qualification_lane",
    "seed": 40040,
    "cases_verified": len(rows),
    "required_cases_verified": len(required_cases),
    "leaked_obligations_total": total_leaked,
    "secret_canaries_detected": 0,
    "jsonl_path": str(jsonl_path),
    "status": "PASS",
}
summary_path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
print(json.dumps(summary, indent=2))
PY
