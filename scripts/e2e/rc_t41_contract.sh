#!/usr/bin/env bash
# RC-48 / RC-T41 bounded noninteractive contract runner (`NS-1..NS-15` / `GOAL-023`):
# Independently verifies cold-host scenario receipt integrity across media replay and mission
# handoff using root-last LocalRootPublisher storage, empty reader caches, distinct principals,
# separate counters for all 15 scenarios (including collided NS-9/NS-14 and NS-10/NS-15),
# all 14 agent operations (AOP-001..AOP-014), all 8 views (AVIEW-001..AVIEW-008), refusal-first
# substitution/splicing/omission/lease-expiry/writer-race/lost-ACK/effect-authority checks,
# FSSR v1/v2 migration & checked rollback, plus existing NS-4, NS-5, and SLO-AGENT-HANDOFF-001
# contracts.
#
# Usage:
#   scripts/e2e/rc_t41_contract.sh [git-ref]     # default: disposable `git archive HEAD`
#   scripts/e2e/rc_t41_contract.sh --working-tree
#
# Environment overrides:
#   FSS_RC_T41_OUT_DIR        Output directory for retained JSONL + summary JSON
#   FSS_E2E_TARGET_DIR        Shared Cargo target directory for disposable archive builds
#   FSS_RC_T41_TIMEOUT_SECS   Hard wall timeout per cargo test invocation (default: 900)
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
      FSS_RC_T41_OUT_DIR="$2"
      shift 2
      ;;
    -h|--help)
      sed -n '1,24p' "$0"
      exit 0
      ;;
    *)
      GIT_REF="$1"
      shift
      ;;
  esac
done

TIMEOUT_SECS="${FSS_RC_T41_TIMEOUT_SECS:-900}"
OUT_DIR="${FSS_RC_T41_OUT_DIR:-${REPO_ROOT}/qualification-artifacts/reality-check-2026-12-12/rc-t41}"
mkdir -p "${OUT_DIR}"
OUT_DIR="$(cd "${OUT_DIR}" && pwd)"
RUN_PREFIX="rc_t41_working_tree"
if [[ "${MODE}" == "archive" ]]; then
  RUN_PREFIX="rc_t41_git_archive"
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
  WORK_TMP="$(mktemp -d "${TMPDIR:-/tmp}/fss-rc-t41-archive.XXXXXX")"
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
    FSS_RC_T41_JSONL="${JSONL_PATH}" \
    FSS_CAMPAIGN_STAGES="${JSONL_PATH}" \
    timeout "${TIMEOUT_SECS}" python3 -B scripts/check_cargo_tests.py "$@"
  ) >> "${LOG_PATH}" 2>&1
}

# 1. Unit tests: live registry load, NS-9/NS-14 swap refusal, 7-way refusal, 15-scenario matrix & FSSR v1/v2.
run_bounded_cargo "fss-reference: scenario_receipt_verifier unit tests" \
  cargo test -p fss-reference --lib --locked --offline -j 8 -- scenario_receipt_verifier::tests:: --show-output

# 2. Existing North Star & handoff contracts (NS-4, NS-5, SLO-AGENT-HANDOFF-001).
run_bounded_cargo "fss-reference: NS-4 & NS-5 contracts" \
  cargo test -p fss-reference \
    --test ns_4_exact_tuple_drift_contract \
    --test ns_5_manual_drone_calibration_contract \
    --locked --offline -j 8
run_bounded_cargo "fss-qual-sim: SLO-AGENT-HANDOFF-001 contract" \
  cargo test -p fss-qual-sim \
    --test slo_agent_handoff_001_qualification_contract \
    --locked --offline -j 8

# 3. Full RC-48 / RC-T41 cold-host scenario receipt verifier contract with JSONL emission.
run_bounded_cargo "fss-reference: scenario_receipt_verifier_contract" \
  cargo test -p fss-reference --test scenario_receipt_verifier_contract \
    --locked --offline -j 8 -- --show-output

# 4. Strictly validate JSONL completeness, expected == observed dispositions, zero leaked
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
    "swap_valid_root_all_15_scenarios_refused": ("refused_all_15", "ERR-SCENARIO-VERIFY-SWAPPED-ROOT-001"),
    "incompatible_timeline_merge_ns9_ns14_and_ns10_ns15_refused": ("refused_timeline_merge", "ERR-SCENARIO-VERIFY-TIMELINE-MERGE-001"),
    "spliced_batch_ancestry_and_5_generation_drift_refused": ("refused_ancestry_and_5gen", "ERR-SCENARIO-VERIFY-GENERATION-001"),
    "omit_contradiction_pending_effect_and_warning_refused": ("refused_omissions", "ERR-SCENARIO-VERIFY-OMITTED-EFFECT-001"),
    "expired_lease_writer_race_and_lost_ack_retry_refused": ("refused_lease_race_lost_ack", "ERR-SCENARIO-VERIFY-WRITER-RACE-001"),
    "effect_authority_in_handoff_private_cache_and_view_budget_refused": ("refused_authority_cache_budget", "ERR-SCENARIO-VERIFY-EFFECT-AUTH-001"),
    "cooperative_cx_cancellation_and_work_budget_refused": ("refused_cx_cancel_and_budget", "ERR-SCENARIO-VERIFY-CANCELLED-001"),
    "authorized_cold_replay_and_independent_restarted_consumer_parity": ("verified_12_blocked_3_parity", "EXIT-OK"),
    "real_ns4_published_bundle_and_fssr_v1_v2_migration_and_rollback": ("migrated_rolled_back_verified", "EXIT-OK"),
}
secret_canaries = [
    "RC_T41_SECRET_CANARY_NEVER_LEAK_8841",
]

log_text = log_path.read_text(encoding="utf-8", errors="replace")
try:
    with jsonl_path.open(encoding="utf-8", newline="") as stages:
        rows = read_campaign_stages(
            stages, log_text, required_cases, 41041, secret_canaries,
            steps=[
                ("fss-reference", ["lib"], "scenario_receipt_verifier::tests::", ()),
                ("fss-reference", ["test:ns_4_exact_tuple_drift_contract",
                                   "test:ns_5_manual_drone_calibration_contract"], "", ()),
                ("fss-qual-sim", ["test:slo_agent_handoff_001_qualification_contract"], "", ()),
                ("fss-reference", ["test:scenario_receipt_verifier_contract"], "", required_cases),
            ],
        )
except UnicodeDecodeError:
    sys.exit("FAIL: invalid campaign encoding")
except ValueError as error:
    sys.exit(f"FAIL: {error}")

summary = {
    "bead_ids": ["fss-rc-bridge-epic-tzu2o.76", "fss-rc-bridge-epic-tzu2o.77"],
    "goal_id": "GOAL-023",
    "mode": mode,
    "source_digest": source_digest,
    "qualification_scope": "local_contract_pass_not_owning_qualification_lane",
    "upstream_dependencies": {
        "FSS-199": "open_upstream_not_satisfied_by_rc48_local_pass",
        "FSS-240": "open_upstream_not_satisfied_by_rc48_local_pass",
        "RC-29": "in_progress_peer_not_satisfied_by_rc48_local_pass",
    },
    "seed": 41041,
    "cases_verified": len(rows),
    "required_cases_verified": len(required_cases),
    "scenarios_covered": 15,
    "operations_covered": 14,
    "views_covered": 8,
    "cost_scope": "reported_fields_only_no_peak_memory_or_slo_claim",
    "leaked_obligations_total": sum(row["leaked_obligations"] for row in rows),
    "secret_canaries_detected": 0,
    "jsonl_path": str(jsonl_path),
    "status": "PASS",
}
summary_path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
print(json.dumps(summary, indent=2))
PY
