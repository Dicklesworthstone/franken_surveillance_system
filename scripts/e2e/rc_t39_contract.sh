#!/usr/bin/env bash
# RC-46 / RC-T39 bounded noninteractive contract runner (`GOAL-010`):
# Verifies versioned 28-SLO / 41-cost-op (22 direct + 19 drift) / 16-lane qualification inventory,
# reverse-link asymmetry separation, recomputed-digest adversarial mutation rejection (modeled-as-wall,
# removed timeout, substituted host, reversed clock, missing denominator, tombstone SLO, drift-as-direct
# cost, zero-error zero-rate fallacy, site-pooling fallacy, pooled cold/warm tails, undisclosed
# insufficient exposure, incomplete 16-lane accounting), FSAC v1/v2 migration & rollback,
# service-target contracts (slo_query_001, slo_cost_001, slo_cost_002), and QL-SCALE-001 index scale!
#
# Usage:
#   scripts/e2e/rc_t39_contract.sh [git-ref]     # default: disposable `git archive HEAD`
#   scripts/e2e/rc_t39_contract.sh --working-tree
#
# Environment overrides:
#   FSS_RC_T39_OUT_DIR        Output directory for retained JSONL + summary JSON
#   FSS_E2E_TARGET_DIR        Shared Cargo target directory for disposable archive builds
#   FSS_RC_T39_TIMEOUT_SECS   Hard wall timeout per cargo test invocation (default: 900)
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
      FSS_RC_T39_OUT_DIR="$2"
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

TIMEOUT_SECS="${FSS_RC_T39_TIMEOUT_SECS:-900}"
OUT_DIR="${FSS_RC_T39_OUT_DIR:-${REPO_ROOT}/qualification-artifacts/reality-check-2026-12-12/rc-t39}"
mkdir -p "${OUT_DIR}"
OUT_DIR="$(cd "${OUT_DIR}" && pwd)"
RUN_PREFIX="rc_t39_working_tree"
if [[ "${MODE}" == "archive" ]]; then
  RUN_PREFIX="rc_t39_git_archive"
fi
SUMMARY_PATH="${OUT_DIR}/${RUN_PREFIX}_summary.json"
# Invalidate the previous result even if archive extraction or the first build fails.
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
  WORK_TMP="$(mktemp -d "${TMPDIR:-/tmp}/fss-rc-t39-archive.XXXXXX")"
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
    FSS_RC_T39_JSONL="${JSONL_PATH}" \
    FSS_CAMPAIGN_STAGES="${JSONL_PATH}" \
    timeout "${TIMEOUT_SECS}" python3 -B scripts/check_cargo_tests.py "$@"
  ) >> "${LOG_PATH}" 2>&1
}

# 1. Unit tests: FSAC v1/v2 migration/rollback + exact zero-failure UCB.
run_bounded_cargo "fss-qual-sim: slo_accounting_001 unit tests" \
  cargo test -p fss-qual-sim --lib --locked --offline -j 8 -- slo_accounting_001::tests:: --show-output

# 2. Service-target contracts (slo_query_001, slo_cost_001, slo_cost_002).
run_bounded_cargo "fss-qual-sim: query and cost qualification contracts" \
  cargo test -p fss-qual-sim --locked --offline -j 8 \
    --test slo_query_001_qualification_contract \
    --test slo_cost_001_qualification_contract \
    --test slo_cost_002_qualification_contract

# 3. QL-SCALE-001 projection-store scale & corruption rebuild contract.
run_bounded_cargo "fss-projection-store: QL-SCALE-001 agent_store_index_scale_tests" \
  cargo test -p fss-projection-store --test agent_store_index_scale_tests --locked --offline -j 8

# 4. Full 28-SLO / 41-cost / 16-lane inventory + recomputed-digest adversarial mutation matrix.
run_bounded_cargo "fss-qual-sim: slo_accounting_001_qualification_contract" \
  cargo test -p fss-qual-sim --test slo_accounting_001_qualification_contract \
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
    "inventory_28_slos_41_costs_16_lanes_audit": ("verified", "OK"),
    "mutation_relabel_modeled_as_wall_recomputed_id": ("refused", "ERR-SLO-ACCT-CLOCK-CLASS-MISMATCH-001"),
    "mutation_remove_timeout_recomputed_id": ("refused", "ERR-SLO-ACCT-SAMPLE-COUNT-DRIFT-001"),
    "mutation_substitute_host_recomputed_id": ("refused", "ERR-SLO-ACCT-HOST-SUBSTITUTION-001"),
    "mutation_reverse_clock_interval_recomputed_id": ("refused", "ERR-SLO-ACCT-REVERSED-CLOCK-001"),
    "mutation_missing_denominator_refused": ("refused", "ERR-SLO-ACCT-MISSING-DENOMINATOR-001"),
    "mutation_tombstone_privacy_slo_refused": ("refused", "ERR-SLO-ACCT-TOMBSTONE-SLO-001"),
    "mutation_drift_cost_claimed_direct_refused": ("refused", "ERR-SLO-ACCT-UNRESOLVED-COST-001"),
    "mutation_zero_error_zero_rate_fallacy_refused": ("refused", "ERR-SLO-ACCT-ZERO-RATE-FALLACY-001"),
    "mutation_site_pooling_fallacy_refused": ("refused", "ERR-SLO-ACCT-SITE-POOLING-FALLACY-001"),
    "mutation_pooled_cold_warm_tail_refused": ("refused", "ERR-SLO-ACCT-COLD-WARM-POOLED-001"),
    "mutation_insufficient_exposure_undisclosed_refused": ("refused", "ERR-SLO-ACCT-INSUFFICIENT-EXPOSURE-001"),
    "mutation_incomplete_16_lane_accounting_refused": ("refused", "ERR-SLO-ACCT-INCOMPLETE-LANES-001"),
    "nominal_observed_wall_modeled_separation_and_replay_parity": ("admitted", "OK"),
    "fsac_v1_v2_disk_migration_and_rollback": ("migrated_and_verified", "OK"),
}
secret_canaries = [
    "RC_T39_SECRET_CANARY_NEVER_LEAK_7739",
]

log_text = log_path.read_text(encoding="utf-8", errors="replace")
try:
    with jsonl_path.open(encoding="utf-8", newline="") as stages:
        rows = read_campaign_stages(
            stages, log_text, required_cases, 39039, secret_canaries,
            steps=[
                ("fss-qual-sim", ["lib"], "slo_accounting_001::tests::", ()),
                ("fss-qual-sim", ["test:slo_query_001_qualification_contract",
                                  "test:slo_cost_001_qualification_contract",
                                  "test:slo_cost_002_qualification_contract"], "", ()),
                ("fss-projection-store", ["test:agent_store_index_scale_tests"], "", ()),
                ("fss-qual-sim", ["test:slo_accounting_001_qualification_contract"], "", required_cases),
            ],
        )
except UnicodeDecodeError:
    sys.exit("FAIL: invalid campaign encoding")
except ValueError as error:
    sys.exit(f"FAIL: {error}")

summary = {
    "bead_ids": ["fss-rc-bridge-epic-tzu2o.72", "fss-rc-bridge-epic-tzu2o.73"],
    "goal_id": "GOAL-010",
    "mode": mode,
    "source_digest": source_digest,
    "qualification_scope": "local_contract_pass_not_owning_qualification_lane",
    "seed": 39039,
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
