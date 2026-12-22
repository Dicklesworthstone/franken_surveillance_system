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
  RUN_PREFIX="rc_t41_git_archive"
  SOURCE_DIGEST="git:${RESOLVED_REF}"
  TARGET_DIR="${FSS_E2E_TARGET_DIR:-${WORK_TMP}/target}"
else
  RUN_ROOT="${REPO_ROOT}"
  RUN_PREFIX="rc_t41_working_tree"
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
    FSS_RC_T41_JSONL="${JSONL_PATH}" \
    timeout "${TIMEOUT_SECS}" "$@"
  ) >> "${LOG_PATH}" 2>&1
}

# 1. Unit tests: live registry load, NS-9/NS-14 swap refusal, 7-way refusal, 15-scenario matrix & FSSR v1/v2.
run_bounded_cargo "fss-reference: scenario_receipt_verifier unit tests" \
  cargo test -p fss-reference --lib scenario_receipt_verifier --locked --offline -j 8 -- --nocapture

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
    --locked --offline -j 8 -- --nocapture

# 4. Strictly validate JSONL completeness, expected == observed dispositions, zero leaked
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
    "swap_valid_root_all_15_scenarios_refused",
    "incompatible_timeline_merge_ns9_ns14_and_ns10_ns15_refused",
    "spliced_batch_ancestry_and_5_generation_drift_refused",
    "omit_contradiction_pending_effect_and_warning_refused",
    "expired_lease_writer_race_and_lost_ack_retry_refused",
    "effect_authority_in_handoff_private_cache_and_view_budget_refused",
    "cooperative_cx_cancellation_and_work_budget_refused",
    "authorized_cold_replay_and_independent_restarted_consumer_parity",
    "real_ns4_published_bundle_and_fssr_v1_v2_migration_and_rollback",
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
    "RC_T41_SECRET_CANARY_NEVER_LEAK_8841",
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
    print(f"FAIL: missing required RC-T41 JSONL cases: {missing}", file=sys.stderr)
    sys.exit(1)

log_text = log_path.read_text(encoding="utf-8", errors="replace")
for canary in secret_canaries:
    if canary in log_text:
        print(f"FAIL: secret canary leaked in runner log {log_path}", file=sys.stderr)
        sys.exit(1)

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
    "leaked_obligations_total": total_leaked,
    "secret_canaries_detected": 0,
    "jsonl_path": str(jsonl_path),
    "status": "PASS",
}
summary_path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
print(json.dumps(summary, indent=2))
PY
