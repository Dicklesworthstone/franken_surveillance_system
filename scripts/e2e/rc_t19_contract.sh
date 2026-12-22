#!/usr/bin/env bash
# RC-26 / RC-T19 bounded noninteractive contract runner:
# Traces semantic observer outcomes, versioned migration/rollback, starvation-free
# priority-first draining, witnessed-case adjudication, duplicate/reordered/late beats,
# crash-between-receipt-and-publication recovery, privacy/deletion invalidation,
# lower-privilege principal redaction, and cross-transport (`fss` CLI + `fss-mcp`)
# anchored readback parity across daemon restart.
#
# Usage:
#   scripts/e2e/rc_t19_contract.sh [git-ref]     # default: disposable `git archive HEAD`
#   scripts/e2e/rc_t19_contract.sh --working-tree
#
# Environment overrides:
#   FSS_RC_T19_OUT_DIR        Output directory for retained JSONL + summary JSON
#   FSS_E2E_TARGET_DIR        Shared Cargo target directory for disposable archive builds
#   FSS_RC_T19_TIMEOUT_SECS   Hard wall timeout per cargo test invocation (default: 900)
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
      FSS_RC_T19_OUT_DIR="$2"
      shift 2
      ;;
    -h|--help)
      sed -n '1,20p' "$0"
      exit 0
      ;;
    *)
      GIT_REF="$1"
      shift
      ;;
  esac
done

TIMEOUT_SECS="${FSS_RC_T19_TIMEOUT_SECS:-900}"
OUT_DIR="${FSS_RC_T19_OUT_DIR:-${REPO_ROOT}/qualification-artifacts/reality-check-2026-12-12/rc-t19}"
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
  WORK_TMP="$(mktemp -d "${TMPDIR:-/tmp}/fss-rc-t19-archive.XXXXXX")"
  RESOLVED_REF="$(git -C "${REPO_ROOT}" rev-parse "${GIT_REF}")"
  git -C "${REPO_ROOT}" archive "${RESOLVED_REF}" | tar -x -C "${WORK_TMP}"
  RUN_ROOT="${WORK_TMP}"
  RUN_PREFIX="rc_t19_git_archive"
  SOURCE_DIGEST="git:${RESOLVED_REF}"
  TARGET_DIR="${FSS_E2E_TARGET_DIR:-${WORK_TMP}/target}"
else
  RUN_ROOT="${REPO_ROOT}"
  RUN_PREFIX="rc_t19_working_tree"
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
    FSS_RC_T19_JSONL="${JSONL_PATH}" \
    timeout "${TIMEOUT_SECS}" "$@"
  ) >> "${LOG_PATH}" 2>&1
}

# 1. Core versioned outcome ledger, v1/v2 migration & safe rollback, plane-lock & provenance invariants.
run_bounded_cargo "fss-core: rc26 versioned ledger + migration/rollback unit tests" \
  cargo test -p fss-core --lib rc26_observer_outcome_ledger_versioned_migration_rollback_and_invariants \
    --locked --offline -j 8 -- --nocapture

# 2. Daemon observer_supervisor: starvation-free priority-first drain + witnessed-case adjudication.
run_bounded_cargo "fss-daemon: rc26 priority-first drain & witnessed-case unit tests" \
  cargo test -p fss-daemon --lib rc26_priority_first_drain_no_starvation_and_witnessed_case_adjudication \
    --locked --offline -j 8 -- --nocapture

# 3. Daemon supervisor + fss-reference replay full fault & recovery matrix.
run_bounded_cargo "fss-daemon: rc_t19 daemon observer outcomes & reference replay contract" \
  cargo test -p fss-daemon --test rc_t19_daemon_observer_outcomes_contract \
    --locked --offline -j 8 -- --nocapture

# 4. Cross-process live `fss` CLI + `fss-mcp` stdio JSON-RPC parity & lower-privilege redaction.
run_bounded_cargo "fss-cli: rc_t19 live CLI + fss-mcp cross-transport readback contract" \
  cargo test -p fss-cli --test rc_t19_cli_mcp_observer_readback_contract \
    --locked --offline -j 8 -- --nocapture

# 5. Strictly validate JSONL completeness, matching expected/observed dispositions, zero leaked
#    obligations, zero secret canaries, zero raw JPEG/payload bytes, and emit retained summary JSON.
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
    "refusal_before_positive_path",
    "positive_beat_zero_effect_authority",
    "duplicate_and_reordered_beats",
    "witnessed_case_adjudication_prov006",
    "budget_exhaustion_reset_and_late_beat",
    "crash_between_receipt_and_publication",
    "lower_privilege_principal_redaction",
    "privacy_revocation_deletion_and_follow_replay",
    "priority_saturation_and_lease_expiry",
    "cli_mcp_authorized_query_follow_parity",
    "cli_mcp_lower_privilege_redaction",
    "late_beat_cannot_reverse_terminal_or_discharge_obligation",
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
forbidden_canaries = [
    "RC_T19_SECRET_CANARY_NEVER_LEAK_4419",
    "RC_T19_CLI_MCP_SECRET_CANARY_8831",
    "WITHHELD_PRIVATE_OBSERVER_DETAIL_9921",
    "WITHHELD_CLI_MCP_BEAT_DETAIL_5512",
    "\xff\xd8\xff",
    "/9j/4AAQ",
]

raw_jsonl = jsonl_path.read_text(encoding="utf-8")
raw_log = log_path.read_text(encoding="utf-8")
for canary in forbidden_canaries:
    if canary in raw_jsonl:
        raise SystemExit(f"FAIL: forbidden canary/payload leaked in JSONL: {canary!r}")
    if canary in raw_log and not canary.startswith("WITHHELD_"):
        raise SystemExit(f"FAIL: secret canary leaked in run log: {canary!r}")

rows = []
seen_cases = set()
for lineno, line in enumerate(raw_jsonl.splitlines(), start=1):
    if not line.strip():
        continue
    row = json.loads(line)
    for k in required_keys:
        if k not in row:
            raise SystemExit(f"FAIL: JSONL line {lineno} missing required key {k!r}")
    if row["expected_disposition"] != row["observed_disposition"]:
        raise SystemExit(
            f"FAIL: case {row['case']!r} mismatch: expected={row['expected_disposition']!r} "
            f"observed={row['observed_disposition']!r}"
        )
    if row["leaked_obligations"] != 0:
        raise SystemExit(
            f"FAIL: case {row['case']!r} leaked_obligations={row['leaked_obligations']}"
        )
    if row["exit_identity"] != "OK":
        raise SystemExit(f"FAIL: case {row['case']!r} exit_identity={row['exit_identity']!r}")
    seen_cases.add(row["case"])
    rows.append(row)

missing = [c for c in required_cases if c not in seen_cases]
if missing:
    raise SystemExit(f"FAIL: truncated or incomplete RC-T19 run; missing cases: {missing}")

summary = {
    "bead_ids": ["fss-rc-bridge-epic-tzu2o.32", "fss-rc-bridge-epic-tzu2o.33"],
    "mode": mode,
    "source_digest": source_digest,
    "qualification_scope": "local_contract_pass_not_owning_qualification_lane",
    "seed": 19019,
    "cases_verified": len(rows),
    "required_cases_verified": len(required_cases),
    "leaked_obligations_total": sum(r["leaked_obligations"] for r in rows),
    "secret_canaries_detected": 0,
    "jsonl_path": str(jsonl_path),
    "status": "PASS",
}
summary_path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
print(json.dumps(summary, indent=2))
PY
