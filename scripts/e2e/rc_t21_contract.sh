#!/usr/bin/env bash
# RC-28 / RC-T21 bounded noninteractive contract runner (`fss config explain <path>` / `GATE-110`):
# Exercises Plan §26.7 5-layer configuration precedence (cli_override > deployment_config >
# user_config > env_override > builtin_default) through the real compiled `fss` binary and the
# exact startup `fss-daemon` SiteManifest resolver, proving startup equivalence, principal scoping,
# pre-format redaction with zero secret canary leakage on stdout/stderr/logs, unchanged site
# digests, fail-closed refusal on missing roots/unknown security keys/aliases/conflicts/stale
# generations/malformed paths/denied principals, and FSCF v1/v2 migration & rollback.
#
# Usage:
#   scripts/e2e/rc_t21_contract.sh [git-ref]     # default: disposable `git archive HEAD`
#   scripts/e2e/rc_t21_contract.sh --working-tree
#
# Environment overrides:
#   FSS_RC_T21_OUT_DIR        Output directory for retained JSONL + summary JSON
#   FSS_E2E_TARGET_DIR        Shared Cargo target directory for disposable archive builds
#   FSS_RC_T21_TIMEOUT_SECS   Hard wall timeout per cargo test invocation (default: 900)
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
      FSS_RC_T21_OUT_DIR="$2"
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

TIMEOUT_SECS="${FSS_RC_T21_TIMEOUT_SECS:-900}"
OUT_DIR="${FSS_RC_T21_OUT_DIR:-${REPO_ROOT}/qualification-artifacts/reality-check-2026-12-12/rc-t21}"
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
  WORK_TMP="$(mktemp -d "${TMPDIR:-/tmp}/fss-rc-t21-archive.XXXXXX")"
  RESOLVED_REF="$(git -C "${REPO_ROOT}" rev-parse "${GIT_REF}")"
  git -C "${REPO_ROOT}" archive "${RESOLVED_REF}" | tar -x -C "${WORK_TMP}"
  RUN_ROOT="${WORK_TMP}"
  RUN_PREFIX="rc_t21_git_archive"
  SOURCE_DIGEST="git:${RESOLVED_REF}"
  TARGET_DIR="${FSS_E2E_TARGET_DIR:-${WORK_TMP}/target}"
else
  RUN_ROOT="${REPO_ROOT}"
  RUN_PREFIX="rc_t21_working_tree"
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
    FSS_RC_T21_JSONL="${JSONL_PATH}" \
    timeout "${TIMEOUT_SECS}" "$@"
  ) >> "${LOG_PATH}" 2>&1
}

# 1. Unit tests: typed 5-layer resolver, startup validation, pre-redaction & FSCF v1/v2.
run_bounded_cargo "fss-daemon: config_explain unit tests" \
  cargo test -p fss-daemon --lib config_explain --locked --offline -j 8 -- --nocapture

# 2. Unified CLI grammar & help linter tests (verifies no domain collision & valid help).
run_bounded_cargo "fss-cli: unified grammar & help linter tests" \
  cargo test -p fss-cli --lib unified::tests --locked --offline -j 8

# 3. Full real-binary CLI integration suite with JSONL emission.
run_bounded_cargo "fss-cli: config_explain_cli_contract" \
  cargo test -p fss-cli --test config_explain_cli_contract --locked --offline -j 8 -- --nocapture

# 4. Strictly validate JSONL completeness, expected == observed, zero leaked obligations,
#    zero secret canaries across JSONL and runner log, and emit retained summary JSON.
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
    "missing_root_and_malformed_paths_refused",
    "unknown_security_keys_secret_canaries_and_denied_principal_refused",
    "conflict_alias_and_stale_generation_refused",
    "all_five_source_classes_and_startup_equivalence_verified",
    "help_examples_and_fscf_v1_v2_disk_migration_and_rollback",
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
    "RC_28_UNIT_SECRET_CANARY_9911",
    "RC_T21_CANARY_VAL_NEVER_LEAK_4411",
    "RC_T21_CANARY_PATH_NEVER_LEAK_5522",
    "RC_T21_CANARY_ENV_NEVER_LEAK_6633",
    "RC_T21_CANARY_DIAG_NEVER_LEAK_7744",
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
    print(f"FAIL: missing required RC-T21 JSONL cases: {missing}", file=sys.stderr)
    sys.exit(1)

log_text = log_path.read_text(encoding="utf-8", errors="replace")
for canary in secret_canaries:
    if canary in log_text:
        print(f"FAIL: secret canary leaked in runner log {log_path}", file=sys.stderr)
        sys.exit(1)

summary = {
    "bead_ids": ["fss-rc-bridge-epic-tzu2o.36", "fss-rc-bridge-epic-tzu2o.37"],
    "goal_id": "GOAL-019",
    "gate_id": "GATE-110",
    "mode": mode,
    "source_digest": source_digest,
    "qualification_scope": "local_contract_pass_not_owning_qualification_lane",
    "seed": 21021,
    "cases_verified": len(rows),
    "required_cases_verified": len(required_cases),
    "source_classes_verified": 5,
    "leaked_obligations_total": total_leaked,
    "secret_canaries_detected": 0,
    "jsonl_path": str(jsonl_path),
    "status": "PASS",
}
summary_path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
print(json.dumps(summary, indent=2))
PY
