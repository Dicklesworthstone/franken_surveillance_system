#!/usr/bin/env bash
# RC-41 / RC-T34 bounded noninteractive contract runner (`SLO-MODEL-001` / `GATE-050`):
# Verifies frozen model package provenance, authorized operator inventory, lowering/memory/arena
# plans, tensor identities, boundary tolerance pairs, foreign laboratory oracle quarantine,
# GF(256) repair recovery & immutable-byte re-verification, root-last ATP activation, independent
# cold restart reader verification, FSMQ v1/v2 durable receipt migration & checked rollback,
# separately timed optimized/default/scalar `fss-infer package-detect` invocations on the shipped
# colorbars fixture, and cooperative cancellation at retained-read and activation boundaries.
#
# Usage:
#   scripts/e2e/rc_t34_contract.sh [git-ref]     # default: disposable `git archive HEAD`
#   scripts/e2e/rc_t34_contract.sh --working-tree
#
# Environment overrides:
#   FSS_RC_T34_OUT_DIR        Output directory for retained JSONL + summary JSON
#   FSS_E2E_TARGET_DIR        Shared Cargo target directory for disposable archive builds
#   FSS_RC_T34_TIMEOUT_SECS   Hard wall timeout per cargo test invocation (default: 900)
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
      FSS_RC_T34_OUT_DIR="$2"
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

TIMEOUT_SECS="${FSS_RC_T34_TIMEOUT_SECS:-900}"
OUT_DIR="${FSS_RC_T34_OUT_DIR:-${REPO_ROOT}/qualification-artifacts/reality-check-2026-12-12/rc-t34}"
mkdir -p "${OUT_DIR}"
OUT_DIR="$(cd "${OUT_DIR}" && pwd)"
RUN_PREFIX="rc_t34_working_tree"
if [[ "${MODE}" == "archive" ]]; then
  RUN_PREFIX="rc_t34_git_archive"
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
  WORK_TMP="$(mktemp -d "${TMPDIR:-/tmp}/fss-rc-t34-archive.XXXXXX")"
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
    FSS_RC_T34_JSONL="${JSONL_PATH}" \
    timeout "${TIMEOUT_SECS}" python3 -B scripts/check_cargo_tests.py "$@"
  ) >> "${LOG_PATH}" 2>&1
}

# 1. Unit tests: FSMQ v1/v2 migration/rollback + profile bounds fail-closed + reference campaign.
run_bounded_cargo "fss-qual-sim: slo_model_001 unit tests" \
  cargo test -p fss-qual-sim --lib --locked --offline -j 8 -- slo_model_001::tests:: --show-output

# 2. Packaging & GF(256) protection/ATP contracts (`model_package_contract` + `fss_147`).
run_bounded_cargo "fss-object: model_package_contract" \
  cargo test -p fss-object --test model_package_contract --locked --offline -j 8

run_bounded_cargo "fss-object: fss_147_model_package_raptorq_atp_activation_contract" \
  cargo test -p fss-object --test fss_147_model_package_raptorq_atp_activation_contract \
    --locked --offline -j 8

# 3. Frozen Model IR operator table & differential conformance tests.
run_bounded_cargo "fss-model-ir: differential & operator freeze tests" \
  cargo test -p fss-model-ir --lib --locked --offline -j 8

# 4. SLO-MODEL-001 unified join report, determinism, GATE-050 mutation matrix & disk migration.
run_bounded_cargo "fss-qual-sim: slo_model_001_qualification_contract" \
  cargo test -p fss-qual-sim --test slo_model_001_qualification_contract \
    --locked --offline -j 8 -- --show-output

# 5. Ordinary-entrypoint `fss-file` + `fss-infer package-detect` separately timed kernel runs
#    and read/activation boundary cancellation contract.
run_bounded_cargo "fss-cli: slo_model_001_package_detect_contract" \
  cargo test -p fss-cli --test slo_model_001_package_detect_contract \
    --locked --offline -j 8 -- --show-output

# 6. Strictly validate JSONL completeness, expected == observed dispositions, zero leaked
#    obligations, zero secret canaries, zero raw JPEG bytes, and write retained summary JSON.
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
    "missing_profile_bounds_refused",
    "corrupt_tensor_refused_prior_active",
    "omitted_operator_refused_prior_active",
    "mixed_target_or_calibration_refused_prior_active",
    "tolerance_exceeded_refused_prior_active",
    "cancelled_repair_refused_prior_active",
    "substituted_oracle_refused_prior_active",
    "admitted_frozen_fixture_and_restart_reader",
    "corrupt_then_gf256_repair_reverify_from_immutable_bytes",
    "fsmq_v1_v2_disk_migration_and_rollback",
    "tampered_fmpk_and_invalid_kernel_refused",
    "package_detect_optimized_cpu_timed",
    "package_detect_default_timed",
    "package_detect_scalar_reference_timed",
    "cancel_at_retained_read_boundary_zero_partial_report",
    "cancel_at_activation_boundary_zero_partial_report",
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
    "RC_T34_SECRET_CANARY_NEVER_LEAK_7734",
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
    if not isinstance(row["case"], str) or not row["case"] or row["case"] in seen:
        sys.exit(f"FAIL: invalid or duplicate case at line {idx}")
    if not isinstance(row["expected_disposition"], str) or not row["expected_disposition"].strip():
        sys.exit(f"FAIL: missing disposition at line {idx}")
    if row["expected_disposition"] != row["observed_disposition"]:
        print(
            f"FAIL: case '{row['case']}' expected={row['expected_disposition']} observed={row['observed_disposition']}",
            file=sys.stderr,
        )
        sys.exit(1)
    if type(row["leaked_obligations"]) is not int or row["leaked_obligations"] != 0:
        print(f"FAIL: case '{row['case']}' leaked_obligations={row['leaked_obligations']}", file=sys.stderr)
        sys.exit(1)
    total_leaked += row["leaked_obligations"]
    seen.add(row["case"])
    rows.append(row)

missing = [c for c in required_cases if c not in seen]
if missing:
    print(f"FAIL: missing required RC-T34 JSONL cases: {missing}", file=sys.stderr)
    sys.exit(1)

log_text = log_path.read_text(encoding="utf-8", errors="replace")
for canary in secret_canaries:
    if canary in log_text:
        print(f"FAIL: secret canary leaked in runner log {log_path}", file=sys.stderr)
        sys.exit(1)

summary = {
    "bead_ids": ["fss-rc-bridge-epic-tzu2o.62", "fss-rc-bridge-epic-tzu2o.63"],
    "slo_id": "SLO-MODEL-001",
    "gate_id": "GATE-050",
    "mode": mode,
    "source_digest": source_digest,
    "qualification_scope": "local_contract_pass_not_owning_qualification_lane",
    "seed": 34034,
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
