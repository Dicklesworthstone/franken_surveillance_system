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
    FSS_CAMPAIGN_STAGES="${JSONL_PATH}" \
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

qualification = {
    "missing_profile_bounds_refused": ("refused", "ERR-SLO-MODEL-BOUNDS-MISSING-001"),
    "corrupt_tensor_refused_prior_active": ("refused", "ERR-MODEL-ATP-INTEGRITY-REPAIR-001"),
    "omitted_operator_refused_prior_active": ("refused", "ERR-SLO-MODEL-COMPILER-ORACLE-001"),
    "mixed_target_or_calibration_refused_prior_active": ("refused", "ERR-MODEL-ATP-INVALID-INPUT-001"),
    "tolerance_exceeded_refused_prior_active": ("refused", "ERR-SLO-MODEL-TOLERANCE-EXCEEDED-001"),
    "cancelled_repair_refused_prior_active": ("refused", "ERR-MODEL-ATP-CANCELLED-001"),
    "substituted_oracle_refused_prior_active": ("refused", "ERR-SLO-MODEL-FOREIGN-ORACLE-QUARANTINED-001"),
    "admitted_frozen_fixture_and_restart_reader": ("admitted", "OK"),
    "corrupt_then_gf256_repair_reverify_from_immutable_bytes": ("admitted", "OK"),
    "fsmq_v1_v2_disk_migration_and_rollback": ("migrated_and_verified", "OK"),
}
detection = {
    "tampered_fmpk_and_invalid_kernel_refused": ("refused", "ERR-MODEL-PACKAGE-DIGEST-001"),
    "package_detect_optimized_cpu_timed": ("admitted", "OK"),
    "package_detect_default_timed": ("admitted", "OK"),
    "package_detect_scalar_reference_timed": ("admitted", "OK"),
    "cancel_at_retained_read_boundary_zero_partial_report": ("cancelled", "ERR-PACKAGE-DETECT-CANCELLED-001"),
    "cancel_at_activation_boundary_zero_partial_report": ("cancelled", "ERR-MODEL-ATP-CANCELLED-001"),
}
required_cases = qualification | detection
secret_canaries = [
    "RC_T34_SECRET_CANARY_NEVER_LEAK_7734",
]

log_text = log_path.read_text(encoding="utf-8", errors="replace")
try:
    with jsonl_path.open(encoding="utf-8", newline="") as stages:
        rows = read_campaign_stages(
            stages, log_text, required_cases, 34034, secret_canaries,
            steps=[
                ("fss-qual-sim", ["lib"], "slo_model_001::tests::", ()),
                ("fss-object", ["test:model_package_contract"], "", ()),
                ("fss-object", ["test:fss_147_model_package_raptorq_atp_activation_contract"], "", ()),
                ("fss-model-ir", ["lib"], "", ()),
                ("fss-qual-sim", ["test:slo_model_001_qualification_contract"], "", qualification),
                ("fss-cli", ["test:slo_model_001_package_detect_contract"], "", detection),
            ],
        )
except UnicodeDecodeError:
    sys.exit("FAIL: invalid campaign encoding")
except ValueError as error:
    sys.exit(f"FAIL: {error}")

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
    "cost_scope": "reported_fields_only_no_peak_memory_or_slo_claim",
    "leaked_obligations_total": sum(row["leaked_obligations"] for row in rows),
    "secret_canaries_detected": 0,
    "jsonl_path": str(jsonl_path),
    "status": "PASS",
}
summary_path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
print(json.dumps(summary, indent=2))
PY
