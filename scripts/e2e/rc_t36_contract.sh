#!/usr/bin/env bash
# RC-43 / RC-T36 bounded noninteractive contract runner (`SLO-RELEASE-001` / `GOAL-017`):
# Verifies complete 16-lane native release matrix qualification, rehearsal refusal, unavailable
# controlled host honesty, stale-but-signed receipt refusal, duplicate/partial/dirty-sibling/
# missing-child/changed-signature/mixed-source/interrupted-publish/cross-platform-swap/missing-
# authority refusals with zero public side effects, root-last staging & independent cold child
# retrieval in a disposable local destination, FSRL v1/v2 migration & checked rollback, plus
# release receipt schemas and replay_bundle_contract.
#
# Usage:
#   scripts/e2e/rc_t36_contract.sh [git-ref]     # default: disposable `git archive HEAD`
#   scripts/e2e/rc_t36_contract.sh --working-tree
#
# Environment overrides:
#   FSS_RC_T36_OUT_DIR        Fresh output directory for retained JSONL + summary JSON
#   FSS_E2E_TARGET_DIR        Cargo target directory for disposable archive builds
#   CARGO_BUILD_JOBS          Positive Cargo concurrency limit (default: 8)
#   FSS_RC_T36_TIMEOUT_SECS   Hard wall timeout per cargo test invocation (default: 900)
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
      FSS_RC_T36_OUT_DIR="$2"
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

TIMEOUT_SECS="${FSS_RC_T36_TIMEOUT_SECS:-900}"
if [[ -n "${FSS_RC_T36_OUT_DIR:-}" ]]; then
  OUT_DIR="$FSS_RC_T36_OUT_DIR"
else
  base="$REPO_ROOT/qualification-artifacts/reality-check-2026-12-12/rc-t36"
  mkdir -p "$base"
  OUT_DIR="$(mktemp -d "$base/run.XXXXXXXX")"
fi
mkdir -p "${OUT_DIR}"
OUT_DIR="$(cd "${OUT_DIR}" && pwd)"
RUN_PREFIX="rc_t36_working_tree"
if [[ "${MODE}" == "archive" ]]; then
  RUN_PREFIX="rc_t36_git_archive"
fi
SUMMARY_PATH="${OUT_DIR}/${RUN_PREFIX}_summary.json"
JSONL_PATH="$OUT_DIR/${RUN_PREFIX}_stages.jsonl"
LOG_PATH="$OUT_DIR/${RUN_PREFIX}_run.log"
BINDING_PATH="$OUT_DIR/${RUN_PREFIX}_inputs.json"
# Claim the result slot before opening any other files. A failed retry must
# neither replace the earlier proof nor append to it.
python3 -B - "$SUMMARY_PATH" "$JSONL_PATH" "$LOG_PATH" "$BINDING_PATH" <<'PY'
import os
import sys
try:
    if any(os.path.lexists(name) for name in sys.argv[2:]):
        raise FileExistsError
    with open(sys.argv[1], "x") as stream:
        stream.write('{"status":"INCOMPLETE"}\n')
    for name in sys.argv[2:4]:
        with open(name, "x"):
            pass
except FileExistsError:
    sys.exit("ERR-RC53-REUSED-OUTPUT")
PY
[[ "${TIMEOUT_SECS}" =~ ^[1-9][0-9]*$ ]] || { echo "Expected a positive timeout in seconds" >&2; exit 2; }
unset FSS_MULTICALL_ARGV0
JOBS="${CARGO_BUILD_JOBS:-8}"
[[ "$JOBS" =~ ^[1-9][0-9]*$ ]] || { echo "Expected positive Cargo concurrency" >&2; exit 2; }
export CARGO_BUILD_JOBS="$JOBS"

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
  WORK_TMP="$(mktemp -d "${TMPDIR:-/tmp}/fss-rc-t36-archive.XXXXXX")"
  RESOLVED_REF="$(git --no-replace-objects -C "$REPO_ROOT" rev-parse --verify --end-of-options "$GIT_REF^{commit}")"
  git --no-replace-objects -C "$REPO_ROOT" archive "$RESOLVED_REF" | tar -x -C "$WORK_TMP"
  RUN_ROOT="${WORK_TMP}"
  ANCHOR="git:$RESOLVED_REF"
  cmp -s "$SCRIPT_DIR/rc_t36_contract.sh" "$RUN_ROOT/scripts/e2e/rc_t36_contract.sh" || { echo "ERR-RC53-RUNNER-DRIFT" >&2; exit 1; }
  cmp -s "$REPO_ROOT/scripts/rc_t36_evidence.py" "$RUN_ROOT/scripts/rc_t36_evidence.py" || { echo "ERR-RC53-RUNNER-DRIFT" >&2; exit 1; }
  TARGET_DIR="${FSS_E2E_TARGET_DIR:-${WORK_TMP}/target}"
else
  RUN_ROOT="${REPO_ROOT}"
  ANCHOR="working-tree"
  TARGET_DIR="${CARGO_TARGET_DIR:-/data/cargo-targets/franken_surveillance_system}"
fi

BASIS="$(python3 -B "$RUN_ROOT/scripts/rc_t36_evidence.py" "$RUN_ROOT" "$ANCHOR" "$BINDING_PATH")"
export FSS_RC_T36_BASIS="$BASIS"
export FSS_RC_T36_ANCHOR="$ANCHOR"

run_bounded_cargo() {
  local label="$1"
  shift
  echo "=== [${RUN_PREFIX}] ${label} ===" | tee -a "${LOG_PATH}"
  (
    cd "${RUN_ROOT}"
    CARGO_TARGET_DIR="${TARGET_DIR}" \
    FSS_RC_T36_JSONL="${JSONL_PATH}" \
    FSS_CAMPAIGN_STAGES="${JSONL_PATH}" \
    timeout "${TIMEOUT_SECS}" python3 -B scripts/check_cargo_tests.py "$@"
  ) >> "${LOG_PATH}" 2>&1
}

# 1. Unit tests: FSRL v1/v2 migration/rollback + COST-RELEASE-001/16-lane bounds + campaign.
run_bounded_cargo "fss-qual-sim: slo_release_001 unit tests" \
  cargo test -p fss-qual-sim --lib --locked --offline -j "$JOBS" -- slo_release_001::tests:: --show-output

# 2. Release qualification, build, and stage receipt schema contracts in fss-core.
run_bounded_cargo "fss-core: release receipt schema contracts" \
  cargo test -p fss-core \
    --test schema_release_qualification_receipt_v1_contract \
    --test schema_release_build_receipt_v1_contract \
    --test schema_release_stage_verification_v1_contract \
    --locked --offline -j "$JOBS"

# 3. Replay bundle contract (`COST-RELEASE-001` baseline proof reference).
run_bounded_cargo "fss-publication: replay_bundle_contract" \
  cargo test -p fss-publication --test replay_bundle_contract --locked --offline -j "$JOBS"

# 4. SLO-RELEASE-001 16-lane matrix, refusal matrix, root-last cold retrieval & GOAL-017 verifier.
run_bounded_cargo "fss-qual-sim: slo_release_001_qualification_contract" \
  cargo test -p fss-qual-sim --test slo_release_001_qualification_contract \
    --locked --offline -j "$JOBS" -- --show-output

# 5. Strictly validate JSONL completeness, expected == observed dispositions, zero leaked
#    obligations, zero secret canaries, zero raw payload bytes, and write retained summary JSON.
python3 -B - "$JSONL_PATH" "$SUMMARY_PATH" "$LOG_PATH" "$MODE" "$BASIS" \
    "$RUN_ROOT" "$TARGET_DIR" "$BINDING_PATH" "$ANCHOR" <<'PY'
import json
import sys
from pathlib import Path

jsonl_path = Path(sys.argv[1])
summary_path = Path(sys.argv[2])
log_path = Path(sys.argv[3])
mode = sys.argv[4]
source_digest = sys.argv[5]
root = Path(sys.argv[6])
sys.path.insert(0, str(root / "scripts"))
from check_cargo_tests import read_campaign_stages
from rc_t36_evidence import harness, hash_file, validate
from qualification_receipt import write_json_atomic
binding = json.loads(Path(sys.argv[8]).read_bytes())
if binding["basis"] != source_digest or binding["anchor"] != sys.argv[9]:
    sys.exit("ERR-RC53-SOURCE-CHANGED")

required_cases = {
    "rehearsal_cannot_authorize_publication": ("refused", "ERR-SLO-RELEASE-AUTHORITY-001"),
    "no_controlled_hosts_leaves_unqualified": ("unqualified", "ERR-SLO-RELEASE-NO-CONTROLLED-HOSTS-001"),
    "stale_but_correctly_signed_receipt_refused": ("refused", "ERR-SLO-RELEASE-STALE-RECEIPT-001"),
    "duplicated_receipt_refused": ("refused", "ERR-REPLAY-DIVERGED-001"),
    "missing_target_partial_matrix_refused": ("refused", "ERR-SLO-RELEASE-PARTIAL-MATRIX-001"),
    "dirty_sibling_closure_refused": ("refused", "ERR-CLAIM-PROOF-MODEL-GENERATION-MISMATCH-001"),
    "missing_child_artifact_refused": ("refused", "ERR-SLO-RELEASE-MISSING-CHILD-001"),
    "changed_signature_refused": ("refused", "ERR-SLO-RELEASE-SIGNATURE-MISMATCH-001"),
    "mixed_source_commit_refused": ("refused", "ERR-CLAIM-PROOF-MODEL-GENERATION-MISMATCH-001"),
    "interrupted_publish_zero_visible_root": ("refused", "ERR-SLO-RELEASE-INTERRUPTED-PUBLISH-001"),
    "complete_but_cross_platform_swapped_refused": ("refused", "ERR-SLO-RELEASE-PLATFORM-SWAP-001"),
    "missing_release_authority_refused": ("refused", "ERR-SLO-RELEASE-AUTHORITY-001"),
    "complete_16_lane_matrix_root_last_stage_and_cold_child_retrieval": ("admitted", "OK"),
    "fsrl_v1_v2_disk_migration_and_rollback": ("migrated_and_verified", "OK"),
}
secret_canaries = [
    "RC_T36_SECRET_CANARY_NEVER_LEAK_7736",
]

log_text = log_path.read_text(encoding="utf-8", errors="replace")
try:
    with jsonl_path.open(encoding="utf-8", newline="") as stages:
        rows = read_campaign_stages(
            stages, log_text, required_cases, 36036, secret_canaries,
            steps=[
                ("fss-qual-sim", ["lib"], "slo_release_001::tests::", ()),
                ("fss-core", ["test:schema_release_qualification_receipt_v1_contract",
                              "test:schema_release_build_receipt_v1_contract",
                              "test:schema_release_stage_verification_v1_contract"], "", ()),
                ("fss-publication", ["test:replay_bundle_contract"], "", ()),
                ("fss-qual-sim", ["test:slo_release_001_qualification_contract"], "", required_cases),
            ],
            selection="--working-tree" if mode == "working-tree" else binding["anchor"].removeprefix("git:"),
        )
except UnicodeDecodeError:
    sys.exit("FAIL: invalid campaign encoding")
except ValueError as error:
    sys.exit(f"FAIL: {error}")

binary = harness(root, Path(sys.argv[7]), log_text)
executable = validate(root, binding, rows, binary)
summary = {
    "schema": "fss.rc_t36.summary.v2",
    "anchor": binding["anchor"],
    "inputs": binding["inputs"],
    "tools": binding["tools"],
    "cargoBuildJobs": binding["cargoBuildJobs"],
    "replay": ["bash", "scripts/e2e/rc_t36_contract.sh",
               "--working-tree" if mode == "working-tree" else binding["anchor"].removeprefix("git:")],
    "executable": executable,
    "stagesDigest": hash_file(jsonl_path, 4 << 20),
    "logDigest": hash_file(log_path, 32 << 20),
    "bead_ids": ["fss-rc-bridge-epic-tzu2o.66", "fss-rc-bridge-epic-tzu2o.67"],
    "slo_id": "SLO-RELEASE-001",
    "goal_id": "GOAL-017",
    "mode": mode,
    "source_digest": source_digest,
    "qualification_scope": "local_contract_pass_not_owning_qualification_lane",
    "seed": 36036,
    "cases_verified": len(rows),
    "required_cases_verified": len(required_cases),
    "cost_scope": "reported_fields_only_no_peak_memory_or_slo_claim",
    "leaked_obligations_total": sum(row["leaked_obligations"] for row in rows),
    "secret_canaries_detected": 0,
    "jsonl_path": jsonl_path.name,
    "status": "PASS",
}
write_json_atomic(summary_path, summary)
print(json.dumps(summary, indent=2))
PY
