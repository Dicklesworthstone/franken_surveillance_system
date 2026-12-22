#!/usr/bin/env bash
set -euo pipefail

# FSS-148 — Shadow / Canary / Promotion / Rollback Decision Cards for Model Generations
# Supports:
#   --working-tree    Run directly against active working tree (default: disposable git archive)
#   --out-dir <path>  Output artifact directory (default: qualification-artifacts/fss-148)

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
WORKING_TREE=0
OUT_DIR="${REPO_ROOT}/qualification-artifacts/fss-148"
RUN_ID="$(date -u +%Y%m%dT%H%M%SZ)"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --working-tree)
      WORKING_TREE=1
      shift
      ;;
    --out-dir)
      OUT_DIR="$2"
      shift 2
      ;;
    *)
      echo "unknown argument: $1" >&2
      exit 2
      ;;
  esac
done

mkdir -p "${OUT_DIR}"
export FSS_TEST_LOG_DIR="${OUT_DIR}"
export FSS_TEST_RUN_ID="${RUN_ID}"
export RCH_ENABLED=false

WORK_DIR="${REPO_ROOT}"
ARCHIVE_TMP=""
if [[ "${WORKING_TREE}" -eq 0 ]]; then
  ARCHIVE_TMP="$(mktemp -d "${TMPDIR:-/tmp}/fss_148_archive.XXXXXX")"
  trap '[[ -n "${ARCHIVE_TMP}" ]] && rm -rf "${ARCHIVE_TMP}"' EXIT
  git -C "${REPO_ROOT}" archive HEAD | tar -x -C "${ARCHIVE_TMP}"
  WORK_DIR="${ARCHIVE_TMP}"
fi

cd "${WORK_DIR}"

echo "[fss-148] Stage 1/3: Clippy -D warnings on fss-model-ir decision_card contract"
cargo clippy --locked --offline -j 8 -p fss-model-ir --lib --test fss_148_model_decision_cards_contract -- -D warnings

echo "[fss-148] Stage 2/3: Run FSS-148 model decision card contract, canary rollback, wire codec & lifecycle bridge suite"
cargo test --locked --offline -j 8 -p fss-model-ir --test fss_148_model_decision_cards_contract -- --nocapture

echo "[fss-148] Stage 3/3: Validate 14-field structured JSONL logs and emit summary receipt"
python3 - "${OUT_DIR}" "${RUN_ID}" <<'PY'
import json, os, sys

out_dir, run_id = sys.argv[1], sys.argv[2]
jsonl_path = os.path.join(out_dir, f"fss_148_{run_id}.jsonl")
assert os.path.isfile(jsonl_path), f"missing JSONL log: {jsonl_path}"
required = {
    "ts_ms", "bead_id", "test_name", "step_id", "correlation_id", "plane",
    "seed", "latency_ms", "obligations_open", "input_digest", "output_digest",
    "outcome", "error_code", "detail",
}
records = []
with open(jsonl_path, "r", encoding="utf-8") as fh:
    for lineno, line in enumerate(fh, 1):
        line = line.strip()
        if not line:
            continue
        obj = json.loads(line)
        missing = required - set(obj.keys())
        assert not missing, f"{jsonl_path}:{lineno} missing fields: {missing}"
        assert obj["obligations_open"] == 0
        assert obj["outcome"] == "pass"
        records.append(obj)
assert len(records) >= 3, f"expected >= 3 JSONL records, got {len(records)}"

summary = {
    "bead_id": "FSS-148",
    "run_id": run_id,
    "status": "passed",
    "jsonl_records": len(records),
    "jsonl_path": os.path.basename(jsonl_path),
    "records": [
        {"test_name": r["test_name"], "step_id": r["step_id"], "outcome": r["outcome"], "detail": r["detail"]}
        for r in records
    ],
}
summary_path = os.path.join(out_dir, f"summary_{run_id}.json")
with open(summary_path, "w", encoding="utf-8") as fh:
    json.dump(summary, fh, indent=2)
    fh.write("\n")
print(f"[fss-148] PASS: {len(records)} 14-field JSONL records validated; summary -> {summary_path}")
PY
