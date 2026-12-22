#!/usr/bin/env bash
set -euo pipefail

# RC-T15 — 3-Binary Consolidation, fss-qual-sim Extraction, <= 4 KB Compact Envelopes,
# H3 Privacy-Masked Visual Hydration (--allow-visual-hydration), CLI UX & 15/15 MCP Parity E2E.
#
# Supports:
#   --working-tree    Run directly against the active working tree (default: disposable git archive)
#   --out-dir <path>  Artifact output directory (default: qualification-artifacts/reality-check-2026-12-12/rc-t15)

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
WORKING_TREE=0
OUT_DIR="${REPO_ROOT}/qualification-artifacts/reality-check-2026-12-12/rc-t15"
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
  ARCHIVE_TMP="$(mktemp -d "${TMPDIR:-/tmp}/fss_rc_t15_archive.XXXXXX")"
  trap '[[ -n "${ARCHIVE_TMP}" ]] && rm -rf "${ARCHIVE_TMP}"' EXIT
  git -C "${REPO_ROOT}" archive HEAD | tar -x -C "${ARCHIVE_TMP}"
  WORK_DIR="${ARCHIVE_TMP}"
fi

cd "${WORK_DIR}"

echo "[rc-t15] Stage 1/5: 3-binary consolidation, fss-qual-sim structural audit & symlink argv[0] multicall dispatch"
cargo test --locked --offline -j 8 -p fss-cli --test binary_consolidation_tests -- --nocapture

echo "[rc-t15] Stage 2/5: Compact envelopes (<=4KB / pulse <=1.5KB), H3 visual hydration mask canary, doctor --envelope, --site & 15/15 MCP parity"
cargo test --locked --offline -j 8 -p fss-cli --test compact_envelope_tests -- --nocapture

echo "[rc-t15] Stage 3/5: fss-daemon run --help + extracted fss-qual-sim compilation & SLO test"
T_START_MS="$(date -u +%s000)"
cargo build --locked --offline -j 8 -p fss-daemon --bin fss-daemon
TARGET_DIR="$(cargo metadata --no-deps --format-version 1 --offline | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')"
DAEMON_BIN="${TARGET_DIR}/debug/fss-daemon"
DAEMON_HELP="$("${DAEMON_BIN}" run --help)"
if [[ "${DAEMON_HELP}" != *"run"* ]]; then
  echo "[rc-t15] ERROR: fss-daemon run --help did not print run usage" >&2
  exit 1
fi
cargo test --locked --offline -j 8 -p fss-qual-sim --test slo_accounting_001_qualification_contract
T_END_MS="$(date -u +%s000)"
LATENCY_MS=$(( T_END_MS - T_START_MS ))

DAEMON_HASH="$(printf '%s' "${DAEMON_HELP}" | sha256sum | awk '{print "sha256:" $1}')"
cat >> "${OUT_DIR}/rc_t15_${RUN_ID}.jsonl" <<EOF
{"ts_ms":${T_END_MS},"bead_id":"RC-T15","test_name":"rc_t15_daemon_help_and_qual_sim_execution","step_id":"daemon_help_and_qual_sim","correlation_id":"corr-rc-t15-stage3","plane":"support","seed":15,"latency_ms":${LATENCY_MS},"obligations_open":0,"input_digest":"sha256:0000000000000000000000000000000000000000000000000000000000000000","output_digest":"${DAEMON_HASH}","outcome":"pass","error_code":"","detail":"verified fss-daemon run --help exits 0 and extracted fss-qual-sim slo_accounting_001_qualification_contract passes"}
EOF

echo "[rc-t15] Stage 4/5: Legacy CLI contract regression checks (doctor_cli_contract, cli_argument_parsing, unified_cli_grammar_contract)"
cargo test --locked --offline -j 8 -p fss-cli --test doctor_cli_contract --test cli_argument_parsing --test unified_cli_grammar_contract

echo "[rc-t15] Stage 5/5: Validate 14-field structured JSONL logs and emit summary artifact"
TARGET_BASE="${TARGET_DIR}/debug"
python3 - "${OUT_DIR}" "${RUN_ID}" "${TARGET_BASE}" <<'PY'
import json, os, sys

out_dir, run_id, target_base = sys.argv[1], sys.argv[2], sys.argv[3]
jsonl_path = os.path.join(out_dir, f"rc_t15_{run_id}.jsonl")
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
        assert obj["obligations_open"] == 0, f"{jsonl_path}:{lineno} leaked obligations!"
        assert obj["outcome"] == "pass", f"{jsonl_path}:{lineno} unexpected outcome: {obj['outcome']}"
        records.append(obj)

assert len(records) >= 7, f"expected >= 7 JSONL audit records, got {len(records)}"

bin_sizes = {}
for name in ("fss", "fss-mcp", "fss-daemon"):
    p = os.path.join(target_base, name)
    bin_sizes[name] = os.path.getsize(p) if os.path.isfile(p) else None

summary = {
    "bead_id": "RC-T15",
    "run_id": run_id,
    "status": "passed",
    "jsonl_records": len(records),
    "jsonl_path": os.path.basename(jsonl_path),
    "debug_binary_bytes": bin_sizes,
    "records": [
        {"test_name": r["test_name"], "step_id": r["step_id"], "outcome": r["outcome"], "detail": r["detail"]}
        for r in records
    ],
}
summary_path = os.path.join(out_dir, f"summary_{run_id}.json")
with open(summary_path, "w", encoding="utf-8") as fh:
    json.dump(summary, fh, indent=2)
    fh.write("\n")

print(f"[rc-t15] PASS: {len(records)}/14-field JSONL records validated; summary -> {summary_path}")
print(f"[rc-t15] Built debug binary sizes: {bin_sizes}")
PY
