#!/usr/bin/env bash
# RC-T10a (fss-rc-bridge-epic-tzu2o.20): Live stdio MCP <= 12 KiB schema compression,
# `resources/read` hydration, differential parity (`compact` vs `--inline-schemas`),
# and real `WorldEnvelope` truth E2E suite for RC-13.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$REPO_ROOT"

RUN_ID="run_$(date +%s)_$$"
LOG_DIR="${FSS_TEST_LOG_DIR:-/tmp/fss-rc-t10a-logs}"
mkdir -p "$LOG_DIR"
export FSS_TEST_LOG_DIR="$LOG_DIR"
LOG_FILE="${LOG_DIR}/rc_t10a_${RUN_ID}.jsonl"

TMP_ROOT="$(mktemp -d /tmp/fss-rc-t10a-e2e-XXXXXX)"
cleanup() {
    rm -rf "$TMP_ROOT"
}
trap cleanup EXIT

emit_jsonl() {
    local step_id="$1"
    local corr_id="$2"
    local plane="$3"
    local latency_ms="$4"
    local input_text="$5"
    local output_text="$6"
    local outcome="$7"
    local error_code="$8"
    local detail="$9"
    python3 - "$LOG_FILE" "$step_id" "$corr_id" "$plane" "$latency_ms" "$input_text" "$output_text" "$outcome" "$error_code" "$detail" <<'PY'
import hashlib, json, sys, time
log_file, step_id, corr_id, plane, latency_ms, inp, out, outcome, err_code, detail = sys.argv[1:]
rec = {
    "ts_ms": int(time.time() * 1000),
    "bead_id": "fss-rc-bridge-epic-tzu2o.20",
    "test_name": "rc_t10a_mcp_schema_hydration_e2e",
    "step_id": step_id,
    "correlation_id": corr_id,
    "plane": plane,
    "seed": 13,
    "latency_ms": int(latency_ms),
    "obligations_open": 0,
    "input_digest": "sha256:" + hashlib.sha256(inp.encode()).hexdigest(),
    "output_digest": "sha256:" + hashlib.sha256(out.encode()).hexdigest(),
    "outcome": outcome,
    "error_code": None if err_code == "null" else err_code,
    "detail": detail,
}
with open(log_file, "a", encoding="utf-8") as fh:
    fh.write(json.dumps(rec, sort_keys=True) + "\n")
PY
}

# 1. Build real `fss` and `fss-mcp` binaries.
RCH_ENABLED=false cargo build --locked --offline -j 8 -p fss-cli --bin fss --bin fss-mcp
TARGET_DIR="${CARGO_TARGET_DIR:-/data/cargo-targets}"
if [[ ! -x "${TARGET_DIR}/debug/fss-mcp" ]]; then
    TARGET_DIR="${REPO_ROOT}/target"
fi
FSS_BIN="${TARGET_DIR}/debug/fss"
MCP_BIN="${TARGET_DIR}/debug/fss-mcp"

# 2. Live stdio JSON-RPC probe against compiled `fss-mcp` verifying <= 12,288 B tools/list + resources/read + error code.
SITE_ROOT="${TMP_ROOT}/dep"
"$FSS_BIN" quickstart rtsp://127.0.0.1:8554/live --root "$SITE_ROOT" --site site:t10a-e2e --no-model --json >/dev/null
t0="$(date +%s%3N)"
LIVE_SUMMARY="$(python3 - "$MCP_BIN" "$SITE_ROOT" <<'PY'
import json, subprocess, sys
mcp_bin, root = sys.argv[1], sys.argv[2]
proc = subprocess.Popen(
    [mcp_bin, "--root", root, "--principal", "principal:t10a-e2e"],
    stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
)
def rpc(obj):
    proc.stdin.write(json.dumps(obj) + "\n")
    proc.stdin.flush()
    return proc.stdout.readline().rstrip("\r\n")

init = rpc({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"e2e","version":"1"}}})
assert "serverInfo" in init
proc.stdin.write(json.dumps({"jsonrpc":"2.0","method":"notifications/initialized","params":{}}) + "\n")
proc.stdin.flush()

tl = rpc({"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}})
assert len(tl.encode("utf-8")) <= 12288, f"tools/list too big: {len(tl.encode('utf-8'))}"
rl = rpc({"jsonrpc":"2.0","id":3,"method":"resources/list","params":{}})
rl_obj = json.loads(rl)
assert len(rl_obj["result"]["resources"]) == 14
rr = rpc({"jsonrpc":"2.0","id":4,"method":"resources/read","params":{"uri":"fss://schemas/tools/query.json"}})
rr_obj = json.loads(rr)
assert "inputSchema" in rr_obj["result"]["contents"][0]["text"]
bad = rpc({"jsonrpc":"2.0","id":5,"method":"resources/read","params":{"uri":"fss://schemas/tools/missing.json"}})
assert "-32602" in bad and "ERR-MCP-RESOURCE-NOT-FOUND" in bad
proc.stdin.close()
proc.wait(timeout=10)
print(f"tools_list_bytes={len(tl.encode('utf-8'))} query_schema_bytes={len(rr_obj['result']['contents'][0]['text'])}")
PY
)"
t1="$(date +%s%3N)"
emit_jsonl "live_stdio_mcp_probe" "corr:rc13:e2e:1" "agent" "$((t1 - t0))" "fss-mcp-stdio" "$LIVE_SUMMARY" "pass" "null" "$LIVE_SUMMARY"

# 3. Run Rust integration suites (`mcp_compact_schema_tests` + `world_envelope_truth_tests`).
t0="$(date +%s%3N)"
RCH_ENABLED=false cargo test --locked --offline -j 8 -p fss-cli --test mcp_compact_schema_tests
RCH_ENABLED=false cargo test --locked --offline -j 8 -p fss-cli --test world_envelope_truth_tests
t1="$(date +%s%3N)"
emit_jsonl "rust_mcp_and_world_envelope_tests" "corr:rc13:e2e:2" "agent" "$((t1 - t0))" "cargo-test" "pass" "pass" "null" "mcp_compact_schema_tests and world_envelope_truth_tests passed"

# 4. Validate all emitted JSONL records against the mandatory 14-field contract.
python3 - "$LOG_DIR" <<'PY'
import glob, json, os, sys
required = {
    "ts_ms", "bead_id", "test_name", "step_id", "correlation_id", "plane",
    "seed", "latency_ms", "obligations_open", "input_digest", "output_digest",
    "outcome", "error_code", "detail",
}
files = sorted(glob.glob(os.path.join(sys.argv[1], "rc_t10a_*.jsonl")))
assert files, "no rc_t10a_*.jsonl files emitted"
total = 0
for path in files:
    with open(path, encoding="utf-8") as fh:
        for lineno, line in enumerate(fh, 1):
            rec = json.loads(line)
            missing = required - set(rec.keys())
            assert not missing, f"{path}:{lineno} missing fields: {missing}"
            assert rec["outcome"] == "pass", f"{path}:{lineno} failed record: {rec}"
            total += 1
print(f"RC-T10a JSONL validation OK: {total} records across {len(files)} log files")
PY
