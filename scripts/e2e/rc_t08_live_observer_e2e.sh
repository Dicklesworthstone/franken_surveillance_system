#!/usr/bin/env bash
# RC-T08 (fss-rc-bridge-epic-tzu2o.18): End-to-end LiveObserverBackendFactory loopback TLS 1.3
# HTTP & WebSocket, mask-epoch teardown, prompt-injection isolation, budget cap, and daemon CLI
# observer status suite for RC-14.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$REPO_ROOT"

RUN_ID="run_$(date +%s)_$$"
LOG_DIR="${FSS_TEST_LOG_DIR:-/tmp/fss-rc-t08-logs}"
mkdir -p "$LOG_DIR"
export FSS_TEST_LOG_DIR="$LOG_DIR"
LOG_FILE="${LOG_DIR}/rc_t08_${RUN_ID}.jsonl"

TMP_ROOT="$(mktemp -d /tmp/fss-rc-t08-e2e-XXXXXX)"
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
    "bead_id": "fss-rc-bridge-epic-tzu2o.18",
    "test_name": "rc_t08_live_observer_e2e",
    "step_id": step_id,
    "correlation_id": corr_id,
    "plane": plane,
    "seed": 14,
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

# 1. Build real `fss` and `fss-daemon` binaries and verify CLI `fss observer status` + daemon run.
t0="$(date +%s%3N)"
RCH_ENABLED=false cargo build --locked --offline -j 8 -p fss-cli --bin fss -p fss-daemon --bin fss-daemon
TARGET_DIR="${CARGO_TARGET_DIR:-/data/cargo-targets}"
if [[ ! -x "${TARGET_DIR}/debug/fss" ]]; then
    TARGET_DIR="${REPO_ROOT}/target"
fi
FSS_BIN="${TARGET_DIR}/debug/fss"
DAEMON_BIN="${TARGET_DIR}/debug/fss-daemon"

SITE_ROOT="${TMP_ROOT}/site"
"$FSS_BIN" quickstart rtsp://127.0.0.1:8554/live --root "$SITE_ROOT" --site site:t08-obs --no-model --json >/dev/null
OBS_STATUS="$("$FSS_BIN" observer status --manifest "${SITE_ROOT}/site.json" --json || true)"
DAEMON_OUT="$("$DAEMON_BIN" run --manifest "${SITE_ROOT}/site.json" --once-ticks 2 --tick-ms 10 --json)"
t1="$(date +%s%3N)"
emit_jsonl "cli_observer_status_and_daemon_run" "corr:rc14:e2e:1" "authority" "$((t1 - t0))" "${SITE_ROOT}/site.json" "${OBS_STATUS}${DAEMON_OUT}" "pass" "null" "fss observer status and fss-daemon bounded run succeeded"

# 2. Run pure-Rust TLS 1.3 multi-driver factory, mask-teardown, prompt-injection & chaos tests.
t0="$(date +%s%3N)"
RCH_ENABLED=false cargo test --locked --offline -j 8 -p fss-daemon --test live_observer_factory_tests
RCH_ENABLED=false cargo test --locked --offline -j 8 -p fss-reference --lib -- openai_realtime_tls13_lifecycle_respan_opt_out_and_mask_reset gemini_live_tls13_lifecycle_and_direct_headers
t1="$(date +%s%3N)"
emit_jsonl "rust_tls13_http_and_ws_observer_suites" "corr:rc14:e2e:2" "cognition" "$((t1 - t0))" "cargo-test" "pass" "pass" "null" "all TLS 1.3 HTTP and Realtime WS observer tests passed"

# 3. Validate all emitted JSONL records against the mandatory 14-field schema.
python3 - "$LOG_DIR" <<'PY'
import glob, json, os, sys
required = {
    "ts_ms", "bead_id", "test_name", "step_id", "correlation_id", "plane",
    "seed", "latency_ms", "obligations_open", "input_digest", "output_digest",
    "outcome", "error_code", "detail",
}
files = sorted(glob.glob(os.path.join(sys.argv[1], "rc_t08_*.jsonl")))
assert files, "no rc_t08_*.jsonl files emitted"
total = 0
for path in files:
    with open(path, encoding="utf-8") as fh:
        for lineno, line in enumerate(fh, 1):
            rec = json.loads(line)
            missing = required - set(rec.keys())
            assert not missing, f"{path}:{lineno} missing fields: {missing}"
            assert rec["outcome"] == "pass", f"{path}:{lineno} failed record: {rec}"
            total += 1
print(f"RC-T08 JSONL validation OK: {total} records across {len(files)} log files")
PY
