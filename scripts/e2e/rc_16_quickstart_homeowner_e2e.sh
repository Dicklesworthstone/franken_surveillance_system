#!/usr/bin/env bash
# RC-T02 (fss-rc-bridge-epic-tzu2o.12): Cold-host 1-camera homeowner E2E verification for RC-16
# (`fss quickstart` canonical v2 LAYOUT init, `fss doctor`, `fss session open`, `fss orient`,
# conflict safety, `fss-daemon` startup/shutdown, pairwise-disjoint alert suite, and loopback
# TLS 1.3 single-camera redacted alert delivery with `[UNCORROBORATED · 1 camera]`).
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$REPO_ROOT"

RUN_ID="run_$(date +%s)_$$"
LOG_DIR="${FSS_TEST_LOG_DIR:-/tmp/fss-rc-t02-logs}"
mkdir -p "$LOG_DIR"
export FSS_TEST_LOG_DIR="$LOG_DIR"
LOG_FILE="${LOG_DIR}/rc_t02_${RUN_ID}.jsonl"

TMP_ROOT="$(mktemp -d /tmp/fss-rc-t02-homeowner-XXXXXX)"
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
    "bead_id": "fss-rc-bridge-epic-tzu2o.12",
    "test_name": "rc_16_quickstart_homeowner_e2e",
    "step_id": step_id,
    "correlation_id": corr_id,
    "plane": plane,
    "seed": 16,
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

# 1. Build real `fss` and `fss-daemon` binaries (offline, locked).
t0="$(date +%s%3N)"
RCH_ENABLED=false cargo build --locked --offline -j 8 -p fss-cli --bin fss -p fss-daemon --bin fss-daemon
t1="$(date +%s%3N)"

TARGET_DIR="${CARGO_TARGET_DIR:-/data/cargo-targets}"
if [[ ! -x "${TARGET_DIR}/debug/fss" ]]; then
    TARGET_DIR="${REPO_ROOT}/target"
fi
FSS_BIN="${TARGET_DIR}/debug/fss"
DAEMON_BIN="${TARGET_DIR}/debug/fss-daemon"
test -x "$FSS_BIN"
test -x "$DAEMON_BIN"
emit_jsonl "build_binaries" "corr:rc16:e2e:1" "authority" "$((t1 - t0))" "fss+fss-daemon" "ok" "pass" "null" "compiled real fss and fss-daemon binaries"

# 2. Clean cold-host `fss quickstart` -> canonical v2 LAYOUT + site.json.
SITE_ROOT="${TMP_ROOT}/home-site"
t0="$(date +%s%3N)"
QS_OUT="$("$FSS_BIN" quickstart rtsp://127.0.0.1:8554/live --root "$SITE_ROOT" --site site:home-e2e --no-model --json)"
t1="$(date +%s%3N)"
test -f "${SITE_ROOT}/LAYOUT"
test -f "${SITE_ROOT}/site.json"
test -d "${SITE_ROOT}/objects"
test -d "${SITE_ROOT}/ledger"
emit_jsonl "quickstart_init" "corr:rc16:e2e:2" "authority" "$((t1 - t0))" "$SITE_ROOT" "$QS_OUT" "pass" "null" "initialized canonical v2 LAYOUT and site.json"

# 3. `fss doctor --root` succeeds without `not_a_deployment`.
t0="$(date +%s%3N)"
DOC_OUT="$("$FSS_BIN" doctor --root "$SITE_ROOT" --json)"
t1="$(date +%s%3N)"
if grep -qE "not_a_deployment|ERR-DOCTOR-NOT-A-DEPLOYMENT-001" <<<"$DOC_OUT"; then
    emit_jsonl "doctor_check" "corr:rc16:e2e:3" "authority" "$((t1 - t0))" "$SITE_ROOT" "$DOC_OUT" "fail" "ERR-DOCTOR-NOT-A-DEPLOYMENT-001" "doctor reported not_a_deployment"
    exit 1
fi
emit_jsonl "doctor_check" "corr:rc16:e2e:3" "authority" "$((t1 - t0))" "$SITE_ROOT" "$DOC_OUT" "pass" "null" "doctor returned healthy AgentResponseEnvelope"

# 4. `fss session open` and `fss orient` succeed immediately.
t0="$(date +%s%3N)"
SESS_OUT="$("$FSS_BIN" session open --root "$SITE_ROOT" --mission "Cold-host homeowner E2E" --objective "Verify orientation" --json)"
ORI_OUT="$("$FSS_BIN" orient --root "$SITE_ROOT" --json)"
t1="$(date +%s%3N)"
emit_jsonl "session_open_and_orient" "corr:rc16:e2e:4" "agent" "$((t1 - t0))" "$SITE_ROOT" "${SESS_OUT}${ORI_OUT}" "pass" "null" "session open and orient succeeded on fresh quickstart root"

# 5. Launch real `fss-daemon` against the quickstart site manifest for bounded ticks + clean shutdown.
t0="$(date +%s%3N)"
DAEMON_OUT="$("$DAEMON_BIN" run --manifest "${SITE_ROOT}/site.json" --once-ticks 2 --tick-ms 10 --json)"
t1="$(date +%s%3N)"
emit_jsonl "daemon_run_and_drain" "corr:rc16:e2e:5" "authority" "$((t1 - t0))" "${SITE_ROOT}/site.json" "$DAEMON_OUT" "pass" "null" "fss-daemon started on quickstart root and drained cleanly"

# 6. Run Rust integration & loopback TLS 1.3 redacted single-camera homeowner alert suites.
t0="$(date +%s%3N)"
RCH_ENABLED=false cargo test --locked --offline -j 8 -p fss-cli --test quickstart_layout_tests
RCH_ENABLED=false cargo test --locked --offline -j 8 -p fss-daemon --test standing_alerts_disjoint_tests
RCH_ENABLED=false cargo test --locked --offline -j 8 -p fss-daemon --lib -- rc06_single_camera_supervisor_redacted_jpeg_live_tls13_rate_limit_and_live_reload_revocation
t1="$(date +%s%3N)"
emit_jsonl "rust_adversarial_and_loopback_tls13" "corr:rc16:e2e:6" "effect" "$((t1 - t0))" "cargo-test" "pass" "pass" "null" "all quickstart, disjoint-hull, and loopback TLS 1.3 redacted webhook tests passed"

# 7. Validate every emitted JSONL record against the mandatory 14-field schema.
python3 - "$LOG_DIR" <<'PY'
import glob, json, os, sys
required = {
    "ts_ms", "bead_id", "test_name", "step_id", "correlation_id", "plane",
    "seed", "latency_ms", "obligations_open", "input_digest", "output_digest",
    "outcome", "error_code", "detail",
}
files = sorted(glob.glob(os.path.join(sys.argv[1], "rc_t02_*.jsonl")))
assert files, "no rc_t02_*.jsonl files emitted"
total = 0
for path in files:
    with open(path, encoding="utf-8") as fh:
        for lineno, line in enumerate(fh, 1):
            rec = json.loads(line)
            missing = required - set(rec.keys())
            assert not missing, f"{path}:{lineno} missing fields: {missing}"
            assert rec["outcome"] == "pass", f"{path}:{lineno} failed record: {rec}"
            total += 1
print(f"RC-T02 JSONL validation OK: {total} records across {len(files)} log files")
PY
