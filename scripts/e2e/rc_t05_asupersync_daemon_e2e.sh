#!/usr/bin/env bash
set -euo pipefail

# RC-T05 (`fss-rc-bridge-epic-tzu2o.15`) / RC-07 (`fss-rc-07-daemon-true-asupersync-ppdmh`):
# End-to-end verification of FSS's Asupersync 0.7.0 daemon supervision:
# 1. Static guard: ZERO production `std::thread::sleep` / `sleep_cooperative_flag` in crates/fss-daemon/src/.
# 2. Hindsight bounded ring-buffer flight recorder (`hindsight_recorder_tests`).
# 3. Live BOCPD regime shift detection (`bocpd_live_tests`: blackout, 10x cadence, ±15s skew, reconnect).
# 4. 256-seed LabRuntime chaos & 32-seed bit-identical replay (`lab_runtime_256_seed_chaos`).
# 5. Live compiled `fss-daemon` binary under 4-camera synthetic load receiving real OS `SIGTERM`
#    and executing clean `request -> drain -> finalize` shutdown with 0 active tasks & 0 leaked obligations.
# 6. Full validation of emitted 14-field structured JSONL logs.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
LOG_DIR="${FSS_TEST_LOG_DIR:-$(mktemp -d "${TMPDIR:-/tmp}/fss-rc-t05-e2e.XXXXXX")}"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/fss-rc-t05-run.XXXXXX")"
mkdir -p "$LOG_DIR"
export FSS_TEST_LOG_DIR="$LOG_DIR"
export RCH_ENABLED=false
cleanup() { rm -rf "$WORK_DIR"; }
trap cleanup EXIT

echo "[RC-T05 E2E] 1/5 Verifying ZERO production std::thread::sleep / sleep_cooperative_flag in crates/fss-daemon/src/..."
python3 "$ROOT_DIR/scripts/asupersync_concurrency_guard.py" --daemon-only
python3 "$ROOT_DIR/scripts/asupersync_concurrency_guard.py" --self-test
cargo test --locked --offline -j 8 -p fss-daemon --lib --test adapter_matrix_e2e rc_94_ -- --nocapture

echo "[RC-T05 E2E] 2/5 Running hindsight flight recorder and live BOCPD fault-regime tests..."
cargo test --locked --offline -j 8 -p fss-daemon --test hindsight_recorder_tests --test bocpd_live_tests -- --nocapture

echo "[RC-T05 E2E] 3/5 Running 256-seed LabRuntime chaos & 32-seed bit-identical replay suite..."
cargo test --locked --offline -j 8 -p fss-daemon --test lab_runtime_256_seed_chaos -- --nocapture

echo "[RC-T05 E2E] 4/5 Running real compiled fss-daemon binary under live 4-camera SIGTERM clean drain..."
cargo build --locked --offline -j 8 -p fss-daemon --bin fss-daemon
DAEMON_BIN="${CARGO_TARGET_DIR:-$ROOT_DIR/target}/debug/fss-daemon"

cat > "$WORK_DIR/site.json" <<JSON
{
  "schema": "fss.site_manifest.v1",
  "site_id": "site:rc-t05-sigterm",
  "deployment_root": "$WORK_DIR",
  "cameras": [
    {"sensor_id":"sensor:cam-1","adapter":"synthetic","endpoint":"synthetic://1","zone_id":"front","zones":["front"],"dimensions":[32,32],"failure_domains":["power:poe-1"]},
    {"sensor_id":"sensor:cam-2","adapter":"synthetic","endpoint":"synthetic://2","zone_id":"back","zones":["back"],"dimensions":[32,32],"failure_domains":["power:poe-2"]},
    {"sensor_id":"sensor:cam-3","adapter":"synthetic","endpoint":"synthetic://3","zone_id":"side","zones":["side"],"dimensions":[32,32],"failure_domains":["power:poe-3"]},
    {"sensor_id":"sensor:cam-4","adapter":"synthetic","endpoint":"synthetic://4","zone_id":"garage","zones":["garage"],"dimensions":[32,32],"failure_domains":["power:poe-4"]}
  ]
}
JSON

START_MS=$(python3 -c 'import time; print(int(time.time()*1000))')
"$DAEMON_BIN" run --manifest "$WORK_DIR/site.json" --root "$WORK_DIR" --tick-ms 25 --json > "$WORK_DIR/daemon_out.json" 2> "$WORK_DIR/daemon_err.log" &
DAEMON_PID=$!
sleep 0.9
kill -TERM "$DAEMON_PID"
wait "$DAEMON_PID"
EXIT_CODE=$?
END_MS=$(python3 -c 'import time; print(int(time.time()*1000))')

if [[ "$EXIT_CODE" -ne 0 ]]; then
  echo "ERROR: fss-daemon exited with code $EXIT_CODE on SIGTERM; stderr:" >&2
  cat "$WORK_DIR/daemon_err.log" >&2
  exit 1
fi

python3 - "$WORK_DIR/daemon_out.json" "$LOG_DIR/rc_t05_sigterm_live_$$.jsonl" "$((END_MS - START_MS))" <<'PY'
import hashlib, json, sys, time

out_path, log_path, latency_ms = sys.argv[1], sys.argv[2], int(sys.argv[3])
raw = open(out_path, "r", encoding="utf-8").read().strip()
report = json.loads(raw)
assert report["active_tasks"] == 0, f"leaked active_tasks: {report}"
assert report["leaked_obligations"] == 0, f"leaked obligations: {report}"
assert report["ticks_executed"] >= 2, f"expected >= 2 ticks before SIGTERM: {report}"
assert report["site_id"] == "site:rc-t05-sigterm", f"wrong site_id: {report}"

rec = {
    "ts_ms": int(time.time() * 1000),
    "bead_id": "fss-rc-bridge-epic-tzu2o.15",
    "test_name": "live_binary_sigterm_clean_drain",
    "step_id": "4_camera_sigterm_request_drain_finalize",
    "correlation_id": "corr:rc-t05:sigterm:1",
    "plane": "authority",
    "seed": 505,
    "latency_ms": latency_ms,
    "obligations_open": 0,
    "input_digest": "sha256:" + hashlib.sha256(b"4-camera-sigterm").hexdigest(),
    "output_digest": "sha256:" + hashlib.sha256(raw.encode()).hexdigest(),
    "outcome": "pass",
    "error_code": None,
    "detail": f"live fss-daemon handled SIGTERM cleanly with ticks={report['ticks_executed']} active_tasks=0 leaked_obligations=0",
}
with open(log_path, "w", encoding="utf-8") as fh:
    fh.write(json.dumps(rec) + "\n")
print("  OK: live fss-daemon SIGTERM clean drain verified:", rec["detail"])
PY

echo "[RC-T05 E2E] 5/5 Validating 14-field structured JSONL logs in $LOG_DIR..."
python3 - "$LOG_DIR" <<'PY'
import glob, json, sys

log_dir = sys.argv[1]
files = sorted(glob.glob(f"{log_dir}/rc_t05_*.jsonl") + glob.glob(f"{log_dir}/rc_07_*.jsonl"))
if not files:
    print(f"ERROR: no JSONL logs produced in {log_dir}", file=sys.stderr)
    sys.exit(1)

required = {
    "ts_ms", "bead_id", "test_name", "step_id", "correlation_id", "plane",
    "seed", "latency_ms", "obligations_open", "input_digest", "output_digest",
    "outcome", "error_code", "detail",
}

total = 0
for path in files:
    with open(path, "r", encoding="utf-8") as fh:
        for lineno, line in enumerate(fh, 1):
            obj = json.loads(line)
            missing = required - set(obj.keys())
            if missing:
                print(f"ERROR: {path}:{lineno} missing fields: {sorted(missing)}", file=sys.stderr)
                sys.exit(1)
            if obj["outcome"] != "pass":
                print(f"ERROR: {path}:{lineno} non-pass outcome: {obj}", file=sys.stderr)
                sys.exit(1)
            total += 1
            print(f"  OK [{obj['test_name']}:{obj['step_id']}] {obj['detail']}")

if total < 6:
    print(f"ERROR: expected >= 6 JSONL verification records, got {total}", file=sys.stderr)
    sys.exit(1)

print(f"[RC-T05 E2E] PASS: {total} structured 14-field JSONL records verified across {len(files)} log files.")
PY
