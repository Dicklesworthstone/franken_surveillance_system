#!/usr/bin/env bash
# RC-T03 (fss-rc-bridge-epic-tzu2o.13): Pure-Rust D-Bus Secret-Service, headless probe,
# zero-`secret-tool` static check, and live-binary secret-canary audit E2E for RC-15.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$REPO_ROOT"

CANARY="FSS_CANARY_SECRET_RC15_991827"
RUN_ID="run_$(date +%s)_$$"
LOG_DIR="${FSS_TEST_LOG_DIR:-/tmp/fss-rc-t03-logs}"
mkdir -p "$LOG_DIR"
export FSS_TEST_LOG_DIR="$LOG_DIR"
LOG_FILE="${LOG_DIR}/rc_t03_${RUN_ID}.jsonl"

TMP_ROOT="$(mktemp -d /tmp/fss-rc-t03-canary-XXXXXX)"
CAPTURE_FILE="${TMP_ROOT}/all_captured_outputs.log"
cleanup() {
    local rc=$?
    if [[ "$rc" -ne 0 && -f "$CAPTURE_FILE" ]]; then
        echo "=== RC-T03 CAPTURE TAIL (rc=$rc) ===" >&2
        tail -n 40 "$CAPTURE_FILE" >&2 || true
    fi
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
    "bead_id": "fss-rc-bridge-epic-tzu2o.13",
    "test_name": "rc_t03_vault_secret_canary_e2e",
    "step_id": step_id,
    "correlation_id": corr_id,
    "plane": plane,
    "seed": 15,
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

# 1. Static check: ZERO `secret-tool` references in production Rust sources (`crates/*/src/`).
t0="$(date +%s%3N)"
if rg -n "secret-tool" crates/*/src/ >/dev/null 2>&1; then
    emit_jsonl "static_zero_secret_tool" "corr:rc15:e2e:1" "authority" "0" "crates/*/src/" "found" "fail" "ERR-SECRET-TOOL-FORBIDDEN" "found secret-tool in crates/*/src/"
    exit 1
fi
t1="$(date +%s%3N)"
emit_jsonl "static_zero_secret_tool" "corr:rc15:e2e:1" "authority" "$((t1 - t0))" "crates/*/src/" "0_matches" "pass" "null" "0 production matches for secret-tool across crates/*/src/"

# 2. Build real `fss` and `fss-daemon` binaries.
RCH_ENABLED=false cargo build --locked --offline -j 8 -p fss-cli --bin fss -p fss-daemon --bin fss-daemon
TARGET_DIR="${CARGO_TARGET_DIR:-/data/cargo-targets}"
if [[ ! -x "${TARGET_DIR}/debug/fss" ]]; then
    TARGET_DIR="${REPO_ROOT}/target"
fi
FSS_BIN="${TARGET_DIR}/debug/fss"
DAEMON_BIN="${TARGET_DIR}/debug/fss-daemon"

# 3. Exercise canary secret across vault set/list/doctor, quickstart, observer, error paths, and daemon startup.
t0="$(date +%s%3N)"
PASS_FILE="${TMP_ROOT}/pass.0600"
SEC_FILE="${TMP_ROOT}/canary.0600"
printf '%s' "rc-t03-master-passphrase" > "$PASS_FILE"
printf '%s' "$CANARY" > "$SEC_FILE"
chmod 0600 "$PASS_FILE" "$SEC_FILE"

SITE_ROOT="${TMP_ROOT}/site"
VAULT_DIR="${SITE_ROOT}/vault"
mkdir -p "$SITE_ROOT"

{
    env -u DBUS_SESSION_BUS_ADDRESS "$FSS_BIN" vault doctor --vault-dir "$VAULT_DIR" || true
    env -u DBUS_SESSION_BUS_ADDRESS "$FSS_BIN" vault set --vault-dir "$VAULT_DIR" --backend os-keychain \
        --secret-id secret:t03:canary --family rtsp --target sensor:cam-1 \
        --endpoint rtsp://127.0.0.1:8554/live --secret-file "$SEC_FILE" || true
    env -u DBUS_SESSION_BUS_ADDRESS "$FSS_BIN" vault set --vault-dir "$VAULT_DIR" --secret "$CANARY" || true
    env -u DBUS_SESSION_BUS_ADDRESS "$FSS_BIN" vault init --vault-dir "$VAULT_DIR" --backend local-encrypted \
        --passphrase-file "$PASS_FILE"
    env -u DBUS_SESSION_BUS_ADDRESS "$FSS_BIN" vault set --vault-dir "$VAULT_DIR" --backend local-encrypted \
        --passphrase-file "$PASS_FILE" --secret-id secret:t03:canary --family rtsp \
        --target sensor:cam-1 --endpoint rtsp://127.0.0.1:8554/live --secret-file "$SEC_FILE"
    env -u DBUS_SESSION_BUS_ADDRESS "$FSS_BIN" vault list --vault-dir "$VAULT_DIR" --backend local-encrypted \
        --passphrase-file "$PASS_FILE" --family rtsp --target sensor:cam-1 \
        --endpoint rtsp://127.0.0.1:8554/live
    env -u DBUS_SESSION_BUS_ADDRESS "$FSS_BIN" vault doctor --vault-dir "$VAULT_DIR"
    env -u DBUS_SESSION_BUS_ADDRESS "$FSS_BIN" quickstart rtsp://127.0.0.1:8554/live \
        --root "$SITE_ROOT" --site site:t03-canary --no-model --json
    env -u DBUS_SESSION_BUS_ADDRESS "$FSS_BIN" observer status --manifest "${SITE_ROOT}/site.json" --json || true
    env -u DBUS_SESSION_BUS_ADDRESS "$DAEMON_BIN" run --manifest "${SITE_ROOT}/site.json" \
        --vault-dir "$VAULT_DIR" --passphrase-file "$PASS_FILE" --once-ticks 1 --tick-ms 10 --json
} > "$CAPTURE_FILE" 2>&1
t1="$(date +%s%3N)"

# Scan ALL captured stdout/stderr, site.json, LAYOUT, and JSONL logs for ZERO canary leaks!
LEAKS=0
if grep -Fq "$CANARY" "$CAPTURE_FILE"; then LEAKS=$((LEAKS + 1)); fi
if grep -Fq "$CANARY" "${SITE_ROOT}/site.json"; then LEAKS=$((LEAKS + 1)); fi
if grep -Fq "$CANARY" "${SITE_ROOT}/LAYOUT"; then LEAKS=$((LEAKS + 1)); fi
if [[ "$LEAKS" -ne 0 ]]; then
    emit_jsonl "canary_leak_scan" "corr:rc15:e2e:2" "authority" "$((t1 - t0))" "canary-scan" "leaked" "fail" "ERR-SECRET-CANARY-LEAK" "canary secret leaked into output or manifest"
    exit 1
fi
emit_jsonl "canary_leak_scan" "corr:rc15:e2e:2" "authority" "$((t1 - t0))" "canary-scan" "0_leaks" "pass" "null" "0 occurrences of canary secret across vault/quickstart/observer/daemon outputs and manifests"

# 4. Run Rust pure-Rust D-Bus loopback & live-binary vault doctor suites.
t0="$(date +%s%3N)"
RCH_ENABLED=false cargo test --locked --offline -j 8 -p fss-vault --test dbus_secret_service_tests
RCH_ENABLED=false cargo test --locked --offline -j 8 -p fss-cli --test vault_doctor_probe_tests
t1="$(date +%s%3N)"
emit_jsonl "rust_dbus_and_cli_probe_tests" "corr:rc15:e2e:3" "authority" "$((t1 - t0))" "cargo-test" "pass" "pass" "null" "dbus_secret_service_tests and vault_doctor_probe_tests passed"

# 5. Final scan of all JSONL logs for canary leaks + 14-field JSONL schema validation.
python3 - "$LOG_DIR" "$CANARY" <<'PY'
import glob, json, os, sys
log_dir, canary = sys.argv[1], sys.argv[2]
required = {
    "ts_ms", "bead_id", "test_name", "step_id", "correlation_id", "plane",
    "seed", "latency_ms", "obligations_open", "input_digest", "output_digest",
    "outcome", "error_code", "detail",
}
files = sorted(glob.glob(os.path.join(log_dir, "rc_t03_*.jsonl")))
assert files, "no rc_t03_*.jsonl files emitted"
total = 0
for path in files:
    with open(path, encoding="utf-8") as fh:
        raw = fh.read()
        assert canary not in raw, f"canary leaked in {path}"
        for lineno, line in enumerate(raw.splitlines(), 1):
            rec = json.loads(line)
            missing = required - set(rec.keys())
            assert not missing, f"{path}:{lineno} missing fields: {missing}"
            assert rec["outcome"] == "pass", f"{path}:{lineno} failed record: {rec}"
            total += 1
print(f"RC-T03 JSONL validation OK: {total} records across {len(files)} log files (0 canary leaks)")
PY
