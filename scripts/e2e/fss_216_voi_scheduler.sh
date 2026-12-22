#!/usr/bin/env bash
# FSS-216 (`fss-x4a.24.16`) — Expected Decision-Loss and Value-of-Information Reference Scheduler
# Qualification Proof Bundle.
#
# Verifies:
#   1. Static zero-unsafe, semantic-plane isolation, and schema constitution guards (0 unregistered domains).
#   2. Strict Clippy `-D warnings` clean on `fss-reference::voi_scheduler` + `fss_216_voi_scheduler_contract`.
#   3. Live compiled pure-Rust exhaustive brute-force differential oracle (64 seeded grids),
#      protected-world hard-clamp filtering, permutation invariance, shared-failure-domain discount,
#      compromised-domain refusal, budget exhaustion, stop-rule escalation, stale-anchor abstention,
#      and fail-closed malformed input matrix (`fss_216_voi_scheduler_contract` + `fss_245_world_frontier_generator_contract`).
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

export RCH_ENABLED=false
export CARGO_NET_OFFLINE=true
export RUSTUP_AUTO_INSTALL=0
export CARGO_TERM_COLOR=never

TOOLCHAIN="$(sed -n 's/^channel *= *"\(.*\)"/\1/p' "$ROOT/rust-toolchain.toml" 2>/dev/null || true)"
if [[ -n "$TOOLCHAIN" ]] && command -v rustup >/dev/null 2>&1; then
  CARGO_CMD=(rustup run "$TOOLCHAIN" cargo --offline)
else
  CARGO_CMD=(cargo --offline)
fi

STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
OUT_DIR="$ROOT/qualification-artifacts/fss-216/run_${STAMP}"
mkdir -p "$OUT_DIR"
EVENTS_JSONL="$OUT_DIR/fss_216_events.jsonl"
: > "$EVENTS_JSONL"

ANCHOR_ROOT="git:$(git rev-parse HEAD 2>/dev/null || printf unknown00000000)"
TOTAL_RUST_TESTS=0
TOTAL_RUST_SUITES=0

record_event() {
  local test_id="$1" phase="$2" expected="$3" actual="$4" dur_ms="$5" log_path="$6" repro="$7"
  python3 - "$EVENTS_JSONL" "$test_id" "$phase" "$ANCHOR_ROOT" "$expected" "$actual" "$dur_ms" "$log_path" "$repro" <<'PY'
import hashlib, json, os, pathlib, sys
jsonl, test_id, phase, anchor, expected, actual, dur_ms, log_path, repro = sys.argv[1:10]
data = pathlib.Path(log_path).read_bytes()
rec = {
    "test_id": test_id,
    "phase": phase,
    "seed": "0xF5521600",
    "schedule_id": "fss-216-voi-scheduler-v1",
    "anchor_root": anchor,
    "authority_scope": "fss-216:cognition-voi-reference-scheduler",
    "generations": {"module": "fss-reference::voi_scheduler", "toolchain": "pinned-nightly"},
    "expected_outcome": expected,
    "actual_outcome": actual,
    "duration_ms": int(dur_ms),
    "resource_vector": {"log_bytes": len(data), "network_calls": 0, "unsafe_blocks": 0},
    "artifact_hash": "sha256:" + hashlib.sha256(data).hexdigest(),
    "failure_identity": "none",
    "repro_cmd": repro,
}
with pathlib.Path(jsonl).open("a", encoding="utf-8") as fh:
    fh.write(json.dumps(rec, separators=(",", ":")) + "\n")
    fh.flush()
    os.fsync(fh.fileno())
PY
}

echo "[fss-216] Stage 1/3: Constitutional guards (unsafe, semantic planes, schema constitution)"
t0="$(python3 -c 'import time; print(time.time_ns())')"
{
  python3 "$ROOT/scripts/unsafe_prohibition_checker.py" --quiet
  python3 "$ROOT/scripts/semantic_plane_checker.py"
  python3 "$ROOT/scripts/schema_validate.py"
} > "$OUT_DIR/f216-01-static.log" 2>&1
t1="$(python3 -c 'import time; print(time.time_ns())')"
record_event "f216-01-static" "constitutional_guards" "passed" "passed" "$(( (t1 - t0) / 1000000 ))" \
  "$OUT_DIR/f216-01-static.log" "python3 scripts/semantic_plane_checker.py && python3 scripts/schema_validate.py"

echo "[fss-216] Stage 2/3: Clippy -D warnings on fss-reference::voi_scheduler + contract test"
t0="$(python3 -c 'import time; print(time.time_ns())')"
"${CARGO_CMD[@]}" clippy --locked -j 8 -p fss-reference --test fss_216_voi_scheduler_contract -- -D warnings > "$OUT_DIR/f216-02-clippy.log" 2>&1
t1="$(python3 -c 'import time; print(time.time_ns())')"
record_event "f216-02-clippy" "clippy_deny_warnings" "passed" "passed" "$(( (t1 - t0) / 1000000 ))" \
  "$OUT_DIR/f216-02-clippy.log" "cargo --offline clippy --locked -p fss-reference --test fss_216_voi_scheduler_contract -- -D warnings"

echo "[fss-216] Stage 3/3: Compiled pure-Rust VOI oracle + frontier integration tests"
t0="$(python3 -c 'import time; print(time.time_ns())')"
"${CARGO_CMD[@]}" test --locked -j 8 -p fss-reference \
  --test fss_216_voi_scheduler_contract \
  --test fss_245_world_frontier_generator_contract > "$OUT_DIR/f216-03-tests.log" 2>&1
t1="$(python3 -c 'import time; print(time.time_ns())')"
dur_ms=$(( (t1 - t0) / 1000000 ))
parsed="$(python3 - "$OUT_DIR/f216-03-tests.log" 2 <<'PY'
import pathlib, re, sys
text = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8", errors="replace")
expected = int(sys.argv[2])
passed, suites = 0, 0
for line in text.splitlines():
    m = re.match(r"^test result: ok\. ([1-9]\d*) passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;", line.strip())
    if m:
        passed += int(m.group(1))
        suites += 1
if suites != expected or passed == 0:
    raise SystemExit(f"expected {expected} clean suites, got suites={suites} passed={passed}")
print(f"{passed} {suites}")
PY
)"
TOTAL_RUST_TESTS="${parsed%% *}"
TOTAL_RUST_SUITES="${parsed##* }"
record_event "f216-03-tests" "voi_oracle_and_frontier_contracts" "passed:2_suites" "passed:${TOTAL_RUST_TESTS}_tests_${TOTAL_RUST_SUITES}_suites" "$dur_ms" \
  "$OUT_DIR/f216-03-tests.log" "cargo --offline test --locked -p fss-reference --test fss_216_voi_scheduler_contract --test fss_245_world_frontier_generator_contract"

python3 "$ROOT/scripts/secret_leak_scan.py" "$OUT_DIR"

SUMMARY_PATH="$ROOT/qualification-artifacts/fss-216/summary_${STAMP}.json"
python3 - "$SUMMARY_PATH" "$EVENTS_JSONL" "$STAMP" "$ANCHOR_ROOT" "$TOTAL_RUST_TESTS" "$TOTAL_RUST_SUITES" <<'PY'
import hashlib, json, os, pathlib, sys
summary_path, events_jsonl, stamp, anchor, total_tests, total_suites = sys.argv[1:7]
events = [json.loads(l) for l in pathlib.Path(events_jsonl).read_text(encoding="utf-8").splitlines() if l.strip()]
agg = hashlib.sha256("".join(e["artifact_hash"] for e in events).encode("utf-8")).hexdigest()
doc = {
    "requirementId": "FSS-216",
    "beadId": "fss-x4a.24.16",
    "title": "Expected decision-loss and value-of-information reference scheduler",
    "status": "passed",
    "timestampUtc": stamp,
    "anchorRoot": anchor,
    "compiledRustTestsPassed": int(total_tests),
    "compiledRustSuitesPassed": int(total_suites),
    "stages": len(events),
    "bundleSha256": f"sha256:{agg}",
    "eventsJsonl": events_jsonl,
    "reproCmd": "bash scripts/e2e/fss_216_voi_scheduler.sh",
    "noClaims": [
        "Cognition-plane reference scheduler (grants_effect_authority=false); recommendations never authorize physical or notification effects."
    ],
}
tmp = pathlib.Path(summary_path + ".tmp")
tmp.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
with tmp.open("rb") as fh:
    os.fsync(fh.fileno())
os.replace(tmp, summary_path)
print(f"[fss-216] PASS: {total_tests} Rust tests across {total_suites} suites + Clippy -D warnings + 64-instance brute-force oracle; bundleSha256=sha256:{agg} -> {summary_path}")
PY
