#!/usr/bin/env bash
# PRIVACY-FAMILIARITY-001 (`fss-x4a.16.11`) — Anonymous Household Familiarity Without
# Mandatory Biometric Identity Qualification Proof.
#
# Verifies:
#   1. Static zero-unsafe & semantic-plane constitutional guards.
#   2. `fss-core` unit tests (`familiarity::`, 11 tests) + scenario integration contract
#      (`privacy_familiarity_001_contract`, resident-trash vs crawling-person vs raccoon,
#      guest/worker TTL expiry, unusual resident route, lost/stolen device contradiction,
#      forced-entry override, short-TTL appearance refusal, cross-property ScopeMismatch).
#   3. Real-binary `fss-cli` CLI integration (`recorded_event_cli_contract`: familiarity
#      template, advice, refusal, and native event/custody preservation).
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
OUT_DIR="$ROOT/qualification-artifacts/privacy-familiarity-001/run_${STAMP}"
mkdir -p "$OUT_DIR"
EVENTS_JSONL="$OUT_DIR/privacy_familiarity_001_events.jsonl"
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
    "seed": "0xFA11A001",
    "schedule_id": "privacy-familiarity-001-v1",
    "anchor_root": anchor,
    "authority_scope": "privacy-familiarity-001:anonymous-household-familiarity",
    "generations": {"policy": "fss.familiarity.reference.v1", "toolchain": "pinned-nightly"},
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

run_rust_stage() {
  local stage_id="$1" phase="$2" pkg="$3" expected_suites="$4"
  shift 4
  local log_path="$OUT_DIR/${stage_id}.log"
  local t0 t1 dur_ms parsed passed suites
  echo "[privacy-familiarity-001] Stage ${stage_id} (${phase}): ${pkg} $*"
  t0="$(python3 -c 'import time; print(time.time_ns())')"
  "${CARGO_CMD[@]}" test --locked -j 8 -p "$pkg" "$@" > "$log_path" 2>&1
  t1="$(python3 -c 'import time; print(time.time_ns())')"
  dur_ms=$(( (t1 - t0) / 1000000 ))
  parsed="$(python3 - "$log_path" "$expected_suites" <<'PY'
import pathlib, re, sys
log_path = pathlib.Path(sys.argv[1])
expected_suites = int(sys.argv[2])
text = log_path.read_text(encoding="utf-8", errors="replace")
passed_total = 0
suites_seen = 0
for line in text.splitlines():
    m = re.match(r"^test result: ok\. ([1-9]\d*) passed; 0 failed; 0 ignored; 0 measured; \d+ filtered out;", line.strip())
    if m:
        passed_total += int(m.group(1))
        suites_seen += 1
if suites_seen != expected_suites or passed_total == 0:
    raise SystemExit(f"expected {expected_suites} passing suites, got suites={suites_seen} passed={passed_total}")
print(f"{passed_total} {suites_seen}")
PY
)"
  passed="${parsed%% *}"
  suites="${parsed##* }"
  TOTAL_RUST_TESTS=$((TOTAL_RUST_TESTS + passed))
  TOTAL_RUST_SUITES=$((TOTAL_RUST_SUITES + suites))
  record_event "$stage_id" "$phase" "passed:${suites}_suites" "passed:${passed}_tests_${suites}_suites" "$dur_ms" "$log_path" \
    "cargo --offline test --locked -p ${pkg} $*"
}

echo "[privacy-familiarity-001] Stage 1/4: Static zero-unsafe & semantic-plane guards"
t0="$(python3 -c 'import time; print(time.time_ns())')"
python3 "$ROOT/scripts/unsafe_prohibition_checker.py" --quiet > "$OUT_DIR/pf001-01-static.log" 2>&1
python3 "$ROOT/scripts/semantic_plane_checker.py" >> "$OUT_DIR/pf001-01-static.log" 2>&1
t1="$(python3 -c 'import time; print(time.time_ns())')"
record_event "pf001-01-static" "constitutional_guards" "passed" "passed" "$(( (t1 - t0) / 1000000 ))" \
  "$OUT_DIR/pf001-01-static.log" "python3 scripts/semantic_plane_checker.py"

run_rust_stage "pf001-02-core-unit" "core_familiarity_evaluator" "fss-core" 1 \
  --lib -- familiarity::

run_rust_stage "pf001-03-scenario-contract" "resident_guest_stolen_forced_cross_property" "fss-core" 1 \
  --test privacy_familiarity_001_contract

run_rust_stage "pf001-04-cli-recorded-event" "cli_familiarity_template_advice_refusal" "fss-cli" 1 \
  --test recorded_event_cli_contract -- --test-threads=2

python3 "$ROOT/scripts/secret_leak_scan.py" "$OUT_DIR"

SUMMARY_PATH="$ROOT/qualification-artifacts/privacy-familiarity-001/summary_${STAMP}.json"
python3 - "$SUMMARY_PATH" "$EVENTS_JSONL" "$STAMP" "$ANCHOR_ROOT" "$TOTAL_RUST_TESTS" "$TOTAL_RUST_SUITES" <<'PY'
import hashlib, json, os, pathlib, sys
summary_path, events_jsonl, stamp, anchor, total_tests, total_suites = sys.argv[1:7]
events = [json.loads(l) for l in pathlib.Path(events_jsonl).read_text(encoding="utf-8").splitlines() if l.strip()]
agg = hashlib.sha256("".join(e["artifact_hash"] for e in events).encode("utf-8")).hexdigest()
doc = {
    "requirementId": "PRIVACY-FAMILIARITY-001",
    "beadId": "fss-x4a.16.11",
    "title": "Anonymous household familiarity without mandatory biometric identity",
    "status": "passed",
    "timestampUtc": stamp,
    "anchorRoot": anchor,
    "compiledRustTestsPassed": int(total_tests),
    "compiledRustSuitesPassed": int(total_suites),
    "stages": len(events),
    "bundleSha256": f"sha256:{agg}",
    "eventsJsonl": events_jsonl,
    "reproCmd": "bash scripts/e2e/privacy_familiarity_001.sh",
    "noClaims": [
        "Advisory familiarity context only; never establishes biometric identity, permanent whitelists, alert suppression, or certified absence."
    ],
}
tmp = pathlib.Path(summary_path + ".tmp")
tmp.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
with tmp.open("rb") as fh:
    os.fsync(fh.fileno())
os.replace(tmp, summary_path)
print(f"[privacy-familiarity-001] PASS: {total_tests} Rust tests across {total_suites} suites; bundleSha256=sha256:{agg} -> {summary_path}")
PY
