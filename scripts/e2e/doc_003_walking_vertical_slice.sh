#!/usr/bin/env bash
# DOC-003 (`fss-x4a.5.3`) — T0 Deterministic Walking Vertical Slice Qualification Proof:
#   virtual source -> source custody -> EvidenceDeltaBatch -> derived capsule -> event revision
#   -> prepared alert -> granted commit -> receipt -> replay -> doctor reconciliation
#   (plus full 29-row crash/cancellation matrix via `lab_pipeline`!).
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
OUT_DIR="$ROOT/qualification-artifacts/doc-003/run_${STAMP}"
mkdir -p "$(dirname "$OUT_DIR")"
mkdir "$OUT_DIR"
EVENTS_JSONL="$OUT_DIR/doc_003_events.jsonl"
: > "$EVENTS_JSONL"

FSS_GATE_SOURCE="$(python3 -B -m scripts.gate_010_evidence)"
export FSS_GATE_SOURCE
ANCHOR_ROOT="git:$(git rev-parse HEAD)"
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
    "seed": "0xD0C00003",
    "schedule_id": "doc-003-walking-vertical-slice-v1",
    "anchor_root": anchor,
    "authority_scope": "doc-003:t0-deterministic-walking-vertical-slice",
    "generations": {"policy": "doc-003.v1", "toolchain": "pinned-nightly"},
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
  echo "[doc-003] Stage ${stage_id} (${phase}): ${pkg} $*"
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
    m = re.match(r"^test result: ok\. ([1-9]\d*) passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;", line.strip())
    if m:
        passed_total += int(m.group(1))
        suites_seen += 1
if suites_seen != expected_suites or passed_total == 0:
    raise SystemExit(f"expected {expected_suites} clean suites, got suites={suites_seen} passed={passed_total}")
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

# Stage 1: Virtual clock/source, custody, reference deployment, recovery, tamper & doctor0
run_rust_stage "d003-01-reference-walking-skeleton" "virtual_source_custody_deployment_doctor" "fss-reference" 6 \
  --test virtual_clock_source_contract \
  --test reference_deployment_contract \
  --test reference_deployment_recovery_contract \
  --test reference_deployment_tamper_contract \
  --test doctor0_deployment_inspect \
  --test doctor_deployment_contract

# Stage 2: Full real-binary walking vertical slice + 29-row crash/cancellation matrix + bit-identical determinism
run_rust_stage "d003-02-cli-lab-pipeline-capstone" "end_to_end_vertical_slice_crash_cancel_matrix" "fss-cli" 1 \
  --test lab_pipeline -- --test-threads=2

python3 "$ROOT/scripts/secret_leak_scan.py" "$OUT_DIR"

SUMMARY_PATH="$ROOT/qualification-artifacts/doc-003/summary_${STAMP}.json"
python3 - "$SUMMARY_PATH" "$EVENTS_JSONL" "$STAMP" "$ANCHOR_ROOT" "$TOTAL_RUST_TESTS" "$TOTAL_RUST_SUITES" <<'PY'
import hashlib, json, os, pathlib, sys
from scripts.gate_010_evidence import publish_summary, recheck
summary_path, events_jsonl, stamp, anchor, total_tests, total_suites = sys.argv[1:7]
events = [json.loads(line) for line in pathlib.Path(events_jsonl).read_text(encoding="utf-8").splitlines() if line.strip()]
agg = hashlib.sha256("".join(e["artifact_hash"] for e in events).encode("utf-8")).hexdigest()
doc = {
    "docId": "DOC-003",
    "beadId": "fss-x4a.5.3",
    "title": "T0 deterministic walking vertical slice",
    "status": "passed",
    "timestampUtc": stamp,
    "anchorRoot": anchor,
    "sourceBasis": recheck(pathlib.Path.cwd(), anchor),
    "compiledRustTestsPassed": int(total_tests),
    "compiledRustSuitesPassed": int(total_suites),
    "stages": len(events),
    "bundleSha256": f"sha256:{agg}",
    "eventsJsonl": events_jsonl,
    "reproCmd": "bash scripts/e2e/doc_003_walking_vertical_slice.sh",
    "noClaims": [
        "Local deterministic virtual-time and loopback vertical slice; does not claim live camera hardware, GPU, or remote provider qualification."
    ],
}
publish_summary(pathlib.Path.cwd(), "doc-003", summary_path, doc)
print(f"[doc-003] PASS: {total_tests} compiled Rust tests across {total_suites} suites (incl. full 29-row crash/cancel matrix); bundleSha256=sha256:{agg} -> {summary_path}")
PY
