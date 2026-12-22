#!/usr/bin/env bash
# GATE040-RESOURCE-PRESSURE-PROOF-001 (`fss-x4a.2.15`) — Media & Archive Resource-Pressure Proof.
#
# Exercises typed budgets and pressure propagation across bounded live fan-out, decoded/tensor
# buffer pools, malformed media gauntlets, bounded spool/journal/manifest reads, automatic
# ingest/archive backpressure, and SLO-INGEST/ARCHIVE/COST-002 qualification without depending
# on later agent scope.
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
OUT_DIR="$ROOT/qualification-artifacts/gate040-resource-pressure/run_${STAMP}"
mkdir -p "$OUT_DIR"
EVENTS_JSONL="$OUT_DIR/gate040_resource_pressure_events.jsonl"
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
    "seed": "0x6A7E0040",
    "schedule_id": "gate040-resource-pressure-v1",
    "anchor_root": anchor,
    "authority_scope": "gate040:media-archive-resource-pressure:read-only",
    "generations": {"gate": "GATE-040", "toolchain": "pinned-nightly"},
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
  local stage_id="$1" phase="$2" pkg="$3"
  shift 3
  local log_path="$OUT_DIR/${stage_id}.log"
  local t0 t1 dur_ms parsed passed suites
  echo "[gate040-pressure] Stage ${stage_id} (${phase}): ${pkg} $*"
  t0="$(python3 -c 'import time; print(time.time_ns())')"
  "${CARGO_CMD[@]}" test --locked -p "$pkg" "$@" -j 8 > "$log_path" 2>&1
  t1="$(python3 -c 'import time; print(time.time_ns())')"
  dur_ms=$(( (t1 - t0) / 1000000 ))
  parsed="$(python3 - "$log_path" "$@" <<'PY'
import pathlib, re, sys
log_path = pathlib.Path(sys.argv[1])
argv = sys.argv[2:]
expected_targets = [argv[i + 1] for i, tok in enumerate(argv) if tok == "--test"]
text = log_path.read_text(encoding="utf-8", errors="replace")
passed_total = 0
suites_seen = 0
for line in text.splitlines():
    m = re.match(r"^test result: ok\. ([1-9]\d*) passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;", line.strip())
    if m:
        passed_total += int(m.group(1))
        suites_seen += 1
if suites_seen != len(expected_targets) or passed_total == 0:
    raise SystemExit(f"expected {len(expected_targets)} clean suites, got suites={suites_seen} passed={passed_total}")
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

run_rust_stage "g40p-01-tensor-frame-pool-envelopes" "decoded_tensor_buffer_pressure" "fss-tensor" \
  --test buffer_accounting_contract \
  --test frame_pool_contract \
  --test model_inv_008_hard_resource_envelopes

run_rust_stage "g40p-02-object-spool-journal-bounds" "archive_spool_and_io_pressure" "fss-object" \
  --test bounded_spool_read_contract \
  --test spool_read_budget \
  --test staging_spool_io_faults \
  --test atp_journal_bounds \
  --test manifest_input_bounds

run_rust_stage "g40p-03-reference-live-archive-backpressure" "live_fanout_and_archive_backpressure" "fss-reference" \
  --test automatic_control_backpressure \
  --test automatic_archive_control_backpressure \
  --test test_media_malformed_001_proof_family

run_rust_stage "g40p-04-slo-ingest-archive-cost" "media_archive_slo_envelopes" "fss-qual-sim" \
  --test slo_ingest_001_qualification_contract \
  --test slo_archive_001_qualification_contract \
  --test slo_cost_002_qualification_contract

python3 "$ROOT/scripts/secret_leak_scan.py" "$OUT_DIR"

SUMMARY_PATH="$ROOT/qualification-artifacts/gate040-resource-pressure/summary_${STAMP}.json"
python3 - "$SUMMARY_PATH" "$EVENTS_JSONL" "$STAMP" "$ANCHOR_ROOT" "$TOTAL_RUST_TESTS" "$TOTAL_RUST_SUITES" <<'PY'
import hashlib, json, os, pathlib, sys
summary_path, events_jsonl, stamp, anchor, total_tests, total_suites = sys.argv[1:7]
events = [json.loads(line) for line in pathlib.Path(events_jsonl).read_text(encoding="utf-8").splitlines() if line.strip()]
agg = hashlib.sha256("".join(e["artifact_hash"] for e in events).encode("utf-8")).hexdigest()
doc = {
    "proofId": "GATE040-RESOURCE-PRESSURE-PROOF-001",
    "beadId": "fss-x4a.2.15",
    "gateId": "GATE-040",
    "status": "passed",
    "timestampUtc": stamp,
    "anchorRoot": anchor,
    "compiledRustTestsPassed": int(total_tests),
    "compiledRustSuitesPassed": int(total_suites),
    "stages": len(events),
    "bundleSha256": f"sha256:{agg}",
    "eventsJsonl": events_jsonl,
    "reproCmd": "bash scripts/e2e/gate040_resource_pressure.sh",
    "noClaims": [
        "Stage-scoped GATE-040 media/archive resource-pressure proof; does not claim later agent-scope resource metrics or aggregate GATE-040 completion until remaining GATE-040 blockers close."
    ],
}
tmp = pathlib.Path(summary_path + ".tmp")
tmp.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
with tmp.open("rb") as fh:
    os.fsync(fh.fileno())
os.replace(tmp, summary_path)
print(f"[gate040-pressure] PASS: {total_tests} compiled Rust tests across {total_suites} suites; bundleSha256=sha256:{agg} -> {summary_path}")
PY
