#!/usr/bin/env bash
# FUSION-CALIBRATION-001 (`fss-x4a.16.9`) — Calibrated Sequential Fusion with Common-Cause
# and Abstention Semantics End-to-End Qualification Proof.
#
# Executes compiled pure-Rust contracts across:
#   - fss-fusion: fusion_contract, ablation_contract, conformal_leakage_guard_tests,
#     mondrian_slice_coverage_tests, evalue_null_supermartingale_tests,
#     second_verifier_independence_tests, model_independence_001_contract, and lib unit tests
#   - fss-graph-algorithms: failure_domains_contract (shared failure domains & d-separation)
#   - fss-reference: calibrated_policy_coverage_contract
# Plus static semantic-plane and zero-unsafe guards + secret-leak scan.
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
OUT_DIR="$ROOT/qualification-artifacts/fusion-calibration-001/run_${STAMP}"
mkdir -p "$OUT_DIR"
EVENTS_JSONL="$OUT_DIR/fusion_calibration_001_events.jsonl"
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
    "seed": "0xF0510001",
    "schedule_id": "fusion-calibration-001-deterministic-v1",
    "anchor_root": anchor,
    "authority_scope": "fusion-calibration-001:calibrated-sequential-fusion:read-only",
    "generations": {"policy": "fusion-calibration-001.v1", "toolchain": "pinned-nightly"},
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
  echo "[fusion-calibration-001] Stage ${stage_id} (${phase}): ${pkg} $*"
  t0="$(python3 -c 'import time; print(time.time_ns())')"
  "${CARGO_CMD[@]}" test --locked -p "$pkg" "$@" -j 8 > "$log_path" 2>&1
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

t0="$(python3 -c 'import time; print(time.time_ns())')"
python3 "$ROOT/scripts/unsafe_prohibition_checker.py" --quiet > "$OUT_DIR/fc-01-static.log" 2>&1
python3 "$ROOT/scripts/semantic_plane_checker.py" >> "$OUT_DIR/fc-01-static.log" 2>&1
t1="$(python3 -c 'import time; print(time.time_ns())')"
record_event "fc-01-static" "constitutional_guards" "passed" "passed" "$(( (t1 - t0) / 1000000 ))" \
  "$OUT_DIR/fc-01-static.log" "python3 scripts/semantic_plane_checker.py"

run_rust_stage "fc-02-fusion-lib-and-contracts" "calibrated_conformal_evalue_abstention" "fss-fusion" 8 \
  --lib \
  --test fusion_contract \
  --test ablation_contract \
  --test conformal_leakage_guard_tests \
  --test mondrian_slice_coverage_tests \
  --test evalue_null_supermartingale_tests \
  --test second_verifier_independence_tests \
  --test model_independence_001_contract

run_rust_stage "fc-03-graph-failure-domains" "common_cause_d_separation" "fss-graph-algorithms" 1 \
  --test failure_domains_contract

run_rust_stage "fc-04-reference-calibrated-policy" "policy_coverage_calibration" "fss-reference" 1 \
  --test calibrated_policy_coverage_contract

python3 "$ROOT/scripts/secret_leak_scan.py" "$OUT_DIR"

SUMMARY_PATH="$ROOT/qualification-artifacts/fusion-calibration-001/summary_${STAMP}.json"
python3 - "$SUMMARY_PATH" "$EVENTS_JSONL" "$STAMP" "$ANCHOR_ROOT" "$TOTAL_RUST_TESTS" "$TOTAL_RUST_SUITES" <<'PY'
import hashlib, json, os, pathlib, sys
summary_path, events_jsonl, stamp, anchor, total_tests, total_suites = sys.argv[1:7]
events = [json.loads(line) for line in pathlib.Path(events_jsonl).read_text(encoding="utf-8").splitlines() if line.strip()]
agg = hashlib.sha256("".join(e["artifact_hash"] for e in events).encode("utf-8")).hexdigest()
doc = {
    "requirementId": "FUSION-CALIBRATION-001",
    "beadId": "fss-x4a.16.9",
    "status": "passed",
    "timestampUtc": stamp,
    "anchorRoot": anchor,
    "compiledRustTestsPassed": int(total_tests),
    "compiledRustSuitesPassed": int(total_suites),
    "stages": len(events),
    "bundleSha256": f"sha256:{agg}",
    "eventsJsonl": events_jsonl,
    "reproCmd": "bash scripts/e2e/fusion_calibration_001.sh",
    "noClaims": [
        "Verifies deterministic calibrated sequential fusion, Mondrian conformal risk control, e-value supermartingale, common-cause failure domains, and abstention over synthetic/held-out reference fixtures; does not claim real-footage field accuracy (RC-T14 / fss-yslqz)."
    ],
}
tmp = pathlib.Path(summary_path + ".tmp")
tmp.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
with tmp.open("rb") as fh:
    os.fsync(fh.fileno())
os.replace(tmp, summary_path)
print(f"[fusion-calibration-001] PASS: {total_tests} compiled Rust tests across {total_suites} suites; bundleSha256=sha256:{agg} -> {summary_path}")
PY
