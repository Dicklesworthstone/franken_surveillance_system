#!/usr/bin/env bash
# TEST-CALIBRATION-001 (`fss-x4a.28.13`) — Registered Proof Family (Mandatory before GATE-070):
#   "synthetic truth, held-out trajectory, moved camera, crop drift"
#
# Executes compiled pure-Rust geometry, digital-twin calibration/invalidation/drift, metric
# reconstruction gauntlet, NS-5 shuttle calibration, privacy-mask reprojection, and SLO-CAL-001
# contracts alongside retained QL-GEOMETRY-001 full-5-pillar receipt verification.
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
OUT_DIR="$ROOT/qualification-artifacts/test-calibration-001/run_${STAMP}"
mkdir -p "$OUT_DIR"
EVENTS_JSONL="$OUT_DIR/test_calibration_001_events.jsonl"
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
    "seed": "0xCA11B001",
    "schedule_id": "test-calibration-001-deterministic-v1",
    "anchor_root": anchor,
    "authority_scope": "test-calibration-001:synthetic-truth-trajectory-moved-camera-crop-drift",
    "generations": {"policy": "test-calibration-001.v1", "toolchain": "pinned-nightly"},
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
  echo "[test-calibration-001] Stage ${stage_id} (${phase}): ${pkg} $*"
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

t0="$(python3 -c 'import time; print(time.time_ns())')"
python3 - "$ROOT" > "$OUT_DIR/tc-01-ql-geometry-receipt.log" 2>&1 <<'PY'
import hashlib, json, pathlib, sys
root = pathlib.Path(sys.argv[1])
passing = [p for p in sorted((root / "qualification-artifacts" / "ql-geometry-001").glob("run_*/geometry-receipt.json"))
           if json.loads(p.read_text(encoding="utf-8")).get("status") == "passed"]
assert passing, "missing passing QL-GEOMETRY-001 receipt"
p = passing[-1]
doc = json.loads(p.read_text(encoding="utf-8"))
assert doc["laneId"] == "QL-GEOMETRY-001" and len(doc["commands"]) == 8
steps = [json.loads(l) for l in (p.parent / "geometry-steps.jsonl").read_text(encoding="utf-8").splitlines() if l.strip()]
for cmd, row in zip(doc["commands"], steps):
    actual = "sha256:" + hashlib.sha256((p.parent / row["logFile"]).read_bytes()).hexdigest()
    assert actual == cmd["outputDigest"] == row["outputDigest"]
print(f"[PASS] Verified QL-GEOMETRY-001 receipt {p}")
PY
t1="$(python3 -c 'import time; print(time.time_ns())')"
record_event "tc-01-ql-geometry-receipt" "owning_lane_receipt" "passed" "passed" "$(( (t1 - t0) / 1000000 ))" \
  "$OUT_DIR/tc-01-ql-geometry-receipt.log" "verify QL-GEOMETRY-001 receipt"

run_rust_stage "tc-02-geometry-bundle-and-drift" "synthetic_truth_and_drift" "fss-geometry" \
  --test bundle_adjustment_contract \
  --test bundle_control_points_contract \
  --test clock_drift_contract \
  --test focal_registration_contract \
  --test planar_registration_contract \
  --test registration_contract \
  --test temporal_triangulation_contract

run_rust_stage "tc-03-twin-calibration-and-moved-camera" "moved_camera_and_crop_drift" "fss-twin" \
  --test calibration_gate_contract \
  --test calibration_monitor_contract \
  --test joint_refinement_contract \
  --test localization_contract \
  --test validated_radial_registration_contract \
  --test validated_registration_contract \
  --test risk_006_metric_reconstruction_gauntlet

run_rust_stage "tc-04-reference-invalidation-and-shuttle" "invalidation_and_mask_reprojection" "fss-reference" \
  --test calibration_invalidation_coverage_contract \
  --test ns_5_manual_drone_calibration_contract \
  --test fss_092_privacy_mask_reprojection_contract

run_rust_stage "tc-05-slo-cal-001" "calibration_slo_qualification" "fss-qual-sim" \
  --test slo_cal_001_qualification_contract

python3 "$ROOT/scripts/secret_leak_scan.py" "$OUT_DIR"

SUMMARY_PATH="$ROOT/qualification-artifacts/test-calibration-001/summary_${STAMP}.json"
python3 - "$SUMMARY_PATH" "$EVENTS_JSONL" "$STAMP" "$ANCHOR_ROOT" "$TOTAL_RUST_TESTS" "$TOTAL_RUST_SUITES" <<'PY'
import hashlib, json, os, pathlib, sys
summary_path, events_jsonl, stamp, anchor, total_tests, total_suites = sys.argv[1:7]
events = [json.loads(line) for line in pathlib.Path(events_jsonl).read_text(encoding="utf-8").splitlines() if line.strip()]
agg = hashlib.sha256("".join(e["artifact_hash"] for e in events).encode("utf-8")).hexdigest()
doc = {
    "testFamilyId": "TEST-CALIBRATION-001",
    "beadId": "fss-x4a.28.13",
    "owningLane": "QL-GEOMETRY-001",
    "familyScope": "synthetic truth, held-out trajectory, moved camera, crop drift",
    "status": "passed",
    "timestampUtc": stamp,
    "anchorRoot": anchor,
    "compiledRustTestsPassed": int(total_tests),
    "compiledRustSuitesPassed": int(total_suites),
    "stages": len(events),
    "bundleSha256": f"sha256:{agg}",
    "eventsJsonl": events_jsonl,
    "reproCmd": "bash scripts/e2e/test_calibration_001.sh",
    "noClaims": [
        "Deterministic synthetic-truth and recorded calibration proof family; does not claim physical site calibration or aggregate GATE-070 completion on its own."
    ],
}
tmp = pathlib.Path(summary_path + ".tmp")
tmp.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
with tmp.open("rb") as fh:
    os.fsync(fh.fileno())
os.replace(tmp, summary_path)
print(f"[test-calibration-001] PASS: {total_tests} compiled Rust tests across {total_suites} suites + QL-GEOMETRY-001 receipt verified; bundleSha256=sha256:{agg} -> {summary_path}")
PY
