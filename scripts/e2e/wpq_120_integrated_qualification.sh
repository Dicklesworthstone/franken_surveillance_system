#!/usr/bin/env bash
# WPQ-120 (`fss-x4a.18.5`) — WP-120 Digital Twin and Coverage Integrated Qualification Proof Bundle.
#
# Synthesizes and verifies:
#   1. All 5 blocking child requirement beads closed (FSS-093, FSS-096, FSS-097, FSS-098, DOC-009).
#   2. Retained QL-GEOMETRY-001 (8-step/5-pillar) receipt integrity & step log digests.
#   3. Live static zero-unsafe and semantic-plane isolation guards.
#   4. Live compiled pure-Rust vertical execution across capture mission manifests, DJI recorded
#      importers, lab reconstruction backend, sensor localization into digital twin, visibility
#      coverage maps, metric reconstruction gauntlet, graph coverage timelines, resilient/robust
#      placement & continuity, and NS-5 manual drone shuttle calibration.
#
# Explicit No-Claim: Deterministic synthetic & recorded lab fixtures; does not claim live
# autonomous drone flight or aggregate GATE-070 completion on its own.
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
OUT_DIR="$ROOT/qualification-artifacts/wpq-120/run_${STAMP}"
mkdir -p "$OUT_DIR"
EVENTS_JSONL="$OUT_DIR/wpq_120_events.jsonl"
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
    "seed": "0x00120120",
    "schedule_id": "wpq-120-integrated-v1",
    "anchor_root": anchor,
    "authority_scope": "wpq-120:digital-twin-and-coverage-integrated-qualification",
    "generations": {"work_package": "WP-120", "toolchain": "pinned-nightly"},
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
  echo "[wpq-120] Stage ${stage_id} (${phase}): ${pkg} $*"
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

echo "[wpq-120] Stage 1/5: Verify static zero-unsafe & semantic-plane guards"
t0="$(python3 -c 'import time; print(time.time_ns())')"
python3 "$ROOT/scripts/unsafe_prohibition_checker.py" --quiet > "$OUT_DIR/wpq120-01-static.log" 2>&1
python3 "$ROOT/scripts/semantic_plane_checker.py" >> "$OUT_DIR/wpq120-01-static.log" 2>&1
t1="$(python3 -c 'import time; print(time.time_ns())')"
record_event "wpq120-01-static" "constitutional_guards" "passed" "passed" "$(( (t1 - t0) / 1000000 ))" \
  "$OUT_DIR/wpq120-01-static.log" "python3 scripts/semantic_plane_checker.py"

echo "[wpq-120] Stage 2/5: Verify all 5 blocking children closed + retained QL-GEOMETRY-001 receipt"
t0="$(python3 -c 'import time; print(time.time_ns())')"
br show fss-x4a.18.5 --format json > "$OUT_DIR/wpq120_bead_snapshot.json"
python3 - "$ROOT" "$OUT_DIR/wpq120_bead_snapshot.json" "$OUT_DIR/wpq120-02-retained-proofs.json" > "$OUT_DIR/wpq120-02-retained-proofs.log" 2>&1 <<'PY'
import hashlib, json, pathlib, subprocess, sys
root = pathlib.Path(sys.argv[1])
snap = json.loads(pathlib.Path(sys.argv[2]).read_text(encoding="utf-8"))[0]
out_json = pathlib.Path(sys.argv[3])
blocking = [d for d in snap.get("dependencies", []) if d.get("dependency_type") == "blocks"]
open_blockers = [d["id"] for d in blocking if d.get("status") != "closed"]
if open_blockers:
    raise SystemExit(f"WPQ-120 has open blocking children: {open_blockers}")
head = "git:" + subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root, text=True).strip()
lock_digest = "sha256:" + hashlib.sha256((root / "Cargo.lock").read_bytes()).hexdigest()
passing = []
for p in sorted((root / "qualification-artifacts" / "ql-geometry-001").glob("run_*/geometry-receipt.json")):
    doc = json.loads(p.read_text(encoding="utf-8"))
    if doc.get("laneId") == "QL-GEOMETRY-001" and doc.get("status") == "passed" and len(doc.get("commands", [])) == 8:
        passing.append((p, doc))
if not passing:
    raise SystemExit("missing passing 8-step QL-GEOMETRY-001 receipt")
ql_path, ql_doc = passing[-1]
assert ql_doc.get("cargoLockDigest") == lock_digest
step_rows = [json.loads(l) for l in (ql_path.parent / "geometry-steps.jsonl").read_text(encoding="utf-8").splitlines() if l.strip()]
assert len(step_rows) == 8
for cmd, row in zip(ql_doc["commands"], step_rows):
    assert cmd.get("status") == "passed" and row.get("status") == "passed"
    actual = "sha256:" + hashlib.sha256((ql_path.parent / row["logFile"]).read_bytes()).hexdigest()
    assert actual == cmd["outputDigest"] == row["outputDigest"]
proof = {
    "closedChildCount": len(blocking),
    "head": head,
    "cargoLockDigest": lock_digest,
    "qlGeometryReceiptPath": str(ql_path.relative_to(root)),
    "qlGeometryReceiptSha256": "sha256:" + hashlib.sha256(ql_path.read_bytes()).hexdigest(),
}
out_json.write_text(json.dumps(proof, indent=2, sort_keys=True) + "\n", encoding="utf-8")
print(f"[PASS] Verified {len(blocking)} closed children and QL-GEOMETRY-001 receipt {ql_path.name}")
PY
t1="$(python3 -c 'import time; print(time.time_ns())')"
record_event "wpq120-02-retained-proofs" "child_and_lane_closure" "passed" "passed" "$(( (t1 - t0) / 1000000 ))" \
  "$OUT_DIR/wpq120-02-retained-proofs.log" "br show fss-x4a.18.5"

run_rust_stage "wpq120-03-twin-reconstruction-localization-coverage" "twin_localization_and_visibility" "fss-twin" \
  --test fss_093_capture_mission_manifest \
  --test fss_094_dji_recorded_importer \
  --test fss_096_lab_reconstruction_backend \
  --test fss_097_sensor_localization_digital_twin \
  --test fss_098_visibility_coverage_map \
  --test reconstruction_atlas_localization_contract \
  --test risk_006_metric_reconstruction_gauntlet

run_rust_stage "wpq120-04-graph-coverage-and-placement" "coverage_witnesses_and_placement" "fss-graph-algorithms" \
  --test coverage_timeline_contract \
  --test robust_placement_contract \
  --test shared_failure_placement_contract \
  --test resilient_cover_contract \
  --test continuity_contract

run_rust_stage "wpq120-05-reference-ns5-shuttle-calibration" "shuttle_mission_to_calibration" "fss-reference" \
  --test ns_5_manual_drone_calibration_contract

python3 "$ROOT/scripts/secret_leak_scan.py" "$OUT_DIR"

SUMMARY_PATH="$ROOT/qualification-artifacts/wpq-120/summary_${STAMP}.json"
python3 - "$SUMMARY_PATH" "$OUT_DIR" "$EVENTS_JSONL" "$OUT_DIR/wpq120-02-retained-proofs.json" "$STAMP" "$ANCHOR_ROOT" "$TOTAL_RUST_TESTS" "$TOTAL_RUST_SUITES" <<'PY'
import hashlib, json, os, pathlib, sys
summary_path, out_dir, events_jsonl, retained_path, stamp, anchor, total_tests, total_suites = sys.argv[1:9]
events = [json.loads(line) for line in pathlib.Path(events_jsonl).read_text(encoding="utf-8").splitlines() if line.strip()]
retained = json.loads(pathlib.Path(retained_path).read_text(encoding="utf-8"))
agg = hashlib.sha256("".join(e["artifact_hash"] for e in events).encode("utf-8")).hexdigest()
doc = {
    "workPackageId": "WP-120",
    "qualificationId": "WPQ-120",
    "beadId": "fss-x4a.18.5",
    "status": "passed",
    "timestampUtc": stamp,
    "anchorRoot": anchor,
    "closedBlockingChildren": retained["closedChildCount"],
    "qlGeometryReceiptPath": retained["qlGeometryReceiptPath"],
    "qlGeometryReceiptSha256": retained["qlGeometryReceiptSha256"],
    "compiledRustTestsPassed": int(total_tests),
    "compiledRustSuitesPassed": int(total_suites),
    "stages": len(events),
    "bundleSha256": f"sha256:{agg}",
    "eventsJsonl": events_jsonl,
    "reproCmd": "bash scripts/e2e/wpq_120_integrated_qualification.sh",
    "noClaims": [
        "Qualifies WP-120 digital twin, localization, visibility coverage, and placement contracts against deterministic fixtures; does not claim live autonomous flight or aggregate GATE-070 completion on its own."
    ],
}
tmp = pathlib.Path(summary_path + ".tmp")
tmp.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
with tmp.open("rb") as fh:
    os.fsync(fh.fileno())
os.replace(tmp, summary_path)
print(f"[wpq-120] PASS: {retained['closedChildCount']} closed children, {total_tests} compiled Rust tests across {total_suites} suites; bundleSha256=sha256:{agg} -> {summary_path}")
PY
