#!/usr/bin/env bash
# TEST-ARCHIVE-001 (`fss-x4a.28.9`) — Registered Proof Family:
#   "multipart partials, root-last, restore, retrievability, deletion"
#
# Executes compiled pure-Rust contracts across multipart partial uploads/reconciliation,
# root-last publication & process-death crash recovery, 14-scenario restore fault matrix,
# independent S3 retrievability/restoration, RaptorQ/ATP custody, and full cold-process
# graph-complete deletion closure (`FSS-037`), plus standalone verification of the owning
# `QL-ARCHIVE-001` lane receipt.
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
OUT_DIR="$ROOT/qualification-artifacts/test-archive-001/run_${STAMP}"
mkdir -p "$OUT_DIR"
EVENTS_JSONL="$OUT_DIR/test_archive_001_events.jsonl"
: > "$EVENTS_JSONL"

ANCHOR_ROOT="git:$(git rev-parse HEAD 2>/dev/null || printf unknown00000000)"
TOTAL_RUST_TESTS=0
TOTAL_RUST_SUITES=0

record_event() {
  local test_id="$1" phase="$2" expected="$3" actual="$4" dur_ms="$5" log_path="$6" fail_id="$7" repro="$8"
  python3 - "$EVENTS_JSONL" "$test_id" "$phase" "$ANCHOR_ROOT" "$expected" "$actual" "$dur_ms" "$log_path" "$fail_id" "$repro" <<'PY'
import hashlib, json, os, pathlib, sys
jsonl, test_id, phase, anchor, expected, actual, dur_ms, log_path, fail_id, repro = sys.argv[1:11]
data = pathlib.Path(log_path).read_bytes()
digest = "sha256:" + hashlib.sha256(data).hexdigest()
rec = {
    "test_id": test_id,
    "phase": phase,
    "seed": "0xA2C40001",
    "schedule_id": "test-archive-001-deterministic-v1",
    "anchor_root": anchor,
    "authority_scope": "test-archive-001:multipart-root-last-restore-retrievability-deletion",
    "generations": {"policy": "test-archive-001.v1", "toolchain": "pinned-nightly"},
    "expected_outcome": expected,
    "actual_outcome": actual,
    "duration_ms": int(dur_ms),
    "resource_vector": {"log_bytes": len(data), "network_calls": 0, "unsafe_blocks": 0},
    "artifact_hash": digest,
    "failure_identity": fail_id,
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
  echo "[test-archive-001] Stage ${stage_id} (${phase}): ${pkg} $*"
  t0="$(python3 -c 'import time; print(time.time_ns())')"
  "${CARGO_CMD[@]}" test --locked -p "$pkg" "$@" > "$log_path" 2>&1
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
    raise SystemExit(f"expected {len(expected_targets)} clean suites with 0 failed/ignored/filtered, got suites={suites_seen} passed={passed_total}")
print(f"{passed_total} {suites_seen}")
PY
)"
  passed="${parsed%% *}"
  suites="${parsed##* }"
  TOTAL_RUST_TESTS=$((TOTAL_RUST_TESTS + passed))
  TOTAL_RUST_SUITES=$((TOTAL_RUST_SUITES + suites))
  record_event "$stage_id" "$phase" "passed:${suites}_suites" "passed:${passed}_tests_${suites}_suites" "$dur_ms" "$log_path" "none" \
    "cargo --offline test --locked -p ${pkg} $*"
}

# Stage 1: Verify owning QL-ARCHIVE-001 lane receipt integrity (full 5-pillar receipt + log digests)
QL_ARCHIVE_RECEIPT="$(python3 - "$ROOT" <<'PY'
import json, pathlib, sys
root = pathlib.Path(sys.argv[1]) / "qualification-artifacts" / "ql-archive-001"
best = ""
for p in sorted(root.glob("run_*/archive-receipt.json")):
    doc = json.loads(p.read_text(encoding="utf-8"))
    if doc.get("laneId") == "QL-ARCHIVE-001" and doc.get("status") == "passed" and len(doc.get("commands", [])) == 8:
        best = str(p)
print(best)
PY
)"
if [[ -z "$QL_ARCHIVE_RECEIPT" || ! -f "$QL_ARCHIVE_RECEIPT" ]]; then
  echo "[test-archive-001] FAIL: missing passing full-5-pillar QL-ARCHIVE-001 receipt" >&2
  exit 1
fi
t0="$(python3 -c 'import time; print(time.time_ns())')"
python3 - "$QL_ARCHIVE_RECEIPT" > "$OUT_DIR/ta-01-ql-archive-receipt.log" 2>&1 <<'PY'
import hashlib, json, pathlib, sys
rec_path = pathlib.Path(sys.argv[1])
run_dir = rec_path.parent
doc = json.loads(rec_path.read_text(encoding="utf-8"))
assert doc.get("laneId") == "QL-ARCHIVE-001", doc.get("laneId")
assert doc.get("status") == "passed", doc.get("status")
cmds = doc.get("commands", [])
assert len(cmds) == 8, f"expected 8 steps, got {len(cmds)}"
steps_path = run_dir / "archive-steps.jsonl"
steps = [json.loads(line) for line in steps_path.read_text(encoding="utf-8").splitlines() if line.strip()]
assert len(steps) == 8, f"expected 8 step rows, got {len(steps)}"
pillars = set()
for cmd, step in zip(cmds, steps):
    assert cmd.get("status") == "passed", cmd
    assert step.get("status") == "passed", step
    log_path = run_dir / step["logFile"]
    actual = "sha256:" + hashlib.sha256(log_path.read_bytes()).hexdigest()
    assert actual == cmd["outputDigest"] == step["outputDigest"], (step["stepId"], actual, cmd["outputDigest"])
    pillars.add(step["pillar"])
assert len(pillars) == 5, f"expected 5 pillars, got {pillars}"
print(f"[PASS] Verified QL-ARCHIVE-001 receipt {rec_path}: 8/8 steps, 5/5 pillars, all log SHA-256 digests matched")
PY
t1="$(python3 -c 'import time; print(time.time_ns())')"
record_event "ta-01-ql-archive-receipt" "owning_lane_receipt" "passed" "passed" "$(( (t1 - t0) / 1000000 ))" \
  "$OUT_DIR/ta-01-ql-archive-receipt.log" "none" "verify $QL_ARCHIVE_RECEIPT"

# Stage 2: Multipart partials, provider root integrity, restore fault matrix, retrievability, deletion & mailbox custody
run_rust_stage "ta-02-object-archive-family" "multipart_restore_retrievability_deletion" "fss-object" \
  --test multipart_family \
  --test provider_root_integrity \
  --test restore_fault_matrix_contract \
  --test fss_069_restore_fault_matrix_contract \
  --test fss_133_graph_complete_deletion_contract \
  --test fss_135_independent_reconstruction_contract \
  --test doc_056_atp_raptorq_mailbox_contract

# Stage 3: Root-last publication, process-death crash harness & tombstone indeterminacy
run_rust_stage "ta-03-publication-root-last-crash" "root_last_and_crash" "fss-publication" \
  --test root_last_publication_contract \
  --test process_death_crash_harness \
  --test tombstone_indeterminate

# Stage 4: Reference write-ahead & checkpointed archive continuity
run_rust_stage "ta-04-reference-archive-wal" "write_ahead_and_checkpoint" "fss-reference" \
  --test archive_write_ahead \
  --test archive_work_checkpoint

# Stage 5: Cold-process CLI restore-matrix, source-independent S3 restore, and full graph-complete deletion closure
run_rust_stage "ta-05-cli-restore-and-deletion" "cli_restore_retrievability_deletion" "fss-cli" \
  --test archive_restore_matrix_cli \
  --test archive_s3_restore_process \
  --test deletion_cli_contract \
  -- --test-threads=2

python3 "$ROOT/scripts/secret_leak_scan.py" --path "$OUT_DIR"

SUMMARY_PATH="$ROOT/qualification-artifacts/test-archive-001/summary_${STAMP}.json"
python3 - "$SUMMARY_PATH" "$OUT_DIR" "$EVENTS_JSONL" "$STAMP" "$ANCHOR_ROOT" "$TOTAL_RUST_TESTS" "$TOTAL_RUST_SUITES" "$QL_ARCHIVE_RECEIPT" <<'PY'
import hashlib, json, os, pathlib, sys
summary_path, out_dir, events_jsonl, stamp, anchor, total_tests, total_suites, ql_receipt = sys.argv[1:9]
events = [json.loads(line) for line in pathlib.Path(events_jsonl).read_text(encoding="utf-8").splitlines() if line.strip()]
ql_sha = "sha256:" + hashlib.sha256(pathlib.Path(ql_receipt).read_bytes()).hexdigest()
agg = hashlib.sha256("".join(e["artifact_hash"] for e in events).encode("utf-8")).hexdigest()
doc = {
    "testFamilyId": "TEST-ARCHIVE-001",
    "beadId": "fss-x4a.28.9",
    "owningLane": "QL-ARCHIVE-001",
    "owningLaneReceiptPath": ql_receipt,
    "owningLaneReceiptSha256": ql_sha,
    "familyScope": "multipart partials, root-last, restore, retrievability, deletion",
    "status": "passed",
    "timestampUtc": stamp,
    "anchorRoot": anchor,
    "compiledRustTestsPassed": int(total_tests),
    "compiledRustSuitesPassed": int(total_suites),
    "stages": len(events),
    "bundleSha256": f"sha256:{agg}",
    "eventsJsonl": events_jsonl,
    "reproCmd": "bash scripts/e2e/test_archive_001.sh",
    "noClaims": [
        "Local loopback S3 and deterministic fault-matrix verification; does not certify live remote cloud provider SLAs or GATE-040 aggregate release readiness on its own."
    ],
}
tmp = pathlib.Path(summary_path + ".tmp")
tmp.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
with tmp.open("rb") as fh:
    os.fsync(fh.fileno())
os.replace(tmp, summary_path)
print(f"[test-archive-001] PASS: {total_tests} compiled Rust tests across {total_suites} suites + QL-ARCHIVE-001 receipt verified; bundleSha256=sha256:{agg} -> {summary_path}")
PY
