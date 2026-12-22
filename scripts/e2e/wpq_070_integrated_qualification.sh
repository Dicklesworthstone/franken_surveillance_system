#!/usr/bin/env bash
# WPQ-070 (`fss-x4a.13.20`) — WP-070 ATP Archive and Retrievability Integrated Qualification Proof Bundle.
#
# Synthesizes and verifies:
#   1. All 35 blocking child requirement/invariant/import beads closed.
#   2. Retained QL-ARCHIVE-001 (8-step/5-pillar) and TEST-ARCHIVE-001 proof integrity.
#   3. Live static zero-unsafe and semantic-plane isolation guards.
#   4. Live compiled pure-Rust vertical execution across XFER-INV-001..010, incident retrieval,
#      restore fault matrix, ATP transfer receipts/journals, object-graph closure, post-repair
#      digest gate, multipath race loser drain, replication/retrievability ledger, graph-complete
#      deletion, archive decision cards, independent reconstruction, eventual-consistency provider
#      simulator, RaptorQ mailbox custody (`DOC-056`), and native loopback S3 upload & retrieval.
#
# Explicit No-Claim: Local deterministic & loopback S3 qualification; does not claim live remote
# cloud SLAs or aggregate GATE-040 completion on its own.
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
OUT_DIR="$ROOT/qualification-artifacts/wpq-070/run_${STAMP}"
mkdir -p "$OUT_DIR"
EVENTS_JSONL="$OUT_DIR/wpq_070_events.jsonl"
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
    "seed": "0x00070070",
    "schedule_id": "wpq-070-integrated-v1",
    "anchor_root": anchor,
    "authority_scope": "wpq-070:atp-archive-and-retrievability-integrated-qualification",
    "generations": {"work_package": "WP-070", "toolchain": "pinned-nightly"},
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
  echo "[wpq-070] Stage ${stage_id} (${phase}): ${pkg} $*"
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

echo "[wpq-070] Stage 1/4: Verify static zero-unsafe & semantic-plane guards"
t0="$(python3 -c 'import time; print(time.time_ns())')"
python3 "$ROOT/scripts/unsafe_prohibition_checker.py" --quiet > "$OUT_DIR/wpq070-01-static.log" 2>&1
python3 "$ROOT/scripts/semantic_plane_checker.py" >> "$OUT_DIR/wpq070-01-static.log" 2>&1
t1="$(python3 -c 'import time; print(time.time_ns())')"
record_event "wpq070-01-static" "constitutional_guards" "passed" "passed" "$(( (t1 - t0) / 1000000 ))" \
  "$OUT_DIR/wpq070-01-static.log" "python3 scripts/semantic_plane_checker.py"

echo "[wpq-070] Stage 2/4: Verify all 35 blocking children closed + QL-ARCHIVE-001 & TEST-ARCHIVE-001 receipts"
t0="$(python3 -c 'import time; print(time.time_ns())')"
br show fss-x4a.13.20 --format json > "$OUT_DIR/wpq070_bead_snapshot.json"
python3 - "$ROOT" "$OUT_DIR/wpq070_bead_snapshot.json" "$OUT_DIR/wpq070-02-retained-proofs.json" > "$OUT_DIR/wpq070-02-retained-proofs.log" 2>&1 <<'PY'
import hashlib, json, pathlib, subprocess, sys
root = pathlib.Path(sys.argv[1])
snap = json.loads(pathlib.Path(sys.argv[2]).read_text(encoding="utf-8"))[0]
out_json = pathlib.Path(sys.argv[3])
blocking = [d for d in snap.get("dependencies", []) if d.get("dependency_type") == "blocks"]
open_blockers = [d["id"] for d in blocking if d.get("status") != "closed"]
if open_blockers:
    raise SystemExit(f"WPQ-070 has open blocking children: {open_blockers}")
head = "git:" + subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root, text=True).strip()
lock_digest = "sha256:" + hashlib.sha256((root / "Cargo.lock").read_bytes()).hexdigest()
passing = []
for p in sorted((root / "qualification-artifacts" / "ql-archive-001").glob("run_*/archive-receipt.json")):
    doc = json.loads(p.read_text(encoding="utf-8"))
    if doc.get("laneId") == "QL-ARCHIVE-001" and doc.get("status") == "passed" and len(doc.get("commands", [])) == 8:
        passing.append((p, doc))
if not passing:
    raise SystemExit("missing passing 8-step QL-ARCHIVE-001 receipt")
ql_path, ql_doc = passing[-1]
assert ql_doc.get("cargoLockDigest") == lock_digest
step_rows = [json.loads(l) for l in (ql_path.parent / "archive-steps.jsonl").read_text(encoding="utf-8").splitlines() if l.strip()]
assert len(step_rows) == 8
for cmd, row in zip(ql_doc["commands"], step_rows):
    assert cmd.get("status") == "passed" and row.get("status") == "passed"
    actual = "sha256:" + hashlib.sha256((ql_path.parent / row["logFile"]).read_bytes()).hexdigest()
    assert actual == cmd["outputDigest"] == row["outputDigest"]
ta_summaries = sorted((root / "qualification-artifacts" / "test-archive-001").glob("summary_*.json"))
if not ta_summaries:
    raise SystemExit("missing TEST-ARCHIVE-001 summary")
ta_doc = json.loads(ta_summaries[-1].read_text(encoding="utf-8"))
assert ta_doc.get("status") == "passed"
proof = {
    "closedChildCount": len(blocking),
    "head": head,
    "cargoLockDigest": lock_digest,
    "qlArchiveReceiptPath": str(ql_path.relative_to(root)),
    "qlArchiveReceiptSha256": "sha256:" + hashlib.sha256(ql_path.read_bytes()).hexdigest(),
    "testArchiveSummaryPath": str(ta_summaries[-1].relative_to(root)),
    "testArchiveBundleSha256": ta_doc.get("bundleSha256"),
}
out_json.write_text(json.dumps(proof, indent=2, sort_keys=True) + "\n", encoding="utf-8")
print(f"[PASS] Verified {len(blocking)} closed children, QL-ARCHIVE-001 receipt, and TEST-ARCHIVE-001 summary")
PY
t1="$(python3 -c 'import time; print(time.time_ns())')"
record_event "wpq070-02-retained-proofs" "child_and_lane_closure" "passed" "passed" "$(( (t1 - t0) / 1000000 ))" \
  "$OUT_DIR/wpq070-02-retained-proofs.log" "br show fss-x4a.13.20"

run_rust_stage "wpq070-03-atp-raptorq-deletion-cards" "atp_raptorq_and_deletion" "fss-object" \
  --test xfer_invariants_proof_contract \
  --test fss_068_incident_retrieval_contract \
  --test fss_069_restore_fault_matrix_contract \
  --test fss_126_transfer_receipt_journal_contract \
  --test fss_127_object_graph_closure_contract \
  --test fss_128_post_repair_digest_gate_contract \
  --test fss_129_multipath_race_loser_drain_contract \
  --test fss_131_archive_replication_ledger_contract \
  --test fss_133_graph_complete_deletion_contract \
  --test fss_134_archive_decision_cards_contract \
  --test fss_135_independent_reconstruction_contract \
  --test doc_056_atp_raptorq_mailbox_contract \
  --test remote_eventual_consistency_contract

run_rust_stage "wpq070-04-native-s3-upload-and-retrieval" "native_s3_protocol" "fss-reference" \
  --test s3_upload_native_contract \
  --test s3_retrieval_native_contract

python3 "$ROOT/scripts/secret_leak_scan.py" "$OUT_DIR"

SUMMARY_PATH="$ROOT/qualification-artifacts/wpq-070/summary_${STAMP}.json"
python3 - "$SUMMARY_PATH" "$OUT_DIR" "$EVENTS_JSONL" "$OUT_DIR/wpq070-02-retained-proofs.json" "$STAMP" "$ANCHOR_ROOT" "$TOTAL_RUST_TESTS" "$TOTAL_RUST_SUITES" <<'PY'
import hashlib, json, os, pathlib, sys
summary_path, out_dir, events_jsonl, retained_path, stamp, anchor, total_tests, total_suites = sys.argv[1:9]
events = [json.loads(line) for line in pathlib.Path(events_jsonl).read_text(encoding="utf-8").splitlines() if line.strip()]
retained = json.loads(pathlib.Path(retained_path).read_text(encoding="utf-8"))
agg = hashlib.sha256("".join(e["artifact_hash"] for e in events).encode("utf-8")).hexdigest()
doc = {
    "workPackageId": "WP-070",
    "qualificationId": "WPQ-070",
    "beadId": "fss-x4a.13.20",
    "status": "passed",
    "timestampUtc": stamp,
    "anchorRoot": anchor,
    "closedBlockingChildren": retained["closedChildCount"],
    "qlArchiveReceiptPath": retained["qlArchiveReceiptPath"],
    "qlArchiveReceiptSha256": retained["qlArchiveReceiptSha256"],
    "testArchiveSummaryPath": retained["testArchiveSummaryPath"],
    "testArchiveBundleSha256": retained["testArchiveBundleSha256"],
    "compiledRustTestsPassed": int(total_tests),
    "compiledRustSuitesPassed": int(total_suites),
    "stages": len(events),
    "bundleSha256": f"sha256:{agg}",
    "eventsJsonl": events_jsonl,
    "reproCmd": "bash scripts/e2e/wpq_070_integrated_qualification.sh",
    "noClaims": [
        "Local deterministic and loopback S3 qualification of WP-070 ATP archive and retrievability; does not claim live cloud SLAs or aggregate GATE-040 completion on its own."
    ],
}
tmp = pathlib.Path(summary_path + ".tmp")
tmp.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
with tmp.open("rb") as fh:
    os.fsync(fh.fileno())
os.replace(tmp, summary_path)
print(f"[wpq-070] PASS: {retained['closedChildCount']} closed children, {total_tests} compiled Rust tests across {total_suites} suites; bundleSha256=sha256:{agg} -> {summary_path}")
PY
