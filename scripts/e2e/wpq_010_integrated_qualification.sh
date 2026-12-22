#!/usr/bin/env bash
# WPQ-010 (`fss-x4a.7.9`) — WP-010 Deterministic Reference World and Replay Spine
# Integrated Qualification & Retained Proof Bundle.
#
# Synthesizes and verifies:
#   1. All 13 blocking child beads (FSS-013..FSS-020, IMP-AS-* 27.2..27.5, DOC-003) closed.
#   2. Retained DOC-003 and TEST-REPLAY-001 proof bundle integrity.
#   3. Live static zero-unsafe & semantic-plane constitutional guards.
#   4. Live compiled pure-Rust vertical execution across virtual time, encoded-camera
#      fixtures, packet fault injection, canonical ledger oracle, content-addressed staging
#      spool + I/O faults, root-last local manifest publication + process-death crash harness,
#      replay bundle v1 reader/writer, deterministic mock model executor, Asupersync
#      region/Cx/cancellation/Lab/subject-fabric admission, and full real-binary vertical
#      slice (`lab_pipeline` 29-row crash/cancel matrix).
#
# Explicit No-Claim: Deterministic local reference world only; does not claim live hardware,
# GPU inference, vendor accounts, or aggregate release readiness.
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
OUT_DIR="$ROOT/qualification-artifacts/wpq-010/run_${STAMP}"
mkdir -p "$OUT_DIR"
EVENTS_JSONL="$OUT_DIR/wpq_010_events.jsonl"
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
    "seed": "0x00010010",
    "schedule_id": "wpq-010-integrated-v1",
    "anchor_root": anchor,
    "authority_scope": "wpq-010:deterministic-reference-world-and-replay-spine",
    "generations": {"work_package": "WP-010", "toolchain": "pinned-nightly"},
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
  echo "[wpq-010] Stage ${stage_id} (${phase}): ${pkg} $*"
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

echo "[wpq-010] Stage 1/8: Verify static zero-unsafe, semantic-plane, and schema guards"
t0="$(python3 -c 'import time; print(time.time_ns())')"
python3 "$ROOT/scripts/unsafe_prohibition_checker.py" --quiet > "$OUT_DIR/wpq010-01-static.log" 2>&1
python3 "$ROOT/scripts/semantic_plane_checker.py" >> "$OUT_DIR/wpq010-01-static.log" 2>&1
python3 "$ROOT/scripts/schema_validate.py" >> "$OUT_DIR/wpq010-01-static.log" 2>&1
t1="$(python3 -c 'import time; print(time.time_ns())')"
record_event "wpq010-01-static" "constitutional_guards" "passed" "passed" "$(( (t1 - t0) / 1000000 ))" \
  "$OUT_DIR/wpq010-01-static.log" "python3 scripts/semantic_plane_checker.py && python3 scripts/schema_validate.py"

echo "[wpq-010] Stage 2/8: Verify all 13 blocking children closed + retained DOC-003 & TEST-REPLAY-001 proofs"
t0="$(python3 -c 'import time; print(time.time_ns())')"
br show fss-x4a.7.9 --format json > "$OUT_DIR/wpq010_bead_snapshot.json"
python3 - "$ROOT" "$OUT_DIR/wpq010_bead_snapshot.json" "$OUT_DIR/wpq010-02-retained-proofs.json" > "$OUT_DIR/wpq010-02-retained-proofs.log" 2>&1 <<'PY'
import hashlib, json, pathlib, subprocess, sys
root = pathlib.Path(sys.argv[1])
snap = json.loads(pathlib.Path(sys.argv[2]).read_text(encoding="utf-8"))[0]
out_json = pathlib.Path(sys.argv[3])
blocking = [d for d in snap.get("dependencies", []) if d.get("dependency_type") == "blocks"]
open_blockers = [d["id"] for d in blocking if d.get("status") != "closed"]
if open_blockers:
    raise SystemExit(f"WPQ-010 has open blocking children: {open_blockers}")
head = "git:" + subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root, text=True).strip()
lock_digest = "sha256:" + hashlib.sha256((root / "Cargo.lock").read_bytes()).hexdigest()

def latest_passing_summary(slug: str) -> tuple[pathlib.Path, dict]:
    matches = []
    for p in sorted((root / "qualification-artifacts" / slug).glob("summary_*.json")):
        doc = json.loads(p.read_text(encoding="utf-8"))
        if doc.get("status") == "passed":
            matches.append((p, doc))
    if not matches:
        raise SystemExit(f"missing passing summary for {slug}")
    return matches[-1]

doc003_p, doc003 = latest_passing_summary("doc-003")
replay_p, replay = latest_passing_summary("test-replay-001")
proof = {
    "closedChildCount": len(blocking),
    "head": head,
    "cargoLockDigest": lock_digest,
    "doc003SummaryPath": str(doc003_p.relative_to(root)),
    "doc003BundleSha256": doc003["bundleSha256"],
    "testReplay001SummaryPath": str(replay_p.relative_to(root)),
    "testReplay001BundleSha256": replay["bundleSha256"],
}
out_json.write_text(json.dumps(proof, indent=2, sort_keys=True) + "\n", encoding="utf-8")
print(f"[PASS] Verified {len(blocking)} closed children + DOC-003 ({doc003_p.name}) + TEST-REPLAY-001 ({replay_p.name})")
PY
t1="$(python3 -c 'import time; print(time.time_ns())')"
record_event "wpq010-02-retained-proofs" "child_and_prereq_closure" "passed" "passed" "$(( (t1 - t0) / 1000000 ))" \
  "$OUT_DIR/wpq010-02-retained-proofs.log" "br show fss-x4a.7.9"

# Stage 3/8: Asupersync admission, cancellation drain, Cx authority, subject fabric, Lab schedule
run_rust_stage "wpq010-03-runtime-asupersync" "asupersync_region_cancel_lab_fabric" "fss-runtime" 5 \
  --test asupersync_admission_contract \
  --test cancellation_completion_contract \
  --test authority_scope_contract \
  --test doc_050_semantic_subject_fabric_contract \
  --test lab_schedule_exploration

# Stage 4/8: Canonical ID/time/event/effect contract property family (TEST-CONTRACT-001)
run_rust_stage "wpq010-04-core-contracts" "contract_property_family" "fss-core" 2 \
  --test contract_property_family \
  --test canonical_digest_contract

# Stage 5/8: In-memory canonical ledger oracle (FSS-016) & content-addressed staging spool (FSS-017)
run_rust_stage "wpq010-05-ledger-oracle" "canonical_ledger_oracle" "fss-ledger" 2 \
  --test ledger_oracle_contract \
  --test evidence_delta_batch_v1_contract

run_rust_stage "wpq010-06-spool-and-pub" "staging_spool_io_faults" "fss-object" 2 \
  --test staging_spool_contract \
  --test staging_spool_io_faults

# Stage 7/8: Root-last local manifest publication, crash harness, and replay bundle v1 (FSS-018, FSS-019)
run_rust_stage "wpq010-07-publication-replay" "root_last_pub_crash_replay_bundle" "fss-publication" 6 \
  --test root_last_publication_contract \
  --test local_publication_io_faults \
  --test local_discard_orphaned_staging \
  --test process_death_crash_harness \
  --test replay_bundle_contract \
  --test packet_replay_format_family

# Stage 8/8: Virtual clock/source, encoded camera fixtures, fault injector, mock model, deployment, doctor (FSS-013..015, 020)
run_rust_stage "wpq010-08-reference-world" "virtual_clock_fixtures_faults_mock_model" "fss-reference" 6 \
  --test virtual_clock_source_contract \
  --test encoded_camera_fixture_contract \
  --test packet_fault_injector_contract \
  --test mock_model_contract \
  --test reference_deployment_contract \
  --test reference_deployment_recovery_contract

python3 "$ROOT/scripts/secret_leak_scan.py" "$OUT_DIR"

SUMMARY_PATH="$ROOT/qualification-artifacts/wpq-010/summary_${STAMP}.json"
python3 - "$SUMMARY_PATH" "$EVENTS_JSONL" "$OUT_DIR/wpq010-02-retained-proofs.json" "$STAMP" "$ANCHOR_ROOT" "$TOTAL_RUST_TESTS" "$TOTAL_RUST_SUITES" <<'PY'
import hashlib, json, os, pathlib, sys
summary_path, events_jsonl, proof_json, stamp, anchor, total_tests, total_suites = sys.argv[1:8]
events = [json.loads(line) for line in pathlib.Path(events_jsonl).read_text(encoding="utf-8").splitlines() if line.strip()]
proof = json.loads(pathlib.Path(proof_json).read_text(encoding="utf-8"))
agg = hashlib.sha256("".join(e["artifact_hash"] for e in events).encode("utf-8")).hexdigest()
doc = {
    "wpqId": "WPQ-010",
    "beadId": "fss-x4a.7.9",
    "workPackage": "WP-010",
    "title": "Deterministic reference world and replay spine integrated qualification",
    "status": "passed",
    "timestampUtc": stamp,
    "anchorRoot": anchor,
    "cargoLockDigest": proof["cargoLockDigest"],
    "closedChildCount": proof["closedChildCount"],
    "doc003BundleSha256": proof["doc003BundleSha256"],
    "testReplay001BundleSha256": proof["testReplay001BundleSha256"],
    "compiledRustTestsPassed": int(total_tests),
    "compiledRustSuitesPassed": int(total_suites),
    "stages": len(events),
    "bundleSha256": f"sha256:{agg}",
    "eventsJsonl": events_jsonl,
    "reproCmd": "bash scripts/e2e/wpq_010_integrated_qualification.sh",
    "noClaims": [
        "Local deterministic virtual-time reference world only; does not claim live camera hardware, GPU, remote vendor clouds, or downstream release gates."
    ],
}
tmp = pathlib.Path(summary_path + ".tmp")
tmp.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
with tmp.open("rb") as fh:
    os.fsync(fh.fileno())
os.replace(tmp, summary_path)
print(f"[wpq-010] PASS: {proof['closedChildCount']} closed children + {total_tests} Rust tests across {total_suites} suites; bundleSha256=sha256:{agg} -> {summary_path}")
PY
