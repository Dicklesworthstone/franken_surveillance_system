#!/usr/bin/env bash
# WPQ-100 (`fss-x4a.16.8`) — WP-100 Event, Policy, and Effect Spine Integrated Qualification.
#
# Synthesizes and verifies:
#   1. All 10 blocking child beads of WPQ-100 (`fss-x4a.16.1..7`, `.9`, `.10`, `.11`) closed.
#   2. Retained passing summaries for FUSION-CALIBRATION-001, FSS-084..087, and
#      PRIVACY-FAMILIARITY-001.
#   3. Live static zero-unsafe & semantic-plane constitutional guards.
#   4. Live compiled pure-Rust vertical execution across event evidence graph/revisions,
#      belief intervals & contradictions, calibrated sequential fusion, verifier independence,
#      temporal verifier, anonymous household familiarity, prepared alerts & provider adapter,
#      lost-ACK/duplicate-alert reconciliation, and operator adjudication/feedback.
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
OUT_DIR="$ROOT/qualification-artifacts/wpq-100/run_${STAMP}"
mkdir -p "$OUT_DIR"
EVENTS_JSONL="$OUT_DIR/wpq_100_events.jsonl"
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
    "seed": "0x00100100",
    "schedule_id": "wpq-100-integrated-v1",
    "anchor_root": anchor,
    "authority_scope": "wpq-100:event-policy-and-effect-spine",
    "generations": {"work_package": "WP-100", "toolchain": "pinned-nightly"},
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
  echo "[wpq-100] Stage ${stage_id} (${phase}): ${pkg} $*"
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

echo "[wpq-100] Stage 1/6: Static zero-unsafe & semantic-plane guards"
t0="$(python3 -c 'import time; print(time.time_ns())')"
python3 "$ROOT/scripts/unsafe_prohibition_checker.py" --quiet > "$OUT_DIR/wpq100-01-static.log" 2>&1
python3 "$ROOT/scripts/semantic_plane_checker.py" >> "$OUT_DIR/wpq100-01-static.log" 2>&1
t1="$(python3 -c 'import time; print(time.time_ns())')"
record_event "wpq100-01-static" "constitutional_guards" "passed" "passed" "$(( (t1 - t0) / 1000000 ))" \
  "$OUT_DIR/wpq100-01-static.log" "python3 scripts/semantic_plane_checker.py"

echo "[wpq-100] Stage 2/6: Verify all 10 blocking children closed + retained child proofs intact"
t0="$(python3 -c 'import time; print(time.time_ns())')"
br show fss-x4a.16.8 --format json > "$OUT_DIR/wpq100_bead_snapshot.json"
python3 - "$ROOT" "$OUT_DIR/wpq100_bead_snapshot.json" "$OUT_DIR/wpq100-02-retained-proofs.json" > "$OUT_DIR/wpq100-02-retained-proofs.log" 2>&1 <<'PY'
import hashlib, json, pathlib, subprocess, sys
root = pathlib.Path(sys.argv[1])
snap = json.loads(pathlib.Path(sys.argv[2]).read_text(encoding="utf-8"))[0]
out_json = pathlib.Path(sys.argv[3])
blocking = [d for d in snap.get("dependencies", []) if d.get("dependency_type") == "blocks"]
open_blockers = [f"{d['id']} ({d.get('status')})" for d in blocking if d.get("status") != "closed"]
if open_blockers:
    raise SystemExit(f"WPQ-100 has open blocking children: {open_blockers}")
head = "git:" + subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root, text=True).strip()
lock_digest = "sha256:" + hashlib.sha256((root / "Cargo.lock").read_bytes()).hexdigest()
proofs = {}
for slug in [
    "fusion-calibration-001",
    "fss-084",
    "fss-085",
    "fss-086",
    "fss-087",
    "privacy-familiarity-001",
]:
    matches = []
    for p in sorted((root / "qualification-artifacts" / slug).glob("summary_*.json")):
        doc = json.loads(p.read_text(encoding="utf-8"))
        if doc.get("status") == "passed":
            matches.append((p, doc))
    if not matches:
        raise SystemExit(f"missing passing retained summary for {slug}")
    p, doc = matches[-1]
    proofs[slug] = {"path": str(p.relative_to(root)), "bundleSha256": doc["bundleSha256"]}
payload = {
    "closedChildCount": len(blocking),
    "head": head,
    "cargoLockDigest": lock_digest,
    "retainedChildProofs": proofs,
}
out_json.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
print(f"[PASS] Verified {len(blocking)} closed children + {len(proofs)} retained WP-100 proof bundles")
PY
t1="$(python3 -c 'import time; print(time.time_ns())')"
record_event "wpq100-02-retained-proofs" "child_closure_and_proofs" "passed" "passed" "$(( (t1 - t0) / 1000000 ))" \
  "$OUT_DIR/wpq100-02-retained-proofs.log" "br show fss-x4a.16.8"

run_rust_stage "wpq100-03-core-event-effect-familiarity" "event_belief_effect_familiarity" "fss-core" 5 \
  --test event_revision_contract \
  --test event_store_contract \
  --test effect_schema_contract \
  --test effect_replay_guard_contract \
  --test privacy_familiarity_001_contract

run_rust_stage "wpq100-04-fusion-calibration" "sequential_fusion_ablation" "fss-fusion" 2 \
  --test fusion_contract \
  --test ablation_contract

run_rust_stage "wpq100-05-reference-policy-alerts" "policy_alert_reconciliation" "fss-reference" 5 \
  --test calibrated_policy_coverage_contract \
  --test alert_operation_status_contract \
  --test durable_effect_contract \
  --test alert_reconciliation_contract \
  --test effect_plane_contract

run_rust_stage "wpq100-06-cli-event-alert-feedback" "cli_alert_feedback_familiarity" "fss-cli" 3 \
  --test alert_lifecycle_cli \
  --test agent_effect_cli_contract \
  --test recorded_event_cli_contract \
  -- --test-threads=2

python3 "$ROOT/scripts/secret_leak_scan.py" "$OUT_DIR"

SUMMARY_PATH="$ROOT/qualification-artifacts/wpq-100/summary_${STAMP}.json"
python3 - "$SUMMARY_PATH" "$EVENTS_JSONL" "$OUT_DIR/wpq100-02-retained-proofs.json" "$STAMP" "$ANCHOR_ROOT" "$TOTAL_RUST_TESTS" "$TOTAL_RUST_SUITES" <<'PY'
import hashlib, json, os, pathlib, sys
summary_path, events_jsonl, proof_json, stamp, anchor, total_tests, total_suites = sys.argv[1:8]
events = [json.loads(l) for l in pathlib.Path(events_jsonl).read_text(encoding="utf-8").splitlines() if l.strip()]
proof = json.loads(pathlib.Path(proof_json).read_text(encoding="utf-8"))
agg = hashlib.sha256("".join(e["artifact_hash"] for e in events).encode("utf-8")).hexdigest()
doc = {
    "wpqId": "WPQ-100",
    "beadId": "fss-x4a.16.8",
    "workPackage": "WP-100",
    "title": "Event, policy, and effect spine integrated qualification",
    "status": "passed",
    "timestampUtc": stamp,
    "anchorRoot": anchor,
    "cargoLockDigest": proof["cargoLockDigest"],
    "closedChildCount": proof["closedChildCount"],
    "retainedChildProofs": proof["retainedChildProofs"],
    "compiledRustTestsPassed": int(total_tests),
    "compiledRustSuitesPassed": int(total_suites),
    "stages": len(events),
    "bundleSha256": f"sha256:{agg}",
    "eventsJsonl": events_jsonl,
    "reproCmd": "bash scripts/e2e/wpq_100_integrated_qualification.sh",
    "noClaims": [
        "Deterministic local event/policy/effect qualification; does not claim aggregate GATE-060 until DEC-ALERT-REVIEW-001, DEC-FRAME-SAMPLE-001, and DEC-COGNITION-DEPTH-001 pass."
    ],
}
tmp = pathlib.Path(summary_path + ".tmp")
tmp.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
with tmp.open("rb") as fh:
    os.fsync(fh.fileno())
os.replace(tmp, summary_path)
print(f"[wpq-100] PASS: {proof['closedChildCount']} closed children + {total_tests} Rust tests across {total_suites} suites; bundleSha256=sha256:{agg} -> {summary_path}")
PY
