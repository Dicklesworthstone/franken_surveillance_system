#!/usr/bin/env bash
# TEST-REPLAY-001 (`fss-x4a.28.2`) — Registered Proof Family (Mandatory before GATE-010):
#   "deterministic golden replay and decision fingerprints"
#
# Executes compiled pure-Rust contracts across canonical digests, replay guards, ledger replay
# cursors & oracles, publication replay bundles, reference golden replay & follow replay,
# one-version replay, cold-process CLI replay, plus decision-fingerprint verification and
# static constitutional checks.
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
OUT_DIR="$ROOT/qualification-artifacts/test-replay-001/run_${STAMP}"
mkdir -p "$(dirname "$OUT_DIR")"
mkdir "$OUT_DIR"
EVENTS_JSONL="$OUT_DIR/test_replay_001_events.jsonl"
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
    "seed": "0x2E91A701",
    "schedule_id": "test-replay-001-deterministic-v1",
    "anchor_root": anchor,
    "authority_scope": "test-replay-001:golden-replay-and-decision-fingerprints",
    "generations": {"policy": "test-replay-001.v1", "toolchain": "pinned-nightly"},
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
  echo "[test-replay-001] Stage ${stage_id} (${phase}): ${pkg} $*"
  t0="$(python3 -c 'import time; print(time.time_ns())')"
  "${CARGO_CMD[@]}" test --locked -j 8 -p "$pkg" "$@" > "$log_path" 2>&1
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
python3 -m unittest tests/test_doc_042_decision_fingerprint.py -v > "$OUT_DIR/tr-01-decision-fingerprint.log" 2>&1
python3 "$ROOT/scripts/unsafe_prohibition_checker.py" --quiet >> "$OUT_DIR/tr-01-decision-fingerprint.log" 2>&1
t1="$(python3 -c 'import time; print(time.time_ns())')"
record_event "tr-01-decision-fingerprint" "decision_fingerprint_contract" "passed" "passed" "$(( (t1 - t0) / 1000000 ))" \
  "$OUT_DIR/tr-01-decision-fingerprint.log" "python3 -m unittest tests/test_doc_042_decision_fingerprint.py -v"

run_rust_stage "tr-02-core-digest-and-replay-guard" "canonical_fingerprints" "fss-core" \
  --test canonical_digest_contract \
  --test contract_basis_contract \
  --test effect_replay_guard_contract

run_rust_stage "tr-03-ledger-replay-and-oracle" "ledger_replay_cursor" "fss-ledger" \
  --test current_snapshot_replay_contract \
  --test fss_102_replay_cursor_contract \
  --test ledger_oracle_contract

run_rust_stage "tr-04-publication-replay-bundles" "publication_replay_bundles" "fss-publication" \
  --test replay_bundle_contract \
  --test packet_replay_format_family

run_rust_stage "tr-05-reference-golden-and-follow-replay" "golden_replay_oracle" "fss-reference" \
  --test adapter_replay_contract \
  --test activity_replay_contract \
  --test follow_replay_contract \
  --test fss_199_one_version_replay_contract \
  --test replay_admission_contract \
  --test watch_coverage_golden \
  --test recording_replay_contract

run_rust_stage "tr-06-cli-cold-replay" "cli_replay_processes" "fss-cli" \
  --test archive_replay_process \
  --test replay_dwell_cli \
  --test recording_replay_query_contract \
  -- --test-threads=2

python3 "$ROOT/scripts/secret_leak_scan.py" "$OUT_DIR"

SUMMARY_PATH="$ROOT/qualification-artifacts/test-replay-001/summary_${STAMP}.json"
python3 - "$SUMMARY_PATH" "$EVENTS_JSONL" "$STAMP" "$ANCHOR_ROOT" "$TOTAL_RUST_TESTS" "$TOTAL_RUST_SUITES" <<'PY'
import hashlib, json, os, pathlib, sys
from scripts.gate_010_evidence import publish_summary, recheck
summary_path, events_jsonl, stamp, anchor, total_tests, total_suites = sys.argv[1:7]
events = [json.loads(line) for line in pathlib.Path(events_jsonl).read_text(encoding="utf-8").splitlines() if line.strip()]
agg = hashlib.sha256("".join(e["artifact_hash"] for e in events).encode("utf-8")).hexdigest()
doc = {
    "testFamilyId": "TEST-REPLAY-001",
    "beadId": "fss-x4a.28.2",
    "familyScope": "deterministic golden replay and decision fingerprints",
    "status": "passed",
    "timestampUtc": stamp,
    "anchorRoot": anchor,
    "sourceBasis": recheck(pathlib.Path.cwd(), anchor),
    "compiledRustTestsPassed": int(total_tests),
    "compiledRustSuitesPassed": int(total_suites),
    "stages": len(events),
    "bundleSha256": f"sha256:{agg}",
    "eventsJsonl": events_jsonl,
    "reproCmd": "bash scripts/e2e/test_replay_001.sh",
    "noClaims": [
        "Local deterministic replay and decision-fingerprint proof family; does not claim aggregate GATE-010 completion until all remaining GATE-010 schema and work-package blockers close."
    ],
}
publish_summary(pathlib.Path.cwd(), "test-replay-001", summary_path, doc)
print(f"[test-replay-001] PASS: {total_tests} compiled Rust tests across {total_suites} suites + decision-fingerprint tests; bundleSha256=sha256:{agg} -> {summary_path}")
PY
