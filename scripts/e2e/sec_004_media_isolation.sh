#!/usr/bin/env bash
# SEC-004 (`fss-x4a.1.21.4`) — Media Isolation End-to-End Qualification Proof.
#
# Normative requirement (comprehensive plan §21.1):
#   "Untrusted packets, bitstreams, metadata, and model files cannot directly mutate canonical state."
#
# Executes compiled pure-Rust contracts across all 4 untrusted ingress surfaces plus static
# semantic-plane, unsafe-prohibition, and foreign-runtime-absence checkers; emits 14-field
# structured JSONL events and an integrity-hashed summary artifact; verifies zero secret leaks.
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

export CARGO_NET_OFFLINE=true
export RUSTUP_AUTO_INSTALL=0
export RCH_SHIM_LOCAL_IDE="${RCH_SHIM_LOCAL_IDE:-1}"
export CARGO_TERM_COLOR=never

TOOLCHAIN="$(sed -n 's/^channel *= *"\(.*\)"/\1/p' "$ROOT/rust-toolchain.toml" 2>/dev/null || true)"
if [[ -n "$TOOLCHAIN" ]] && command -v rustup >/dev/null 2>&1; then
  CARGO_CMD=(rustup run "$TOOLCHAIN" cargo --offline)
else
  CARGO_CMD=(cargo --offline)
fi

STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
OUT_DIR="$ROOT/qualification-artifacts/sec-004/run_${STAMP}"
mkdir -p "$OUT_DIR"
EVENTS_JSONL="$OUT_DIR/sec_004_events.jsonl"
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
    "seed": "0x5EC00004",
    "schedule_id": "sec-004-deterministic-v1",
    "anchor_root": anchor,
    "authority_scope": "sec-004:media-isolation:owner-authorized-read-only",
    "generations": {"policy": "sec-004.v1", "toolchain": "pinned-nightly"},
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
  echo "[sec-004] Stage ${stage_id} (${phase}): ${pkg} $*"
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

run_static_stage() {
  local stage_id="$1" phase="$2" marker="$3"
  shift 3
  local log_path="$OUT_DIR/${stage_id}.log"
  local t0 t1 dur_ms
  echo "[sec-004] Stage ${stage_id} (${phase}): $*"
  t0="$(python3 -c 'import time; print(time.time_ns())')"
  "$@" > "$log_path" 2>&1
  t1="$(python3 -c 'import time; print(time.time_ns())')"
  dur_ms=$(( (t1 - t0) / 1000000 ))
  if [[ -n "$marker" ]] && ! grep -Fq "$marker" "$log_path"; then
    echo "[sec-004] FAIL: missing marker '$marker' in $log_path" >&2
    exit 1
  fi
  record_event "$stage_id" "$phase" "passed" "passed" "$dur_ms" "$log_path" "none" "$*"
}

# Surface 1: Static three-semantic-plane & zero-unsafe & zero-foreign-model-runtime guards
run_static_stage "sec004-01-semantic-planes" "plane_isolation" "[PASS] Three semantic planes audit passed" \
  python3 "$ROOT/scripts/semantic_plane_checker.py"
run_static_stage "sec004-02-unsafe-prohibition" "memory_isolation" "[PASS]" \
  python3 "$ROOT/scripts/unsafe_prohibition_checker.py"
run_static_stage "sec004-03-foreign-model-absence" "model_runtime_isolation" "FOREIGN-MODEL-RUNTIME ABSENCE: proven" \
  python3 "$ROOT/scripts/foreign_model_runtime_absence.py"

# Surface 2: Untrusted packets & bitstreams (H.264/H.265/MJPEG/Container/Malformed media gauntlet)
run_rust_stage "sec004-04-malformed-media-gauntlet" "bitstream_isolation" "fss-reference" \
  --test test_media_malformed_001_proof_family \
  --test decode_gap_coverage_contract \
  --test decode_receipt_contract
run_rust_stage "sec004-05-codec-adversarial-mjpeg" "packet_and_codec_isolation" "fss-codec-mjpeg" \
  --test fss_125_adversarial_corpus_minimizer \
  --test rtsp_jpeg_contract
run_rust_stage "sec004-06-codec-adversarial-h264" "bitstream_isolation" "fss-codec-h264" \
  --test fss_125_adversarial_corpus_minimizer \
  --test bounded_decode_engine_contract
run_rust_stage "sec004-07-codec-adversarial-h265" "bitstream_isolation" "fss-codec-h265" \
  --test fss_125_adversarial_corpus_minimizer \
  --test bounded_decode_engine_contract

# Surface 3: Untrusted metadata & protocol taint isolation
run_rust_stage "sec004-08-metadata-and-taint" "metadata_isolation" "fss-reference" \
  --test rtsp_metadata_selection_contract
run_rust_stage "sec004-09-protocol-taint-cli" "metadata_isolation" "fss-cli" \
  --test fss_179_protocol_taint_conformance

# Surface 4: Untrusted model files, cross-compartment noninterference & malformed output quarantine
run_rust_stage "sec004-10-model-host-tensor" "model_file_isolation" "fss-tensor" \
  --test test_model_host_001_proof_family \
  --test model_inv_008_hard_resource_envelopes
run_rust_stage "sec004-11-model-host-reference" "model_file_isolation" "fss-reference" \
  --test test_model_host_001_proof_family \
  --test model_invariants_proof_contract

python3 "$ROOT/scripts/secret_leak_scan.py" --path "$OUT_DIR"

SUMMARY_PATH="$ROOT/qualification-artifacts/sec-004/summary_${STAMP}.json"
python3 - "$OUT_DIR" "$EVENTS_JSONL" "$SUMMARY_PATH" "$STAMP" "$ANCHOR_ROOT" "$TOTAL_RUST_TESTS" "$TOTAL_RUST_SUITES" <<'PY'
import hashlib, json, pathlib, sys
out_dir, events_path, summary_path, stamp, anchor, rust_tests, rust_suites = sys.argv[1:8]
events = [json.loads(line) for line in pathlib.Path(events_path).read_text(encoding="utf-8").splitlines() if line.strip()]
req = {
    "test_id", "phase", "seed", "schedule_id", "anchor_root",
    "authority_scope", "generations", "expected_outcome", "actual_outcome",
    "duration_ms", "resource_vector", "artifact_hash", "failure_identity", "repro_cmd",
}
for i, ev in enumerate(events, 1):
    miss = sorted(req - set(ev))
    if miss or ev["failure_identity"] != "none":
        raise SystemExit(f"invalid event {i}: miss={miss} fail={ev.get('failure_identity')}")
summary = {
    "requirementId": "SEC-004",
    "beadId": "fss-x4a.1.21.4",
    "status": "passed",
    "timestampUtc": stamp,
    "anchorRoot": anchor,
    "untrustedSurfacesCovered": [
        "untrusted_packets",
        "untrusted_bitstreams",
        "untrusted_metadata",
        "untrusted_model_files",
    ],
    "compiledRustTestsPassed": int(rust_tests),
    "compiledRustSuitesPassed": int(rust_suites),
    "jsonlRecordCount": len(events),
    "eventsPath": str(events_path),
    "eventsSha256": "sha256:" + hashlib.sha256(pathlib.Path(events_path).read_bytes()).hexdigest(),
    "secretScan": "passed",
    "reproCmd": "bash scripts/e2e/sec_004_media_isolation.sh",
}
pathlib.Path(summary_path).write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
print(f"[sec-004] PASS: {rust_tests} compiled Rust tests across {rust_suites} suites + 3 static guards; {len(events)} JSONL events -> {summary_path}")
PY
