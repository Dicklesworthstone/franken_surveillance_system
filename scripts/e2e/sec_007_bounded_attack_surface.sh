#!/usr/bin/env bash
# SEC-007 (`fss-x4a.1.21.7`) — Bounded Attack Surface End-to-End Qualification Proof.
#
# Normative requirement (comprehensive plan §21.1):
#   "Parsers, decoders, adapters, and model runtimes enforce byte, time, memory, task, recursion, and output bounds before accepting input."
#
# Executes compiled pure-Rust contracts across parsers/CLI/envelopes, RTP/packet & container
# demuxers, MJPEG/H.264/H.265 bounded decoders, model tensor/IR quotas & host envelopes,
# plus static zero-unsafe, Asupersync concurrency, and semantic-plane guards.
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
OUT_DIR="$ROOT/qualification-artifacts/sec-007/run_${STAMP}"
mkdir -p "$OUT_DIR"
EVENTS_JSONL="$OUT_DIR/sec_007_events.jsonl"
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
    "seed": "0x5EC00007",
    "schedule_id": "sec-007-deterministic-v1",
    "anchor_root": anchor,
    "authority_scope": "sec-007:bounded-attack-surface:owner-authorized-read-only",
    "generations": {"policy": "sec-007.v1", "toolchain": "pinned-nightly"},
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
  echo "[sec-007] Stage ${stage_id} (${phase}): ${pkg} $*"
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
  echo "[sec-007] Stage ${stage_id} (${phase}): $*"
  t0="$(python3 -c 'import time; print(time.time_ns())')"
  "$@" > "$log_path" 2>&1
  t1="$(python3 -c 'import time; print(time.time_ns())')"
  dur_ms=$(( (t1 - t0) / 1000000 ))
  if [[ -n "$marker" ]] && ! grep -Fq "$marker" "$log_path"; then
    echo "[sec-007] FAIL: missing marker '$marker' in $log_path" >&2
    exit 1
  fi
  record_event "$stage_id" "$phase" "passed" "passed" "$dur_ms" "$log_path" "none" "$*"
}

# Surface 1: Static zero-unsafe, bounded-concurrency (Asupersync), and plane guards
run_static_stage "sec007-01-unsafe-prohibition" "memory_bounds" "[PASS]" \
  python3 "$ROOT/scripts/unsafe_prohibition_checker.py"
run_static_stage "sec007-02-concurrency-guard" "task_bounds" "[PASS]" \
  python3 "$ROOT/scripts/asupersync_concurrency_guard.py"
run_static_stage "sec007-03-semantic-planes" "plane_bounds" "[PASS] Three semantic planes audit passed" \
  python3 "$ROOT/scripts/semantic_plane_checker.py"

# Surface 2: Core budgets, CLI argument/parser/recursion/output bounds
run_rust_stage "sec007-04-core-budget-and-contracts" "budget_and_schema_bounds" "fss-core" \
  --test budget_vector_contract \
  --test contract_property_family
run_rust_stage "sec007-05-cli-parsers-and-output-bounds" "parser_recursion_output_bounds" "fss-cli" \
  --test cli_argument_parsing \
  --test imp_fmd_span_001_contract \
  --test compact_envelope_tests

# Surface 3: Packet/wire adapters & container demuxers
run_rust_stage "sec007-06-packet-wire-and-gauntlet" "adapter_packet_bounds" "fss-packet" \
  --test wire_contract \
  --test scope_contract \
  --test malformed_media_gauntlet
run_rust_stage "sec007-07-container-demux-gauntlet" "container_parser_bounds" "fss-container" \
  --test demux_malformed_gauntlet \
  --test probe_malformed_gauntlet \
  --test malformed_media_gauntlet

# Surface 4: Pure-Rust codec decoders (MJPEG, H.264, H.265)
run_rust_stage "sec007-08-mjpeg-decoder-bounds" "codec_decoder_bounds" "fss-codec-mjpeg" \
  --test fss_125_adversarial_corpus_minimizer
run_rust_stage "sec007-09-h264-decoder-bounds" "codec_decoder_bounds" "fss-codec-h264" \
  --test bounded_decode_engine_contract
run_rust_stage "sec007-10-h265-decoder-bounds" "codec_decoder_bounds" "fss-codec-h265" \
  --test bounded_decode_engine_contract

# Surface 5: Model runtimes, tensor allocations, quotas & reference media/model host envelopes
run_rust_stage "sec007-11-tensor-resource-envelopes" "model_memory_bounds" "fss-tensor" \
  --test buffer_accounting_contract \
  --test model_inv_008_hard_resource_envelopes \
  --test test_model_host_001_proof_family
run_rust_stage "sec007-12-model-ir-quotas" "model_time_memory_bounds" "fss-model-ir" \
  --test quotas_family \
  --test invocation_property_family
run_rust_stage "sec007-13-reference-malformed-and-model-host" "integrated_adapter_model_bounds" "fss-reference" \
  --test test_media_malformed_001_proof_family \
  --test test_model_host_001_proof_family

python3 "$ROOT/scripts/secret_leak_scan.py" "$OUT_DIR"

SUMMARY_PATH="$ROOT/qualification-artifacts/sec-007/summary_${STAMP}.json"
python3 - "$SUMMARY_PATH" "$OUT_DIR" "$EVENTS_JSONL" "$STAMP" "$ANCHOR_ROOT" "$TOTAL_RUST_TESTS" "$TOTAL_RUST_SUITES" <<'PY'
import hashlib, json, os, pathlib, sys
summary_path, out_dir, events_jsonl, stamp, anchor, total_tests, total_suites = sys.argv[1:8]
events = [json.loads(line) for line in pathlib.Path(events_jsonl).read_text(encoding="utf-8").splitlines() if line.strip()]
agg = hashlib.sha256("".join(e["artifact_hash"] for e in events).encode("utf-8")).hexdigest()
doc = {
    "requirementId": "SEC-007",
    "beadId": "fss-x4a.1.21.7",
    "requirement": "Parsers, decoders, adapters, and model runtimes enforce byte, time, memory, task, recursion, and output bounds before accepting input.",
    "status": "passed",
    "timestampUtc": stamp,
    "anchorRoot": anchor,
    "compiledRustTestsPassed": int(total_tests),
    "compiledRustSuitesPassed": int(total_suites),
    "stages": len(events),
    "bundleSha256": f"sha256:{agg}",
    "eventsJsonl": events_jsonl,
    "reproCmd": "bash scripts/e2e/sec_007_bounded_attack_surface.sh",
}
tmp = pathlib.Path(summary_path + ".tmp")
tmp.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
with tmp.open("rb") as fh:
    os.fsync(fh.fileno())
os.replace(tmp, summary_path)
print(f"[sec-007] PASS: {total_tests} compiled Rust tests across {total_suites} suites + 3 static guards; bundleSha256=sha256:{agg} -> {summary_path}")
PY
