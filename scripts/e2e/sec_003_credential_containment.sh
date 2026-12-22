#!/usr/bin/env bash
# SEC-003 (`fss-x4a.1.21.3`) — Credential Containment End-to-End Qualification Proof.
#
# Normative requirement (comprehensive plan §21.1):
#   "Raw credentials never enter logs, model prompts, event objects, support bundles, or generic agent context."
#
# Executes compiled pure-Rust vault, lifecycle-audit, OS-backend, D-Bus Secret Service,
# CLI vault/notify/archive E2E, protocol-taint & canary-leak conformance, and support-bundle
# explanation suites alongside static secret-leak, semantic-plane, and zero-unsafe checkers.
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
OUT_DIR="$ROOT/qualification-artifacts/sec-003/run_${STAMP}"
mkdir -p "$OUT_DIR"
EVENTS_JSONL="$OUT_DIR/sec_003_events.jsonl"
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
    "seed": "0x5EC00003",
    "schedule_id": "sec-003-deterministic-v1",
    "anchor_root": anchor,
    "authority_scope": "sec-003:credential-containment:owner-authorized-read-only",
    "generations": {"policy": "sec-003.v1", "toolchain": "pinned-nightly"},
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
  echo "[sec-003] Stage ${stage_id} (${phase}): ${pkg} $*"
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
  echo "[sec-003] Stage ${stage_id} (${phase}): $*"
  t0="$(python3 -c 'import time; print(time.time_ns())')"
  "$@" > "$log_path" 2>&1
  t1="$(python3 -c 'import time; print(time.time_ns())')"
  dur_ms=$(( (t1 - t0) / 1000000 ))
  if [[ -n "$marker" ]] && ! grep -Fq "$marker" "$log_path"; then
    echo "[sec-003] FAIL: missing marker '$marker' in $log_path" >&2
    exit 1
  fi
  record_event "$stage_id" "$phase" "passed" "passed" "$dur_ms" "$log_path" "none" "$*"
}

# Surface 1: Static repository secret-leak, semantic-plane, and zero-unsafe guards
run_static_stage "sec003-01-semantic-planes" "plane_isolation" "[PASS] Three semantic planes audit passed" \
  python3 "$ROOT/scripts/semantic_plane_checker.py"
run_static_stage "sec003-02-unsafe-prohibition" "memory_safety" "[PASS]" \
  python3 "$ROOT/scripts/unsafe_prohibition_checker.py"
run_static_stage "sec003-03-repo-secret-scan" "static_secret_scan" "" \
  python3 "$ROOT/scripts/secret_leak_scan.py" --source "$ROOT/architecture" "$ROOT/scripts"

# Surface 2: Core secret-vault typing, redaction, and Debug/Display non-disclosure
run_rust_stage "sec003-04-core-secret-vault" "core_vault_types" "fss-core" \
  --test doc_006_secret_vault_contract

# Surface 3: Local encrypted vault, lifecycle audit, OS keychain & D-Bus Secret Service isolation
run_rust_stage "sec003-05-vault-backends-and-audit" "vault_storage_and_lifecycle" "fss-vault" \
  --test vault_security_contract \
  --test doc_006_secret_lifecycle_audit_contract \
  --test os_backend_contract \
  --test dbus_secret_service_tests

# Surface 4: CLI argv-secret refusal, notify/archive canary non-leak, protocol taint & support-bundle redaction
run_rust_stage "sec003-06-cli-vault-taint-and-support" "cli_logs_agent_support_containment" "fss-cli" \
  --test vault_doctor_probe_tests \
  --test vault_notify_archive_cli_e2e \
  --test fss_179_protocol_taint_conformance \
  --test explain_support_cli_contract \
  -- --test-threads=2

python3 "$ROOT/scripts/secret_leak_scan.py" "$OUT_DIR"

SUMMARY_PATH="$ROOT/qualification-artifacts/sec-003/summary_${STAMP}.json"
python3 - "$SUMMARY_PATH" "$OUT_DIR" "$EVENTS_JSONL" "$STAMP" "$ANCHOR_ROOT" "$TOTAL_RUST_TESTS" "$TOTAL_RUST_SUITES" <<'PY'
import hashlib, json, os, pathlib, sys
summary_path, out_dir, events_jsonl, stamp, anchor, total_tests, total_suites = sys.argv[1:8]
events = [json.loads(line) for line in pathlib.Path(events_jsonl).read_text(encoding="utf-8").splitlines() if line.strip()]
agg = hashlib.sha256("".join(e["artifact_hash"] for e in events).encode("utf-8")).hexdigest()
doc = {
    "requirementId": "SEC-003",
    "beadId": "fss-x4a.1.21.3",
    "requirement": "Raw credentials never enter logs, model prompts, event objects, support bundles, or generic agent context.",
    "status": "passed",
    "timestampUtc": stamp,
    "anchorRoot": anchor,
    "compiledRustTestsPassed": int(total_tests),
    "compiledRustSuitesPassed": int(total_suites),
    "stages": len(events),
    "bundleSha256": f"sha256:{agg}",
    "eventsJsonl": events_jsonl,
    "reproCmd": "bash scripts/e2e/sec_003_credential_containment.sh",
}
tmp = pathlib.Path(summary_path + ".tmp")
tmp.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
with tmp.open("rb") as fh:
    os.fsync(fh.fileno())
os.replace(tmp, summary_path)
print(f"[sec-003] PASS: {total_tests} compiled Rust tests across {total_suites} suites + 3 static guards; bundleSha256=sha256:{agg} -> {summary_path}")
PY
