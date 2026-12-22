#!/usr/bin/env bash
# SEC-006 (`fss-x4a.1.21.6`) — Tamper Evidence End-to-End Qualification Proof.
#
# Normative requirement (comprehensive plan §21.1):
#   "Canonical manifests, evidence roots, model generations, calibration certificates, and policy
#    generations are content-addressed and hash-linked."
#
# Executes compiled pure-Rust contracts across canonical digests, schema manifests, Merkle epoch
# ledgers, manifest body corruption, provider root integrity, model package pinning, object-graph
# closure, root-last/ledger linkage, custody audit, calibration certificate digests, plus static
# schema-constitution and repository manifest audits.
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
OUT_DIR="$ROOT/qualification-artifacts/sec-006/run_${STAMP}"
mkdir -p "$OUT_DIR"
EVENTS_JSONL="$OUT_DIR/sec_006_events.jsonl"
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
    "seed": "0x5EC00006",
    "schedule_id": "sec-006-deterministic-v1",
    "anchor_root": anchor,
    "authority_scope": "sec-006:tamper-evidence:content-addressed-hash-linked",
    "generations": {"policy": "sec-006.v1", "toolchain": "pinned-nightly"},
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
  echo "[sec-006] Stage ${stage_id} (${phase}): ${pkg} $*"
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
python3 "$ROOT/scripts/schema_validate.py" > "$OUT_DIR/sec006-01-schema-constitution.log" 2>&1
python3 "$ROOT/scripts/unsafe_prohibition_checker.py" --quiet >> "$OUT_DIR/sec006-01-schema-constitution.log" 2>&1
t1="$(python3 -c 'import time; print(time.time_ns())')"
record_event "sec006-01-schema-constitution" "digest_domain_constitution" "passed" "passed" "$(( (t1 - t0) / 1000000 ))" \
  "$OUT_DIR/sec006-01-schema-constitution.log" "python3 scripts/schema_validate.py"

run_rust_stage "sec006-02-core-manifests-and-digests" "canonical_manifests_and_policy_generations" "fss-core" \
  --test canonical_digest_contract \
  --test contract_basis_contract \
  --test durable_format_contract \
  --test schema_source_manifest_v1_contract \
  --test schema_model_package_manifest_v1_contract \
  --test schema_transfer_manifest_v1_contract

run_rust_stage "sec006-03-ledger-merkle-chain" "hash_linked_evidence_ledger" "fss-ledger" \
  --test merkle_property_oracle_contract \
  --test merkle_writer_recovery_contract \
  --test exact_head_receipt_contract \
  --test evidence_delta_batch_v1_contract

run_rust_stage "sec006-04-object-manifest-and-model-pins" "object_and_model_tamper_detection" "fss-object" \
  --test manifest_body_corruption \
  --test provider_root_integrity \
  --test model_package_contract \
  --test fss_127_object_graph_closure_contract

run_rust_stage "sec006-05-publication-roots-and-custody" "root_ledger_linkage_and_audit" "fss-publication" \
  --test root_last_publication_contract \
  --test root_ledger_linkage_contract \
  --test pinned_closure_contract \
  --test custody_audit_contract

run_rust_stage "sec006-06-calibration-certificates" "calibration_certificate_pinning" "fss-twin" \
  --test calibration_gate_contract \
  --test atlas_archive_contract

python3 "$ROOT/scripts/secret_leak_scan.py" "$OUT_DIR"

SUMMARY_PATH="$ROOT/qualification-artifacts/sec-006/summary_${STAMP}.json"
python3 - "$SUMMARY_PATH" "$EVENTS_JSONL" "$STAMP" "$ANCHOR_ROOT" "$TOTAL_RUST_TESTS" "$TOTAL_RUST_SUITES" <<'PY'
import hashlib, json, os, pathlib, sys
summary_path, events_jsonl, stamp, anchor, total_tests, total_suites = sys.argv[1:7]
events = [json.loads(line) for line in pathlib.Path(events_jsonl).read_text(encoding="utf-8").splitlines() if line.strip()]
agg = hashlib.sha256("".join(e["artifact_hash"] for e in events).encode("utf-8")).hexdigest()
doc = {
    "requirementId": "SEC-006",
    "beadId": "fss-x4a.1.21.6",
    "requirement": "Canonical manifests, evidence roots, model generations, calibration certificates, and policy generations are content-addressed and hash-linked.",
    "status": "passed",
    "timestampUtc": stamp,
    "anchorRoot": anchor,
    "compiledRustTestsPassed": int(total_tests),
    "compiledRustSuitesPassed": int(total_suites),
    "stages": len(events),
    "bundleSha256": f"sha256:{agg}",
    "eventsJsonl": events_jsonl,
    "reproCmd": "bash scripts/e2e/sec_006_tamper_evidence.sh",
}
tmp = pathlib.Path(summary_path + ".tmp")
tmp.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
with tmp.open("rb") as fh:
    os.fsync(fh.fileno())
os.replace(tmp, summary_path)
print(f"[sec-006] PASS: {total_tests} compiled Rust tests across {total_suites} suites; bundleSha256=sha256:{agg} -> {summary_path}")
PY
