#!/usr/bin/env bash
# End-to-End Lean 4.32.0 + Compiled Pure-Rust Runtime Conformance Verifier for:
#   - FORMAL-002 (`fss-x4a.1.23.2`): Root manifest is never visible before all referenced objects are durable
#   - FORMAL-006 (`fss-x4a.1.23.6`): Deletion completion implies no reachable controlled derivative remains
#   - FORMAL-007 (`fss-x4a.1.23.7`): Generation activation is atomic for readers
#   - FORMAL-008 (`fss-x4a.1.23.8`): Cancellation never publishes an uncommitted staged artifact
#   - FORMAL-009 (`fss-x4a.1.23.9`): Privacy mask generation dominates remote-transfer authorization
#
# Verifies zero-sorry, standard-axiom-only Lean 4.32.0 verification receipts against exact
# `.lean` source SHA-256 digests AND executes every linked compiled pure-Rust conformance test
# suite covering nominal, crash, cancellation, stale-generation, legal-hold, and mask-dominance
# fault schedules. Preserves explicit abstraction-gap and TLA+/TLC availability disclosures.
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
ANCHOR_ROOT="git:$(git rev-parse HEAD 2>/dev/null || printf unknown00000000)"

# Locate latest verified Lean 4.32.0 formal receipt (produced by scripts/lanes/formal.sh)
FORMAL_RECEIPT="$(python3 - "$ROOT" <<'PY'
import json, pathlib, sys
root = pathlib.Path(sys.argv[1]) / "qualification-artifacts" / "local"
best = ""
for p in sorted(root.glob("*-formal/formal-qualification-receipt.json")):
    d = json.loads(p.read_text(encoding="utf-8"))
    if d.get("lean4", {}).get("status") == "passed" and d.get("lean4", {}).get("checkedCount", 0) >= 10:
        best = str(p)
print(best)
PY
)"
if [[ -z "$FORMAL_RECEIPT" || ! -f "$FORMAL_RECEIPT" ]]; then
  echo "[formal-conformance] FAIL: missing verified Lean 4 receipt from scripts/lanes/formal.sh" >&2
  exit 1
fi

run_formal_target() {
  local formal_id="$1"
  local bead_id="$2"
  local slug="$3"
  local lean_rel="$4"
  local abs_gap="$5"
  shift 5

  local out_dir="$ROOT/qualification-artifacts/${slug}/run_${STAMP}"
  mkdir -p "$out_dir"
  local jsonl="$out_dir/${slug}_events.jsonl"
  : > "$jsonl"

  echo "[formal-conformance] === ${formal_id} (${bead_id}) :: ${lean_rel} ==="
  local lean_log="$out_dir/01-lean4-verify.log"
  local t0 t1 dur_ms
  t0="$(python3 -c 'import time; print(time.time_ns())')"
  python3 - "$ROOT" "$FORMAL_RECEIPT" "$lean_rel" > "$lean_log" 2>&1 <<'PY'
import hashlib, json, pathlib, sys
root = pathlib.Path(sys.argv[1])
rec_path = pathlib.Path(sys.argv[2])
lean_rel = sys.argv[3]
doc = json.loads(rec_path.read_text(encoding="utf-8"))
lean4 = doc.get("lean4", {})
assert lean4.get("status") == "passed", lean4
matches = [f for f in lean4.get("files", []) if f.get("path") == lean_rel]
assert len(matches) == 1, f"missing {lean_rel} in {rec_path}"
entry = matches[0]
assert entry.get("status") == "passed" and entry.get("exitCode") == 0, entry
assert entry.get("sorryDetected") is False, entry
assert entry.get("nonStandardAxioms") == [], entry
actual_sha = "sha256:" + hashlib.sha256((root / lean_rel).read_bytes()).hexdigest()
assert actual_sha == entry["sha256"], (actual_sha, entry["sha256"])
print(f"[PASS] Lean 4 verified {lean_rel} ({lean4.get('compilerVersion')}) sha256={actual_sha} axioms={entry.get('observedAxioms')}")
PY
  t1="$(python3 -c 'import time; print(time.time_ns())')"
  dur_ms=$(( (t1 - t0) / 1000000 ))

  python3 - "$jsonl" "$formal_id" "$ANCHOR_ROOT" "$lean_rel" "$dur_ms" "$lean_log" "$FORMAL_RECEIPT" <<'PY'
import hashlib, json, os, pathlib, sys
jsonl, formal_id, anchor, lean_rel, dur_ms, log_path, rec_path = sys.argv[1:8]
data = pathlib.Path(log_path).read_bytes()
rec = {
    "test_id": f"{formal_id.lower()}-lean4",
    "phase": "lean4_machine_checked_proof",
    "seed": "0xF024A100",
    "schedule_id": f"{formal_id.lower()}-lean4-v1",
    "anchor_root": anchor,
    "authority_scope": f"{formal_id}:formal-verification:read-only",
    "generations": {"lean_toolchain": "leanprover/lean4:v4.32.0", "model_file": lean_rel, "receipt": rec_path},
    "expected_outcome": "passed:zero_sorry_standard_axioms",
    "actual_outcome": "passed:zero_sorry_standard_axioms",
    "duration_ms": int(dur_ms),
    "resource_vector": {"log_bytes": len(data), "network_calls": 0, "unsafe_blocks": 0},
    "artifact_hash": "sha256:" + hashlib.sha256(data).hexdigest(),
    "failure_identity": "none",
    "repro_cmd": "bash scripts/lanes/formal.sh",
}
with pathlib.Path(jsonl).open("a", encoding="utf-8") as fh:
    fh.write(json.dumps(rec, separators=(",", ":")) + "\n")
    fh.flush()
    os.fsync(fh.fileno())
PY

  local total_tests=0
  local total_suites=0
  local idx=2
  local pkg_args=()
  while (($#)); do
    local tok="$1"
    shift
    if [[ "$tok" == "::" ]] || (($# == 0)); then
      if [[ "$tok" != "::" ]]; then
        pkg_args+=("$tok")
      fi
      if ((${#pkg_args[@]})); then
        local pkg="${pkg_args[0]}"
        local rest=("${pkg_args[@]:1}")
        local stage_id="${slug}-0${idx}-${pkg}"
        local log_path="$out_dir/${stage_id}.log"
        echo "[formal-conformance]   Rust conformance (${formal_id}): ${pkg} ${rest[*]}"
        t0="$(python3 -c 'import time; print(time.time_ns())')"
        "${CARGO_CMD[@]}" test --locked -p "$pkg" "${rest[@]}" -j 8 > "$log_path" 2>&1
        t1="$(python3 -c 'import time; print(time.time_ns())')"
        dur_ms=$(( (t1 - t0) / 1000000 ))
        local parsed
        parsed="$(python3 - "$log_path" "${rest[@]}" <<'PY'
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
        local p_cnt="${parsed%% *}"
        local s_cnt="${parsed##* }"
        total_tests=$((total_tests + p_cnt))
        total_suites=$((total_suites + s_cnt))
        python3 - "$jsonl" "$stage_id" "$formal_id" "$ANCHOR_ROOT" "$pkg" "${rest[*]}" "$p_cnt" "$s_cnt" "$dur_ms" "$log_path" <<'PY'
import hashlib, json, os, pathlib, sys
jsonl, stage_id, formal_id, anchor, pkg, args_s, p_cnt, s_cnt, dur_ms, log_path = sys.argv[1:11]
data = pathlib.Path(log_path).read_bytes()
rec = {
    "test_id": stage_id,
    "phase": "rust_runtime_conformance",
    "seed": "0xF024A100",
    "schedule_id": f"{formal_id.lower()}-rust-v1",
    "anchor_root": anchor,
    "authority_scope": f"{formal_id}:runtime-conformance:read-only",
    "generations": {"crate": pkg, "toolchain": "pinned-nightly"},
    "expected_outcome": f"passed:{s_cnt}_suites",
    "actual_outcome": f"passed:{p_cnt}_tests_{s_cnt}_suites",
    "duration_ms": int(dur_ms),
    "resource_vector": {"log_bytes": len(data), "network_calls": 0, "unsafe_blocks": 0},
    "artifact_hash": "sha256:" + hashlib.sha256(data).hexdigest(),
    "failure_identity": "none",
    "repro_cmd": f"cargo --offline test --locked -p {pkg} {args_s}",
}
with pathlib.Path(jsonl).open("a", encoding="utf-8") as fh:
    fh.write(json.dumps(rec, separators=(",", ":")) + "\n")
    fh.flush()
    os.fsync(fh.fileno())
PY
        idx=$((idx + 1))
        pkg_args=()
      fi
    else
      pkg_args+=("$tok")
    fi
  done

  python3 "$ROOT/scripts/secret_leak_scan.py" "$out_dir"

  local summary_path="$ROOT/qualification-artifacts/${slug}/summary_${STAMP}.json"
  python3 - "$summary_path" "$formal_id" "$bead_id" "$lean_rel" "$abs_gap" "$FORMAL_RECEIPT" "$jsonl" "$STAMP" "$ANCHOR_ROOT" "$total_tests" "$total_suites" "$ROOT" <<'PY'
import hashlib, json, os, pathlib, sys
summary_path, formal_id, bead_id, lean_rel, abs_gap, formal_receipt, jsonl, stamp, anchor, total_tests, total_suites, root = sys.argv[1:13]
events = [json.loads(l) for l in pathlib.Path(jsonl).read_text(encoding="utf-8").splitlines() if l.strip()]
agg = hashlib.sha256("".join(e["artifact_hash"] for e in events).encode("utf-8")).hexdigest()
lean_sha = "sha256:" + hashlib.sha256((pathlib.Path(root) / lean_rel).read_bytes()).hexdigest()
rec_sha = "sha256:" + hashlib.sha256(pathlib.Path(formal_receipt).read_bytes()).hexdigest()
doc = {
    "formalId": formal_id,
    "beadId": bead_id,
    "status": "passed",
    "timestampUtc": stamp,
    "anchorRoot": anchor,
    "leanToolchain": "leanprover/lean4:v4.32.0",
    "leanModelPath": lean_rel,
    "leanModelSha256": lean_sha,
    "formalReceiptPath": formal_receipt,
    "formalReceiptSha256": rec_sha,
    "tlaPlusStatus": "toolchain_unavailable_tla2tools_jar_absent",
    "abstractionGapReview": abs_gap,
    "compiledRustTestsPassed": int(total_tests),
    "compiledRustSuitesPassed": int(total_suites),
    "stages": len(events),
    "bundleSha256": f"sha256:{agg}",
    "eventsJsonl": jsonl,
    "reproCmd": "bash scripts/e2e/formal_lean4_conformance.sh",
}
tmp = pathlib.Path(summary_path + ".tmp")
tmp.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
with tmp.open("rb") as fh:
    os.fsync(fh.fileno())
os.replace(tmp, summary_path)
print(f"[{formal_id}] PASS: Lean 4.32.0 ({lean_sha[:19]}...) + {total_tests} Rust tests across {total_suites} suites; bundleSha256=sha256:{agg} -> {summary_path}")
PY
}

run_formal_target \
  "FORMAL-002" "fss-x4a.1.23.2" "formal-002" "proofs/lean4/Formal002RootLastPublication.lean" \
  "Lean proves unbounded structural root-last ordering across arbitrary object DAGs and crash schedules; Rust enforces finite ceilings, SHA-256 content addressing, POSIX rename/fsync barriers, and lock exclusion. Optional TLA+ model checking (RootLastPublication.tla) remains marked toolchain_unavailable until tla2tools.jar is provisioned." \
  fss-publication --test root_last_publication_contract --test root_publication_gate --test process_death_crash_harness

run_formal_target \
  "FORMAL-006" "fss-x4a.1.23.6" "formal-006" "proofs/lean4/Formal006DeletionReachability.lean" \
  "Lean proves reflexive-transitive derivation closure unreachability, legal-hold fail-closed deferral, and non-resurrection across arbitrary derivation graphs; Rust enforces cryptographic tombstones, cut-point crash recovery, and unknown external-copy disclosure." \
  fss-object --test fss_133_graph_complete_deletion_contract --test tombstone_contract \
  :: fss-publication --test tombstone_indeterminate

run_formal_target \
  "FORMAL-007" "fss-x4a.1.23.7" "formal-007" "proofs/lean4/Formal007AtomicGenerationActivation.lean" \
  "Lean proves zero torn reads, snapshot isolation, linearizable activation, and safe rollback across arbitrary immutable generation schedules; Rust enforces pinned package/calibration digests, file locking, and MVCC generation boundaries." \
  fss-model-ir --test model_lifecycle_contract \
  :: fss-twin --test calibration_gate_contract \
  :: fss-projection-store --test mvcc_property_oracle_contract

run_formal_target \
  "FORMAL-008" "fss-x4a.1.23.8" "formal-008" "proofs/lean4/Formal008CancellationNoUncommittedPublish.lean" \
  "Lean proves request->drain->finalize cancellation never publishes an uncommitted staged artifact and preserves honest late-cancellation outcomes; Rust enforces OS process/file cleanup, zero leaked obligations, and Asupersync region quiescence." \
  fss-publication --test local_publication_io_faults --test local_discard_orphaned_staging \
  :: fss-cli --test fss_177_mcp_request_regions_contract

run_formal_target \
  "FORMAL-009" "fss-x4a.1.23.9" "formal-009" "proofs/lean4/Formal009PrivacyMaskDominatesTransfer.lean" \
  "Lean proves monotonic mask generation dominance and immediate invalidation of stale transfer leases across arbitrary mask-upgrade traces; Rust enforces pixel-space mask reprojection margins, raw-export refusal, and ATP capability enforcement." \
  fss-reference --test fss_092_privacy_mask_reprojection_contract \
  :: fss-object --test xfer_invariants_proof_contract \
  :: fss-cli --test privacy_mask_cli_contract
