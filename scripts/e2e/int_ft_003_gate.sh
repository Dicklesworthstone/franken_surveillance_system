#!/usr/bin/env bash
# INT-FT-003 (`fss-x4a.27.56.18`) — Complete frankentorch Kernel-Family Integration Admission Gate
#   Member: IMP-FTORCH-KERNEL-001 (`fss-x4a.27.33`, already closed)
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

export RCH_ENABLED=false
export CARGO_NET_OFFLINE=true
export RUSTUP_AUTO_INSTALL=0

STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
MEM_OUT="$ROOT/qualification-artifacts/imp-ftorch-kernel-001/run_${STAMP}"
OUT_DIR="$ROOT/qualification-artifacts/int-ft-003/run_${STAMP}"
mkdir -p "$MEM_OUT" "$OUT_DIR"
KERNEL_LOG="$MEM_OUT/imp_ftorch_kernel.log"

echo "[int-ft-003] Stage 1/4: Execute pure-Rust scalar/SIMD/quantized kernel differential & fallback suites"
cargo test -p fss-model-ir \
  --test model_differential_harness_contract \
  --test simd_int8_oracle_tests \
  --test unary_math_execution \
  --locked --offline -j 8 -- --nocapture > "$KERNEL_LOG" 2>&1

python3 - "$ROOT" "$MEM_OUT" "$KERNEL_LOG" "$STAMP" <<'PY'
import hashlib, json, pathlib, re, sys

root, mem_out, klog, stamp = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2]), pathlib.Path(sys.argv[3]), sys.argv[4]
txt = klog.read_text(encoding="utf-8", errors="replace")
ms = re.findall(r"test result: ok\. (\d+) passed; (\d+) failed; (\d+) ignored;", txt)
if len(ms) < 3:
    raise SystemExit(f"expected 3 ok suites, got {len(ms)}")
passed = sum(int(m[0]) for m in ms)
failed = sum(int(m[1]) for m in ms)
ignored = sum(int(m[2]) for m in ms)
ignored_names = re.findall(r"^test ([^\s]+) \.\.\. ignored", txt, re.M)
allowed = {"optimized_executor::matmul_tests::profile_matmul_same_binary"}
unexpected = [n for n in ignored_names if n not in allowed]
if passed == 0 or failed > 0 or unexpected or ignored != len(ignored_names):
    raise SystemExit(f"invalid counts passed={passed} failed={failed} ignored={ignored} unexpected={unexpected}")

sp = root / "qualification-artifacts" / "imp-ftorch-kernel-001" / f"summary_{stamp}.json"
summary = {
    "importId": "IMP-FTORCH-KERNEL-001",
    "beadId": "fss-x4a.27.33",
    "gateId": "INT-FT-003",
    "owner": "fss-kernel-cpu",
    "siblingProject": "frankentorch",
    "pinnedSiblingCommit": "d57731d88848a351910aaa5f0ab4814c06f8e933",
    "status": "passed",
    "timestampUtc": stamp,
    "testsPassed": passed,
    "suitesPassed": 3,
    "logSha256": "sha256:" + hashlib.sha256(klog.read_bytes()).hexdigest(),
    "reproCmd": "bash scripts/e2e/int_ft_003_gate.sh --working-tree",
}
sp.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
print(f"[int-ft-003] Member proof PASS IMP-FTORCH-KERNEL-001: {passed} Rust tests across 3 suites -> {sp}")
PY

echo "[int-ft-003] Stage 2/4: Gate membership/fault/drift tests + live production-closure checkers"
python3 -m unittest discover -s "$ROOT/tests" -p "test_int_admission_gates.py" -v
python3 "$ROOT/scripts/unsafe_prohibition_checker.py" --quiet
python3 "$ROOT/scripts/asupersync_concurrency_guard.py"

echo "[int-ft-003] Stage 3/4: Evaluate INT-FT-003 fence, sibling pin, member proof & emit root-last receipt"
python3 "$ROOT/scripts/int_gate_verifier.py" --gate INT-FT-003 --repo-root "$ROOT" --out-dir "$OUT_DIR"

echo "[int-ft-003] Stage 4/4: Validate 14-field JSONL records, emit aggregate summary & scan secrets"
SUMMARY_PATH="$ROOT/qualification-artifacts/int-ft-003/summary_${STAMP}.json"
python3 - "$OUT_DIR" "$SUMMARY_PATH" "$STAMP" <<'PY'
import hashlib, json, pathlib, sys
out_dir, summary_path, stamp = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2]), sys.argv[3]
jsonl = out_dir / "int_ft_003_events.jsonl"
receipt_path = out_dir / "int_ft_003_gate_receipt.json"
req = {
    "test_id", "phase", "seed", "schedule_id", "anchor_root",
    "authority_scope", "generations", "expected_outcome", "actual_outcome",
    "duration_ms", "resource_vector", "artifact_hash", "failure_identity", "repro_cmd",
}
recs = [json.loads(line) for line in jsonl.read_text(encoding="utf-8").splitlines() if line.strip()]
for i, r in enumerate(recs, 1):
    miss = sorted(req - set(r))
    if miss or r["failure_identity"] != "none":
        raise SystemExit(f"invalid record {i}: miss={miss} fail={r.get('failure_identity')}")
rec_doc = json.loads(receipt_path.read_text(encoding="utf-8"))
summary = {
    "gateId": "INT-FT-003",
    "beadId": "fss-x4a.27.56.18",
    "status": "admitted",
    "timestampUtc": stamp,
    "exactMemberIds": rec_doc["exactMemberIds"],
    "fenceDigest": rec_doc["fenceDigest"],
    "aggregateGateRoot": rec_doc["aggregateGateRoot"],
    "jsonlRecordCount": len(recs),
    "receiptPath": str(receipt_path),
    "jsonlSha256": "sha256:" + hashlib.sha256(jsonl.read_bytes()).hexdigest(),
    "reproCmd": "bash scripts/e2e/int_ft_003_gate.sh --working-tree",
}
summary_path.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
print(f"[int-ft-003] PASS: {len(recs)} 14-field JSONL records verified; aggregateGateRoot={rec_doc['aggregateGateRoot']}; summary -> {summary_path}")
PY
python3 "$ROOT/scripts/secret_leak_scan.py" --path "$OUT_DIR"
python3 "$ROOT/scripts/secret_leak_scan.py" --path "$MEM_OUT"
