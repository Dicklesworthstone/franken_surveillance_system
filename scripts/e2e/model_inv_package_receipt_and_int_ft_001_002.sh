#!/usr/bin/env bash
# E2E qualification for model-runtime invariants, package/receipt contracts & frankentorch gates:
#   - MODEL-INV-001     (`fss-x4a.14.23.7`): immutable model generation
#   - MODEL-INV-006     (`fss-x4a.14.23.12`): no mixed score spaces
#   - MODEL-PACKAGE-001 (`fss-x4a.14.23.17`): canonical model package registry contract
#   - MODEL-RECEIPT-001 (`fss-x4a.14.23.18`): canonical immutable model execution receipt contract
#   - INT-FT-001        (`fss-x4a.27.56.16`): frankentorch operator/package admission gate
#   - INT-FT-002        (`fss-x4a.27.56.17`): frankentorch execution-plan admission gate
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

export RCH_ENABLED=false
export CARGO_NET_OFFLINE=true
export RUSTUP_AUTO_INSTALL=0

STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
OUT_DIR="$ROOT/qualification-artifacts/model-inv-ft-001-002/run_${STAMP}"
mkdir -p "$OUT_DIR"
PKG_CORE_LOG="$OUT_DIR/pkg_core.log"
PKG_OBJ_LOG="$OUT_DIR/pkg_obj.log"
INV6_MIR_LOG="$OUT_DIR/inv6_mir.log"
PLAN_MIR_LOG="$OUT_DIR/plan_mir.log"

echo "[model-ft] Stage 1/6: fss-core canonical package & execution receipt schema contracts"
cargo test -p fss-core \
  --test schema_model_package_manifest_v1_contract \
  --test schema_model_execution_receipt_v1_contract \
  --locked --offline -j 8 -- --nocapture > "$PKG_CORE_LOG" 2>&1

echo "[model-ft] Stage 2/6: fss-object immutable model package, manifest, license & RaptorQ/ATP activation suites"
cargo test -p fss-object \
  --test model_package_contract \
  --test model_manifest_contract \
  --test model_license_policy_contract \
  --test fss_147_model_package_raptorq_atp_activation_contract \
  --locked --offline -j 8 -- --nocapture > "$PKG_OBJ_LOG" 2>&1

echo "[model-ft] Stage 3/6: fss-model-ir MODEL-INV-001/006 (no mixed score/embedding spaces across quantization, detector, tracker, novelty, verifier)"
cargo test -p fss-model-ir \
  --test model_quantization_contract \
  --test model_lifecycle_contract \
  --test fss_076_detector_segmenter_candidate \
  --test fss_077_tracker_candidate \
  --test openset_novelty_001 \
  --test fss_079_open_vocab_verifier \
  --locked --offline -j 8 -- --nocapture > "$INV6_MIR_LOG" 2>&1

echo "[model-ft] Stage 4/6: fss-model-ir MODEL-PACKAGE-001, MODEL-RECEIPT-001 & INT-FT-001/002 execution-plan suites"
cargo test -p fss-model-ir \
  --test invocation_property_family \
  --test memory_plan_contract \
  --test model_scheduler_contract \
  --test model_accelerator_contract \
  --test model_runtime_contracts_suite \
  --locked --offline -j 8 -- --nocapture > "$PLAN_MIR_LOG" 2>&1

echo "[model-ft] Stage 5/6: Validate test counts and emit member & contract summaries"
python3 - "$ROOT" "$OUT_DIR" "$PKG_CORE_LOG" "$PKG_OBJ_LOG" "$INV6_MIR_LOG" "$PLAN_MIR_LOG" "$STAMP" <<'PY'
import hashlib, json, os, pathlib, re, sys

root = pathlib.Path(sys.argv[1])
out_dir = pathlib.Path(sys.argv[2])
pkg_core, pkg_obj, inv6_mir, plan_mir = [pathlib.Path(a) for a in sys.argv[3:7]]
stamp = sys.argv[7]

def check_log(p: pathlib.Path, expected_suites: int, allowed_ignored: set[str] | None = None) -> int:
    txt = p.read_text(encoding="utf-8", errors="replace")
    ms = re.findall(r"test result: ok\. (\d+) passed; (\d+) failed; (\d+) ignored;", txt)
    if len(ms) < expected_suites:
        raise SystemExit(f"{p.name}: expected {expected_suites} ok suites, got {len(ms)}")
    passed = sum(int(m[0]) for m in ms)
    failed = sum(int(m[1]) for m in ms)
    ignored = sum(int(m[2]) for m in ms)
    allowed = allowed_ignored or set()
    ignored_names = re.findall(r"^test ([^\s]+) \.\.\. ignored", txt, re.M)
    unexpected = [n for n in ignored_names if n not in allowed]
    if passed == 0 or failed > 0 or unexpected or ignored != len(ignored_names):
        raise SystemExit(f"{p.name}: invalid counts passed={passed} failed={failed} ignored={ignored} unexpected={unexpected}")
    return passed

c_n = check_log(pkg_core, 2)
o_n = check_log(pkg_obj, 4)
i6_n = check_log(inv6_mir, 6)
p_n = check_log(plan_mir, 5, allowed_ignored={"optimized_executor::matmul_tests::profile_matmul_same_binary"})

def write_summary(rel_dir: str, payload: dict) -> None:
    d = root / rel_dir
    d.mkdir(parents=True, exist_ok=True)
    sp = d / f"summary_{stamp}.json"
    tmp = sp.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    tmp.replace(sp)
    print(f"[model-ft] PASS {payload.get('contractId') or payload.get('importId')}: {payload['testsPassed']} Rust tests -> {sp}")

write_summary("qualification-artifacts/model-inv-001", {
    "contractId": "MODEL-INV-001", "beadId": "fss-x4a.14.23.7", "status": "passed",
    "timestampUtc": stamp, "testsPassed": c_n + o_n + i6_n, "suitesPassed": 12,
    "reproCmd": "bash scripts/e2e/model_inv_package_receipt_and_int_ft_001_002.sh --working-tree",
})
write_summary("qualification-artifacts/model-inv-006", {
    "contractId": "MODEL-INV-006", "beadId": "fss-x4a.14.23.12", "status": "passed",
    "timestampUtc": stamp, "testsPassed": i6_n + p_n, "suitesPassed": 11,
    "reproCmd": "bash scripts/e2e/model_inv_package_receipt_and_int_ft_001_002.sh --working-tree",
})
write_summary("qualification-artifacts/model-package-001", {
    "contractId": "MODEL-PACKAGE-001", "beadId": "fss-x4a.14.23.17", "status": "passed",
    "timestampUtc": stamp, "testsPassed": c_n + o_n + p_n, "suitesPassed": 11,
    "reproCmd": "bash scripts/e2e/model_inv_package_receipt_and_int_ft_001_002.sh --working-tree",
})
write_summary("qualification-artifacts/model-receipt-001", {
    "contractId": "MODEL-RECEIPT-001", "beadId": "fss-x4a.14.23.18", "status": "passed",
    "timestampUtc": stamp, "testsPassed": c_n + p_n, "suitesPassed": 7,
    "reproCmd": "bash scripts/e2e/model_inv_package_receipt_and_int_ft_001_002.sh --working-tree",
})
write_summary("qualification-artifacts/imp-ftorch-001", {
    "importId": "IMP-FTORCH-001", "beadId": "fss-x4a.27.32", "gateId": "INT-FT-001",
    "owner": "fss-model-registry", "siblingProject": "frankentorch",
    "pinnedSiblingCommit": "d57731d88848a351910aaa5f0ab4814c06f8e933", "status": "passed",
    "timestampUtc": stamp, "testsPassed": c_n + o_n + p_n, "suitesPassed": 11,
    "reproCmd": "bash scripts/e2e/model_inv_package_receipt_and_int_ft_001_002.sh --working-tree",
})
write_summary("qualification-artifacts/imp-ftorch-plan-001", {
    "importId": "IMP-FTORCH-PLAN-001", "beadId": "fss-x4a.27.34", "gateId": "INT-FT-002",
    "owner": "fss-model-runtime", "siblingProject": "frankentorch",
    "pinnedSiblingCommit": "d57731d88848a351910aaa5f0ab4814c06f8e933", "status": "passed",
    "timestampUtc": stamp, "testsPassed": c_n + p_n, "suitesPassed": 7,
    "reproCmd": "bash scripts/e2e/model_inv_package_receipt_and_int_ft_001_002.sh --working-tree",
})
PY

echo "[model-ft] Stage 6/6: Verify INT-FT-001 & INT-FT-002 gates + production closure + secret scan"
python3 -m unittest discover -s "$ROOT/tests" -p "test_int_admission_gates.py" -v
python3 "$ROOT/scripts/unsafe_prohibition_checker.py" --quiet
python3 "$ROOT/scripts/asupersync_concurrency_guard.py"

for GATE in INT-FT-001 INT-FT-002; do
  SLUG="$(printf '%s' "$GATE" | tr '[:upper:]' '[:lower:]')"
  USLUG="${SLUG//-/_}"
  G_OUT="$ROOT/qualification-artifacts/${SLUG}/run_${STAMP}"
  mkdir -p "$G_OUT"
  python3 "$ROOT/scripts/int_gate_verifier.py" --gate "$GATE" --repo-root "$ROOT" --out-dir "$G_OUT"
  python3 - "$G_OUT" "$ROOT/qualification-artifacts/${SLUG}/summary_${STAMP}.json" "$GATE" "$USLUG" "$STAMP" <<'PY'
import hashlib, json, pathlib, sys
g_out, summary_path, gate_id, uslug, stamp = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2]), sys.argv[3], sys.argv[4], sys.argv[5]
jsonl = g_out / f"{uslug}_events.jsonl"
receipt_path = g_out / f"{uslug}_gate_receipt.json"
req = {
    "test_id", "phase", "seed", "schedule_id", "anchor_root",
    "authority_scope", "generations", "expected_outcome", "actual_outcome",
    "duration_ms", "resource_vector", "artifact_hash", "failure_identity", "repro_cmd",
}
recs = [json.loads(line) for line in jsonl.read_text(encoding="utf-8").splitlines() if line.strip()]
for i, r in enumerate(recs, 1):
    miss = sorted(req - set(r))
    if miss or r["failure_identity"] != "none":
        raise SystemExit(f"{gate_id} invalid record {i}: miss={miss} fail={r.get('failure_identity')}")
rec_doc = json.loads(receipt_path.read_text(encoding="utf-8"))
summary = {
    "gateId": gate_id,
    "beadId": rec_doc["beadId"],
    "status": "admitted",
    "timestampUtc": stamp,
    "exactMemberIds": rec_doc["exactMemberIds"],
    "fenceDigest": rec_doc["fenceDigest"],
    "aggregateGateRoot": rec_doc["aggregateGateRoot"],
    "jsonlRecordCount": len(recs),
    "receiptPath": str(receipt_path),
    "jsonlSha256": "sha256:" + hashlib.sha256(jsonl.read_bytes()).hexdigest(),
    "reproCmd": "bash scripts/e2e/model_inv_package_receipt_and_int_ft_001_002.sh --working-tree",
}
summary_path.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
print(f"[{gate_id}] PASS: {len(recs)} 14-field JSONL records; aggregateGateRoot={rec_doc['aggregateGateRoot']} -> {summary_path}")
PY
  python3 "$ROOT/scripts/secret_leak_scan.py" --path "$G_OUT"
done
python3 "$ROOT/scripts/secret_leak_scan.py" --path "$OUT_DIR"
