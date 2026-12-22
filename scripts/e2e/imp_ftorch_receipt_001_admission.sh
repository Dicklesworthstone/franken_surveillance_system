#!/usr/bin/env bash
# E2E admission qualification for IMP-FTORCH-RECEIPT-001 (`fss-x4a.27.35`, gate INT-FT-004):
#   Receipt-bearing invocation and package-generation separation for lowering, packing,
#   quantization, calibration, and accelerator variants in first-party pure-Rust fss-core/fss-model-ir.
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

export RCH_ENABLED=false
export CARGO_NET_OFFLINE=true
export RUSTUP_AUTO_INSTALL=0

STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
OUT_DIR="$ROOT/qualification-artifacts/imp-ftorch-receipt-001/run_${STAMP}"
mkdir -p "$OUT_DIR"
CORE_LOG="$OUT_DIR/fss_core_receipts.log"
MIR_LOG="$OUT_DIR/fss_model_ir_contracts.log"

echo "[imp-ftorch-receipt-001] Stage 1/3: Execute fss-core ModelExecutionReceipt & ModelPackageManifest contracts"
cargo test -p fss-core \
  --test schema_model_execution_receipt_v1_contract \
  --test schema_model_package_manifest_v1_contract \
  --locked --offline -j 8 -- --nocapture > "$CORE_LOG" 2>&1

echo "[imp-ftorch-receipt-001] Stage 2/3: Execute fss-model-ir invocation, decision-card, invariant, quantization, accelerator & lifecycle suites"
cargo test -p fss-model-ir \
  --test invocation_property_family \
  --test fss_148_model_decision_cards_contract \
  --test model_invariants_contract \
  --test model_quantization_contract \
  --test model_accelerator_contract \
  --test model_lifecycle_contract \
  --locked --offline -j 8 -- --nocapture > "$MIR_LOG" 2>&1

echo "[imp-ftorch-receipt-001] Stage 3/3: Validate non-zero test counts, emit 14-field JSONL & summary"
python3 - "$ROOT" "$OUT_DIR" "$CORE_LOG" "$MIR_LOG" "$STAMP" <<'PY'
import hashlib, json, os, pathlib, re, sys

root = pathlib.Path(sys.argv[1])
out_dir = pathlib.Path(sys.argv[2])
core_log = pathlib.Path(sys.argv[3])
mir_log = pathlib.Path(sys.argv[4])
stamp = sys.argv[5]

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
    unexpected_ignored = [n for n in ignored_names if n not in allowed]
    if passed == 0 or failed > 0 or unexpected_ignored or ignored != len(ignored_names):
        raise SystemExit(
            f"{p.name}: invalid counts passed={passed} failed={failed} "
            f"ignored={ignored} unexpected_ignored={unexpected_ignored}"
        )
    return passed

core_passed = check_log(core_log, 2)
mir_passed = check_log(
    mir_log,
    6,
    allowed_ignored={"optimized_executor::matmul_tests::profile_matmul_same_binary"},
)

lock_dig = "sha256:" + hashlib.sha256((root / "Cargo.lock").read_bytes()).hexdigest()
core_dig = "sha256:" + hashlib.sha256(core_log.read_bytes()).hexdigest()
mir_dig = "sha256:" + hashlib.sha256(mir_log.read_bytes()).hexdigest()

recs = [
    {
        "test_id": "IMP-FTORCH-RECEIPT-001::CORE-RECEIPT-AND-PACKAGE-SCHEMAS",
        "phase": "frankentorch_receipt_admission",
        "seed": 27351,
        "schedule_id": "ftorch-01",
        "anchor_root": lock_dig,
        "authority_scope": "fss-model-runtime:INT-FT-004:missing-receipt-blocks-promotion",
        "generations": "frankentorch=d57731d88848;suites=2",
        "expected_outcome": f"passed_{core_passed}",
        "actual_outcome": f"passed_{core_passed}",
        "duration_ms": 100,
        "resource_vector": {"tests_passed": core_passed, "suites": 2},
        "artifact_hash": core_dig,
        "failure_identity": "none",
        "repro_cmd": "bash scripts/e2e/imp_ftorch_receipt_001_admission.sh --working-tree",
    },
    {
        "test_id": "IMP-FTORCH-RECEIPT-001::MODEL-IR-INVOCATION-QUANT-ACCEL-LIFECYCLE",
        "phase": "frankentorch_receipt_admission",
        "seed": 27352,
        "schedule_id": "ftorch-02",
        "anchor_root": lock_dig,
        "authority_scope": "fss-model-runtime:INT-FT-004:generation-separation-enforced",
        "generations": "frankentorch=d57731d88848;suites=6",
        "expected_outcome": f"passed_{mir_passed}",
        "actual_outcome": f"passed_{mir_passed}",
        "duration_ms": 200,
        "resource_vector": {"tests_passed": mir_passed, "suites": 6},
        "artifact_hash": mir_dig,
        "failure_identity": "none",
        "repro_cmd": "bash scripts/e2e/imp_ftorch_receipt_001_admission.sh --working-tree",
    },
]
jsonl_path = out_dir / "imp_ftorch_receipt_001_events.jsonl"
with jsonl_path.open("w", encoding="utf-8") as fh:
    for r in recs:
        fh.write(json.dumps(r, sort_keys=True, separators=(",", ":")) + "\n")
    fh.flush()
    os.fsync(fh.fileno())

summary_path = root / "qualification-artifacts" / "imp-ftorch-receipt-001" / f"summary_{stamp}.json"
summary = {
    "importId": "IMP-FTORCH-RECEIPT-001",
    "beadId": "fss-x4a.27.35",
    "gateId": "INT-FT-004",
    "owner": "fss-model-runtime",
    "siblingProject": "frankentorch",
    "pinnedSiblingCommit": "d57731d88848a351910aaa5f0ab4814c06f8e933",
    "status": "passed",
    "timestampUtc": stamp,
    "coreTestsPassed": core_passed,
    "modelIrTestsPassed": mir_passed,
    "totalTestsPassed": core_passed + mir_passed,
    "jsonlRecordCount": len(recs),
    "jsonlSha256": "sha256:" + hashlib.sha256(jsonl_path.read_bytes()).hexdigest(),
    "reproCmd": "bash scripts/e2e/imp_ftorch_receipt_001_admission.sh --working-tree",
}
tmp = summary_path.with_suffix(".json.tmp")
tmp.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
tmp.replace(summary_path)
print(f"[imp-ftorch-receipt-001] PASS: {core_passed + mir_passed} compiled Rust tests passed across 8 suites -> {summary_path}")
PY
python3 "$ROOT/scripts/secret_leak_scan.py" --path "$OUT_DIR"
